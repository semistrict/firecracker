// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Framing between a virtio-fs device and its backend.
//!
//! The device listens on its socket and serves one backend connection at a time. Each request the
//! guest queues becomes one request frame, and the backend answers every request frame with
//! exactly one reply frame carrying the same `id`, in any order. All integers are little-endian.
//!
//! Request frame, sent by the device:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | `len`: length of the whole frame, header included |
//! | 4 | 4 | `queue`: the queue the request came from (0 is the high-priority queue) |
//! | 8 | 8 | `id`: chosen by the device, unique among the requests it has not had answered |
//! | 16 | 4 | `reply_capacity`: the most bytes the reply's payload may hold |
//! | 20 | 4 | reserved, zero |
//! | 24 | | the FUSE request as the guest wrote it: `fuse_in_header` and its arguments |
//!
//! Reply frame, sent by the backend:
//!
//! | Offset | Size | Field |
//! | --- | --- | --- |
//! | 0 | 4 | `len`: length of the whole frame, header included |
//! | 4 | 4 | reserved, zero |
//! | 8 | 8 | `id`: the request being answered |
//! | 16 | | the FUSE reply: `fuse_out_header` and its data, at most `reply_capacity` bytes |
//!
//! A request that takes no FUSE reply, such as FORGET, has a `reply_capacity` of zero and is
//! answered with an empty payload: the answer tells the device the backend has handled it.
//!
//! When the connection closes, the device fails every request it has sent and not had answered
//! with `EIO`, since it cannot know whether the backend acted on it.
//!
//! Before a snapshot, the device sends a quiesce marker: a request frame whose `queue` is
//! [`QUIESCE_QUEUE`], with no payload. The backend answers every request it read before the
//! marker, then echoes the marker as a reply frame with the marker's `id` and no payload. Once
//! the echo arrives no request the backend has seen is unanswered, so the snapshot holds only
//! requests that never reached it, and the device sends them, first, to the backend that connects
//! after the snapshot is restored: none runs twice. A backend that does not echo in time is
//! disconnected, failing what it was sent.

use std::fmt;

/// The `queue` of a quiesce marker.
pub const QUIESCE_QUEUE: u16 = u16::MAX;

/// Length of a request frame's header.
pub const REQUEST_HEADER_LEN: usize = 24;
/// Length of a reply frame's header.
pub const REPLY_HEADER_LEN: usize = 16;
/// Longest FUSE request or reply payload a frame carries. A virtiofs guest sends at most a queue's
/// worth of pages per request, which is under 1 MiB for the queue size this device offers.
pub const MAX_PAYLOAD_LEN: usize = 4 << 20;
/// Length of `fuse_in_header`, the start of every FUSE request.
pub const FUSE_IN_HEADER_LEN: usize = 40;
/// Length of `fuse_out_header`, the start of every FUSE reply.
pub const FUSE_OUT_HEADER_LEN: usize = 16;

/// Encodes a request frame's header.
pub fn encode_request_header(
    payload_len: usize,
    queue: u16,
    id: u64,
    reply_capacity: u32,
) -> [u8; REQUEST_HEADER_LEN] {
    debug_assert!(payload_len <= MAX_PAYLOAD_LEN);
    let mut header = [0u8; REQUEST_HEADER_LEN];
    let len = u32::try_from(REQUEST_HEADER_LEN + payload_len).unwrap_or(u32::MAX);
    header[0..4].copy_from_slice(&len.to_le_bytes());
    header[4..8].copy_from_slice(&u32::from(queue).to_le_bytes());
    header[8..16].copy_from_slice(&id.to_le_bytes());
    header[16..20].copy_from_slice(&reply_capacity.to_le_bytes());
    header
}

/// Encodes a reply frame's header.
pub fn encode_reply_header(payload_len: usize, id: u64) -> [u8; REPLY_HEADER_LEN] {
    let mut header = [0u8; REPLY_HEADER_LEN];
    let len = u32::try_from(REPLY_HEADER_LEN + payload_len).unwrap_or(u32::MAX);
    header[0..4].copy_from_slice(&len.to_le_bytes());
    header[8..16].copy_from_slice(&id.to_le_bytes());
    header
}

/// Reads the FUSE `unique` from the start of a request, which begins with `fuse_in_header`.
pub fn fuse_unique(fuse_in_header: &[u8]) -> Option<u64> {
    let bytes = fuse_in_header.get(8..16)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

/// Encodes a `fuse_out_header` that fails the request `unique` with the negated errno `errno`.
pub fn fuse_error_reply(unique: u64, errno: i32) -> [u8; FUSE_OUT_HEADER_LEN] {
    let mut reply = [0u8; FUSE_OUT_HEADER_LEN];
    reply[0..4].copy_from_slice(&u32::try_from(FUSE_OUT_HEADER_LEN).unwrap().to_le_bytes());
    reply[4..8].copy_from_slice(&(-errno).to_le_bytes());
    reply[8..16].copy_from_slice(&unique.to_le_bytes());
    reply
}

/// A reply frame the backend sent that the device cannot accept.
#[derive(Debug, PartialEq, Eq)]
pub enum ReplyError {
    /// The frame's length is shorter than its header or longer than the longest payload.
    BadLength(u32),
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReplyError::BadLength(len) => write!(f, "reply frame length {len} is out of range"),
        }
    }
}

/// Reassembles reply frames from the bytes read off the socket.
#[derive(Debug, Default)]
pub struct ReplyReader {
    buf: Vec<u8>,
}

impl ReplyReader {
    /// Adds bytes read from the socket.
    pub fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Takes the next complete reply frame: its id and payload.
    pub fn next_reply(&mut self) -> Result<Option<(u64, Vec<u8>)>, ReplyError> {
        if self.buf.len() < REPLY_HEADER_LEN {
            return Ok(None);
        }
        let len = u32::from_le_bytes(self.buf[0..4].try_into().unwrap());
        let frame_len = len as usize;
        if !(REPLY_HEADER_LEN..=REPLY_HEADER_LEN + MAX_PAYLOAD_LEN).contains(&frame_len) {
            return Err(ReplyError::BadLength(len));
        }
        if self.buf.len() < frame_len {
            return Ok(None);
        }
        let id = u64::from_le_bytes(self.buf[8..16].try_into().unwrap());
        let payload = self.buf[REPLY_HEADER_LEN..frame_len].to_vec();
        self.buf.drain(..frame_len);
        Ok(Some((id, payload)))
    }

    /// Drops any partial frame, for a new connection.
    pub fn clear(&mut self) {
        self.buf.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reply_reader_reassembles_split_frames() {
        let mut reader = ReplyReader::default();
        let mut frame = encode_reply_header(3, 7).to_vec();
        frame.extend_from_slice(b"abc");
        let mut second = encode_reply_header(0, 8).to_vec();
        frame.append(&mut second);

        reader.extend(&frame[..10]);
        assert_eq!(reader.next_reply().unwrap(), None);
        reader.extend(&frame[10..]);
        assert_eq!(reader.next_reply().unwrap(), Some((7, b"abc".to_vec())));
        assert_eq!(reader.next_reply().unwrap(), Some((8, Vec::new())));
        assert_eq!(reader.next_reply().unwrap(), None);
    }
}
