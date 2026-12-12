// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::ops::Deref;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use vmm_sys_util::eventfd::EventFd;

use super::metrics::METRICS;
use super::wire::{self, ReplyReader};
use super::{FS_NUM_QUEUES, FS_QUEUE_SIZE, FS_TAG_MAX_LEN};
use crate::devices::virtio::ActivateError;
use crate::devices::virtio::device::{ActiveState, DeviceState, VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::queue::{DescriptorChain, InvalidAvailIdx, Queue};
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::impl_device_type;
use crate::logger::{IncMetric, error, warn};
use crate::vmm_config::fs::FsConfig;
use crate::vstate::memory::{ByteValued, Bytes, GuestAddress, GuestMemoryMmap};

/// Stop taking requests off the queues while this many bytes wait to be written to the backend.
const OUTBOUND_HIGH_WATER: usize = 8 << 20;
/// Bytes read from the backend at a time.
const READ_CHUNK: usize = 64 << 10;
/// How long a snapshot waits for the backend to echo a quiesce marker.
pub const QUIESCE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FsError {
    /// Tag must be 1 to 36 bytes with no NUL: {0:?}
    InvalidTag(String),
    /// Cannot listen on the backend socket {0}: {1}
    Listen(String, std::io::Error),
    /// Error with EventFd: {0}
    EventFd(std::io::Error),
}

/// The virtio-fs configuration space, without the notification queue.
#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct ConfigSpace {
    pub tag: [u8; FS_TAG_MAX_LEN],
    pub num_request_queues: u32,
}

// SAFETY: `ConfigSpace` contains only PODs in `repr(C)`; the u32 sits at offset 36, so there is no
// padding.
unsafe impl ByteValued for ConfigSpace {}

impl ConfigSpace {
    fn new(tag: &str) -> Result<Self, FsError> {
        if tag.is_empty() || tag.len() > FS_TAG_MAX_LEN || tag.bytes().any(|b| b == 0) {
            return Err(FsError::InvalidTag(tag.to_string()));
        }
        let mut bytes = [0u8; FS_TAG_MAX_LEN];
        bytes[..tag.len()].copy_from_slice(tag.as_bytes());
        Ok(Self {
            tag: bytes,
            num_request_queues: u32::try_from(FS_NUM_QUEUES - 1).unwrap(),
        })
    }
}

/// A request taken off a queue that the backend has not answered yet.
///
/// It records where the request and its reply buffers are in guest memory rather than the bytes,
/// so a snapshot holding many large writes stays small and the request can be read again after a
/// restore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRequest {
    pub queue: u16,
    pub head: u16,
    /// FUSE `unique` of the request, for the error reply when the backend goes away.
    pub unique: u64,
    /// Device-readable buffers holding the request, in order.
    pub readable: Vec<(u64, u32)>,
    /// Device-writable buffers for the reply, in order.
    pub writable: Vec<(u64, u32)>,
}

impl PendingRequest {
    fn reply_capacity(&self) -> usize {
        let capacity: u64 = self.writable.iter().map(|(_, len)| u64::from(*len)).sum();
        usize::try_from(capacity)
            .unwrap_or(usize::MAX)
            .min(wire::MAX_PAYLOAD_LEN)
    }
}

/// Why a descriptor chain is not a request the device can forward.
#[derive(Debug)]
enum ChainError {
    /// The request is shorter than `fuse_in_header` or longer than a frame carries.
    BadLength,
    /// A device-readable buffer follows a device-writable one.
    ReadableAfterWritable,
    /// The request could not be read from guest memory.
    Memory,
}

/// A virtio-fs device whose FUSE server is a backend connected over a Unix socket.
#[derive(Debug)]
pub struct Fs {
    // VirtIO fields
    pub avail_features: u64,
    pub acked_features: u64,
    pub activate_event: EventFd,

    // Transport fields
    pub device_state: DeviceState,
    pub queues: Vec<Queue>,
    pub queue_events: Vec<EventFd>,

    pub config: FsConfig,
    pub(crate) config_space: ConfigSpace,

    pub(crate) listener: UnixListener,
    pub(crate) backend: Option<UnixStream>,
    /// The backend failed outside the event loop; the next backend event drops it.
    pub(crate) backend_failed: bool,
    /// Whether `queue_events` and `listener` are currently registered with the event manager.
    pub(crate) runtime_events_registered: bool,
    replies: ReplyReader,
    read_buf: Vec<u8>,
    outbound: Vec<u8>,
    outbound_pos: usize,

    next_id: u64,
    /// Requests the backend has not answered, by id; ids grow in the order requests were taken.
    pub(crate) pending: BTreeMap<u64, PendingRequest>,
    /// Pending requests not yet sent on the current connection, in the order to send them.
    unsent: VecDeque<u64>,
    /// Queues with used descriptors the guest has not been told about.
    needs_signal: [bool; FS_NUM_QUEUES],
    /// The id of a quiesce marker sent to the backend and not echoed yet.
    quiesce: Option<u64>,
    pub(crate) quiesce_timeout: Duration,
}

impl Fs {
    /// Creates the device and starts listening on its socket.
    pub fn new(config: FsConfig) -> Result<Self, FsError> {
        let queues = (0..FS_NUM_QUEUES)
            .map(|_| Queue::new(FS_QUEUE_SIZE))
            .collect();
        Self::new_with_queues(config, queues, 0, BTreeMap::new())
    }

    pub(crate) fn new_with_queues(
        config: FsConfig,
        queues: Vec<Queue>,
        acked_features: u64,
        pending: BTreeMap<u64, PendingRequest>,
    ) -> Result<Self, FsError> {
        let config_space = ConfigSpace::new(&config.tag)?;
        let listener = listen(&config.socket_path)?;
        let queue_events = (0..FS_NUM_QUEUES)
            .map(|_| EventFd::new(libc::EFD_NONBLOCK).map_err(FsError::EventFd))
            .collect::<Result<Vec<_>, _>>()?;
        let next_id = pending
            .keys()
            .next_back()
            .map_or(0, |id| id.wrapping_add(1));
        // A restored request never reached a backend, so it is sent again, first.
        let unsent = pending.keys().copied().collect();
        Ok(Self {
            avail_features: 1u64 << VIRTIO_F_VERSION_1,
            acked_features,
            activate_event: EventFd::new(libc::EFD_NONBLOCK).map_err(FsError::EventFd)?,
            device_state: DeviceState::Inactive,
            queues,
            queue_events,
            config,
            config_space,
            listener,
            backend: None,
            backend_failed: false,
            runtime_events_registered: false,
            replies: ReplyReader::default(),
            read_buf: Vec::new(),
            outbound: Vec::new(),
            outbound_pos: 0,
            next_id,
            pending,
            unsent,
            needs_signal: [false; FS_NUM_QUEUES],
            quiesce: None,
            quiesce_timeout: QUIESCE_TIMEOUT,
        })
    }

    fn active_mem(&self) -> Option<&GuestMemoryMmap> {
        self.device_state.active_state().map(|state| &state.mem)
    }

    fn outbound_len(&self) -> usize {
        self.outbound.len() - self.outbound_pos
    }

    fn backend_ready(&self) -> bool {
        self.is_activated() && self.backend.is_some() && !self.backend_failed
    }

    /// Accepts a backend connection when there is none. A second connection is closed at once.
    /// Returns the connection to register for events.
    pub(crate) fn accept_backend(&mut self) -> Option<&UnixStream> {
        let stream = match self.listener.accept() {
            Ok((stream, _)) => stream,
            Err(err) if err.kind() == ErrorKind::WouldBlock => return None,
            Err(err) => {
                error!("virtio-fs {}: accept failed: {err}", self.config.fs_id);
                METRICS.event_fails.inc();
                return None;
            }
        };
        if self.backend.is_some() {
            warn!(
                "virtio-fs {}: refusing a second backend connection",
                self.config.fs_id
            );
            return None;
        }
        if let Err(err) = stream.set_nonblocking(true) {
            error!(
                "virtio-fs {}: cannot make the backend connection nonblocking: {err}",
                self.config.fs_id
            );
            METRICS.event_fails.inc();
            return None;
        }
        METRICS.backend_connects.inc();
        self.backend = Some(stream);
        self.backend_failed = false;
        self.replies.clear();
        self.backend.as_ref()
    }

    /// Drops the backend connection, failing every request it was sent with `EIO`. Requests not
    /// yet sent stay pending for the next connection. Returns the dropped connection, which the
    /// caller unregisters before it is closed.
    pub(crate) fn drop_backend(&mut self) -> Option<UnixStream> {
        let stream = self.backend.take()?;
        METRICS.backend_disconnects.inc();
        self.backend_failed = false;
        self.quiesce = None;
        self.replies.clear();
        self.fail_sent_requests();
        self.signal_used_queues();
        Some(stream)
    }

    /// Fails with `EIO` every pending request that was encoded for the backend, which may have
    /// acted on it, and drops what is still buffered for it. Requests never encoded stay pending.
    fn fail_sent_requests(&mut self) {
        self.outbound.clear();
        self.outbound_pos = 0;
        let sent: Vec<u64> = self
            .pending
            .keys()
            .copied()
            .filter(|id| !self.unsent.contains(id))
            .collect();
        for id in sent {
            if let Some(request) = self.pending.remove(&id) {
                self.complete_with_error(&request, libc::EIO);
            }
        }
    }

    /// Moves requests to the backend and answers to the guest until neither can progress.
    pub(crate) fn process_backend_io(&mut self) {
        if !self.backend_ready() {
            return;
        }
        loop {
            let read_any = self.read_replies();
            if !self.backend_ready() {
                break;
            }
            self.take_requests();
            let wrote_any = self.flush_outbound();
            if !self.backend_ready() || (!read_any && !wrote_any) {
                break;
            }
        }
        self.signal_used_queues();
    }

    /// Drains any final replies a closing backend wrote before hanging up, without taking new
    /// requests off the guest queues.
    pub(crate) fn drain_replies_for_hangup(&mut self) {
        if !self.backend_ready() {
            return;
        }
        self.read_replies();
        self.signal_used_queues();
    }

    /// Quiesces the backend for a snapshot: sends every encoded request, then a quiesce marker,
    /// and applies replies until the backend echoes the marker. Afterwards every pending request
    /// is one the backend never saw, which a restore sends again. A backend that does not echo
    /// within its timeout ([`QUIESCE_TIMEOUT`]) is disconnected and the requests it was sent fail with `EIO`.
    pub(crate) fn quiesce_for_save(&mut self) {
        if !self.backend_ready() {
            return;
        }
        let deadline = Instant::now() + self.quiesce_timeout;
        let marker = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.outbound
            .extend_from_slice(&wire::encode_request_header(
                0,
                wire::QUIESCE_QUEUE,
                marker,
                0,
            ));
        self.quiesce = Some(marker);
        while self.quiesce.is_some() && self.backend_ready() && Instant::now() < deadline {
            let wrote = self.flush_outbound();
            let read = self.read_replies();
            if !wrote && !read {
                // The VMM thread may not sleep under its seccomp filter, and a quiesce is short.
                std::thread::yield_now();
            }
        }
        // A backend that failed, or did not echo in time, may have seen requests it left
        // unanswered, which a restore must not send again.
        if self.quiesce.take().is_some() || self.backend_failed {
            warn!(
                "virtio-fs {}: backend did not quiesce before the snapshot",
                self.config.fs_id
            );
            self.fail_sent_requests();
            self.backend_failed = true;
        }
        self.signal_used_queues();
    }

    /// Reads and applies replies until the socket has no more. Returns whether it read anything.
    fn read_replies(&mut self) -> bool {
        let mut read_any = false;
        if self.read_buf.len() != READ_CHUNK {
            self.read_buf.resize(READ_CHUNK, 0);
        }
        loop {
            let Some(stream) = self.backend.as_mut() else {
                return read_any;
            };
            match stream.read(&mut self.read_buf) {
                Ok(0) => {
                    self.backend_failed = true;
                    return read_any;
                }
                Ok(n) => {
                    read_any = true;
                    self.replies.extend(&self.read_buf[..n]);
                    if !self.apply_replies() {
                        self.backend_failed = true;
                        return read_any;
                    }
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => return read_any,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    warn!(
                        "virtio-fs {}: backend read failed: {err}",
                        self.config.fs_id
                    );
                    self.backend_failed = true;
                    return read_any;
                }
            }
        }
    }

    /// Applies every complete reply read so far. Returns false on a protocol error.
    fn apply_replies(&mut self) -> bool {
        loop {
            match self.replies.next_reply() {
                Ok(Some((id, payload))) => {
                    if !self.apply_reply(id, &payload) {
                        return false;
                    }
                }
                Ok(None) => return true,
                Err(err) => {
                    error!("virtio-fs {}: {err}", self.config.fs_id);
                    METRICS.protocol_errors.inc();
                    return false;
                }
            }
        }
    }

    fn apply_reply(&mut self, id: u64, payload: &[u8]) -> bool {
        if self.quiesce == Some(id) {
            self.quiesce = None;
            let all_sent_answered = self.pending.len() == self.unsent.len();
            if !payload.is_empty() || !all_sent_answered {
                error!(
                    "virtio-fs {}: invalid quiesce echo (payload={} bytes, unanswered={})",
                    self.config.fs_id,
                    payload.len(),
                    self.pending.len().saturating_sub(self.unsent.len()),
                );
                METRICS.protocol_errors.inc();
                return false;
            }
            return true;
        }
        if self.unsent.contains(&id) || !self.pending.contains_key(&id) {
            error!(
                "virtio-fs {}: reply to unknown request {id}",
                self.config.fs_id
            );
            METRICS.protocol_errors.inc();
            return false;
        }
        let request = self.pending.remove(&id).unwrap();
        if payload.len() > request.reply_capacity() {
            error!(
                "virtio-fs {}: reply of {} bytes exceeds the {} the request has room for",
                self.config.fs_id,
                payload.len(),
                request.reply_capacity()
            );
            METRICS.protocol_errors.inc();
            self.complete_with_error(&request, libc::EIO);
            return false;
        }
        let written = match self.write_reply(&request, payload) {
            Ok(written) => written,
            Err(()) => {
                METRICS.event_fails.inc();
                0
            }
        };
        METRICS.replies.inc();
        METRICS.reply_bytes.add(written as u64);
        self.add_used(&request, written);
        true
    }

    /// Writes a reply into a request's writable buffers. Returns how many bytes it wrote.
    fn write_reply(&self, request: &PendingRequest, payload: &[u8]) -> Result<u32, ()> {
        let mem = self.active_mem().ok_or(())?;
        let mut rest = payload;
        for (addr, len) in &request.writable {
            if rest.is_empty() {
                break;
            }
            let n = rest.len().min(*len as usize);
            mem.write_slice(&rest[..n], GuestAddress(*addr))
                .map_err(|err| {
                    error!("virtio-fs {}: cannot write reply: {err}", self.config.fs_id);
                })?;
            rest = &rest[n..];
        }
        u32::try_from(payload.len()).map_err(|_| ())
    }

    /// Answers a request with a FUSE error, or with no bytes when it has no room for one.
    fn complete_with_error(&mut self, request: &PendingRequest, errno: i32) {
        let reply = wire::fuse_error_reply(request.unique, errno);
        let written = if request.reply_capacity() >= reply.len() {
            self.write_reply(request, &reply).unwrap_or(0)
        } else {
            0
        };
        METRICS.failed_requests.inc();
        self.add_used(request, written);
    }

    fn add_used(&mut self, request: &PendingRequest, len: u32) {
        let queue = usize::from(request.queue);
        let Some(q) = self.queues.get_mut(queue) else {
            return;
        };
        if let Err(err) = q.add_used(request.head, len) {
            error!("virtio-fs {}: {err}", self.config.fs_id);
            METRICS.event_fails.inc();
            return;
        }
        self.needs_signal[queue] = true;
    }

    fn signal_used_queues(&mut self) {
        let Some(state) = self.device_state.active_state() else {
            return;
        };
        let interrupt = state.interrupt.clone();
        for (index, queue) in self.queues.iter_mut().enumerate() {
            if !std::mem::take(&mut self.needs_signal[index]) {
                continue;
            }
            queue.advance_used_ring_idx();
            if queue.prepare_kick() {
                interrupt
                    .trigger(VirtioInterruptType::Queue(u16::try_from(index).unwrap()))
                    .unwrap_or_else(|err| {
                        error!("virtio-fs: cannot signal the guest: {err:?}");
                        METRICS.event_fails.inc();
                    });
            }
        }
    }

    /// Encodes requests for the backend: restored ones first, then new ones off the queues. Nothing
    /// new is taken while a quiesce marker waits for its echo.
    fn take_requests(&mut self) {
        if self.quiesce.is_some() {
            return;
        }
        while self.outbound_len() < OUTBOUND_HIGH_WATER {
            let Some(id) = self.unsent.pop_front() else {
                break;
            };
            self.encode_pending(id);
        }
        if !self.unsent.is_empty() {
            return;
        }
        for queue in 0..FS_NUM_QUEUES {
            while self.outbound_len() < OUTBOUND_HIGH_WATER {
                match self.queues[queue].pop() {
                    Ok(Some(head)) => self.take_chain(queue, head),
                    Ok(None) => break,
                    Err(InvalidAvailIdx { .. }) => {
                        error!(
                            "virtio-fs {}: the guest reported more available descriptors than \
                             queue {queue} holds",
                            self.config.fs_id
                        );
                        METRICS.event_fails.inc();
                        break;
                    }
                }
            }
        }
    }

    fn take_chain(&mut self, queue: usize, head: DescriptorChain) {
        METRICS.requests.inc();
        let index = head.index;
        let request = match self.parse_chain(queue, head) {
            Ok(request) => request,
            Err((err, partial)) => {
                warn!(
                    "virtio-fs {}: dropping a malformed request: {err:?}",
                    self.config.fs_id
                );
                match partial {
                    Some(request) => self.complete_with_error(&request, libc::EIO),
                    None => self.add_used(
                        &PendingRequest {
                            queue: u16::try_from(queue).unwrap(),
                            head: index,
                            unique: 0,
                            readable: Vec::new(),
                            writable: Vec::new(),
                        },
                        0,
                    ),
                }
                return;
            }
        };
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        self.pending.insert(id, request);
        self.encode_pending(id);
    }

    /// Splits a chain into its readable and writable buffers. On an error, returns what it could
    /// read so the request can be failed in its own reply buffers.
    fn parse_chain(
        &self,
        queue: usize,
        head: DescriptorChain,
    ) -> Result<PendingRequest, (ChainError, Option<PendingRequest>)> {
        let mut request = PendingRequest {
            queue: u16::try_from(queue).unwrap(),
            head: head.index,
            unique: 0,
            readable: Vec::new(),
            writable: Vec::new(),
        };
        let mut readable_len = 0usize;
        let mut error = None;
        for desc in head {
            if desc.is_write_only() {
                request.writable.push((desc.addr.0, desc.len));
            } else if !request.writable.is_empty() {
                error.get_or_insert(ChainError::ReadableAfterWritable);
            } else {
                readable_len = readable_len.saturating_add(desc.len as usize);
                request.readable.push((desc.addr.0, desc.len));
            }
        }
        if let Some(err) = error {
            return Err((err, Some(request)));
        }
        if !(wire::FUSE_IN_HEADER_LEN..=wire::MAX_PAYLOAD_LEN).contains(&readable_len) {
            return Err((ChainError::BadLength, Some(request)));
        }
        let mut header = [0u8; wire::FUSE_IN_HEADER_LEN];
        if self.read_request(&request, &mut header).is_err() {
            return Err((ChainError::Memory, Some(request)));
        }
        request.unique = wire::fuse_unique(&header).unwrap_or(0);
        Ok(request)
    }

    /// Reads the start of a request into `out`, which is no longer than the request.
    fn read_request(&self, request: &PendingRequest, out: &mut [u8]) -> Result<(), ()> {
        let mem = self.active_mem().ok_or(())?;
        let mut filled = 0usize;
        for (addr, len) in &request.readable {
            if filled == out.len() {
                break;
            }
            let n = (out.len() - filled).min(*len as usize);
            mem.read_slice(&mut out[filled..filled + n], GuestAddress(*addr))
                .map_err(|_| ())?;
            filled += n;
        }
        if filled == out.len() { Ok(()) } else { Err(()) }
    }

    /// Appends a pending request's frame to the outbound buffer, failing the request if guest
    /// memory cannot be read.
    fn encode_pending(&mut self, id: u64) {
        let Some(request) = self.pending.get(&id).cloned() else {
            return;
        };
        let Some(len) = request
            .readable
            .iter()
            .try_fold(0usize, |acc, (_, len)| acc.checked_add(*len as usize))
            .filter(|len| (wire::FUSE_IN_HEADER_LEN..=wire::MAX_PAYLOAD_LEN).contains(len))
        else {
            error!(
                "virtio-fs {}: request {id} has invalid readable length",
                self.config.fs_id
            );
            self.pending.remove(&id);
            self.complete_with_error(&request, libc::EIO);
            return;
        };
        let mut payload = vec![0u8; len];
        if self.read_request(&request, &mut payload).is_err() {
            error!(
                "virtio-fs {}: cannot read request {id} from guest memory",
                self.config.fs_id
            );
            self.pending.remove(&id);
            self.complete_with_error(&request, libc::EIO);
            return;
        }
        let capacity = u32::try_from(request.reply_capacity()).unwrap_or(u32::MAX);
        let header = wire::encode_request_header(len, request.queue, id, capacity);
        METRICS.request_bytes.add(len as u64);
        self.outbound.extend_from_slice(&header);
        self.outbound.extend_from_slice(&payload);
    }

    /// Writes buffered frames until the socket is full. Returns whether it wrote anything.
    fn flush_outbound(&mut self) -> bool {
        let mut wrote_any = false;
        while self.outbound_len() > 0 {
            let Some(stream) = self.backend.as_mut() else {
                break;
            };
            match stream.write(&self.outbound[self.outbound_pos..]) {
                Ok(0) => {
                    self.backend_failed = true;
                    break;
                }
                Ok(n) => {
                    wrote_any = true;
                    self.outbound_pos += n;
                }
                Err(err) if err.kind() == ErrorKind::WouldBlock => break,
                Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                Err(err) => {
                    warn!(
                        "virtio-fs {}: backend write failed: {err}",
                        self.config.fs_id
                    );
                    self.backend_failed = true;
                    break;
                }
            }
        }
        if self.outbound_pos == self.outbound.len() {
            self.outbound.clear();
            self.outbound_pos = 0;
        } else if self.outbound_pos >= OUTBOUND_HIGH_WATER {
            // Under sustained backpressure the buffer never empties, so drop what was sent: the
            // buffer then holds at most the high-water mark plus one frame.
            self.outbound.drain(..self.outbound_pos);
            self.outbound_pos = 0;
        }
        wrote_any
    }

    pub(crate) fn process_queue_event(&mut self, queue: usize) {
        METRICS.queue_event_count.inc();
        if let Err(err) = self.queue_events[queue].read() {
            error!("virtio-fs: cannot read queue event: {err}");
            METRICS.event_fails.inc();
        }
        self.process_backend_io();
    }
}

/// Listens on `path`, replacing a socket a previous Firecracker left there. A socket something
/// still listens on is in use, and fails the device rather than being taken over.
fn listen(path: &str) -> Result<UnixListener, FsError> {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_socket()
    {
        match UnixStream::connect(path) {
            Ok(_) => {
                return Err(FsError::Listen(
                    path.to_string(),
                    std::io::Error::from(ErrorKind::AddrInUse),
                ));
            }
            Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                std::fs::remove_file(path)
                    .map_err(|rm_err| FsError::Listen(path.to_string(), rm_err))?;
            }
            Err(err) => return Err(FsError::Listen(path.to_string(), err)),
        }
    }
    let listener =
        UnixListener::bind(path).map_err(|err| FsError::Listen(path.to_string(), err))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| FsError::Listen(path.to_string(), err))?;
    Ok(listener)
}

impl VirtioDevice for Fs {
    impl_device_type!(VirtioDeviceType::Fs);

    fn id(&self) -> &str {
        &self.config.fs_id
    }

    fn avail_features(&self) -> u64 {
        self.avail_features
    }

    fn acked_features(&self) -> u64 {
        self.acked_features
    }

    fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn queues(&self) -> &[Queue] {
        &self.queues
    }

    fn queues_mut(&mut self) -> &mut [Queue] {
        &mut self.queues
    }

    fn queue_events(&self) -> &[EventFd] {
        &self.queue_events
    }

    fn interrupt_trigger(&self) -> &dyn VirtioInterrupt {
        self.device_state
            .active_state()
            .expect("Device not activated")
            .interrupt
            .deref()
    }

    fn config_as_bytes(&self) -> &[u8] {
        self.config_space.as_slice()
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        METRICS.cfg_fails.inc();
        warn!(
            "virtio-fs: guest driver attempted to write device config (offset={:#x}, len={:#x})",
            offset,
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        for q in self.queues.iter_mut() {
            q.initialize(&mem)
                .map_err(ActivateError::QueueMemoryError)?;
        }
        if self.activate_event.write(1).is_err() {
            METRICS.activate_fails.inc();
            return Err(ActivateError::EventFd);
        }
        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        Ok(())
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn deactivate(&mut self) {
        self.device_state = DeviceState::Inactive;
    }

    /// Quiesces the backend before the device manager saves the transport state, so the
    /// interrupts the quiesce raises for the replies it applies are part of the saved state.
    fn prepare_save(&mut self) {
        self.quiesce_for_save();
    }

    /// A reset abandons every request on the old queues. The backend connection is dropped too,
    /// since its answers would refer to them; the backend reconnects for the driver's next session.
    fn _reset(&mut self) -> bool {
        self.pending.clear();
        self.unsent.clear();
        self.outbound.clear();
        self.outbound_pos = 0;
        self.replies.clear();
        self.needs_signal = [false; FS_NUM_QUEUES];
        if self.backend.is_some() {
            self.backend_failed = true;
        }
        true
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::devices::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};

    pub(crate) fn test_config(dir: &TempDir) -> FsConfig {
        FsConfig {
            fs_id: "data".to_string(),
            tag: "data".to_string(),
            socket_path: dir.as_path().join("fs.sock").to_str().unwrap().to_string(),
        }
    }

    struct Harness<'a> {
        fs: Fs,
        vq: VirtQueue<'a>,
        _hiprio: VirtQueue<'a>,
        backend: UnixStream,
    }

    /// Activates a device whose request queue is `vq` and connects a backend to it.
    fn harness<'a>(dir: &TempDir, mem: &'a GuestMemoryMmap) -> Harness<'a> {
        let (mut fs, vq, hiprio) = activated(dir, mem);
        let backend = UnixStream::connect(&fs.config.socket_path).unwrap();
        assert!(fs.accept_backend().is_some());
        Harness {
            fs,
            vq,
            _hiprio: hiprio,
            backend,
        }
    }

    /// An activated device whose request queue is the first queue returned, with no backend.
    fn activated<'a>(
        dir: &TempDir,
        mem: &'a GuestMemoryMmap,
    ) -> (Fs, VirtQueue<'a>, VirtQueue<'a>) {
        let mut fs = Fs::new(test_config(dir)).unwrap();
        let vq = VirtQueue::new(GuestAddress(0), mem, 16);
        let hiprio = VirtQueue::new(GuestAddress(0xE000), mem, 16);
        fs.queues[0] = hiprio.create_queue();
        fs.queues[1] = vq.create_queue();
        fs.activate(mem.clone(), default_interrupt()).unwrap();
        (fs, vq, hiprio)
    }

    /// Queues a request of `request` bytes at 0x1000 with `reply_len` bytes of reply buffer at
    /// 0x8000, as descriptors `2 * slot` and `2 * slot + 1`.
    fn queue_request(
        h: &Harness<'_>,
        mem: &GuestMemoryMmap,
        slot: u16,
        request: &[u8],
        reply_len: u32,
    ) {
        let read_desc = 2 * slot;
        let write_desc = read_desc + 1;
        let request_addr = 0x1000 + u64::from(slot) * 0x1000;
        let reply_addr = 0x8000 + u64::from(slot) * 0x1000;
        mem.write_slice(request, GuestAddress(request_addr))
            .unwrap();
        h.vq.dtable[usize::from(read_desc)].set(
            request_addr,
            u32::try_from(request.len()).unwrap(),
            VIRTQ_DESC_F_NEXT,
            write_desc,
        );
        h.vq.dtable[usize::from(write_desc)].set(reply_addr, reply_len, VIRTQ_DESC_F_WRITE, 0);
        let avail = h.vq.avail.idx.get();
        h.vq.avail.ring[usize::from(avail % 16)].set(read_desc);
        h.vq.avail.idx.set(avail + 1);
    }

    pub(crate) fn fuse_request(unique: u64) -> Vec<u8> {
        let mut request = vec![0u8; wire::FUSE_IN_HEADER_LEN];
        request[0..4].copy_from_slice(&40u32.to_le_bytes());
        request[8..16].copy_from_slice(&unique.to_le_bytes());
        request
    }

    pub(crate) fn read_frame(backend: &mut UnixStream) -> (u64, u32, Vec<u8>) {
        let mut header = [0u8; wire::REQUEST_HEADER_LEN];
        backend.read_exact(&mut header).unwrap();
        let len = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
        let id = u64::from_le_bytes(header[8..16].try_into().unwrap());
        let capacity = u32::from_le_bytes(header[16..20].try_into().unwrap());
        let mut payload = vec![0u8; len - wire::REQUEST_HEADER_LEN];
        backend.read_exact(&mut payload).unwrap();
        (id, capacity, payload)
    }

    pub(crate) fn send_reply(backend: &mut UnixStream, id: u64, payload: &[u8]) {
        backend
            .write_all(&wire::encode_reply_header(payload.len(), id))
            .unwrap();
        backend.write_all(payload).unwrap();
    }

    #[test]
    fn test_disconnect_fails_sent_requests() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut h = harness(&dir, &mem);
        queue_request(&h, &mem, 0, &fuse_request(9), 64);
        h.fs.process_backend_io();
        read_frame(&mut h.backend);

        assert!(h.fs.drop_backend().is_some());
        assert!(h.fs.pending.is_empty());
        assert_eq!(h.vq.used.idx.get(), 1);
        assert_eq!(h.vq.used.ring[0].get().len, 16);
        let mut reply = [0u8; 16];
        mem.read_slice(&mut reply, GuestAddress(0x8000)).unwrap();
        assert_eq!(reply, wire::fuse_error_reply(9, libc::EIO));
    }

    /// A backend that answers what it read and echoes the marker leaves nothing pending.
    #[test]
    fn test_prepare_save_waits_for_the_quiesce_echo() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut h = harness(&dir, &mem);
        queue_request(&h, &mem, 0, &fuse_request(3), 64);
        h.fs.process_backend_io();

        let mut backend = h.backend.try_clone().unwrap();
        let answering = std::thread::spawn(move || {
            let (id, _, _) = read_frame(&mut backend);
            let mut header = [0u8; wire::REQUEST_HEADER_LEN];
            backend.read_exact(&mut header).unwrap();
            assert_eq!(
                u32::from_le_bytes(header[4..8].try_into().unwrap()),
                u32::from(wire::QUIESCE_QUEUE)
            );
            let marker = u64::from_le_bytes(header[8..16].try_into().unwrap());
            send_reply(&mut backend, id, &wire::fuse_error_reply(3, 0));
            send_reply(&mut backend, marker, &[]);
        });
        h.fs.quiesce_for_save();
        answering.join().unwrap();

        assert!(h.fs.pending.is_empty());
        assert!(!h.fs.backend_failed);
        assert_eq!(
            h.vq.used.idx.get(),
            1,
            "the reply read during the quiesce reached the guest"
        );
    }

    /// A backend that does not echo may have acted on what it was sent, so a restore must not
    /// send it again: it fails with EIO instead of staying pending.
    #[test]
    fn test_prepare_save_fails_sent_requests_without_an_echo() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut h = harness(&dir, &mem);
        h.fs.quiesce_timeout = Duration::from_millis(20);
        queue_request(&h, &mem, 0, &fuse_request(4), 64);
        h.fs.process_backend_io();
        h.fs.quiesce_for_save();
        assert!(h.fs.pending.is_empty());
        assert!(h.fs.backend_failed);
        assert_eq!(h.vq.used.ring[0].get().len, 16);
    }

    /// A backend that echoes the quiesce marker while a sent request is still unanswered violates
    /// the quiesce protocol: the device must fail the unanswered request with EIO rather than
    /// keeping it in `pending` (which would replay it on restore).
    #[test]
    fn test_prepare_save_rejects_early_quiesce_echo_with_unanswered_request() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut h = harness(&dir, &mem);
        queue_request(&h, &mem, 0, &fuse_request(5), 64);
        h.fs.process_backend_io();

        let mut backend = h.backend.try_clone().unwrap();
        let early_echo = std::thread::spawn(move || {
            let (_req_id, _, _) = read_frame(&mut backend);
            let mut header = [0u8; wire::REQUEST_HEADER_LEN];
            backend.read_exact(&mut header).unwrap();
            let marker = u64::from_le_bytes(header[8..16].try_into().unwrap());
            send_reply(&mut backend, marker, &[]);
        });
        h.fs.quiesce_for_save();
        early_echo.join().unwrap();

        assert!(h.fs.pending.is_empty());
        assert!(h.fs.backend_failed);
        assert_eq!(h.vq.used.idx.get(), 1);
        let mut reply = [0u8; 16];
        mem.read_slice(&mut reply, GuestAddress(0x8000)).unwrap();
        assert_eq!(reply, wire::fuse_error_reply(5, libc::EIO));
    }

    #[test]
    fn test_listen_refuses_live_socket_and_replaces_stale_socket() {
        let dir = TempDir::new().unwrap();
        let cfg = test_config(&dir);
        let live = Fs::new(cfg.clone()).unwrap();
        let err = Fs::new(cfg.clone()).unwrap_err();
        assert!(matches!(err, FsError::Listen(_, ref io) if io.kind() == ErrorKind::AddrInUse));
        drop(live);
        // The stale socket file left behind on disk is replaced cleanly.
        let _rebound = Fs::new(cfg).unwrap();
    }
}
