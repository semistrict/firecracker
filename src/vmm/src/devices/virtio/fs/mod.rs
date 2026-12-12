// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

//! A virtio-fs device (virtio device ID 26) whose FUSE server runs outside Firecracker.
//!
//! The device does not interpret FUSE. It copies each request the guest's virtiofs driver puts on
//! a queue to a backend connected over a Unix socket, and copies the backend's answer into the
//! request's device-writable buffers. Guest memory stays private to Firecracker, so the device
//! works with every kind of snapshot, unlike vhost-user, which shares guest memory with its
//! backend and cannot be snapshotted. DAX is not offered.
//!
//! The framing on the socket is described in [`wire`].

pub mod device;
pub mod event_handler;
pub mod metrics;
pub mod persist;
pub mod wire;

/// Index of the high-priority queue, on which the guest sends FORGET and BATCH_FORGET.
pub const FS_HIPRIO_QUEUE: usize = 0;
/// Queues: the high-priority queue and one request queue.
pub const FS_NUM_QUEUES: usize = 2;
/// Size of each queue.
pub const FS_QUEUE_SIZE: u16 = 256;
/// Longest tag the virtio-fs configuration space holds.
pub const FS_TAG_MAX_LEN: usize = 36;
