// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Metrics of the virtio-fs devices, aggregated across every device of the VM and flushed as
//! `"fs"` in the metrics JSON.

use serde::ser::SerializeMap;
use serde::{Serialize, Serializer};

use crate::logger::SharedIncMetric;

/// Stores aggregated virtio-fs metrics.
pub(crate) static METRICS: FsDeviceMetrics = FsDeviceMetrics::new();

/// Called by METRICS.flush(), this function facilitates serialization of virtio-fs metrics.
pub fn flush_metrics<S: Serializer>(serializer: S) -> Result<S::Ok, S::Error> {
    let mut seq = serializer.serialize_map(Some(1))?;
    seq.serialize_entry("fs", &METRICS)?;
    seq.end()
}

#[derive(Debug, Serialize)]
pub(crate) struct FsDeviceMetrics {
    /// Number of device activation failures.
    pub activate_fails: SharedIncMetric,
    /// Number of times the guest tried to write the configuration space.
    pub cfg_fails: SharedIncMetric,
    /// Number of failures handling device events.
    pub event_fails: SharedIncMetric,
    /// Number of queue notifications from the guest.
    pub queue_event_count: SharedIncMetric,
    /// Number of requests taken off the queues.
    pub requests: SharedIncMetric,
    /// Bytes of FUSE requests sent to the backend.
    pub request_bytes: SharedIncMetric,
    /// Number of replies from the backend.
    pub replies: SharedIncMetric,
    /// Bytes of FUSE replies written to the guest.
    pub reply_bytes: SharedIncMetric,
    /// Number of requests the device answered with an error itself.
    pub failed_requests: SharedIncMetric,
    /// Number of backend connections accepted.
    pub backend_connects: SharedIncMetric,
    /// Number of backend connections dropped.
    pub backend_disconnects: SharedIncMetric,
    /// Number of malformed replies from the backend.
    pub protocol_errors: SharedIncMetric,
}

impl FsDeviceMetrics {
    const fn new() -> Self {
        Self {
            activate_fails: SharedIncMetric::new(),
            cfg_fails: SharedIncMetric::new(),
            event_fails: SharedIncMetric::new(),
            queue_event_count: SharedIncMetric::new(),
            requests: SharedIncMetric::new(),
            request_bytes: SharedIncMetric::new(),
            replies: SharedIncMetric::new(),
            reply_bytes: SharedIncMetric::new(),
            failed_requests: SharedIncMetric::new(),
            backend_connects: SharedIncMetric::new(),
            backend_disconnects: SharedIncMetric::new(),
            protocol_errors: SharedIncMetric::new(),
        }
    }
}
