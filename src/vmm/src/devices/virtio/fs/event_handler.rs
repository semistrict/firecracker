// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use event_manager::{EventOps, EventSet, Events, MutEventSubscriber};

use super::device::Fs;
use super::metrics::METRICS;
use crate::devices::virtio::device::VirtioDevice;
use crate::logger::{IncMetric, error, warn};

impl Fs {
    const PROCESS_ACTIVATE: u32 = 0;
    const PROCESS_HIPRIO_QUEUE: u32 = 1;
    const PROCESS_REQUEST_QUEUE: u32 = 2;
    const PROCESS_LISTENER: u32 = 3;
    const PROCESS_BACKEND: u32 = 4;

    /// The backend connection is edge-triggered for reading and writing, so it never has to be
    /// re-registered as the outbound buffer fills and empties: every handler reads until the
    /// socket is empty and writes until it is full.
    const BACKEND_EVENTS: EventSet = EventSet::IN
        .union(EventSet::OUT)
        .union(EventSet::EDGE_TRIGGERED);

    fn register_runtime_events(&self, ops: &mut EventOps) {
        for (index, data) in [Self::PROCESS_HIPRIO_QUEUE, Self::PROCESS_REQUEST_QUEUE]
            .into_iter()
            .enumerate()
        {
            if let Err(err) = ops.add(Events::with_data(
                &self.queue_events[index],
                data,
                EventSet::IN,
            )) {
                error!("virtio-fs: Failed to register queue event: {err}");
            }
        }
        if let Err(err) = ops.add(Events::with_data(
            &self.listener,
            Self::PROCESS_LISTENER,
            EventSet::IN,
        )) {
            error!("virtio-fs: Failed to register the backend listener: {err}");
        }
        if let Some(backend) = &self.backend
            && let Err(err) = ops.add(Events::with_data(
                backend,
                Self::PROCESS_BACKEND,
                Self::BACKEND_EVENTS,
            ))
        {
            error!("virtio-fs: Failed to register the backend: {err}");
        }
    }

    fn register_activate_event(&self, ops: &mut EventOps) {
        if let Err(err) = ops.add(Events::with_data(
            &self.activate_event,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("virtio-fs: Failed to register activate event: {err}");
        }
    }

    fn process_activate_event(&mut self, ops: &mut EventOps) {
        if let Err(err) = self.activate_event.read() {
            error!("virtio-fs: Failed to consume activate event: {err}");
        }
        self.register_runtime_events(ops);
        if let Err(err) = ops.remove(Events::with_data(
            &self.activate_event,
            Self::PROCESS_ACTIVATE,
            EventSet::IN,
        )) {
            error!("virtio-fs: Failed to unregister activate event: {err}");
        }
    }

    fn process_listener_event(&mut self, ops: &mut EventOps) {
        let Some(backend) = self.accept_backend() else {
            return;
        };
        if let Err(err) = ops.add(Events::with_data(
            backend,
            Self::PROCESS_BACKEND,
            Self::BACKEND_EVENTS,
        )) {
            error!("virtio-fs: Failed to register the backend: {err}");
            METRICS.event_fails.inc();
            self.unregister_and_drop_backend(ops);
            return;
        }
        self.process_backend_io();
    }

    fn unregister_and_drop_backend(&mut self, ops: &mut EventOps) {
        if let Some(backend) = &self.backend {
            // The connection may never have been registered; removing it then fails harmlessly.
            let _ = ops.remove(Events::with_data(
                backend,
                Self::PROCESS_BACKEND,
                Self::BACKEND_EVENTS,
            ));
        }
        drop(self.drop_backend());
    }
}

impl MutEventSubscriber for Fs {
    fn init(&mut self, ops: &mut EventOps) {
        if self.is_activated() {
            self.register_runtime_events(ops)
        } else {
            self.register_activate_event(ops)
        }
    }

    fn process(&mut self, events: Events, ops: &mut EventOps) {
        let event_set = events.event_set();
        let source = events.data();

        if !self.is_activated() {
            warn!("virtio-fs: The device is not activated yet. Spurious event from {source}");
            match source {
                Self::PROCESS_ACTIVATE => {
                    let _ = self.activate_event.read();
                }
                Self::PROCESS_HIPRIO_QUEUE | Self::PROCESS_REQUEST_QUEUE => {
                    self.drain_queue_events()
                }
                _ => (),
            }
            return;
        }

        match source {
            Self::PROCESS_ACTIVATE => self.process_activate_event(ops),
            Self::PROCESS_HIPRIO_QUEUE => self.process_queue_event(0),
            Self::PROCESS_REQUEST_QUEUE => self.process_queue_event(1),
            Self::PROCESS_LISTENER => self.process_listener_event(ops),
            Self::PROCESS_BACKEND => {
                if event_set.intersects(EventSet::ERROR | EventSet::HANG_UP) {
                    // Answers the backend wrote before it closed still count.
                    self.process_backend_io();
                    self.backend_failed = true;
                } else {
                    self.process_backend_io();
                }
            }
            _ => warn!("virtio-fs: Unknown event received: {source}"),
        }

        if self.backend_failed {
            self.unregister_and_drop_backend(ops);
        }
    }
}
