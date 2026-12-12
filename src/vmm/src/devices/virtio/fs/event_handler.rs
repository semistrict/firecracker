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

    fn register_runtime_events(&mut self, ops: &mut EventOps) {
        if self.runtime_events_registered {
            return;
        }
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
        self.runtime_events_registered = true;
    }

    fn unregister_runtime_events(&mut self, ops: &mut EventOps) {
        if !self.runtime_events_registered {
            return;
        }
        for (index, data) in [Self::PROCESS_HIPRIO_QUEUE, Self::PROCESS_REQUEST_QUEUE]
            .into_iter()
            .enumerate()
        {
            let _ = ops.remove(Events::with_data(
                &self.queue_events[index],
                data,
                EventSet::IN,
            ));
        }
        let _ = ops.remove(Events::with_data(
            &self.listener,
            Self::PROCESS_LISTENER,
            EventSet::IN,
        ));
        self.runtime_events_registered = false;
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
        // Keep `activate_event` registered so a re-activation after a guest device reset re-enables
        // runtime events.
        self.register_runtime_events(ops);
        self.process_backend_io();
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
        self.register_activate_event(ops);
        if self.is_activated() {
            self.register_runtime_events(ops);
        }
    }

    fn process(&mut self, events: Events, ops: &mut EventOps) {
        let event_set = events.event_set();
        let source = events.data();

        // A backend marked failed outside the event loop (e.g. quiesce timeout or device reset)
        // must be unregistered and dropped before handling new listener or backend events so the
        // next backend connection is accepted immediately.
        if self.backend_failed {
            self.unregister_and_drop_backend(ops);
            if source == Self::PROCESS_BACKEND {
                if !self.is_activated() {
                    self.unregister_runtime_events(ops);
                }
                return;
            }
        }

        if !self.is_activated() {
            warn!("virtio-fs: The device is not activated yet. Spurious event from {source}");
            self.unregister_runtime_events(ops);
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
                    // Answers the backend wrote before it closed still count, but do not pop new
                    // requests off the guest queues onto a dead socket.
                    self.drain_replies_for_hangup();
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

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use event_manager::{EventManager, SubscriberOps};
    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::devices::virtio::fs::device::tests::{
        fuse_request, read_frame, send_reply, test_config,
    };
    use crate::devices::virtio::fs::wire;
    use crate::devices::virtio::queue::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::devices::virtio::test_utils::{VirtQueue, default_interrupt, default_mem};
    use crate::vstate::memory::{Bytes, GuestAddress, GuestMemoryMmap};

    fn queue_req(vq: &VirtQueue<'_>, mem: &GuestMemoryMmap, slot: u16, unique: u64) {
        let read_desc = 2 * slot;
        let write_desc = read_desc + 1;
        let req_addr = 0x1000 + u64::from(slot) * 0x1000;
        let rep_addr = 0x8000 + u64::from(slot) * 0x1000;
        let req = fuse_request(unique);
        mem.write_slice(&req, GuestAddress(req_addr)).unwrap();
        vq.dtable[usize::from(read_desc)].set(
            req_addr,
            u32::try_from(req.len()).unwrap(),
            VIRTQ_DESC_F_NEXT,
            write_desc,
        );
        vq.dtable[usize::from(write_desc)].set(rep_addr, 64, VIRTQ_DESC_F_WRITE, 0);
        let avail = vq.avail.idx.get();
        vq.avail.ring[usize::from(avail % 16)].set(read_desc);
        vq.avail.idx.set(avail + 1);
    }

    #[test]
    fn test_reconnect_after_quiesce_timeout_succeeds_immediately() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut evmgr = EventManager::<Arc<Mutex<Fs>>>::new().unwrap();

        let mut fs = Fs::new(test_config(&dir)).unwrap();
        fs.quiesce_timeout = Duration::from_millis(20);
        let hiprio = VirtQueue::new(GuestAddress(0xE000), &mem, 16);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        fs.queues[0] = hiprio.create_queue();
        fs.queues[1] = vq.create_queue();
        fs.activate(mem.clone(), default_interrupt()).unwrap();
        let socket_path = fs.config.socket_path.clone();

        let dev = Arc::new(Mutex::new(fs));
        evmgr.add_subscriber(dev.clone());

        let _stalled_backend = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(dev.lock().unwrap().backend.is_some());

        // Quiesce times out outside the event loop, marking the backend failed.
        dev.lock().unwrap().quiesce_for_save();
        assert!(dev.lock().unwrap().backend_failed);

        // A new backend connecting next must be accepted on the first attempt.
        let mut new_backend = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(dev.lock().unwrap().backend.is_some());
        assert!(!dev.lock().unwrap().backend_failed);

        queue_req(&vq, &mem, 0, 42);
        dev.lock().unwrap().queue_events[1].write(1).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        let (id, _, _) = read_frame(&mut new_backend);
        send_reply(&mut new_backend, id, &wire::fuse_error_reply(42, 0));
        evmgr.run_with_timeout(50).unwrap();
        assert_eq!(vq.used.idx.get(), 1);
    }

    #[test]
    fn test_hangup_drains_replies_without_failing_queued_requests() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut evmgr = EventManager::<Arc<Mutex<Fs>>>::new().unwrap();

        let mut fs = Fs::new(test_config(&dir)).unwrap();
        let hiprio = VirtQueue::new(GuestAddress(0xE000), &mem, 16);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        fs.queues[0] = hiprio.create_queue();
        fs.queues[1] = vq.create_queue();
        fs.activate(mem.clone(), default_interrupt()).unwrap();
        let socket_path = fs.config.socket_path.clone();

        let dev = Arc::new(Mutex::new(fs));
        evmgr.add_subscriber(dev.clone());

        let mut backend1 = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();

        queue_req(&vq, &mem, 0, 10);
        dev.lock().unwrap().queue_events[1].write(1).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        let (id1, _, _) = read_frame(&mut backend1);

        // Queue a second request without kicking yet, then have backend1 reply to req 1 and close.
        queue_req(&vq, &mem, 1, 11);
        send_reply(&mut backend1, id1, &wire::fuse_error_reply(10, 0));
        drop(backend1);
        evmgr.run_with_timeout(50).unwrap();

        // First request got its real reply; second request must NOT have been failed with EIO.
        assert_eq!(vq.used.idx.get(), 1);
        assert!(dev.lock().unwrap().backend.is_none());

        // Second backend connects and receives the second request intact.
        let mut backend2 = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        let (id2, _, _) = read_frame(&mut backend2);
        send_reply(&mut backend2, id2, &wire::fuse_error_reply(11, 0));
        evmgr.run_with_timeout(50).unwrap();
        assert_eq!(vq.used.idx.get(), 2);
        let mut reply2 = [0u8; 16];
        mem.read_slice(&mut reply2, GuestAddress(0x9000)).unwrap();
        assert_eq!(reply2, wire::fuse_error_reply(11, 0));
    }

    #[test]
    fn test_reset_unregisters_listener_and_reactivates() {
        let dir = TempDir::new().unwrap();
        let mem = default_mem();
        let mut evmgr = EventManager::<Arc<Mutex<Fs>>>::new().unwrap();

        let mut fs = Fs::new(test_config(&dir)).unwrap();
        let hiprio = VirtQueue::new(GuestAddress(0xE000), &mem, 16);
        let vq = VirtQueue::new(GuestAddress(0), &mem, 16);
        fs.queues[0] = hiprio.create_queue();
        fs.queues[1] = vq.create_queue();
        let socket_path = fs.config.socket_path.clone();

        let dev = Arc::new(Mutex::new(fs));
        evmgr.add_subscriber(dev.clone());

        dev.lock()
            .unwrap()
            .activate(mem.clone(), default_interrupt())
            .unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(dev.lock().unwrap().runtime_events_registered);

        let _b1 = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(dev.lock().unwrap().backend.is_some());

        // Guest resets the device; a subsequent listener event while inactive unregisters runtime
        // events instead of spinning.
        assert!(dev.lock().unwrap().reset());
        let mut b2 = UnixStream::connect(&socket_path).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(!dev.lock().unwrap().runtime_events_registered);
        assert!(dev.lock().unwrap().backend.is_none());

        // Re-activating re-registers runtime events and accepts the waiting backend.
        let hiprio2 = VirtQueue::new(GuestAddress(0xE000), &mem, 16);
        let vq2 = VirtQueue::new(GuestAddress(0), &mem, 16);
        {
            let mut locked = dev.lock().unwrap();
            locked.queues[0] = hiprio2.create_queue();
            locked.queues[1] = vq2.create_queue();
            locked.activate(mem.clone(), default_interrupt()).unwrap();
        }
        evmgr.run_with_timeout(50).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        assert!(dev.lock().unwrap().runtime_events_registered);
        assert!(dev.lock().unwrap().backend.is_some());

        queue_req(&vq2, &mem, 0, 99);
        dev.lock().unwrap().queue_events[1].write(1).unwrap();
        evmgr.run_with_timeout(50).unwrap();
        let (id, _, _) = read_frame(&mut b2);
        send_reply(&mut b2, id, &wire::fuse_error_reply(99, 0));
        evmgr.run_with_timeout(50).unwrap();
        assert_eq!(vq2.used.idx.get(), 1);
    }
}
