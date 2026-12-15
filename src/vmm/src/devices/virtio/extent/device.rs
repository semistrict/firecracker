// Copyright 2026 cladefs authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The extent-store device as a virtio device of Firecracker's: cladefs's `virtio_extent::Device`.
//! The device has no request queues (board 15014) and no PCI shared-memory DAX window (board
//! 15204): every guest request goes over the vsock stream directly to the extent daemon, and any
//! DAX window is a memory-backed `virtio-pmem` device (`F_PMEM_WINDOW`).

use std::fmt;
use std::num::Wrapping;
use std::os::fd::AsRawFd;
use std::ptr::NonNull;
use std::sync::Arc;

use event_manager::{EventOps, Events, MutEventSubscriber};
use virtio_extent::persist::SnapshotError;
use virtio_extent::protocol::{VIRTIO_EXTENT_COMMIT_VQ_SIZE, VIRTIO_EXTENT_F_COMMIT_VQ};
use vm_memory::GuestMemoryBackend;
use vmm_sys_util::eventfd::EventFd;

use super::{ConfigInterrupt, PmemWindow};
use crate::arch::host_page_size;
use crate::devices::virtio::device::{ActiveState, DeviceState, VirtioDevice, VirtioDeviceType};
use crate::devices::virtio::generated::virtio_config::VIRTIO_F_VERSION_1;
use crate::devices::virtio::queue::Queue;
use crate::devices::virtio::transport::{VirtioInterrupt, VirtioInterruptType};
use crate::devices::virtio::ActivateError;
use crate::impl_device_type;
use crate::logger::error;
use crate::memory_backend::MemoryBackend;
use crate::utils::u64_to_usize;
use crate::vmm_config::cladefs::CladefsDeviceConfig;
use crate::vstate::memory::{
    GuestAddress, GuestMemoryExtension, GuestMemoryMmap, GuestMemoryRegion,
};

/// Errors making an extent-store device.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ExtentError {
    /// {0}
    Device(#[from] virtio_extent::Error),
    /// {0}
    Protocol(#[from] virtio_extent::protocol::VersionRefused),
    /// dax_window_size is not supported in Firecracker; configure a memory-backed pmem device instead
    DaxWindowUnsupported,
    /// Cannot create commit queue eventfd: {0}
    EventFd(std::io::Error),
}

/// How a device is made: as its VM boots, or restored from a snapshot's state.
pub(super) enum Making<'a> {
    Boot,
    Restore(&'a virtio_extent::persist::State),
}

/// [`virtio_extent::WindowVm`] adapter for Firecracker: exposes only the optional memory-backed
/// `virtio-pmem` window (`F_PMEM_WINDOW`) and refuses legacy `F_DAX` BAR/slot allocation.
struct PmemWindowVm(Option<PmemWindow>);

impl virtio_extent::WindowVm for PmemWindowVm {
    fn pmem_window(&self) -> Option<PmemWindow> {
        self.0
    }

    fn reserve(&self, _len: u64, _at: Option<u64>) -> Result<u64, virtio_extent::BoxError> {
        Err("legacy F_DAX windows are not supported in Firecracker".into())
    }

    fn release(&self, _guest_addr: u64, _len: u64) {}

    fn add_slot(
        &self,
        _guest_addr: u64,
        _len: u64,
        _host: NonNull<u8>,
    ) -> Result<u32, virtio_extent::BoxError> {
        Err("legacy F_DAX windows are not supported in Firecracker".into())
    }

    fn remove_slot(&self, _slot: u32) {}
}

/// A virtio extent-store device, on an extent store that cladefs's extent daemon serves.
pub struct Extent {
    device: virtio_extent::Device,
    memory_backend: Option<Arc<MemoryBackend>>,
    queues: Vec<Queue>,
    queue_events: Vec<EventFd>,
    /// Unregistered sink eventfd passed as `call_fd` when the guest assigns `VIRTQ_MSI_NO_VECTOR`
    /// to queue 0 so polled completions keep working without raising an MSI-X interrupt.
    no_vector_call_fd: EventFd,
    commit_vq_attached: bool,

    // VirtIO fields
    avail_features: u64,
    acked_features: u64,

    // Transport fields
    device_state: DeviceState,
}

impl fmt::Debug for Extent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Extent")
            .field("device", &self.device)
            .field("device_state", &self.device_state)
            .finish_non_exhaustive()
    }
}

impl Extent {
    /// A device as `config` describes, which opens its store, creating it if it doesn't exist,
    /// in the extent daemon.
    pub fn new(
        config: CladefsDeviceConfig,
        pmem_window: Option<PmemWindow>,
        memory_backend: Option<Arc<MemoryBackend>>,
    ) -> Result<Self, ExtentError> {
        Self::make(config, Making::Boot, pmem_window, memory_backend, None)
    }

    /// A device as `config` describes, made as `making` says: its store opened, or, restored from
    /// a snapshot, forked from the snapshot's copy if it doesn't exist.
    pub(super) fn make(
        config: CladefsDeviceConfig,
        making: Making<'_>,
        pmem_window: Option<PmemWindow>,
        memory_backend: Option<Arc<MemoryBackend>>,
        restored_queues: Option<Vec<Queue>>,
    ) -> Result<Self, ExtentError> {
        if config.dax_window_size.is_some() {
            return Err(ExtentError::DaxWindowUnsupported);
        }
        let offer_commit_vq = match &restored_queues {
            Some(queues) => !queues.is_empty(),
            None => {
                config.disk
                    && matches!(config.disk_version(), Ok(None))
                    && pmem_window.is_some()
                    && memory_backend.is_some()
            }
        };
        let (queues, queue_events) = if offer_commit_vq {
            let queues =
                restored_queues.unwrap_or_else(|| vec![Queue::new(VIRTIO_EXTENT_COMMIT_VQ_SIZE)]);
            let evt = EventFd::new(libc::EFD_NONBLOCK).map_err(ExtentError::EventFd)?;
            (queues, vec![evt])
        } else {
            (Vec::new(), Vec::new())
        };
        let window_vm = Arc::new(PmemWindowVm(pmem_window));
        let lost = on_lost(&config.id);
        let device = match making {
            Making::Boot => virtio_extent::Device::new(config, window_vm, lost)?,
            Making::Restore(state) => virtio_extent::Device::restore(state, window_vm, lost)?,
        };
        let mut avail_features = (1u64 << VIRTIO_F_VERSION_1) | device.features();
        if offer_commit_vq {
            avail_features |= 1u64 << VIRTIO_EXTENT_F_COMMIT_VQ;
        }
        let no_vector_call_fd = EventFd::new(libc::EFD_NONBLOCK).map_err(ExtentError::EventFd)?;
        Ok(Self {
            device,
            memory_backend,
            queues,
            queue_events,
            no_vector_call_fd,
            commit_vq_attached: false,
            avail_features,
            acked_features: 0,
            device_state: DeviceState::Inactive,
        })
    }

    /// Its configuration.
    pub fn config(&self) -> &CladefsDeviceConfig {
        self.device.config()
    }

    /// The device, but its transport.
    pub(super) fn device(&self) -> &virtio_extent::Device {
        &self.device
    }

    /// Attaches queue 0 (`F_COMMIT_VQ`) directly to `cladefsd`'s memory backend via `ioeventfd` +
    /// `irqfd`.
    fn attach_commit_queue(&mut self, interrupt: &dyn VirtioInterrupt) -> Result<(), String> {
        if self.commit_vq_attached
            || (self.acked_features & (1u64 << VIRTIO_EXTENT_F_COMMIT_VQ)) == 0
        {
            return Ok(());
        }
        let backend = self
            .memory_backend
            .as_ref()
            .ok_or_else(|| "F_COMMIT_VQ requires a memory backend".to_owned())?;
        let queue = self
            .queues
            .first()
            .ok_or_else(|| "F_COMMIT_VQ missing queue 0".to_owned())?;
        let kick_fd = self
            .queue_events
            .first()
            .ok_or_else(|| "F_COMMIT_VQ missing queue 0 eventfd".to_owned())?
            .as_raw_fd();
        let call_fd = interrupt
            .notifier(VirtioInterruptType::Queue(0))
            .unwrap_or(&self.no_vector_call_fd)
            .as_raw_fd();
        backend
            .attach_commit_queue(
                &self.device.config().id,
                queue.size,
                queue.desc_table_address.0,
                queue.avail_ring_address.0,
                queue.used_ring_address.0,
                queue.next_avail.0,
                queue.next_used.0,
                kick_fd,
                call_fd,
            )
            .map_err(|err| format!("attaching commit queue: {err}"))?;
        self.commit_vq_attached = true;
        Ok(())
    }

    /// Marks response pages written outside KVM dirty for diff snapshots and reconciles any
    /// completion queued on a masked MSI-X vector's eventfd into the PCI MSI-X pending bit array.
    fn reconcile_commit_queue(&self, dirty_pages: &[u64], dirty_all: bool) {
        let Some(active) = self.device_state.active_state() else {
            return;
        };
        if dirty_all {
            for region in active.mem.iter() {
                active
                    .mem
                    .mark_dirty(region.start_addr(), u64_to_usize(region.len()));
            }
        } else {
            let ps = host_page_size();
            for &gpa in dirty_pages {
                active.mem.mark_dirty(GuestAddress(gpa), ps);
            }
        }
        if let Some(call_evt) = active.interrupt.notifier(VirtioInterruptType::Queue(0)) {
            // `MsixVector::new` creates `event_fd` with `EFD_NONBLOCK`; a direct `read(2)`
            // stays within Firecracker's seccomp filter (which forbids `poll(2)`).
            if matches!(call_evt.read(), Ok(n) if n > 0)
                && let Err(err) = active.interrupt.trigger(VirtioInterruptType::Queue(0))
            {
                error!(
                    "extent device {}: reconciling masked commit queue MSI-X pending bit: {err:?}",
                    self.device.config().id
                );
            }
        }
    }

    /// Detaches queue 0 before PCI `QUEUE_MSIX_VECTOR` is updated so `reconcile_commit_queue`
    /// drains and reconciles the OLD vector's eventfd into its PBA entry first. Returns `Ok(true)`
    /// when a queue was attached and must be re-attached after the vector write completes.
    pub fn detach_commit_queue_for_vector_change(&mut self) -> Result<bool, String> {
        if !self.commit_vq_attached {
            return Ok(false);
        }
        cladefs::thread::run("fc_extent_vq_vec_det", || self.detach_commit_queue())
            .map_err(|err| format!("starting commit queue vector detach: {err}"))??;
        Ok(true)
    }

    /// Re-attaches queue 0 after PCI `QUEUE_MSIX_VECTOR` has been updated to the new vector.
    pub fn attach_commit_queue_after_vector_change(&mut self) -> Result<(), String> {
        let Some(active) = self.device_state.active_state() else {
            return Ok(());
        };
        let interrupt = Arc::clone(&active.interrupt);
        cladefs::thread::run("fc_extent_vq_vec_att", || {
            self.attach_commit_queue(interrupt.as_ref())
        })
        .map_err(|err| format!("starting commit queue vector attach: {err}"))?
    }

    /// Drains pending entries on queue 0 and updates `self.queues[0]` ring indices without
    /// detaching.
    fn sync_commit_queue(&mut self) -> Result<(), String> {
        if !self.commit_vq_attached {
            return Ok(());
        }
        if let Some(backend) = self.memory_backend.as_ref() {
            let (next_avail, next_used, dirty_pages, dirty_all) = backend
                .sync_commit_queue(&self.device.config().id)
                .map_err(|err| format!("syncing commit queue: {err}"))?;
            if let Some(queue) = self.queues.first_mut() {
                queue.next_avail = Wrapping(next_avail);
                queue.next_used = Wrapping(next_used);
            }
            self.reconcile_commit_queue(&dirty_pages, dirty_all);
        }
        Ok(())
    }

    /// Drains and detaches queue 0 from `cladefsd`, saving its ring indices back into
    /// `self.queues[0]` only once confirmed by the backend.
    fn detach_commit_queue(&mut self) -> Result<(), String> {
        if !self.commit_vq_attached {
            return Ok(());
        }
        if let Some(backend) = self.memory_backend.as_ref() {
            let (next_avail, next_used, dirty_pages, dirty_all) = backend
                .detach_commit_queue(&self.device.config().id)
                .map_err(|err| format!("detaching commit queue: {err}"))?;
            if let Some(queue) = self.queues.first_mut() {
                queue.next_avail = Wrapping(next_avail);
                queue.next_used = Wrapping(next_used);
            }
            self.reconcile_commit_queue(&dirty_pages, dirty_all);
        }
        self.commit_vq_attached = false;
        Ok(())
    }

    /// Activates the device (`VirtioDevice::activate`), on a thread under the VMM's seccomp filter:
    /// verifies the driver's features and activates the device, which registers the configuration
    /// change interrupt.
    fn activate_confined(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        assert!(!self.is_activated());
        virtio_extent::protocol::check_acked(self.avail_features, self.acked_features)
            .map_err(|refused| ActivateError::Extent(refused.to_string()))?;
        if (self.acked_features & (1u64 << VIRTIO_EXTENT_F_COMMIT_VQ)) != 0 {
            let queue = self
                .queues
                .first_mut()
                .ok_or_else(|| ActivateError::Extent("F_COMMIT_VQ missing queue 0".into()))?;
            queue
                .initialize(&mem)
                .map_err(|err| ActivateError::Extent(format!("commit queue init: {err}")))?;
        }
        let config_interrupt = Arc::new(ConfigInterrupt(interrupt.clone()));
        self.device
            .activate(self.acked_features, config_interrupt)
            .map_err(|err| ActivateError::Extent(err.to_string()))?;
        if let Err(err) = self.attach_commit_queue(interrupt.as_ref()) {
            self.device.reset();
            return Err(ActivateError::Extent(err));
        }
        self.device_state = DeviceState::Activated(ActiveState { mem, interrupt });
        Ok(())
    }

    /// cladefs: takes a snapshot of the device's store, for a snapshot of the VM, paused
    /// (TASK-39.1): with `SnapshotMode::Versioned`, requires the guest's filesystem to be frozen
    /// and makes a version of the store's cell; with `SnapshotMode::Migration`, checks quiescence
    /// and records the window's mappings without freezing or versioning, for a cell handed over by
    /// `HandOverCell`.
    pub fn take_snapshot(
        &mut self,
        mode: virtio_extent::SnapshotMode,
    ) -> Result<(), SnapshotError> {
        if let Err(err) = self.sync_commit_queue() {
            error!(
                "extent device {}: syncing commit queue before snapshot: {err}",
                self.device.config().id
            );
            return Err(SnapshotError::Mappings(
                self.device.config().id.clone(),
                cladefs::Errno::EIO,
            ));
        }
        self.device.take_snapshot_with(mode)
    }

    /// cladefs: whether the device's cell has been released via [`Extent::release_cell`].
    pub fn is_cell_released(&self) -> bool {
        self.device.is_cell_released()
    }

    /// cladefs: whether resuming the VM is unsafe — either the device's cell was released, or a
    /// negotiated `F_COMMIT_VQ` failed to re-attach (e.g. during a failed migration rollback) and
    /// has no running backend worker.
    pub fn blocks_resume(&self) -> bool {
        self.device.is_cell_released()
            || (self.is_activated()
                && (self.acked_features & (1u64 << VIRTIO_EXTENT_F_COMMIT_VQ)) != 0
                && !self.commit_vq_attached)
    }

    /// cladefs: closes the device's cell in the extent daemon on a paused VM so `HandOverCell`
    /// can take exclusive ownership without killing the VM process.
    pub fn release_cell(&mut self) -> Result<(), virtio_extent::ReleaseError> {
        let was_attached = self.commit_vq_attached;
        self.detach_commit_queue().map_err(|err| {
            virtio_extent::ReleaseError::CommitQueue(self.device.config().id.clone(), err)
        })?;
        if let Err(err) = self.device.release_cell() {
            if was_attached && let Some(active) = self.device_state.active_state() {
                let interrupt = Arc::clone(&active.interrupt);
                if let Err(reattach_err) = self.attach_commit_queue(interrupt.as_ref()) {
                    error!(
                        "extent device {}: restoring commit queue after failed release: \
                         {reattach_err}",
                        self.device.config().id
                    );
                }
            }
            return Err(err);
        }
        Ok(())
    }

    /// cladefs: reopens the device's cell after [`Extent::release_cell`] (e.g. when live migration
    /// aborts) and restores its DAX window mappings so the VM can resume.
    pub fn reopen_cell(&mut self) -> Result<(), virtio_extent::Error> {
        self.device.reopen_cell()?;
        if let Some(active) = self.device_state.active_state() {
            let interrupt = Arc::clone(&active.interrupt);
            if let Err(err) = self.attach_commit_queue(interrupt.as_ref()) {
                // Roll back the open cell so Firecracker's resume gate (`is_cell_released`) never
                // allows resuming a VM whose direct commit virtqueue failed to re-attach.
                if let Err(rollback_err) = self.device.release_cell() {
                    error!(
                        "extent device {}: rolling back reopened cell after commit queue attach \
                         failure: {rollback_err}",
                        self.device.config().id
                    );
                }
                return Err(virtio_extent::Error::CommitQueue(
                    self.device.config().id.clone(),
                    err,
                ));
            }
        }
        Ok(())
    }

    /// cladefs: drops the snapshot [`Extent::take_snapshot`] took, its version, for a snapshot of
    /// the VM that failed after it (TASK-575).
    pub fn drop_snapshot(&mut self) {
        self.device.drop_snapshot()
    }

    /// The snapshot taken of the device's store ([`Extent::take_snapshot`]), or restored from.
    pub fn snapshot(&self) -> Option<&virtio_extent::persist::Snapshot> {
        self.device.snapshot()
    }

    /// The device as restored from a snapshot: its features as they were.
    pub(super) fn restored(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }
}

/// What stops the VM as the extent daemon of the device `id` goes: the guest's disk is gone then,
/// and the VM stops at once, its exit status saying why, rather than going on with every request
/// failing (TASK-50.2).
fn on_lost(id: &str) -> virtio_extent::OnLost {
    let id = id.to_owned();
    Arc::new(move || {
        error!("extent device {id}: stopping the VM");
        // The VM can't go on, and nothing returns to the VMM's loop to stop it from here.
        #[allow(clippy::exit)]
        std::process::exit(crate::FcExitCode::CladefsdLost as i32);
    })
}

impl VirtioDevice for Extent {
    impl_device_type!(VirtioDeviceType::Extent);

    fn id(&self) -> &str {
        &self.config().id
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
            .as_ref()
    }

    fn config_as_bytes(&self) -> &[u8] {
        // Live fields (capacity, asked, stats_asked) are assembled on demand in `read_config`;
        // the extent device runs over virtio-PCI alone (not Nitro Enclave).
        &[]
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        self.device.read_config(offset, data);
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        crate::logger::warn!(
            "extent device: the driver wrote {} bytes of config at {offset:#x}",
            data.len()
        );
    }

    fn activate(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: Arc<dyn VirtioInterrupt>,
    ) -> Result<(), ActivateError> {
        // cladefs: on a thread of the extent threads' spawner, under the VMM thread's seccomp
        // filter, as the vCPU whose MMIO write activates the device waits: its work, opening the
        // DAX window's userfaultfd and the like, is the VMM's, not a vCPU's (TASK-50.1).
        let activated = cladefs::thread::run("fc_extent_activate", || {
            self.activate_confined(mem, interrupt)
        });
        activated.map_err(|err| ActivateError::Extent(format!("starting its activation: {err}")))?
    }

    fn is_activated(&self) -> bool {
        self.device_state.is_activated()
    }

    fn deactivate(&mut self) {
        if let Err(err) = self.detach_commit_queue() {
            error!(
                "extent device {}: detaching commit queue on deactivate: {err}",
                self.device.config().id
            );
            self.commit_vq_attached = false;
        }
        self.device_state = DeviceState::Inactive;
    }

    // cladefs: the device is as before the driver activated it.
    fn _reset(&mut self) -> bool {
        // cladefs: as activation, on a thread under the VMM's seccomp filter, rather than the vCPU's
        // whose MMIO write resets the device (TASK-50.1).
        let was_attached = self.commit_vq_attached;
        let reset = cladefs::thread::run("fc_extent_reset", || {
            if let Err(err) = self.detach_commit_queue() {
                error!(
                    "extent device {}: detaching commit queue on reset: {err}",
                    self.device.config().id
                );
                return false;
            }
            self.device.reset();
            true
        });
        let ok = match reset {
            Ok(ok) => ok,
            Err(err) => {
                error!(
                    "extent device {}: starting its reset: {err}",
                    self.config().id
                );
                false
            }
        };
        if !ok && was_attached {
            // PCI common_config has already set `driver_status = INIT (0)`; returning without
            // confirmed backend detach would let the guest reclaim ring memory while `cladefsd`
            // may still access it. Stop the VM immediately (same fail-hard as `on_lost`).
            error!(
                "extent device {}: stopping the VM after unconfirmed commit queue detach on reset",
                self.config().id
            );
            #[allow(clippy::exit)]
            std::process::exit(crate::FcExitCode::CladefsdLost as i32);
        }
        ok
    }
}

/// The device has no request queues: the event manager has no queue events to process.
impl MutEventSubscriber for Extent {
    fn init(&mut self, _ops: &mut EventOps) {}

    fn process(&mut self, _events: Events, _ops: &mut EventOps) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cladefs TASK-141.3: a driver activating the device having taken fewer features than it
    /// offers is refused, naming them, as the crate's check says.
    #[test]
    fn drivers_take_every_feature_offered() {
        let offered = (1u64 << VIRTIO_F_VERSION_1) | (1 << 4) | 1;
        let refused = virtio_extent::protocol::check_acked(offered, offered & !(1 << 4))
            .map_err(|refused| ActivateError::Extent(refused.to_string()))
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            format!(
                "Extent device: the driver took features 0x100000001 of the 0x100000011 offered, \
                 where a driver of protocol version {} takes every one: it is of another",
                virtio_extent::protocol::VIRTIO_EXTENT_VERSION,
            )
        );
    }
}
