// Copyright 2026 cladefs authors. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! The extent-store device in a snapshot of its VM (TASK-39.1): its protocol version, its virtio
//! state, and what cladefs's `virtio_extent` saves of it (`virtio_extent::persist`, which says how
//! the snapshot is taken and restored). A restore by a VMM of another protocol version is refused.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use virtio_extent::protocol::{
    check_version, VIRTIO_EXTENT_COMMIT_VQ_SIZE, VIRTIO_EXTENT_F_COMMIT_VQ, VIRTIO_EXTENT_F_DISK,
    VIRTIO_EXTENT_VERSION,
};

use super::device::{Extent, ExtentError, Making};
use crate::devices::virtio::device::VirtioDeviceType;
use crate::devices::virtio::persist::{PersistError as VirtioStateError, VirtioDeviceState};
use crate::memory_backend::MemoryBackend;
use crate::snapshot::Persist;
use crate::vmm_config::cladefs::CladefsDeviceConfig;
use crate::vstate::memory::GuestMemoryMmap;

/// What a snapshot of its VM holds of an extent-store device. `device` serializes as a
/// version-prefixed byte payload (`virtio_extent::persist::FORMAT`, doc-28, board 10058), so a
/// restore checks its version before decoding its fields.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtentState {
    /// cladefs: the device's protocol version, which its guest's driver checked at probe, and a
    /// restore by a VMM of another refuses (TASK-141.3): the guest's driver goes on as it was.
    pub protocol: u32,
    pub virtio_state: VirtioDeviceState,
    /// Its configuration, store, version and window, as the crate saves them.
    pub device: virtio_extent::persist::State,
}

/// What restoring an extent-store device needs.
#[derive(Debug)]
pub struct ExtentConstructorArgs<'a> {
    /// Guest memory for restoring queue 0 (`F_COMMIT_VQ`), if present.
    pub mem: &'a GuestMemoryMmap,
    /// cladefs board 14666: its window, if its VM's restored pmem device of its ID, which the
    /// memory backend serves, is it, where that device's snapshot placed it.
    pub pmem_window: Option<super::PmemWindow>,
    /// The VM's memory backend, if any (for re-attaching queue 0 on activation).
    pub memory_backend: Option<Arc<MemoryBackend>>,
}

/// Errors restoring an extent-store device.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum ExtentPersistError {
    /// Error restoring the virtio state: {0}
    VirtioState(#[from] VirtioStateError),
    /// Error making the extent-store device: {0}
    Extent(#[from] ExtentError),
}

impl<'a> Persist<'a> for Extent {
    type State = ExtentState;
    type ConstructorArgs = ExtentConstructorArgs<'a>;
    type Error = ExtentPersistError;

    /// The device's state, once [`Extent::take_snapshot`] took the snapshot of its store, as
    /// [`Vmm::save_state`](crate::Vmm::save_state) has it do first.
    fn save(&self) -> Self::State {
        ExtentState {
            protocol: VIRTIO_EXTENT_VERSION,
            virtio_state: VirtioDeviceState::from_device(self),
            device: self.device().state(),
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        check_version(state.protocol).map_err(ExtentError::from)?;
        let has_commit_vq =
            (state.virtio_state.avail_features & (1u64 << VIRTIO_EXTENT_F_COMMIT_VQ)) != 0;
        let restored_queues = if has_commit_vq {
            state.virtio_state.build_queues_checked(
                constructor_args.mem,
                VirtioDeviceType::Extent,
                1,
                VIRTIO_EXTENT_COMMIT_VQ_SIZE,
            )?
        } else if !state.virtio_state.queues.is_empty() {
            return Err(VirtioStateError::QueueConstruction(
                crate::devices::virtio::queue::QueueError::InvalidSize(
                    u16::try_from(state.virtio_state.queues.len()).unwrap_or(u16::MAX),
                ),
            )
            .into());
        } else {
            Vec::new()
        };
        // cladefs: `VIRTIO_EXTENT_F_DISK` lives in `virtio_state.avail_features` rather than the
        // frozen V3 `virtio_extent::persist::State`, so restore `disk` from the feature bit.
        let mut device = state.device.clone();
        device.config.disk = (state.virtio_state.avail_features & (1 << VIRTIO_EXTENT_F_DISK)) != 0;
        let config = CladefsDeviceConfig::from(&device.config);
        let making = Making::Restore(&device);
        let pmem_window = constructor_args.pmem_window;
        let mut extent = Extent::make(
            config,
            making,
            pmem_window,
            constructor_args.memory_backend,
            Some(restored_queues),
        )?;
        extent.restored(state.virtio_state.acked_features);
        Ok(extent)
    }
}

#[cfg(test)]
mod tests {
    use virtio_extent::persist::{ConfigState, MappingContentsState, MappingState, State};
    use virtio_extent::CacheType;

    use super::*;
    use crate::devices::virtio::device::VirtioDeviceType;

    /// cladefs TASK-141.3: a snapshot's device of another protocol version is refused, naming both.
    #[test]
    fn snapshots_of_other_protocols_are_refused() {
        let refused = check_version(VIRTIO_EXTENT_VERSION + 1)
            .map_err(ExtentError::from)
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            format!(
                "The snapshot's extent device is of protocol version {}, this VMM's \
                 {VIRTIO_EXTENT_VERSION}: its guest's driver is of another",
                VIRTIO_EXTENT_VERSION + 1,
            )
        );
    }

    /// A future build's `ExtentState` carrying a newer device-state version and a completely
    /// different payload schema, serialized as `(version, FutureSchema)`.
    #[derive(Serialize)]
    struct FutureExtentState {
        protocol: u32,
        virtio_state: VirtioDeviceState,
        device: (u32, FutureDeviceV3),
    }

    #[derive(Serialize)]
    struct FutureDeviceV3 {
        extra_flag: bool,
        label: String,
        numbers: Vec<u128>,
    }

    /// Doc-28 (board 10058): `ExtentState` round-trips through `Snapshot::save` / `Snapshot::load`
    /// (including 262,144 distinct 4 KiB extent mappings well under Firecracker's 10 MB snapshot
    /// deserialization limit, hotbed review 90 finding 324), and a snapshot carrying a future
    /// device state version with an incompatible schema is refused by `FORMAT.check` before
    /// decoding `StateV2`'s fields.
    #[test]
    fn snapshots_version_device_state_before_decoding() {
        use crate::snapshot::Snapshot;

        let virtio_state = VirtioDeviceState {
            device_type: VirtioDeviceType::Extent,
            avail_features: 0x1_2000_0951,
            acked_features: 0x1_2000_0951,
            queues: Vec::new(),
            activated: true,
        };
        let device = State {
            config: ConfigState {
                id: "extents".into(),
                tag: "fxfs".into(),
                path_on_host: "/store".into(),
                capacity: 1 << 30,
                dax_window_size: Some(1 << 30),
                dax_private_max_bytes: Some(1 << 20),
                cladefsd_socket: "/cladefsd.sock".into(),
                cache_type: CacheType::Unsafe,
                stream: None,
                disk: false,
            },
            window_addr: Some(1 << 40),
            target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                tenant: 2,
                cell: 77,
                version: 5,
            }),
            mappings: (0..262_144u64)
                .map(|i| MappingState {
                    window_offset: i * 4096,
                    len: 4096,
                    contents: if i % 2 == 0 {
                        MappingContentsState::Extent {
                            cell: 3,
                            sequence: i,
                            offset: 0,
                        }
                    } else {
                        MappingContentsState::Zeros
                    },
                })
                .collect(),
            frozen: true,
        };
        let now = ExtentState {
            protocol: VIRTIO_EXTENT_VERSION,
            virtio_state: virtio_state.clone(),
            device: device.clone(),
        };
        let mut buf = Vec::new();
        Snapshot::new(now.clone()).save(&mut buf).unwrap();
        let loaded = Snapshot::<ExtentState>::load(&mut buf.as_slice()).unwrap();
        assert_eq!(loaded.data.device, now.device);

        // LocalEphemeral target also round-trips cleanly through Firecracker's bitcode snapshot.
        let ephemeral = ExtentState {
            protocol: VIRTIO_EXTENT_VERSION,
            virtio_state: virtio_state.clone(),
            device: State {
                target: cladefs::CellSnapshot::LocalEphemeral {
                    tenant: 2,
                    cell: 88,
                    committed: 9,
                },
                mappings: Vec::new(),
                ..device
            },
        };
        let mut eph_buf = Vec::new();
        Snapshot::new(ephemeral.clone()).save(&mut eph_buf).unwrap();
        let loaded_eph = Snapshot::<ExtentState>::load(&mut eph_buf.as_slice()).unwrap();
        assert_eq!(loaded_eph.data.device, ephemeral.device);

        // Future device state version with a completely different schema: refused by FORMAT.check
        // before bitcode decodes StateV3.
        let future_version = virtio_extent::persist::FORMAT.current + 1;
        let future = FutureExtentState {
            protocol: VIRTIO_EXTENT_VERSION,
            virtio_state,
            device: (
                future_version,
                FutureDeviceV3 {
                    extra_flag: true,
                    label: "future schema".into(),
                    numbers: vec![1, 2, 3],
                },
            ),
        };
        let raw_encoded = bitcode::serialize(&future).unwrap();
        let err = bitcode::deserialize::<ExtentState>(&raw_encoded).unwrap_err();
        let expected = format!(
            "snapshot extent state version {future_version}: this build reads versions {} to {}",
            virtio_extent::persist::FORMAT.oldest,
            virtio_extent::persist::FORMAT.current
        );
        assert!(
            err.to_string().contains(&expected),
            "{expected:?} not in {err}"
        );
    }
}
