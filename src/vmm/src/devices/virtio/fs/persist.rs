// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::device::{Fs, FsError, PendingRequest};
use super::{FS_NUM_QUEUES, FS_QUEUE_SIZE, wire};
use crate::devices::virtio::device::VirtioDeviceType;
use crate::devices::virtio::persist::{PersistError as VirtioStateError, VirtioDeviceState};
use crate::snapshot::Persist;
use crate::vmm_config::fs::FsConfig;
use crate::vstate::memory::GuestMemoryMmap;

/// A virtio-fs device's snapshot state. The backend connection is not part of it: the restored
/// device listens on the same socket path and sends `pending` to the backend that connects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsState {
    pub virtio_state: VirtioDeviceState,
    pub config: FsConfig,
    /// Requests taken off the queues that no backend answered, by device id.
    pub pending: Vec<(u64, PendingRequest)>,
}

#[derive(Debug)]
pub struct FsConstructorArgs<'a> {
    pub mem: &'a GuestMemoryMmap,
}

#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FsPersistError {
    /// Error resetting VirtIO state: {0}
    VirtioState(#[from] VirtioStateError),
    /// Error creating the virtio-fs device: {0}
    Fs(#[from] FsError),
    /// A pending request names queue {0}, which the device does not have
    InvalidPendingQueue(u16),
    /// A pending request has descriptor head {0} out of range or duplicated on queue {1}
    InvalidPendingHead(u16, u16),
    /// A pending request id {0} is invalid or duplicated
    InvalidPendingId(u64),
    /// A pending request has an invalid readable length
    InvalidPendingLength,
}

impl<'a> Persist<'a> for Fs {
    type State = FsState;
    type ConstructorArgs = FsConstructorArgs<'a>;
    type Error = FsPersistError;

    /// The device manager calls `prepare_save` first, which quiesces the backend.
    fn save(&self) -> Self::State {
        FsState {
            virtio_state: VirtioDeviceState::from_device(self),
            config: self.config.clone(),
            pending: self
                .pending
                .iter()
                .map(|(id, request)| (*id, request.clone()))
                .collect(),
        }
    }

    fn restore(
        constructor_args: Self::ConstructorArgs,
        state: &Self::State,
    ) -> Result<Self, Self::Error> {
        let queues = state.virtio_state.build_queues_checked(
            constructor_args.mem,
            VirtioDeviceType::Fs,
            FS_NUM_QUEUES,
            FS_QUEUE_SIZE,
        )?;
        let mut pending = BTreeMap::new();
        let mut seen_heads = BTreeSet::new();
        for (id, request) in &state.pending {
            if usize::from(request.queue) >= FS_NUM_QUEUES {
                return Err(FsPersistError::InvalidPendingQueue(request.queue));
            }
            if request.head >= FS_QUEUE_SIZE || !seen_heads.insert((request.queue, request.head)) {
                return Err(FsPersistError::InvalidPendingHead(
                    request.head,
                    request.queue,
                ));
            }
            if *id == u64::MAX {
                return Err(FsPersistError::InvalidPendingId(*id));
            }
            let readable_len = request
                .readable
                .iter()
                .try_fold(0usize, |acc, (_, len)| acc.checked_add(*len as usize))
                .ok_or(FsPersistError::InvalidPendingLength)?;
            if !(wire::FUSE_IN_HEADER_LEN..=wire::MAX_PAYLOAD_LEN).contains(&readable_len) {
                return Err(FsPersistError::InvalidPendingLength);
            }
            if pending.insert(*id, request.clone()).is_some() {
                return Err(FsPersistError::InvalidPendingId(*id));
            }
        }
        Ok(Fs::new_with_queues(
            state.config.clone(),
            queues,
            state.virtio_state.acked_features,
            pending,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempdir::TempDir;

    use super::*;
    use crate::devices::virtio::device::VirtioDevice;
    use crate::devices::virtio::fs::device::tests::test_config;
    use crate::devices::virtio::test_utils::default_mem;

    #[test]
    fn test_persistence() {
        let dir = TempDir::new().unwrap();
        let mut fs = Fs::new(test_config(&dir)).unwrap();
        let request = PendingRequest {
            queue: 1,
            head: 3,
            unique: 11,
            readable: vec![(0x1000, 40)],
            writable: vec![(0x2000, 4096)],
        };
        fs.pending.insert(41, request.clone());

        let state = fs.save();
        let bytes = bitcode::serialize(&state).unwrap();
        drop(fs);

        let restored_state: FsState = bitcode::deserialize(&bytes).unwrap();
        let mem = default_mem();
        let restored = Fs::restore(FsConstructorArgs { mem: &mem }, &restored_state).unwrap();
        assert_eq!(restored.device_type(), VirtioDeviceType::Fs);
        assert_eq!(restored.config, state.config);
        assert!(!restored.is_activated());
        assert_eq!(restored.pending.get(&41), Some(&request));
    }

    #[test]
    fn test_restore_rejects_invalid_pending_requests() {
        let dir = TempDir::new().unwrap();
        let fs = Fs::new(test_config(&dir)).unwrap();
        let base_state = fs.save();
        drop(fs);
        let mem = default_mem();

        let valid_req = PendingRequest {
            queue: 1,
            head: 0,
            unique: 1,
            readable: vec![(0x1000, 40)],
            writable: vec![(0x2000, 64)],
        };

        // Invalid queue index.
        let mut bad_queue = base_state.clone();
        bad_queue.pending.push((
            1,
            PendingRequest {
                queue: 2,
                ..valid_req.clone()
            },
        ));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &bad_queue),
            Err(FsPersistError::InvalidPendingQueue(2))
        ));

        // u64::MAX id cannot advance next_id.
        let mut max_id = base_state.clone();
        max_id.pending.push((u64::MAX, valid_req.clone()));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &max_id),
            Err(FsPersistError::InvalidPendingId(u64::MAX))
        ));

        // Duplicate id (different heads so the id check triggers).
        let mut dup_id = base_state.clone();
        dup_id.pending.push((7, valid_req.clone()));
        dup_id.pending.push((
            7,
            PendingRequest {
                head: 1,
                ..valid_req.clone()
            },
        ));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &dup_id),
            Err(FsPersistError::InvalidPendingId(7))
        ));

        // Descriptor head out of range (>= FS_QUEUE_SIZE).
        let mut bad_head = base_state.clone();
        bad_head.pending.push((
            1,
            PendingRequest {
                head: FS_QUEUE_SIZE,
                ..valid_req.clone()
            },
        ));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &bad_head),
            Err(FsPersistError::InvalidPendingHead(FS_QUEUE_SIZE, 1))
        ));

        // Duplicate (queue, head) across distinct request ids.
        let mut dup_head = base_state.clone();
        dup_head.pending.push((1, valid_req.clone()));
        dup_head.pending.push((2, valid_req.clone()));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &dup_head),
            Err(FsPersistError::InvalidPendingHead(0, 1))
        ));

        // Undersized readable length (< FUSE_IN_HEADER_LEN).
        let mut too_short = base_state.clone();
        too_short.pending.push((
            1,
            PendingRequest {
                readable: vec![(0x1000, 16)],
                ..valid_req.clone()
            },
        ));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &too_short),
            Err(FsPersistError::InvalidPendingLength)
        ));

        // Oversized readable length (> MAX_PAYLOAD_LEN).
        let mut too_long = base_state;
        too_long.pending.push((
            1,
            PendingRequest {
                readable: vec![
                    (0x1000, u32::try_from(wire::MAX_PAYLOAD_LEN).unwrap()),
                    (0x2000, 1),
                ],
                ..valid_req
            },
        ));
        assert!(matches!(
            Fs::restore(FsConstructorArgs { mem: &mem }, &too_long),
            Err(FsPersistError::InvalidPendingLength)
        ));
    }
}
