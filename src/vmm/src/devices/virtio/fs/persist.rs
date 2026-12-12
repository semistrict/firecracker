// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::device::{Fs, FsError, PendingRequest};
use super::{FS_NUM_QUEUES, FS_QUEUE_SIZE};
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
        if let Some((_, request)) = state
            .pending
            .iter()
            .find(|(_, request)| usize::from(request.queue) >= FS_NUM_QUEUES)
        {
            return Err(FsPersistError::InvalidPendingQueue(request.queue));
        }
        let pending: BTreeMap<u64, PendingRequest> = state.pending.iter().cloned().collect();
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
}
