// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use crate::devices::virtio::fs::FS_TAG_MAX_LEN;
use crate::devices::virtio::fs::device::FsError;

/// Errors configuring a virtio-fs device.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum FsConfigError {
    /// Tag must be 1 to 36 bytes with no NUL: {0:?}
    InvalidTag(String),
    /// Socket path must be non-empty with no NUL: {0:?}
    InvalidSocketPath(String),
    /// Tag {0:?} is already used by device {1:?}
    DuplicateTag(String, String),
    /// Socket path {0:?} is already used by device {1:?}
    DuplicateSocketPath(String, String),
    /// Unable to create the virtio-fs device: {0}
    CreateDevice(#[from] FsError),
}

/// Configures a virtio-fs device before the microVM boots. The guest mounts it with
/// `mount -t virtiofs <tag> <path>`, and its FUSE server connects to `socket_path`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsConfig {
    /// Unique identifier of the device.
    pub fs_id: String,
    /// Tag the guest mounts the filesystem by: 1 to 36 bytes.
    pub tag: String,
    /// Path of the Unix socket the device listens on for its backend.
    pub socket_path: String,
}

/// The virtio-fs devices to attach when the microVM boots.
#[derive(Debug, Default)]
pub struct FsBuilder {
    /// The device configs, in the order they were added.
    pub configs: Vec<FsConfig>,
}

impl FsBuilder {
    /// Adds a device, or replaces the one with the same `fs_id`.
    pub fn insert(&mut self, config: FsConfig) -> Result<(), FsConfigError> {
        if config.tag.is_empty()
            || config.tag.len() > FS_TAG_MAX_LEN
            || config.tag.bytes().any(|b| b == 0)
        {
            return Err(FsConfigError::InvalidTag(config.tag));
        }
        if config.socket_path.is_empty() || config.socket_path.bytes().any(|b| b == 0) {
            return Err(FsConfigError::InvalidSocketPath(config.socket_path));
        }
        for other in self.configs.iter().filter(|c| c.fs_id != config.fs_id) {
            if other.tag == config.tag {
                return Err(FsConfigError::DuplicateTag(config.tag, other.fs_id.clone()));
            }
            if other.socket_path == config.socket_path {
                return Err(FsConfigError::DuplicateSocketPath(
                    config.socket_path,
                    other.fs_id.clone(),
                ));
            }
        }
        match self.configs.iter_mut().find(|c| c.fs_id == config.fs_id) {
            Some(existing) => *existing = config,
            None => self.configs.push(config),
        }
        Ok(())
    }
}
