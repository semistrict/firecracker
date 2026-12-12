// Copyright 2026 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Snapshot format v12.x compatibility for [`MicrovmState`].
//!
//! Snapshot format 13.0.0 added `size_mib: Option<u64>` to [`PmemConfig`] for backend-served pmem
//! devices (and, under the `cladefs` feature, `extent_devices` on [`PciDevicesState`]). Because
//! snapshots serialize with `bitcode` (positional layout), adding fields changes the wire layout
//! of any state containing them.
//!
//! To stay compatible with Firecracker 12.x builds and existing 12.x snapshots (including VMs with
//! file-backed pmem devices):
//! - States that use neither a backend-served pmem device (`size_mib.is_some()`) nor extent-store
//!   devices are serialized as format `12.0.0` using the v12 wire layout.
//! - States that do use either feature are serialized as format `13.0.0`.
//! - Loading accepts both `13.0.x` and `12.x` (`12.0`, `12.1`, ...), decoding `12.x` with the v12
//!   types and converting them into [`MicrovmState`].

use std::io::{Read, Write};

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::device_manager::mmio::MMIODeviceInfo;
use crate::device_manager::pci_mngr::{PciDevicesState, VirtioDeviceState as PciVirtioDeviceState};
use crate::device_manager::persist::{
    ACPIDeviceManagerState, DeviceStates, MMIOPlatformDevicesState, MmdsState, SerialState,
    VirtioDeviceState as MmioVirtioDeviceState,
};
use crate::device_manager::{DevicesState, VirtioDevicesState};
use crate::devices::virtio::balloon::persist::BalloonState;
use crate::devices::virtio::block::persist::BlockState;
use crate::devices::virtio::mem::persist::VirtioMemState;
use crate::devices::virtio::net::persist::NetState;
use crate::devices::virtio::persist::{MmioTransportState, VirtioDeviceState};
use crate::devices::virtio::pmem::device::ConfigSpace as PmemConfigSpace;
use crate::devices::virtio::pmem::persist::PmemState;
use crate::devices::virtio::rng::persist::EntropyState;
use crate::devices::virtio::transport::pci::device::VirtioPciDeviceState;
use crate::devices::virtio::vsock::persist::VsockState;
use crate::pci::PciSBDF;
use crate::persist::{MicrovmState, SNAPSHOT_VERSION, VmInfo};
use crate::rate_limiter::persist::RateLimiterState;
use crate::snapshot::{
    SNAPSHOT_DESERIALIZATION_BYTES_LIMIT, SNAPSHOT_MAGIC_ID, Snapshot, SnapshotError,
    read_snapshot_bytes, verify_crc,
};
use crate::vmm_config::RateLimiterConfig;
use crate::vmm_config::pmem::PmemConfig;
use crate::vstate::kvm::KvmState;
use crate::vstate::vcpu::VcpuState;
use crate::vstate::vm::VmState;

/// Snapshot format version written when no v13-only features (backend-served pmem or extent
/// devices) are present, matching upstream Firecracker v1.18.0 (`12.0.0`).
pub const SNAPSHOT_VERSION_V12: Version = Version::new(12, 0, 0);

const LEGACY_V12_MAJOR: u64 = 12;

/// Firecracker v12 [`PmemConfig`] wire layout (no `size_mib` field).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PmemConfigV12 {
    id: String,
    path_on_host: String,
    #[serde(default)]
    root_device: bool,
    #[serde(default)]
    read_only: bool,
    rate_limiter: Option<RateLimiterConfig>,
}

impl From<PmemConfigV12> for PmemConfig {
    fn from(cfg: PmemConfigV12) -> Self {
        Self {
            id: cfg.id,
            path_on_host: cfg.path_on_host,
            size_mib: None,
            root_device: cfg.root_device,
            read_only: cfg.read_only,
            rate_limiter: cfg.rate_limiter,
        }
    }
}

/// Firecracker v12 [`PmemState`] wire layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PmemStateV12 {
    virtio_state: VirtioDeviceState,
    config_space: PmemConfigSpace,
    config: PmemConfigV12,
    rate_limiter_state: RateLimiterState,
}

impl From<PmemStateV12> for PmemState {
    fn from(state: PmemStateV12) -> Self {
        Self {
            virtio_state: state.virtio_state,
            config_space: state.config_space,
            config: state.config.into(),
            rate_limiter_state: state.rate_limiter_state,
        }
    }
}

/// Firecracker v12 MMIO [`DeviceStates`] wire layout.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeviceStatesV12 {
    block_devices: Vec<MmioVirtioDeviceState<BlockState>>,
    net_devices: Vec<MmioVirtioDeviceState<NetState>>,
    vsock_device: Option<MmioVirtioDeviceState<VsockState>>,
    balloon_device: Option<MmioVirtioDeviceState<BalloonState>>,
    mmds: Option<MmdsState>,
    entropy_device: Option<MmioVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<MmioVirtioDeviceState<PmemStateV12>>,
    memory_device: Option<MmioVirtioDeviceState<VirtioMemState>>,
}

impl From<DeviceStatesV12> for DeviceStates {
    fn from(state: DeviceStatesV12) -> Self {
        Self {
            block_devices: state.block_devices,
            net_devices: state.net_devices,
            vsock_device: state.vsock_device,
            balloon_device: state.balloon_device,
            mmds: state.mmds,
            entropy_device: state.entropy_device,
            pmem_devices: state
                .pmem_devices
                .into_iter()
                .map(|d| MmioVirtioDeviceState {
                    device_id: d.device_id,
                    device_state: d.device_state.into(),
                    transport_state: d.transport_state,
                    device_info: d.device_info,
                })
                .collect(),
            memory_device: state.memory_device,
            fs_devices: Vec::new(),
        }
    }
}

/// Firecracker v12 PCI [`PciDevicesState`] wire layout (no `size_mib`, no `extent_devices`).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PciDevicesStateV12 {
    block_devices: Vec<PciVirtioDeviceState<BlockState>>,
    net_devices: Vec<PciVirtioDeviceState<NetState>>,
    vsock_device: Option<PciVirtioDeviceState<VsockState>>,
    balloon_device: Option<PciVirtioDeviceState<BalloonState>>,
    mmds: Option<MmdsState>,
    entropy_device: Option<PciVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<PciVirtioDeviceState<PmemStateV12>>,
    memory_device: Option<PciVirtioDeviceState<VirtioMemState>>,
}

impl From<PciDevicesStateV12> for PciDevicesState {
    fn from(state: PciDevicesStateV12) -> Self {
        Self {
            block_devices: state.block_devices,
            net_devices: state.net_devices,
            vsock_device: state.vsock_device,
            balloon_device: state.balloon_device,
            mmds: state.mmds,
            entropy_device: state.entropy_device,
            pmem_devices: state
                .pmem_devices
                .into_iter()
                .map(|d| PciVirtioDeviceState {
                    device_id: d.device_id,
                    sbdf: d.sbdf,
                    device_state: d.device_state.into(),
                    transport_state: d.transport_state,
                })
                .collect(),
            memory_device: state.memory_device,
            #[cfg(feature = "cladefs")]
            extent_devices: Vec::new(),
            fs_devices: Vec::new(),
        }
    }
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, Serialize, Deserialize)]
enum VirtioDevicesStateV12 {
    Mmio(DeviceStatesV12),
    Pci(PciDevicesStateV12),
}

impl From<VirtioDevicesStateV12> for VirtioDevicesState {
    fn from(state: VirtioDevicesStateV12) -> Self {
        match state {
            VirtioDevicesStateV12::Mmio(mmio) => VirtioDevicesState::Mmio(mmio.into()),
            VirtioDevicesStateV12::Pci(pci) => VirtioDevicesState::Pci(pci.into()),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DevicesStateV12 {
    virtio_state: VirtioDevicesStateV12,
    mmio_platform_state: MMIOPlatformDevicesState,
    acpi_state: ACPIDeviceManagerState,
    serial_state: Option<SerialState>,
}

impl From<DevicesStateV12> for DevicesState {
    fn from(state: DevicesStateV12) -> Self {
        Self {
            virtio_state: state.virtio_state.into(),
            mmio_platform_state: state.mmio_platform_state,
            acpi_state: state.acpi_state,
            serial_state: state.serial_state,
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct MicrovmStateV12 {
    vm_info: VmInfo,
    kvm_state: KvmState,
    vm_state: VmState,
    vcpu_states: Vec<VcpuState>,
    device_states: DevicesStateV12,
}

impl From<MicrovmStateV12> for MicrovmState {
    fn from(state: MicrovmStateV12) -> Self {
        Self {
            vm_info: state.vm_info,
            kvm_state: state.kvm_state,
            vm_state: state.vm_state,
            vcpu_states: state.vcpu_states,
            device_states: state.device_states.into(),
        }
    }
}

// Borrowed mirror of `MicrovmStateV12` for zero-clone serialization of v12 states.
// Every field order and serialized serde representation matches the owned `*V12` types above.

#[derive(Serialize)]
struct PmemConfigV12Ref<'a> {
    id: &'a str,
    path_on_host: &'a str,
    root_device: bool,
    read_only: bool,
    rate_limiter: &'a Option<RateLimiterConfig>,
}

#[derive(Serialize)]
struct PmemStateV12Ref<'a> {
    virtio_state: &'a VirtioDeviceState,
    config_space: &'a PmemConfigSpace,
    config: PmemConfigV12Ref<'a>,
    rate_limiter_state: &'a RateLimiterState,
}

impl<'a> From<&'a PmemState> for PmemStateV12Ref<'a> {
    fn from(state: &'a PmemState) -> Self {
        debug_assert!(!state.config.backend_served());
        Self {
            virtio_state: &state.virtio_state,
            config_space: &state.config_space,
            config: PmemConfigV12Ref {
                id: &state.config.id,
                path_on_host: &state.config.path_on_host,
                root_device: state.config.root_device,
                read_only: state.config.read_only,
                rate_limiter: &state.config.rate_limiter,
            },
            rate_limiter_state: &state.rate_limiter_state,
        }
    }
}

#[derive(Serialize)]
struct MmioVirtioDeviceStateRef<'a, T> {
    device_id: &'a str,
    device_state: T,
    transport_state: &'a MmioTransportState,
    device_info: &'a MMIODeviceInfo,
}

#[derive(Serialize)]
struct PciVirtioDeviceStateRef<'a, T> {
    device_id: &'a str,
    sbdf: &'a PciSBDF,
    device_state: T,
    transport_state: &'a VirtioPciDeviceState,
}

#[derive(Serialize)]
struct DeviceStatesV12Ref<'a> {
    block_devices: &'a [MmioVirtioDeviceState<BlockState>],
    net_devices: &'a [MmioVirtioDeviceState<NetState>],
    vsock_device: &'a Option<MmioVirtioDeviceState<VsockState>>,
    balloon_device: &'a Option<MmioVirtioDeviceState<BalloonState>>,
    mmds: &'a Option<MmdsState>,
    entropy_device: &'a Option<MmioVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<MmioVirtioDeviceStateRef<'a, PmemStateV12Ref<'a>>>,
    memory_device: &'a Option<MmioVirtioDeviceState<VirtioMemState>>,
}

#[derive(Serialize)]
struct PciDevicesStateV12Ref<'a> {
    block_devices: &'a [PciVirtioDeviceState<BlockState>],
    net_devices: &'a [PciVirtioDeviceState<NetState>],
    vsock_device: &'a Option<PciVirtioDeviceState<VsockState>>,
    balloon_device: &'a Option<PciVirtioDeviceState<BalloonState>>,
    mmds: &'a Option<MmdsState>,
    entropy_device: &'a Option<PciVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<PciVirtioDeviceStateRef<'a, PmemStateV12Ref<'a>>>,
    memory_device: &'a Option<PciVirtioDeviceState<VirtioMemState>>,
}

#[derive(Serialize)]
enum VirtioDevicesStateV12Ref<'a> {
    Mmio(DeviceStatesV12Ref<'a>),
    Pci(PciDevicesStateV12Ref<'a>),
}

#[derive(Serialize)]
struct DevicesStateV12Ref<'a> {
    virtio_state: VirtioDevicesStateV12Ref<'a>,
    mmio_platform_state: &'a MMIOPlatformDevicesState,
    acpi_state: &'a ACPIDeviceManagerState,
    serial_state: &'a Option<SerialState>,
}

#[derive(Serialize)]
struct MicrovmStateV12Ref<'a> {
    vm_info: &'a VmInfo,
    kvm_state: &'a KvmState,
    vm_state: &'a VmState,
    vcpu_states: &'a [VcpuState],
    device_states: DevicesStateV12Ref<'a>,
}

impl<'a> MicrovmStateV12Ref<'a> {
    fn from_state(state: &'a MicrovmState) -> Self {
        let virtio_state = match &state.device_states.virtio_state {
            VirtioDevicesState::Mmio(mmio) => VirtioDevicesStateV12Ref::Mmio(DeviceStatesV12Ref {
                block_devices: &mmio.block_devices,
                net_devices: &mmio.net_devices,
                vsock_device: &mmio.vsock_device,
                balloon_device: &mmio.balloon_device,
                mmds: &mmio.mmds,
                entropy_device: &mmio.entropy_device,
                pmem_devices: mmio
                    .pmem_devices
                    .iter()
                    .map(|d| MmioVirtioDeviceStateRef {
                        device_id: &d.device_id,
                        device_state: PmemStateV12Ref::from(&d.device_state),
                        transport_state: &d.transport_state,
                        device_info: &d.device_info,
                    })
                    .collect(),
                memory_device: &mmio.memory_device,
            }),
            VirtioDevicesState::Pci(pci) => {
                #[cfg(feature = "cladefs")]
                debug_assert!(pci.extent_devices.is_empty());
                VirtioDevicesStateV12Ref::Pci(PciDevicesStateV12Ref {
                    block_devices: &pci.block_devices,
                    net_devices: &pci.net_devices,
                    vsock_device: &pci.vsock_device,
                    balloon_device: &pci.balloon_device,
                    mmds: &pci.mmds,
                    entropy_device: &pci.entropy_device,
                    pmem_devices: pci
                        .pmem_devices
                        .iter()
                        .map(|d| PciVirtioDeviceStateRef {
                            device_id: &d.device_id,
                            sbdf: &d.sbdf,
                            device_state: PmemStateV12Ref::from(&d.device_state),
                            transport_state: &d.transport_state,
                        })
                        .collect(),
                    memory_device: &pci.memory_device,
                })
            }
        };
        Self {
            vm_info: &state.vm_info,
            kvm_state: &state.kvm_state,
            vm_state: &state.vm_state,
            vcpu_states: &state.vcpu_states,
            device_states: DevicesStateV12Ref {
                virtio_state,
                mmio_platform_state: &state.device_states.mmio_platform_state,
                acpi_state: &state.device_states.acpi_state,
                serial_state: &state.device_states.serial_state,
            },
        }
    }
}

/// Returns whether `state` requires snapshot format 13 (uses a backend-served pmem device, a
/// virtio-fs device, or under `cladefs`, has any extent-store devices). Otherwise it serializes in
/// format `12.0.0`.
pub fn needs_v13(state: &MicrovmState) -> bool {
    if super::legacy_v13_0::has_fs_devices(state) {
        return true;
    }
    match &state.device_states.virtio_state {
        VirtioDevicesState::Mmio(mmio) => mmio
            .pmem_devices
            .iter()
            .any(|d| d.device_state.config.backend_served()),
        VirtioDevicesState::Pci(pci) => {
            let has_backend_pmem = pci
                .pmem_devices
                .iter()
                .any(|d| d.device_state.config.backend_served());
            #[cfg(feature = "cladefs")]
            let has_extent_devices = !pci.extent_devices.is_empty();
            #[cfg(not(feature = "cladefs"))]
            let has_extent_devices = false;
            has_backend_pmem || has_extent_devices
        }
    }
}

/// Saves `state` to `writer` with CRC64: format `13.1.0` when virtio-fs devices are present,
/// format `13.0.0` if [`needs_v13`] is true without virtio-fs devices, otherwise format `12.0.0`
/// with the v12 wire layout so 12.x Firecracker builds can load it.
pub fn save_microvm_state<W: Write>(
    state: &MicrovmState,
    writer: &mut W,
) -> Result<(), SnapshotError> {
    if super::legacy_v13_0::has_fs_devices(state) {
        Snapshot::new(state).save(writer)
    } else if needs_v13(state) {
        // 13.0 has no room for virtio-fs devices, and the state has none.
        let v13_0 = super::legacy_v13_0::MicrovmStateRef::from(state);
        Snapshot::with_version(v13_0, super::legacy_v13_0::SNAPSHOT_VERSION_V13_0).save(writer)
    } else {
        let v12 = MicrovmStateV12Ref::from_state(state);
        Snapshot::with_version(v12, SNAPSHOT_VERSION_V12).save(writer)
    }
}

/// Loads a [`MicrovmState`] snapshot from `reader`, validating CRC64, magic, and version, and
/// decoding format `13.1.x`, `13.0.x`, and legacy `12.x` (`12.0`, `12.1`, ...).
pub fn load_microvm_state<R: Read>(
    reader: &mut R,
) -> Result<Snapshot<MicrovmState>, SnapshotError> {
    let buf = read_snapshot_bytes(reader)?;
    let (data_buf, _crc_buf) = buf.split_at(buf.len() - 8);
    let snapshot = load_microvm_state_without_crc_check(data_buf)?;
    verify_crc(buf.as_slice())?;
    Ok(snapshot)
}

/// Decodes a [`MicrovmState`] snapshot from `buf` (without trailing CRC64), accepting format
/// `13.1.x`, `13.0.x`, and legacy `12.x`.
pub(crate) fn load_microvm_state_without_crc_check(
    buf: &[u8],
) -> Result<Snapshot<MicrovmState>, SnapshotError> {
    if buf.len() > SNAPSHOT_DESERIALIZATION_BYTES_LIMIT {
        return Err(SnapshotError::SizeLimitExceeded(
            SNAPSHOT_DESERIALIZATION_BYTES_LIMIT,
        ));
    }

    let v13_err = match bitcode::deserialize::<Snapshot<MicrovmState>>(buf) {
        Ok(snapshot) => {
            if snapshot.header.magic != SNAPSHOT_MAGIC_ID {
                return Err(SnapshotError::InvalidMagic(snapshot.header.magic));
            }
            if snapshot.header.version.major == SNAPSHOT_VERSION.major {
                if snapshot.header.version.minor > SNAPSHOT_VERSION.minor {
                    return Err(SnapshotError::InvalidFormatVersion(
                        snapshot.header.version.clone(),
                    ));
                }
                if snapshot.header.version >= super::legacy_v13_0::FS_MIN_SNAPSHOT_VERSION {
                    return Ok(snapshot);
                }
                // A 13.0 snapshot happened to decode as 13.1; fall through so 13.0 states always
                // decode strictly through `legacy_v13_0::MicrovmState`.
                None
            } else if snapshot.header.version.major != LEGACY_V12_MAJOR {
                return Err(SnapshotError::InvalidFormatVersion(
                    snapshot.header.version.clone(),
                ));
            } else {
                // A v12 snapshot with no pmem devices (and MMIO or non-cladefs PCI) happens to have
                // the same bitcode layout as v13; fall through so v12 states always decode strictly
                // through `MicrovmStateV12`.
                None
            }
        }
        Err(err) => Some(err),
    };

    // A 13.0 snapshot has the layout before virtio-fs devices.
    let v13_0_err = match bitcode::deserialize::<Snapshot<super::legacy_v13_0::MicrovmState>>(buf) {
        Ok(snapshot) => {
            if snapshot.header.magic != SNAPSHOT_MAGIC_ID {
                return Err(SnapshotError::InvalidMagic(snapshot.header.magic));
            }
            if snapshot.header.version.major == SNAPSHOT_VERSION.major {
                if snapshot.header.version < super::legacy_v13_0::FS_MIN_SNAPSHOT_VERSION {
                    return Ok(Snapshot {
                        header: snapshot.header,
                        data: snapshot.data.into(),
                    });
                }
                return Err(SnapshotError::InvalidFormatVersion(
                    snapshot.header.version.clone(),
                ));
            }
            if snapshot.header.version.major != LEGACY_V12_MAJOR {
                return Err(SnapshotError::InvalidFormatVersion(
                    snapshot.header.version.clone(),
                ));
            }
            None
        }
        Err(err) => Some(err),
    };

    match bitcode::deserialize::<Snapshot<MicrovmStateV12>>(buf) {
        Ok(snapshot) => {
            if snapshot.header.magic != SNAPSHOT_MAGIC_ID {
                return Err(SnapshotError::InvalidMagic(snapshot.header.magic));
            }
            if snapshot.header.version.major != LEGACY_V12_MAJOR {
                return Err(SnapshotError::InvalidFormatVersion(
                    snapshot.header.version.clone(),
                ));
            }
            Ok(Snapshot {
                header: snapshot.header,
                data: snapshot.data.into(),
            })
        }
        Err(v12_err) => Err(SnapshotError::Bitcode(
            v13_err.or(v13_0_err).unwrap_or(v12_err),
        )),
    }
}

/// Extracts the snapshot format version from a serialized [`MicrovmState`] buffer (without
/// trailing CRC64), recognizing both `13.x` and legacy `12.x` layouts.
pub(crate) fn get_microvm_state_format_version(data_buf: &[u8]) -> Result<Version, SnapshotError> {
    let v13_err = match bitcode::deserialize::<Snapshot<MicrovmState>>(data_buf) {
        Ok(snapshot) if snapshot.header.version.major != LEGACY_V12_MAJOR => {
            return Ok(snapshot.header.version);
        }
        Ok(_) => None,
        Err(err) => Some(err),
    };

    if let Ok(snapshot) =
        bitcode::deserialize::<Snapshot<super::legacy_v13_0::MicrovmState>>(data_buf)
        && snapshot.header.version.major != LEGACY_V12_MAJOR
    {
        return Ok(snapshot.header.version);
    }

    match bitcode::deserialize::<Snapshot<MicrovmStateV12>>(data_buf) {
        Ok(snapshot) => Ok(snapshot.header.version),
        Err(v12_err) => Err(SnapshotError::Bitcode(v13_err.unwrap_or(v12_err))),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::devices::virtio::device::VirtioDeviceType;
    use crate::devices::virtio::persist::{MmioTransportState, VirtioDeviceState};
    use crate::devices::virtio::transport::pci::device::VirtioPciDeviceState;
    use crate::rate_limiter::RateLimiter;
    use crate::snapshot::{Persist, get_format_version};
    use crate::vmm_config::TokenBucketConfig;

    fn dummy_mmio_transport_state() -> MmioTransportState {
        serde_json::from_value(serde_json::json!({
            "features_select": 0,
            "acked_features_select": 0,
            "queue_select": 0,
            "device_status": 0,
            "config_generation": 0,
            "interrupt_status": 0,
        }))
        .unwrap()
    }

    fn dummy_pci_transport_state() -> VirtioPciDeviceState {
        serde_json::from_value(serde_json::json!({
            "sbdf": 0,
            "device_activated": false,
            "cap_pci_cfg_offset": 0,
            "cap_pci_cfg": [],
            "pci_configuration_state": {
                "registers": vec![0u32; 64],
                "writable_bits": vec![0u32; 64],
                "last_capability": null,
            },
            "pci_dev_state": {
                "driver_status": 0,
                "config_generation": 0,
                "device_feature_select": 0,
                "driver_feature_select": 0,
                "queue_select": 0,
                "msix_config": 0xffff,
                "msix_queues": [],
            },
            "msix_state": {
                "table_entries": [],
                "pba_entries": [],
                "masked": false,
                "enabled": false,
                "vectors": [],
            },
            "bars": serde_json::to_value(crate::pci::configuration::Bars::default()).unwrap(),
            "msix_config_cap_offset": 0,
            "bar_address": 0,
        }))
        .unwrap()
    }

    fn file_pmem_state(id: &str, path: &str) -> PmemState {
        PmemState {
            virtio_state: VirtioDeviceState {
                device_type: VirtioDeviceType::Pmem,
                avail_features: 1,
                acked_features: 1,
                queues: Vec::new(),
                activated: true,
            },
            config_space: PmemConfigSpace {
                start: 0x1_0000_0000,
                size: 0x200_0000,
            },
            config: PmemConfig {
                id: id.into(),
                path_on_host: path.into(),
                size_mib: None,
                root_device: false,
                read_only: true,
                rate_limiter: Some(RateLimiterConfig {
                    bandwidth: Some(TokenBucketConfig {
                        size: 1024,
                        one_time_burst: Some(512),
                        refill_time: 100,
                    }),
                    ops: None,
                }),
            },
            rate_limiter_state: RateLimiter::default().save(),
        }
    }

    fn backend_pmem_state(id: &str, size_mib: u64) -> PmemState {
        PmemState {
            virtio_state: VirtioDeviceState {
                device_type: VirtioDeviceType::Pmem,
                avail_features: 1,
                acked_features: 1,
                queues: Vec::new(),
                activated: true,
            },
            config_space: PmemConfigSpace {
                start: 0x2_0000_0000,
                size: size_mib << 20,
            },
            config: PmemConfig {
                id: id.into(),
                path_on_host: String::new(),
                size_mib: Some(size_mib),
                root_device: false,
                read_only: false,
                rate_limiter: None,
            },
            rate_limiter_state: RateLimiter::default().save(),
        }
    }

    fn mmio_state_with_pmem(pmem: PmemState) -> MicrovmState {
        let mut state = MicrovmState::default();
        let mmio = DeviceStates {
            pmem_devices: vec![MmioVirtioDeviceState {
                device_id: pmem.config.id.clone(),
                device_state: pmem,
                transport_state: dummy_mmio_transport_state(),
                device_info: MMIODeviceInfo {
                    addr: 0xd000_0000,
                    len: 0x1000,
                    gsi: Some(5),
                },
            }],
            ..Default::default()
        };
        state.device_states.virtio_state = VirtioDevicesState::Mmio(mmio);
        state
    }

    fn pci_state_with_pmem(pmem: PmemState) -> MicrovmState {
        let mut state = MicrovmState::default();
        let pci = PciDevicesState {
            pmem_devices: vec![PciVirtioDeviceState {
                device_id: pmem.config.id.clone(),
                sbdf: PciSBDF::default(),
                device_state: pmem,
                transport_state: dummy_pci_transport_state(),
            }],
            ..Default::default()
        };
        state.device_states.virtio_state = VirtioDevicesState::Pci(pci);
        state
    }

    fn v12_owned_from(state: &MicrovmState) -> MicrovmStateV12 {
        let virtio_state = match &state.device_states.virtio_state {
            VirtioDevicesState::Mmio(mmio) => VirtioDevicesStateV12::Mmio(DeviceStatesV12 {
                block_devices: mmio.block_devices.clone(),
                net_devices: mmio.net_devices.clone(),
                vsock_device: mmio.vsock_device.clone(),
                balloon_device: mmio.balloon_device.clone(),
                mmds: mmio.mmds.clone(),
                entropy_device: mmio.entropy_device.clone(),
                pmem_devices: mmio
                    .pmem_devices
                    .iter()
                    .map(|d| MmioVirtioDeviceState {
                        device_id: d.device_id.clone(),
                        device_state: PmemStateV12 {
                            virtio_state: d.device_state.virtio_state.clone(),
                            config_space: d.device_state.config_space,
                            config: PmemConfigV12 {
                                id: d.device_state.config.id.clone(),
                                path_on_host: d.device_state.config.path_on_host.clone(),
                                root_device: d.device_state.config.root_device,
                                read_only: d.device_state.config.read_only,
                                rate_limiter: d.device_state.config.rate_limiter,
                            },
                            rate_limiter_state: d.device_state.rate_limiter_state.clone(),
                        },
                        transport_state: d.transport_state.clone(),
                        device_info: d.device_info,
                    })
                    .collect(),
                memory_device: mmio.memory_device.clone(),
            }),
            VirtioDevicesState::Pci(pci) => VirtioDevicesStateV12::Pci(PciDevicesStateV12 {
                block_devices: pci.block_devices.clone(),
                net_devices: pci.net_devices.clone(),
                vsock_device: pci.vsock_device.clone(),
                balloon_device: pci.balloon_device.clone(),
                mmds: pci.mmds.clone(),
                entropy_device: pci.entropy_device.clone(),
                pmem_devices: pci
                    .pmem_devices
                    .iter()
                    .map(|d| PciVirtioDeviceState {
                        device_id: d.device_id.clone(),
                        sbdf: d.sbdf,
                        device_state: PmemStateV12 {
                            virtio_state: d.device_state.virtio_state.clone(),
                            config_space: d.device_state.config_space,
                            config: PmemConfigV12 {
                                id: d.device_state.config.id.clone(),
                                path_on_host: d.device_state.config.path_on_host.clone(),
                                root_device: d.device_state.config.root_device,
                                read_only: d.device_state.config.read_only,
                                rate_limiter: d.device_state.config.rate_limiter,
                            },
                            rate_limiter_state: d.device_state.rate_limiter_state.clone(),
                        },
                        transport_state: d.transport_state.clone(),
                    })
                    .collect(),
                memory_device: pci.memory_device.clone(),
            }),
        };
        assert!(state.vcpu_states.is_empty());
        MicrovmStateV12 {
            vm_info: state.vm_info.clone(),
            kvm_state: KvmState::default(),
            vm_state: VmState::default(),
            vcpu_states: Vec::new(),
            device_states: DevicesStateV12 {
                virtio_state,
                mmio_platform_state: state.device_states.mmio_platform_state.clone(),
                acpi_state: state.device_states.acpi_state.clone(),
                serial_state: state.device_states.serial_state.clone(),
            },
        }
    }

    #[test]
    fn test_file_pmem_writes_v12_and_round_trips() {
        for (name, state) in [
            (
                "mmio",
                mmio_state_with_pmem(file_pmem_state("tools", "/img/tools.squashfs")),
            ),
            (
                "pci",
                pci_state_with_pmem(file_pmem_state("tools", "/img/tools.squashfs")),
            ),
        ] {
            assert!(!needs_v13(&state), "{name} file pmem should not need v13");

            let mut buf = Vec::new();
            save_microvm_state(&state, &mut buf).unwrap();

            // Zero-clone borrowed serialization matches owned v12 bit-for-bit.
            let mut owned_buf = Vec::new();
            Snapshot::with_version(v12_owned_from(&state), SNAPSHOT_VERSION_V12)
                .save(&mut owned_buf)
                .unwrap();
            assert_eq!(buf, owned_buf, "{name} ref vs owned v12 bytes diverged");

            // A 12.x Firecracker binary decodes the exact v12 wire format directly.
            let decoded_v12: Snapshot<MicrovmStateV12> =
                bitcode::deserialize(&buf[..buf.len() - 8]).unwrap();
            assert_eq!(decoded_v12.version(), &SNAPSHOT_VERSION_V12);

            assert_eq!(
                get_format_version(&mut Cursor::new(&buf)).unwrap(),
                SNAPSHOT_VERSION_V12
            );

            let loaded = load_microvm_state(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(loaded.version(), &SNAPSHOT_VERSION_V12);
            match &loaded.data.device_states.virtio_state {
                VirtioDevicesState::Mmio(s) => {
                    assert_eq!(s.pmem_devices.len(), 1);
                    let cfg = &s.pmem_devices[0].device_state.config;
                    assert_eq!(cfg.id, "tools");
                    assert_eq!(cfg.path_on_host, "/img/tools.squashfs");
                    assert_eq!(cfg.size_mib, None);
                    assert!(cfg.read_only);
                    assert!(cfg.rate_limiter.is_some());
                }
                VirtioDevicesState::Pci(s) => {
                    assert_eq!(s.pmem_devices.len(), 1);
                    let cfg = &s.pmem_devices[0].device_state.config;
                    assert_eq!(cfg.id, "tools");
                    assert_eq!(cfg.path_on_host, "/img/tools.squashfs");
                    assert_eq!(cfg.size_mib, None);
                    assert!(cfg.read_only);
                    assert!(cfg.rate_limiter.is_some());
                    #[cfg(feature = "cladefs")]
                    assert!(s.extent_devices.is_empty());
                }
            }
        }
    }

    #[test]
    fn test_loads_v12_0_and_v12_1_with_and_without_pmem() {
        let mut empty_pci = MicrovmState::default();
        empty_pci.device_states.virtio_state = VirtioDevicesState::Pci(PciDevicesState::default());

        let cases = [
            ("mmio-empty", MicrovmState::default()),
            ("pci-empty", empty_pci),
            (
                "mmio-pmem",
                mmio_state_with_pmem(file_pmem_state("tools", "/tools.img")),
            ),
            (
                "pci-pmem",
                pci_state_with_pmem(file_pmem_state("tools", "/tools.img")),
            ),
        ];

        for version in [
            Version::new(12, 0, 0),
            Version::new(12, 1, 0),
            Version::new(12, 1, 3),
        ] {
            for (name, state) in &cases {
                let mut buf = Vec::new();
                Snapshot::with_version(v12_owned_from(state), version.clone())
                    .save(&mut buf)
                    .unwrap();

                assert_eq!(
                    get_format_version(&mut Cursor::new(&buf)).unwrap(),
                    version,
                    "{name} at {version}"
                );
                let loaded = load_microvm_state(&mut Cursor::new(&buf)).unwrap();
                assert_eq!(loaded.version(), &version, "{name} at {version}");
            }
        }
    }

    #[test]
    fn test_backend_pmem_writes_v13_and_round_trips() {
        for (name, state) in [
            ("mmio", mmio_state_with_pmem(backend_pmem_state("disk", 64))),
            ("pci", pci_state_with_pmem(backend_pmem_state("disk", 64))),
        ] {
            assert!(needs_v13(&state), "{name} backend pmem must write v13");

            let mut buf = Vec::new();
            save_microvm_state(&state, &mut buf).unwrap();

            assert_eq!(
                get_format_version(&mut Cursor::new(&buf)).unwrap(),
                crate::persist::legacy_v13_0::SNAPSHOT_VERSION_V13_0
            );
            let loaded = load_microvm_state(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(
                loaded.version(),
                &crate::persist::legacy_v13_0::SNAPSHOT_VERSION_V13_0
            );
            match &loaded.data.device_states.virtio_state {
                VirtioDevicesState::Mmio(s) => {
                    assert_eq!(s.pmem_devices[0].device_state.config.size_mib, Some(64));
                    assert!(
                        s.pmem_devices[0]
                            .device_state
                            .config
                            .path_on_host
                            .is_empty()
                    );
                }
                VirtioDevicesState::Pci(s) => {
                    assert_eq!(s.pmem_devices[0].device_state.config.size_mib, Some(64));
                    assert!(
                        s.pmem_devices[0]
                            .device_state
                            .config
                            .path_on_host
                            .is_empty()
                    );
                }
            }
        }
    }

    #[cfg(feature = "cladefs")]
    #[test]
    fn test_extent_device_writes_v13_and_round_trips() {
        use crate::devices::virtio::extent::persist::ExtentState;

        let extent_state = ExtentState {
            protocol: virtio_extent::protocol::VIRTIO_EXTENT_VERSION,
            virtio_state: VirtioDeviceState {
                device_type: VirtioDeviceType::Extent,
                avail_features: 0,
                acked_features: 0,
                queues: Vec::new(),
                activated: true,
            },
            device: virtio_extent::persist::State {
                config: virtio_extent::persist::ConfigState {
                    id: "extents".into(),
                    tag: "extents".into(),
                    path_on_host: "0/1".into(),
                    capacity: 64 << 20,
                    dax_window_size: None,
                    dax_private_max_bytes: None,
                    cladefsd_socket: "/run/cladefsd.sock".into(),
                    cache_type: virtio_extent::CacheType::Writeback,
                    stream: None,
                    disk: false,
                },
                target: cladefs::CellSnapshot::Version(cladefs::CellVersion {
                    tenant: 1,
                    cell: 2,
                    version: 3,
                }),
                window_addr: None,
                mappings: Vec::new(),
                frozen: true,
            },
        };
        let mut state = MicrovmState::default();
        state.device_states.virtio_state = VirtioDevicesState::Pci(PciDevicesState {
            extent_devices: vec![PciVirtioDeviceState {
                device_id: "extents".into(),
                sbdf: PciSBDF::default(),
                device_state: extent_state,
                transport_state: dummy_pci_transport_state(),
            }],
            ..Default::default()
        });

        assert!(needs_v13(&state));
        let mut buf = Vec::new();
        save_microvm_state(&state, &mut buf).unwrap();
        assert_eq!(
            get_format_version(&mut Cursor::new(&buf)).unwrap(),
            crate::persist::legacy_v13_0::SNAPSHOT_VERSION_V13_0
        );
        let loaded = load_microvm_state(&mut Cursor::new(&buf)).unwrap();
        assert_eq!(
            loaded.version(),
            &crate::persist::legacy_v13_0::SNAPSHOT_VERSION_V13_0
        );
        match &loaded.data.device_states.virtio_state {
            VirtioDevicesState::Pci(pci) => assert_eq!(pci.extent_devices.len(), 1),
            VirtioDevicesState::Mmio(_) => panic!("expected PCI state"),
        }
    }

    #[test]
    fn test_v12_and_v13_error_rejection() {
        let state = mmio_state_with_pmem(file_pmem_state("tools", "/tools.img"));

        // Bad CRC on v12 snapshot.
        let mut buf = Vec::new();
        save_microvm_state(&state, &mut buf).unwrap();
        let len = buf.len();
        buf[len - 1] ^= 0xff;
        assert!(matches!(
            load_microvm_state(&mut Cursor::new(&buf)),
            Err(SnapshotError::Crc64)
        ));

        // Bad magic on v12 snapshot.
        let mut bad_magic = Snapshot::with_version(v12_owned_from(&state), SNAPSHOT_VERSION_V12);
        bad_magic.header.magic = 0xDEAD_BEEF;
        let data = bitcode::serialize(&bad_magic).unwrap();
        assert!(matches!(
            load_microvm_state_without_crc_check(&data),
            Err(SnapshotError::InvalidMagic(0xDEAD_BEEF))
        ));

        // Unsupported major versions (11 and 14) and future minor (13.2) on v12, v13.0, and v13.1
        // wire layouts.
        let v13_state = mmio_state_with_pmem(backend_pmem_state("disk", 64));
        for bad_ver in [
            Version::new(11, 0, 0),
            Version::new(14, 0, 0),
            Version::new(13, 2, 0),
        ] {
            let snap_v12 = Snapshot::with_version(v12_owned_from(&state), bad_ver.clone());
            let data = bitcode::serialize(&snap_v12).unwrap();
            assert!(
                matches!(
                    load_microvm_state_without_crc_check(&data),
                    Err(SnapshotError::InvalidFormatVersion(ref v)) if v == &bad_ver
                ),
                "expected InvalidFormatVersion({bad_ver}) on v12 layout"
            );

            let snap_v13_0 = Snapshot::with_version(
                crate::persist::legacy_v13_0::MicrovmStateRef::from(&v13_state),
                bad_ver.clone(),
            );
            let data = bitcode::serialize(&snap_v13_0).unwrap();
            assert!(
                matches!(
                    load_microvm_state_without_crc_check(&data),
                    Err(SnapshotError::InvalidFormatVersion(ref v)) if v == &bad_ver
                ),
                "expected InvalidFormatVersion({bad_ver}) on v13.0 layout"
            );

            let snap_v13 = Snapshot::with_version(&v13_state, bad_ver.clone());
            let data = bitcode::serialize(&snap_v13).unwrap();
            assert!(
                matches!(
                    load_microvm_state_without_crc_check(&data),
                    Err(SnapshotError::InvalidFormatVersion(ref v)) if v == &bad_ver
                ),
                "expected InvalidFormatVersion({bad_ver}) on v13.1 layout"
            );
        }
    }

    #[test]
    fn test_fs_device_writes_v13_1_and_round_trips() {
        use crate::devices::virtio::fs::device::PendingRequest;
        use crate::devices::virtio::fs::persist::FsState;
        use crate::vmm_config::fs::FsConfig;

        let fs_state = FsState {
            virtio_state: VirtioDeviceState {
                device_type: VirtioDeviceType::Fs,
                avail_features: 1,
                acked_features: 1,
                queues: Vec::new(),
                activated: true,
            },
            config: FsConfig {
                fs_id: "data".into(),
                tag: "data".into(),
                socket_path: "data.fs.sock".into(),
            },
            pending: vec![(
                7,
                PendingRequest {
                    queue: 1,
                    head: 2,
                    unique: 9,
                    readable: vec![(0x1000, 40)],
                    writable: vec![(0x2000, 64)],
                },
            )],
        };

        let mut mmio_state = MicrovmState::default();
        mmio_state.device_states.virtio_state = VirtioDevicesState::Mmio(DeviceStates {
            fs_devices: vec![MmioVirtioDeviceState {
                device_id: "data".into(),
                device_state: fs_state.clone(),
                transport_state: dummy_mmio_transport_state(),
                device_info: MMIODeviceInfo {
                    addr: 0xd000_0000,
                    len: 0x1000,
                    gsi: Some(5),
                },
            }],
            ..Default::default()
        });

        let mut pci_state = MicrovmState::default();
        pci_state.device_states.virtio_state = VirtioDevicesState::Pci(PciDevicesState {
            fs_devices: vec![PciVirtioDeviceState {
                device_id: "data".into(),
                sbdf: PciSBDF::default(),
                device_state: fs_state,
                transport_state: dummy_pci_transport_state(),
            }],
            ..Default::default()
        });

        for (name, state) in [("mmio", mmio_state), ("pci", pci_state)] {
            assert!(needs_v13(&state), "{name} fs device must need v13");
            let mut buf = Vec::new();
            save_microvm_state(&state, &mut buf).unwrap();

            assert_eq!(
                get_format_version(&mut Cursor::new(&buf)).unwrap(),
                SNAPSHOT_VERSION,
                "{name}"
            );
            let loaded = load_microvm_state(&mut Cursor::new(&buf)).unwrap();
            assert_eq!(loaded.version(), &SNAPSHOT_VERSION, "{name}");
            match &loaded.data.device_states.virtio_state {
                VirtioDevicesState::Mmio(s) => {
                    assert_eq!(s.fs_devices.len(), 1);
                    assert_eq!(s.fs_devices[0].device_state.config.tag, "data");
                    assert_eq!(s.fs_devices[0].device_state.pending.len(), 1);
                }
                VirtioDevicesState::Pci(s) => {
                    assert_eq!(s.fs_devices.len(), 1);
                    assert_eq!(s.fs_devices[0].device_state.config.tag, "data");
                    assert_eq!(s.fs_devices[0].device_state.pending.len(), 1);
                }
            }
        }
    }
}
