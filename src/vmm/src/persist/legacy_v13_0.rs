// Copyright 2026 LangChain, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The state layout of format-13 snapshots before 13.1.0, which added `fs_devices` at the end of
//! the MMIO and PCI device states. bitcode is not self-describing, so a state written before the
//! field existed is decoded with these types, and a state without virtio-fs devices is written
//! with them, which keeps such snapshots readable by binaries that predate 13.1.0.
//!
//! [`MicrovmStateRef`] borrows the current state to write it; [`MicrovmState`] owns a decoded one.
//! Both serialize field for field like the current types, minus `fs_devices`.

use serde::{Deserialize, Serialize};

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
use crate::devices::virtio::pmem::persist::PmemState;
use crate::devices::virtio::rng::persist::EntropyState;
use crate::devices::virtio::vsock::persist::VsockState;
use crate::persist::VmInfo;
use crate::vstate::kvm::KvmState;
use crate::vstate::vcpu::VcpuState;
use crate::vstate::vm::VmState;

/// The version of the layout these types describe.
pub const SNAPSHOT_VERSION_V13_0: semver::Version = semver::Version::new(13, 0, 0);

/// The first version whose state has room for virtio-fs devices.
pub const FS_MIN_SNAPSHOT_VERSION: semver::Version = semver::Version::new(13, 1, 0);

/// Whether the VM has a virtio-fs device, on the MMIO or the PCI transport.
pub fn has_fs_devices(state: &crate::persist::MicrovmState) -> bool {
    match &state.device_states.virtio_state {
        VirtioDevicesState::Mmio(mmio) => !mmio.fs_devices.is_empty(),
        VirtioDevicesState::Pci(pci) => !pci.fs_devices.is_empty(),
    }
}

/// `persist::MicrovmState` before 13.1.0.
#[derive(Debug, Deserialize)]
pub struct MicrovmState {
    vm_info: VmInfo,
    kvm_state: KvmState,
    vm_state: VmState,
    vcpu_states: Vec<VcpuState>,
    device_states: DevicesStateV12_1,
}

#[derive(Debug, Deserialize)]
struct DevicesStateV12_1 {
    virtio_state: VirtioDevicesStateV12_1,
    mmio_platform_state: MMIOPlatformDevicesState,
    acpi_state: ACPIDeviceManagerState,
    serial_state: Option<SerialState>,
}

#[derive(Debug, Deserialize)]
#[allow(clippy::large_enum_variant)]
enum VirtioDevicesStateV12_1 {
    Mmio(MmioDeviceStatesV12_1),
    Pci(PciDevicesStateV12_1),
}

#[derive(Debug, Deserialize)]
struct MmioDeviceStatesV12_1 {
    block_devices: Vec<MmioVirtioDeviceState<BlockState>>,
    net_devices: Vec<MmioVirtioDeviceState<NetState>>,
    vsock_device: Option<MmioVirtioDeviceState<VsockState>>,
    balloon_device: Option<MmioVirtioDeviceState<BalloonState>>,
    mmds: Option<MmdsState>,
    entropy_device: Option<MmioVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<MmioVirtioDeviceState<PmemState>>,
    memory_device: Option<MmioVirtioDeviceState<VirtioMemState>>,
}

#[derive(Debug, Deserialize)]
struct PciDevicesStateV12_1 {
    block_devices: Vec<PciVirtioDeviceState<BlockState>>,
    net_devices: Vec<PciVirtioDeviceState<NetState>>,
    vsock_device: Option<PciVirtioDeviceState<VsockState>>,
    balloon_device: Option<PciVirtioDeviceState<BalloonState>>,
    mmds: Option<MmdsState>,
    entropy_device: Option<PciVirtioDeviceState<EntropyState>>,
    pmem_devices: Vec<PciVirtioDeviceState<PmemState>>,
    memory_device: Option<PciVirtioDeviceState<VirtioMemState>>,
    #[cfg(feature = "cladefs")]
    #[serde(default)]
    extent_devices: Vec<PciVirtioDeviceState<crate::devices::virtio::extent::persist::ExtentState>>,
}

impl From<MicrovmState> for crate::persist::MicrovmState {
    fn from(state: MicrovmState) -> Self {
        let devices = state.device_states;
        let virtio_state = match devices.virtio_state {
            VirtioDevicesStateV12_1::Mmio(d) => VirtioDevicesState::Mmio(DeviceStates {
                block_devices: d.block_devices,
                net_devices: d.net_devices,
                vsock_device: d.vsock_device,
                balloon_device: d.balloon_device,
                mmds: d.mmds,
                entropy_device: d.entropy_device,
                pmem_devices: d.pmem_devices,
                memory_device: d.memory_device,
                fs_devices: Vec::new(),
            }),
            VirtioDevicesStateV12_1::Pci(d) => VirtioDevicesState::Pci(PciDevicesState {
                block_devices: d.block_devices,
                net_devices: d.net_devices,
                vsock_device: d.vsock_device,
                balloon_device: d.balloon_device,
                mmds: d.mmds,
                entropy_device: d.entropy_device,
                pmem_devices: d.pmem_devices,
                memory_device: d.memory_device,
                #[cfg(feature = "cladefs")]
                extent_devices: d.extent_devices,
                fs_devices: Vec::new(),
            }),
        };
        crate::persist::MicrovmState {
            vm_info: state.vm_info,
            kvm_state: state.kvm_state,
            vm_state: state.vm_state,
            vcpu_states: state.vcpu_states,
            device_states: DevicesState {
                virtio_state,
                mmio_platform_state: devices.mmio_platform_state,
                acpi_state: devices.acpi_state,
                serial_state: devices.serial_state,
            },
        }
    }
}

/// `persist::MicrovmState` before 13.1.0, borrowing the current state to write it. Its virtio-fs
/// devices, which the caller has checked it has none of, are left out.
#[derive(Debug, Serialize)]
pub struct MicrovmStateRef<'a> {
    vm_info: &'a VmInfo,
    kvm_state: &'a KvmState,
    vm_state: &'a VmState,
    vcpu_states: &'a Vec<VcpuState>,
    device_states: DevicesStateRef<'a>,
}

#[derive(Debug, Serialize)]
struct DevicesStateRef<'a> {
    virtio_state: VirtioDevicesStateRef<'a>,
    mmio_platform_state: &'a MMIOPlatformDevicesState,
    acpi_state: &'a ACPIDeviceManagerState,
    serial_state: &'a Option<SerialState>,
}

// The variant names and order are part of the encoding: they match `VirtioDevicesState`'s.
#[derive(Debug, Serialize)]
enum VirtioDevicesStateRef<'a> {
    Mmio(MmioDeviceStatesRef<'a>),
    Pci(PciDevicesStateRef<'a>),
}

#[derive(Debug, Serialize)]
struct MmioDeviceStatesRef<'a> {
    block_devices: &'a Vec<MmioVirtioDeviceState<BlockState>>,
    net_devices: &'a Vec<MmioVirtioDeviceState<NetState>>,
    vsock_device: &'a Option<MmioVirtioDeviceState<VsockState>>,
    balloon_device: &'a Option<MmioVirtioDeviceState<BalloonState>>,
    mmds: &'a Option<MmdsState>,
    entropy_device: &'a Option<MmioVirtioDeviceState<EntropyState>>,
    pmem_devices: &'a Vec<MmioVirtioDeviceState<PmemState>>,
    memory_device: &'a Option<MmioVirtioDeviceState<VirtioMemState>>,
}

#[derive(Debug, Serialize)]
struct PciDevicesStateRef<'a> {
    block_devices: &'a Vec<PciVirtioDeviceState<BlockState>>,
    net_devices: &'a Vec<PciVirtioDeviceState<NetState>>,
    vsock_device: &'a Option<PciVirtioDeviceState<VsockState>>,
    balloon_device: &'a Option<PciVirtioDeviceState<BalloonState>>,
    mmds: &'a Option<MmdsState>,
    entropy_device: &'a Option<PciVirtioDeviceState<EntropyState>>,
    pmem_devices: &'a Vec<PciVirtioDeviceState<PmemState>>,
    memory_device: &'a Option<PciVirtioDeviceState<VirtioMemState>>,
    #[cfg(feature = "cladefs")]
    extent_devices:
        &'a Vec<PciVirtioDeviceState<crate::devices::virtio::extent::persist::ExtentState>>,
}

impl<'a> From<&'a crate::persist::MicrovmState> for MicrovmStateRef<'a> {
    fn from(state: &'a crate::persist::MicrovmState) -> Self {
        let devices = &state.device_states;
        debug_assert!(!has_fs_devices(state));
        let virtio_state = match &devices.virtio_state {
            VirtioDevicesState::Mmio(d) => VirtioDevicesStateRef::Mmio(MmioDeviceStatesRef {
                block_devices: &d.block_devices,
                net_devices: &d.net_devices,
                vsock_device: &d.vsock_device,
                balloon_device: &d.balloon_device,
                mmds: &d.mmds,
                entropy_device: &d.entropy_device,
                pmem_devices: &d.pmem_devices,
                memory_device: &d.memory_device,
            }),
            VirtioDevicesState::Pci(d) => VirtioDevicesStateRef::Pci(PciDevicesStateRef {
                block_devices: &d.block_devices,
                net_devices: &d.net_devices,
                vsock_device: &d.vsock_device,
                balloon_device: &d.balloon_device,
                mmds: &d.mmds,
                entropy_device: &d.entropy_device,
                pmem_devices: &d.pmem_devices,
                memory_device: &d.memory_device,
                #[cfg(feature = "cladefs")]
                extent_devices: &d.extent_devices,
            }),
        };
        MicrovmStateRef {
            vm_info: &state.vm_info,
            kvm_state: &state.kvm_state,
            vm_state: &state.vm_state,
            vcpu_states: &state.vcpu_states,
            device_states: DevicesStateRef {
                virtio_state,
                mmio_platform_state: &devices.mmio_platform_state,
                acpi_state: &devices.acpi_state,
                serial_state: &devices.serial_state,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persist::save_microvm_state;
    use crate::snapshot::Snapshot;

    /// A state that needs format 13 but has no virtio-fs devices is written in the 13.0 layout,
    /// which loads back.
    #[test]
    fn test_state_without_fs_devices_keeps_the_13_0_layout() {
        let state = crate::persist::MicrovmState::default();
        let v13_0 = Snapshot::with_version(MicrovmStateRef::from(&state), SNAPSHOT_VERSION_V13_0);
        let mut written = Vec::new();
        v13_0.save(&mut written).unwrap();
        let loaded = crate::persist::load_microvm_state(&mut written.as_slice()).unwrap();
        assert_eq!(*loaded.version(), SNAPSHOT_VERSION_V13_0);
        assert!(!has_fs_devices(&loaded.data));

        let mut v12 = Vec::new();
        save_microvm_state(&state, &mut v12).unwrap();
        crate::persist::load_microvm_state(&mut v12.as_slice()).unwrap();
    }
}
