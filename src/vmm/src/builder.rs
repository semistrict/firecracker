// Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enables pre-boot setup, instantiation and booting of a Firecracker VMM.

use std::collections::HashMap;
use std::fmt::Debug;
use std::io;
#[cfg(feature = "gdb")]
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use event_manager::SubscriberOps;
use linux_loader::cmdline::Cmdline as LoaderKernelCmdline;
use userfaultfd::Uffd;
use utils::time::TimestampUs;
use vm_allocator::AllocPolicy;
use vm_memory::GuestAddress;

use crate::arch::{ConfigurationError, configure_system_for_boot, load_kernel};
#[cfg(target_arch = "aarch64")]
use crate::construct_kvm_mpidrs;
use crate::cpu_config::templates::{GetCpuTemplate, GetCpuTemplateError, GuestConfigError};
#[cfg(target_arch = "x86_64")]
use crate::device_manager;
use crate::device_manager::{
    AttachDeviceError, DeviceManager, DeviceManagerCreateError, DeviceManagerPersistError,
    DeviceRestoreArgs,
};
use crate::devices::virtio::balloon::Balloon;
use crate::devices::virtio::block::device::Block;
use crate::devices::virtio::device::VirtioDevice;
use crate::devices::virtio::fs::device::Fs;
use crate::devices::virtio::mem::{VIRTIO_MEM_DEFAULT_SLOT_SIZE_MIB, VirtioMem};
use crate::devices::virtio::net::Net;
use crate::devices::virtio::pmem::device::{BackendPmem, Pmem, PmemError};
use crate::devices::virtio::rng::Entropy;
use crate::devices::virtio::vsock::{Vsock, VsockUnixBackend};
#[cfg(feature = "gdb")]
use crate::gdb;
use crate::initrd::{InitrdConfig, InitrdError};
use crate::logger::debug;
#[cfg(target_arch = "aarch64")]
use crate::logger::warn;
use crate::memory_backend::MemoryBackend;
use crate::persist::{
    GuestMemoryFromUffdError, MappingsMemoryError, MicrovmState, MicrovmStateError,
    guest_memory_from_mappings, guest_memory_from_uffd,
};
use crate::resources::VmResources;
use crate::seccomp::BpfThreadMap;
use crate::snapshot::Persist;
use crate::utils::{u32_mib_to_bytes, u64_to_usize};
use crate::vmm_config::boot_source::{
    DEFAULT_KERNEL_CMDLINE, append_root_device_cmdline, build_cmdline,
};
#[cfg(feature = "cladefs")]
use crate::vmm_config::cladefs::CladefsDeviceConfig;
use crate::vmm_config::fs::FsConfig;
use crate::vmm_config::instance_info::{InstanceInfo, VmState};
use crate::vmm_config::machine_config::{MachineConfig, MachineConfigError};
use crate::vmm_config::memory_hotplug::MemoryHotplugConfig;
use crate::vmm_config::pmem::PmemConfig;
use crate::vmm_config::snapshot::{MemBackendConfig, MemBackendType};
use crate::vstate::kvm::{Kvm, KvmError};
use crate::vstate::memory::GuestRegionMmap;
#[cfg(target_arch = "aarch64")]
use crate::vstate::resources::ResourceAllocator;
use crate::vstate::vcpu::VcpuError;
use crate::vstate::vm::{KvmVm, MAX_SUPPORTED_KVM_VCPUS, Vm, VmError};
use crate::{EventManager, Vcpu, Vmm, VmmError};

/// Errors associated with starting the instance.
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum StartMicrovmError {
    /// Unable to attach block device to Vmm: {0}
    AttachBlockDevice(io::Error),
    /// The number of vCPUs ({requested}) exceeds the maximum for a KVM microVM ({max}).
    TooManyVcpus {
        /// Requested vCPU count from the machine config.
        requested: u16,
        /// Maximum vCPUs supported by a KVM microVM.
        max: u16,
    },
    /// Could not attach device: {0}
    AttachDevice(#[from] AttachDeviceError),
    /// System configuration error: {0}
    ConfigureSystem(#[from] ConfigurationError),
    /// Failed to create device manager: {0}
    CreateDeviceManager(#[from] DeviceManagerCreateError),
    /// Failed to create guest config: {0}
    CreateGuestConfig(#[from] GuestConfigError),
    /// Cannot create network device: {0}
    CreateNetDevice(crate::devices::virtio::net::NetError),
    /// Cannot create pmem device: {0}
    CreatePmemDevice(#[from] crate::devices::virtio::pmem::device::PmemError),
    /// Backend pmem ends at {0:#x}, beyond the host or guest CPU's physical address space
    #[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
    PmemAddressWidth(u64),
    /// Cannot create extent-store device: {0}
    #[cfg(feature = "cladefs")]
    CreateExtentDevice(#[from] crate::devices::virtio::extent::ExtentError),
    /// Extent-store devices attach over virtio-PCI alone: start Firecracker with --enable-pci
    #[cfg(feature = "cladefs")]
    ExtentDevicesNeedPci,
    /// Cannot start the thread that starts extent-store devices' threads: {0}
    #[cfg(feature = "cladefs")]
    ExtentThreads(io::Error),
    /// Cannot create virtio-fs device: {0}
    CreateFsDevice(#[from] crate::devices::virtio::fs::device::FsError),
    /// Error creating legacy device: {0}
    #[cfg(target_arch = "x86_64")]
    CreateLegacyDevice(device_manager::legacy::LegacyDeviceError),
    /// Enclave builder error: {0}
    Enclave(#[from] crate::nitro_enclave::enclave_builder::EnclaveBuilderError),
    /// Error enabling pvtime on vcpu: {0}
    #[cfg(target_arch = "aarch64")]
    EnablePVTime(crate::arch::VcpuArchError),
    /// Invalid Memory Configuration: {0}
    GuestMemory(crate::vstate::memory::MemoryError),
    /// Cannot hand guest memory to its memory backend: {0}
    MemoryBackend(GuestMemoryFromUffdError),
    /// Cannot make guest memory of its memory backend's mappings: {0}
    MappingsMemory(MappingsMemoryError),
    /// A memory backend serves anonymous guest memory, which a vhost-user device's back-end can't map
    MemoryBackendVhostUser,
    /// Error with initrd initialization: {0}.
    Initrd(#[from] InitrdError),
    /// Internal error while starting microVM: {0}
    Internal(#[from] VmmError),
    /// Failed to get CPU template: {0}
    GetCpuTemplate(#[from] GetCpuTemplateError),
    /// Invalid kernel command line: {0}
    KernelCmdline(String),
    /// Kvm error: {0}
    Kvm(#[from] KvmError),
    /// Cannot load command line string: {0}
    LoadCommandline(linux_loader::loader::Error),
    /// Cannot start microvm without kernel configuration.
    MissingKernelConfig,
    /// Cannot start microvm without guest mem_size config.
    MissingMemSizeConfig,
    /// No seccomp filter for thread category: {0}
    MissingSeccompFilters(String),
    /// The net device configuration is missing the tap device.
    NetDeviceNotConfigured,
    /// Cannot open the block device backing file: {0}
    OpenBlockDevice(io::Error),
    /// Cannot restore microvm state: {0}
    RestoreMicrovmState(MicrovmStateError),
    /// Cannot set vm resources: {0}
    SetVmResources(MachineConfigError),
    /// Cannot create the entropy device: {0}
    CreateEntropyDevice(crate::devices::virtio::rng::EntropyError),
    /// Failed to allocate guest resource: {0}
    AllocateResources(#[from] vm_allocator::Error),
    /// Error starting GDB debug session: {0}
    #[cfg(feature = "gdb")]
    GdbServer(gdb::target::GdbTargetError),
    /// Error cloning Vcpu fds
    #[cfg(feature = "gdb")]
    VcpuFdCloneError(#[from] crate::vstate::vcpu::CopyKvmFdError),
    /// Error with the KvmVm object: {0}
    KvmVm(#[from] VmError),
}

/// It's convenient to automatically convert `linux_loader::cmdline::Error`s
/// to `StartMicrovmError`s.
impl std::convert::From<linux_loader::cmdline::Error> for StartMicrovmError {
    fn from(err: linux_loader::cmdline::Error) -> StartMicrovmError {
        StartMicrovmError::KernelCmdline(err.to_string())
    }
}

/// Validate the configured vCPU count against the KVM microVM limit and return
/// it as a `u8` for the KVM vCPU-creation path.
fn kvm_vcpu_count(machine_config: &MachineConfig) -> Result<u8, StartMicrovmError> {
    if machine_config.vcpu_count > MAX_SUPPORTED_KVM_VCPUS {
        return Err(StartMicrovmError::TooManyVcpus {
            requested: machine_config.vcpu_count,
            max: MAX_SUPPORTED_KVM_VCPUS,
        });
    }
    Ok(u8::try_from(machine_config.vcpu_count)
        .expect("vcpu_count validated <= MAX_SUPPORTED_KVM_VCPUS"))
}

/// Check the actual backend pmem placements against KVM and every guest CPU.
/// On restore the snapshot supplies both the guest CPUIDs and device addresses.
#[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
fn check_pmem_width<'a, C: crate::cpu_config::x86_64::cpuid::CpuidTrait + 'a>(
    pmem: &HashMap<String, BackendPmem>,
    host: &kvm_bindings::CpuId,
    guests: impl IntoIterator<Item = &'a C>,
) -> Result<(), StartMicrovmError> {
    use crate::cpu_config::x86_64::cpuid::{CpuidKey, CpuidTrait};

    let mut end = 0;
    for memory in pmem.values() {
        let range = memory.config_space;
        let limit = range
            .start
            .checked_add(range.size)
            .ok_or(StartMicrovmError::PmemAddressWidth(u64::MAX))?;
        end = end.max(limit);
    }
    if end == 0 {
        return Ok(());
    }
    let required = u64::BITS - (end - 1).leading_zeros();
    let check = |cpu: &dyn CpuidTrait| {
        let leaf = CpuidKey::leaf(0x80000008);
        if cpu
            .get(&leaf)
            .is_some_and(|entry| entry.result.eax & 0xff >= required)
        {
            Ok(())
        } else {
            Err(StartMicrovmError::PmemAddressWidth(end))
        }
    };
    check(host)?;
    for guest in guests {
        check(guest)?;
    }
    Ok(())
}

/// Creates the KVM VM of a microVM that boots or is restored, and its vCPUs, with what
/// `machine_config` asks of KVM that it takes only before the first vCPU.
fn create_kvm_vm(
    kvm: Kvm,
    #[cfg_attr(target_arch = "aarch64", allow(unused_variables))] machine_config: &MachineConfig,
    vcpu_count: u8,
) -> Result<(KvmVm, Vec<Vcpu>), VmError> {
    let mut vm = KvmVm::new(kvm)?;
    // `MachineConfig::update` refuses it on aarch64.
    #[cfg(target_arch = "x86_64")]
    if machine_config.disable_pause_exits {
        vm.disable_pause_exits()?;
    }
    let vcpus = vm.create_vcpus(vcpu_count)?;
    Ok((vm, vcpus))
}

/// Builds and starts a microVM based on the current Firecracker VmResources configuration.
///
/// The built microVM and all the created vCPUs start off in the paused state.
/// To boot the microVM and run those vCPUs, `Vmm::resume_vm()` needs to be
/// called.
pub fn build_microvm_for_boot(
    instance_info: &InstanceInfo,
    vm_resources: &super::resources::VmResources,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
) -> Result<Arc<Mutex<Vmm>>, StartMicrovmError> {
    // Timestamp for measuring microVM boot duration.
    let request_ts = TimestampUs::default();
    #[cfg(feature = "cladefs")]
    confine_extent_threads(seccomp_filters)?;

    // Reject an out-of-range vCPU count before doing any work for the boot.
    let vcpu_count = kvm_vcpu_count(&vm_resources.machine_config)?;

    let boot_config = vm_resources
        .boot_source
        .builder
        .as_ref()
        .ok_or(StartMicrovmError::MissingKernelConfig)?;

    // Clone the command-line so that a failed boot doesn't pollute the original.
    // If the user didn't provide boot_args, use the KVM-specific default.
    #[allow(unused_mut)]
    let mut boot_cmdline = match boot_config.cmdline.clone() {
        Some(cmdline) => cmdline,
        None => build_cmdline(DEFAULT_KERNEL_CMDLINE)?,
    };

    let cpu_template = vm_resources
        .machine_config
        .cpu_template
        .get_cpu_template()?;

    let kvm = Kvm::new(cpu_template.kvm_capabilities.clone())?;
    // Set up KVM VM and register memory regions.
    // Build custom CPU config if a custom template is provided.
    let (mut vm, mut vcpus) = create_kvm_vm(kvm, &vm_resources.machine_config, vcpu_count)?;
    // Allocate memory as soon as possible to make hotpluggable memory available to all consumers,
    // before they clone the GuestMemoryMmap object
    let BootMemory {
        dram,
        hotpluggable,
        mut pmem,
        uffd,
        memory_backend,
    } = allocate_guest_memory(&vm, vm_resources, seccomp_filters)?;
    #[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
    if !pmem.is_empty() {
        use crate::cpu_config::x86_64::apply_template_to_cpuid;
        use crate::cpu_config::x86_64::cpuid::Cpuid;

        let host = &vm.kvm().supported_cpuid;
        let cpuid = Cpuid::try_from(host.clone()).map_err(GuestConfigError::from)?;
        let cpuid = apply_template_to_cpuid(cpuid, &cpu_template)?;
        check_pmem_width(&pmem, host, [&cpuid])?;
    }
    vm.register_dram_memory_regions(dram)?;
    vm.set_uffd(uffd);
    vm.set_memory_backend(memory_backend);
    let virtio_mem_addr = match (hotpluggable, &vm_resources.memory_hotplug) {
        (Some((addr, hotplug_memory_region)), Some(memory_hotplug)) => {
            vm.register_hotpluggable_memory_region(
                hotplug_memory_region,
                u64_to_usize(u32_mib_to_bytes(memory_hotplug.slot_size_mib)),
            )?;
            Some(addr)
        }
        _ => None,
    };

    let kvm_vm = Arc::new(vm);
    let vm = Vm::Kvm(kvm_vm.clone());

    let mut device_manager = DeviceManager::new(
        event_manager,
        kvm_vm.vcpus_exit_evt(),
        &kvm_vm,
        vm_resources.serial_out_path.as_ref(),
        vm_resources.serial_rate_limiter(),
        vm_resources.pci_enabled,
    )?;

    let guest_memory = kvm_vm.guest_memory();
    let entry_point = load_kernel(&boot_config.kernel_file, guest_memory)?;
    let initrd = InitrdConfig::from_config(boot_config, guest_memory)?;

    if !vm_resources.pci_enabled {
        boot_cmdline.insert("pci", "off")?;
    }

    // The boot timer device needs to be the first device attached in order
    // to maintain the same MMIO address referenced in the documentation
    // and tests.
    if vm_resources.boot_timer {
        device_manager.attach_boot_timer_device(&kvm_vm, request_ts)?;
    }

    if let Some(balloon) = vm_resources.balloon.get() {
        attach_balloon_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            balloon,
            event_manager,
        )?;
    }

    attach_block_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        vm_resources.block.devices.iter(),
        event_manager,
    )?;
    attach_net_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        vm_resources.net_builder.iter(),
        event_manager,
    )?;
    // cladefs board 14666: the backend's pmem devices that are extent devices' windows, by ID.
    #[cfg(feature = "cladefs")]
    let pmem_windows = crate::devices::virtio::extent::pmem_windows(
        &kvm_vm,
        pmem.iter()
            .map(|(id, memory)| (id.as_str(), &memory.config_space)),
    );
    // The extent config owns the access mode. Apply it before registering the
    // backend window so KVM refuses stores even if the guest ignores disk RO.
    let pmem_configs = &vm_resources.pmem.configs;
    #[cfg(feature = "cladefs")]
    let pmem_configs = &pmem_configs
        .iter()
        .cloned()
        .map(|mut pm| {
            if pm.backend_served()
                && vm_resources
                    .cladefs
                    .configs
                    .iter()
                    .any(|disk| disk.id == pm.id && matches!(disk.disk_version(), Ok(Some(_))))
            {
                pm.read_only = true;
            }
            pm
        })
        .collect::<Vec<_>>();
    attach_pmem_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        pmem_configs,
        &mut pmem,
        event_manager,
    )?;
    #[cfg(feature = "cladefs")]
    attach_extent_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        &vm_resources.cladefs.configs,
        &pmem_windows,
        event_manager,
        vm_resources.pci_enabled,
    )?;
    attach_fs_devices(
        &mut device_manager,
        &vm,
        &mut boot_cmdline,
        &vm_resources.fs.configs,
        event_manager,
    )?;

    if let Some(unix_vsock) = vm_resources.vsock.get() {
        attach_unixsock_vsock_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            unix_vsock,
            event_manager,
        )?;
    }

    if let Some(entropy) = vm_resources.entropy.get() {
        attach_entropy_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            entropy,
            event_manager,
        )?;
    }

    // Attach virtio-mem device if configured
    if let Some(memory_hotplug) = &vm_resources.memory_hotplug {
        attach_virtio_mem_device(
            &mut device_manager,
            &vm,
            &mut boot_cmdline,
            memory_hotplug,
            event_manager,
            virtio_mem_addr.expect("address should be allocated"),
        )?;
    }

    #[cfg(target_arch = "aarch64")]
    device_manager.attach_legacy_devices_aarch64(
        &kvm_vm,
        event_manager,
        &mut boot_cmdline,
        vm_resources.serial_out_path.as_ref(),
        vm_resources.serial_rate_limiter(),
    )?;

    device_manager.attach_vmgenid_device(&kvm_vm)?;
    device_manager.attach_vmclock_device(&kvm_vm)?;

    #[cfg(target_arch = "aarch64")]
    if vcpus[0].kvm_vcpu.supports_pvtime() {
        setup_pvtime(&mut kvm_vm.resource_allocator(), &mut vcpus)?;
    } else {
        warn!("Vcpus do not support pvtime, steal time will not be reported to guest");
    }

    configure_system_for_boot(
        kvm_vm.kvm(),
        &kvm_vm,
        &mut device_manager,
        vcpus.as_mut(),
        vcpu_count,
        vm_resources.machine_config.smt,
        &cpu_template,
        entry_point,
        &initrd,
        boot_cmdline,
    )?;

    let vmm = Vmm {
        instance_info: instance_info.clone(),
        machine_config: vm_resources.machine_config.clone(),
        boot_source_config: vm_resources.boot_source.config.clone(),
        memory_backend: vm_resources.memory_backend.clone(),
        shutdown_exit_code: None,
        vm,
        device_manager,
    };
    let vmm = Arc::new(Mutex::new(vmm));

    #[cfg(feature = "gdb")]
    let (gdb_tx, gdb_rx) = mpsc::channel();

    #[cfg(feature = "gdb")]
    vcpus
        .iter_mut()
        .for_each(|vcpu| vcpu.attach_debug_info(gdb_tx.clone()));

    // Move vcpus to their own threads and start their state machine in the 'Paused' state.
    kvm_vm
        .start_vcpus(
            vcpus,
            seccomp_filters
                .get("vcpu")
                .ok_or_else(|| StartMicrovmError::MissingSeccompFilters("vcpu".to_string()))?
                .clone(),
        )
        .map_err(VmmError::VcpuStart)?;
    vmm.lock().unwrap().instance_info.state = VmState::Paused;

    #[cfg(feature = "gdb")]
    if let Some(gdb_socket_path) = &vm_resources.machine_config.gdb_socket_path {
        gdb::gdb_thread(vmm.clone(), gdb_rx, entry_point.entry_addr, gdb_socket_path)
            .map_err(StartMicrovmError::GdbServer)?;
    } else {
        debug!("No GDB socket provided not starting gdb server.");
    }

    event_manager.add_subscriber(vmm.clone());

    Ok(vmm)
}

/// Builds and boots a microVM based on the current Firecracker VmResources configuration.
///
/// This is the default build recipe, one could build other microVM flavors by using the
/// independent functions in this module instead of calling this recipe.
///
/// An `Arc` reference of the built `Vmm` is also plugged in the `EventManager`, while another
/// is returned.
pub fn build_and_boot_microvm(
    instance_info: &InstanceInfo,
    vm_resources: &super::resources::VmResources,
    event_manager: &mut EventManager,
    seccomp_filters: &BpfThreadMap,
) -> Result<Arc<Mutex<Vmm>>, StartMicrovmError> {
    debug!("event_start: build microvm for boot");
    let vmm = build_microvm_for_boot(instance_info, vm_resources, event_manager, seccomp_filters)?;
    debug!("event_end: build microvm for boot");
    // The vcpus start off in the `Paused` state, let them run.
    debug!("event_start: boot microvm");
    vmm.lock().unwrap().resume_vm()?;
    debug!("event_end: boot microvm");
    Ok(vmm)
}

/// Error type for [`build_microvm_from_snapshot`].
#[derive(Debug, thiserror::Error, displaydoc::Display)]
pub enum BuildMicrovmFromSnapshotError {
    /// Failed to create microVM and vCPUs: {0}
    CreateMicrovmAndVcpus(#[from] StartMicrovmError),
    /// Could not access KVM: {0}
    KvmAccess(#[from] vmm_sys_util::errno::Error),
    /// Error configuring the TSC, frequency not present in the given snapshot.
    TscFrequencyNotPresent,
    #[cfg(target_arch = "x86_64")]
    /// Could not get TSC to check if TSC scaling was required with the snapshot: {0}
    GetTsc(#[from] crate::arch::GetTscError),
    #[cfg(target_arch = "x86_64")]
    /// Could not set TSC scaling within the snapshot: {0}
    SetTsc(#[from] crate::arch::SetTscError),
    /// Failed to restore microVM state: {0}
    RestoreState(#[from] crate::vstate::vm::KvmVmError),
    /// Failed to update microVM configuration: {0}
    VmUpdateConfig(#[from] MachineConfigError),
    /// Failed to restore MMIO device: {0}
    RestoreMmioDevice(#[from] MicrovmStateError),
    /// Failed to start vCPUs as no vCPU seccomp filter found.
    MissingVcpuSeccompFilters,
    /// Failed to start vCPUs: {0}
    StartVcpus(#[from] crate::StartVcpusError),
    /// Failed to restore vCPUs: {0}
    RestoreVcpus(#[from] VcpuError),
    /// Failed to restore devices: {0}
    RestoreDevices(#[from] DeviceManagerPersistError),
    /// clock_realtime is not supported on aarch64.
    UnsupportedClockRealtime,
}

/// Builds and starts a microVM based on the provided MicrovmState.
///
/// An `Arc` reference of the built `Vmm` is also plugged in the `EventManager`, while another
/// is returned.
#[allow(clippy::too_many_arguments)]
pub fn build_microvm_from_snapshot(
    instance_info: &InstanceInfo,
    event_manager: &mut EventManager,
    microvm_state: MicrovmState,
    guest_memory: Vec<GuestRegionMmap>,
    uffd: Option<Uffd>,
    memory_backend: Option<Arc<MemoryBackend>>,
    seccomp_filters: &BpfThreadMap,
    vm_resources: &mut VmResources,
    clock_realtime: bool,
) -> Result<Arc<Mutex<Vmm>>, BuildMicrovmFromSnapshotError> {
    // Build Vmm.
    debug!("event_start: build microvm from snapshot");
    #[cfg(feature = "cladefs")]
    confine_extent_threads(seccomp_filters)?;

    // Reject an out-of-range vCPU count before doing any work for the restore.
    let vcpu_count = kvm_vcpu_count(&vm_resources.machine_config)?;

    let kvm = Kvm::new(microvm_state.kvm_state.kvm_cap_modifiers.clone())
        .map_err(StartMicrovmError::Kvm)?;
    #[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
    check_pmem_width(
        &vm_resources.pmem.backend,
        &kvm.supported_cpuid,
        microvm_state.vcpu_states.iter().map(|state| &state.cpuid),
    )?;
    // Set up KVM VM and register memory regions.
    // Build custom CPU config if a custom template is provided.
    let (mut vm, mut vcpus) = create_kvm_vm(kvm, &vm_resources.machine_config, vcpu_count)
        .map_err(StartMicrovmError::KvmVm)?;

    vm.restore_memory_regions(guest_memory, &microvm_state.vm_state.memory)
        .map_err(StartMicrovmError::KvmVm)?;

    #[cfg(target_arch = "x86_64")]
    {
        // Scale TSC to match, extract the TSC freq from the state if specified
        if let Some(state_tsc) = microvm_state.vcpu_states[0].tsc_khz {
            // Scale the TSC frequency for all VCPUs. If a TSC frequency is not specified in the
            // snapshot, by default it uses the host frequency.
            if vcpus[0].kvm_vcpu.is_tsc_scaling_required(state_tsc)? {
                for vcpu in &vcpus {
                    vcpu.kvm_vcpu.set_tsc_khz(state_tsc)?;
                }
            }
        }
    }

    // Restore vcpus kvm state.
    for (vcpu, state) in vcpus.iter_mut().zip(microvm_state.vcpu_states.iter()) {
        vcpu.kvm_vcpu
            .restore_state(state)
            .map_err(VcpuError::VcpuResponse)
            .map_err(BuildMicrovmFromSnapshotError::RestoreVcpus)?;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if clock_realtime {
            return Err(BuildMicrovmFromSnapshotError::UnsupportedClockRealtime);
        }
        let mpidrs = construct_kvm_mpidrs(&microvm_state.vcpu_states);
        // Restore kvm vm state.
        vm.restore_state(&mpidrs, &microvm_state.vm_state)?;
    }

    // Restore kvm vm state.
    #[cfg(target_arch = "x86_64")]
    vm.restore_state(&microvm_state.vm_state, clock_realtime)?;

    // Restore the boot source config paths.
    vm_resources.boot_source.config = microvm_state.vm_info.boot_source;

    vm.set_uffd(uffd);
    vm.set_memory_backend(memory_backend);

    let kvm_vm = Arc::new(vm);
    let vm = Vm::Kvm(kvm_vm.clone());

    // Restore devices states.
    // Restoring VMGenID injects an interrupt in the guest to notify it about the new generation
    // ID. As a result, we need to restore DeviceManager after restoring the KVM state, otherwise
    // the injected interrupt will be overwritten.
    let device_ctor_args = DeviceRestoreArgs {
        mem: kvm_vm.guest_memory(),
        vm: &kvm_vm,
        event_manager,
        vm_resources,
        instance_id: &instance_info.id,
        vcpus_exit_evt: kvm_vm.vcpus_exit_evt(),
    };
    #[allow(unused_mut)]
    let mut device_manager =
        DeviceManager::restore(device_ctor_args, &microvm_state.device_states)?;

    let vmm = Vmm {
        instance_info: instance_info.clone(),
        machine_config: vm_resources.machine_config.clone(),
        boot_source_config: vm_resources.boot_source.config.clone(),
        memory_backend: vm_resources.memory_backend.clone(),
        shutdown_exit_code: None,
        vm,
        device_manager,
    };

    // Move vcpus to their own threads and start their state machine in the 'Paused' state.
    kvm_vm.start_vcpus(
        vcpus,
        seccomp_filters
            .get("vcpu")
            .ok_or(BuildMicrovmFromSnapshotError::MissingVcpuSeccompFilters)?
            .clone(),
    )?;

    let vmm = Arc::new(Mutex::new(vmm));
    vmm.lock().unwrap().instance_info.state = VmState::Paused;
    event_manager.add_subscriber(vmm.clone());

    debug!("event_end: build microvm from snapshot");

    Ok(vmm)
}

/// 64 bytes due to alignment requirement in 3.1 of https://www.kernel.org/doc/html/v5.8/virt/kvm/devices/vcpu.html#attribute-kvm-arm-vcpu-pvtime-ipa
#[cfg(target_arch = "aarch64")]
const STEALTIME_STRUCT_MEM_SIZE: u64 = 64;

/// Helper method to allocate steal time region
#[cfg(target_arch = "aarch64")]
fn allocate_pvtime_region(
    resource_allocator: &mut ResourceAllocator,
    vcpu_count: usize,
    policy: vm_allocator::AllocPolicy,
) -> Result<GuestAddress, StartMicrovmError> {
    let size = STEALTIME_STRUCT_MEM_SIZE * vcpu_count as u64;
    let addr = resource_allocator
        .system_memory
        .allocate(size, STEALTIME_STRUCT_MEM_SIZE, policy)
        .map_err(StartMicrovmError::AllocateResources)?
        .start();
    Ok(GuestAddress(addr))
}

/// Sets up pvtime for all vcpus
#[cfg(target_arch = "aarch64")]
fn setup_pvtime(
    resource_allocator: &mut ResourceAllocator,
    vcpus: &mut [Vcpu],
) -> Result<(), StartMicrovmError> {
    // Alloc sys mem for steal time region
    let pvtime_mem: GuestAddress = allocate_pvtime_region(
        resource_allocator,
        vcpus.len(),
        vm_allocator::AllocPolicy::LastMatch,
    )?;

    // Register all vcpus with pvtime device
    for (i, vcpu) in vcpus.iter_mut().enumerate() {
        vcpu.kvm_vcpu
            .enable_pvtime(GuestAddress(
                pvtime_mem.0 + i as u64 * STEALTIME_STRUCT_MEM_SIZE,
            ))
            .map_err(StartMicrovmError::EnablePVTime)?;
    }

    Ok(())
}

fn attach_entropy_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    entropy_device: &Arc<Mutex<Entropy>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let id = entropy_device
        .lock()
        .expect("Poisoned lock")
        .id()
        .to_string();

    device_manager.attach_boot_virtio_device(
        vm,
        id,
        entropy_device.clone(),
        cmdline,
        event_manager,
        false,
    )
}

/// A booted VM's guest memory.
#[derive(Debug)]
struct BootMemory {
    /// Its DRAM's regions.
    dram: Vec<GuestRegionMmap>,
    /// Its hotpluggable memory's region, with its address, if it has any.
    hotpluggable: Option<(GuestAddress, GuestRegionMmap)>,
    /// The memory of its pmem devices the memory backend serves (`size_mib`), by ID.
    pmem: HashMap<String, BackendPmem>,
    /// The userfaultfd its `Uffd` memory backend serves it through, if it has one.
    uffd: Option<Uffd>,
    /// Its `Mappings` memory backend, if it has one.
    memory_backend: Option<Arc<MemoryBackend>>,
}

impl BootMemory {
    /// The memory of `regions`, made in one piece, laid out as a snapshot's memory is: DRAM's,
    /// then the hotpluggable memory's last, if `hotpluggable` gives its address.
    fn split(
        mut regions: Vec<GuestRegionMmap>,
        hotpluggable: Option<GuestAddress>,
        pmem: HashMap<String, BackendPmem>,
    ) -> Self {
        let hotpluggable = hotpluggable.map(|addr| {
            let region = regions
                .pop()
                .expect("the hotpluggable memory's region, last");
            (addr, region)
        });
        Self {
            dram: regions,
            hotpluggable,
            pmem,
            uffd: None,
            memory_backend: None,
        }
    }
}

/// The memory of the VM `vm_resources` boot into `vm`.
fn allocate_guest_memory(
    vm: &KvmVm,
    vm_resources: &VmResources,
    seccomp_filters: &BpfThreadMap,
) -> Result<BootMemory, StartMicrovmError> {
    match &vm_resources.memory_backend {
        Some(backend) => allocate_backend_memory(vm, vm_resources, backend, seccomp_filters),
        None => allocate_local_memory(vm, vm_resources),
    }
}

/// The hotpluggable memory's region of the VM `vm_resources` boot into `vm`, if it has any: its
/// address and size.
fn hotpluggable_region(
    vm: &KvmVm,
    vm_resources: &VmResources,
) -> Result<Option<(GuestAddress, usize)>, StartMicrovmError> {
    (vm_resources.memory_hotplug.as_ref())
        .map(|memory_hotplug| {
            let addr = allocate_virtio_mem_address(vm, memory_hotplug.total_size_mib)?;
            let size = u64_to_usize(u32_mib_to_bytes(memory_hotplug.total_size_mib));
            Ok((addr, size))
        })
        .transpose()
}

/// The memory of the VM `vm_resources` boot into `vm`, handed to its memory `backend` as a
/// restored VM's is (`persist::guest_memory_from_uffd`), in one piece, with that of the pmem
/// devices the backend serves. Refused with a vhost-user device, whose back-end can't map such
/// memory.
fn allocate_backend_memory(
    vm: &KvmVm,
    vm_resources: &VmResources,
    backend: &MemBackendConfig,
    seccomp_filters: &BpfThreadMap,
) -> Result<BootMemory, StartMicrovmError> {
    if vm_resources.vhost_user_device_used() {
        return Err(StartMicrovmError::MemoryBackendVhostUser);
    }
    let hotpluggable = hotpluggable_region(vm, vm_resources)?;
    let regions = crate::arch::arch_memory_regions(crate::utils::mib_to_bytes(
        vm_resources.machine_config.mem_size_mib,
    ));
    let pmem = (vm_resources.pmem.configs.iter())
        .filter_map(|config| Some((config.id.as_str(), config.size_mib?)))
        .map(|(id, size_mib)| Ok((id, BackendPmem::allocate(vm, size_mib << 20)?)))
        .collect::<Result<Vec<_>, PmemError>>()?;
    let handed: Vec<_> = pmem.iter().map(|(id, memory)| (*id, memory)).collect();
    let regions = regions.into_iter().chain(hotpluggable);
    let machine = &vm_resources.machine_config;
    let (guest_memory, uffd, memory_backend) = match backend.backend_type {
        MemBackendType::Mappings => {
            let (guest_memory, memory_backend) = guest_memory_from_mappings(
                &backend.backend_path,
                regions,
                &handed,
                machine.track_dirty_pages,
                machine.huge_pages,
                seccomp_filters,
            )
            .map_err(StartMicrovmError::MappingsMemory)?;
            (guest_memory, None, Some(memory_backend))
        }
        _ => {
            let (guest_memory, uffd) = guest_memory_from_uffd(
                &backend.backend_path,
                regions,
                &handed,
                machine.track_dirty_pages,
                machine.huge_pages,
            )
            .map_err(StartMicrovmError::MemoryBackend)?;
            (guest_memory, Some(uffd), None)
        }
    };
    let pmem = (pmem.into_iter())
        .map(|(id, memory)| (id.to_string(), memory))
        .collect();
    Ok(BootMemory {
        uffd,
        memory_backend,
        ..BootMemory::split(guest_memory, hotpluggable.map(|(addr, _)| addr), pmem)
    })
}

/// The memory of the VM `vm_resources` boot into `vm`, with no memory backend.
fn allocate_local_memory(
    vm: &KvmVm,
    vm_resources: &VmResources,
) -> Result<BootMemory, StartMicrovmError> {
    refuse_backend_pmem(vm_resources)?;
    let dram = vm_resources
        .allocate_guest_memory()
        .map_err(StartMicrovmError::GuestMemory)?;
    let hotpluggable = hotpluggable_region(vm, vm_resources)?
        .map(|(addr, size)| {
            let region = vm_resources
                .allocate_memory_region(addr, size)
                .map_err(StartMicrovmError::GuestMemory)?;
            Ok::<_, StartMicrovmError>((addr, region))
        })
        .transpose()?;
    Ok(BootMemory {
        dram,
        hotpluggable,
        pmem: HashMap::new(),
        uffd: None,
        memory_backend: None,
    })
}

/// Refuses pmem devices of `size_mib` with no memory backend to serve them.
fn refuse_backend_pmem(vm_resources: &VmResources) -> Result<(), StartMicrovmError> {
    match (vm_resources.pmem.configs.iter()).any(PmemConfig::backend_served) {
        true => Err(PmemError::NoMemoryBackend.into()),
        false => Ok(()),
    }
}

fn allocate_virtio_mem_address(
    vm: &KvmVm,
    total_size_mib: u32,
) -> Result<GuestAddress, StartMicrovmError> {
    let addr = vm
        .resource_allocator()
        .past_mmio64_memory
        .allocate(
            u32_mib_to_bytes(total_size_mib),
            u32_mib_to_bytes(VIRTIO_MEM_DEFAULT_SLOT_SIZE_MIB),
            AllocPolicy::FirstMatch,
        )?
        .start();
    Ok(GuestAddress(addr))
}

fn attach_virtio_mem_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    config: &MemoryHotplugConfig,
    event_manager: &mut EventManager,
    addr: GuestAddress,
) -> Result<(), StartMicrovmError> {
    let kvm_vm = vm
        .as_kvm()
        .cloned()
        .ok_or(AttachDeviceError::NotSupported)?;
    let virtio_mem = Arc::new(Mutex::new(
        VirtioMem::new(
            kvm_vm,
            addr,
            config.total_size_mib,
            config.block_size_mib,
            config.slot_size_mib,
        )
        .map_err(|e| StartMicrovmError::Internal(VmmError::VirtioMem(e)))?,
    ));

    let id = virtio_mem.lock().expect("Poisoned lock").id().to_string();
    device_manager.attach_boot_virtio_device(
        vm,
        id,
        virtio_mem.clone(),
        cmdline,
        event_manager,
        false,
    )?;
    Ok(())
}

fn attach_block_devices<'a, I: Iterator<Item = &'a Arc<Mutex<Block>>> + Debug>(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    blocks: I,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for block in blocks {
        let (id, is_vhost_user) = {
            let locked = block.lock().expect("Poisoned lock");
            if locked.root_device() {
                append_root_device_cmdline(
                    cmdline,
                    locked.partuuid().as_deref(),
                    locked.read_only(),
                )?;
            }
            (locked.id().to_string(), locked.is_vhost_user())
        };
        // The device mutex mustn't be locked here otherwise it will deadlock.
        device_manager.attach_boot_virtio_device(
            vm,
            id,
            block.clone(),
            cmdline,
            event_manager,
            is_vhost_user,
        )?;
    }
    Ok(())
}

fn attach_net_devices<'a, I: Iterator<Item = &'a Arc<Mutex<Net>>> + Debug>(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    net_devices: I,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for net_device in net_devices {
        let id = net_device.lock().expect("Poisoned lock").id().to_string();
        // The device mutex mustn't be locked here otherwise it will deadlock.
        device_manager.attach_boot_virtio_device(
            vm,
            id,
            net_device.clone(),
            cmdline,
            event_manager,
            false,
        )?;
    }
    Ok(())
}

fn attach_pmem_devices(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    configs: &[PmemConfig],
    backend: &mut HashMap<String, BackendPmem>,
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    let kvm_vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
    for (i, config) in configs.iter().enumerate() {
        if config.root_device {
            cmdline.insert_str(format!("root=/dev/pmem{i}"))?;
            match config.read_only {
                true => cmdline.insert_str("ro")?,
                false => cmdline.insert_str("rw")?,
            }
        }
        let id = config.id.clone();
        let pmem = Pmem::new(kvm_vm.clone(), config.clone(), backend.remove(&id))?;
        let device = Arc::new(Mutex::new(pmem));

        device_manager.attach_boot_virtio_device(vm, id, device, cmdline, event_manager, false)?;
    }
    Ok(())
}

/// cladefs: starts the threads of extent devices, and those cladefs starts for them, under the VMM
/// thread's seccomp filter, and that alone (TASK-50.1): from a thread of their own, started here,
/// before any filter is installed, which installs the VMM's, rather than from the thread that asks
/// for them, as a vCPU's does as the guest activates a device, whose filter they would inherit
/// for good. The store's client's thread, which receives its daemon's replies, starts as the
/// device is made, before the VMM thread installs its filter; the DAX window's and the device's
/// workers' as the guest activates it.
#[cfg(feature = "cladefs")]
fn confine_extent_threads(seccomp_filters: &BpfThreadMap) -> Result<(), StartMicrovmError> {
    use std::sync::mpsc;

    type Start = (
        String,
        Box<dyn FnOnce() + Send>,
        mpsc::SyncSender<std::io::Result<()>>,
    );

    /// Asks the spawning thread to start a thread.
    struct Spawner(Mutex<mpsc::Sender<Start>>);

    impl cladefs::thread::Spawn for Spawner {
        fn spawn(&self, name: String, run: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
            let (started, start) = mpsc::sync_channel(1);
            let gone = || std::io::Error::other("the extent threads' spawner is gone");
            (self
                .0
                .lock()
                .expect("Poisoned lock")
                .send((name, run, started)))
            .map_err(|_| gone())?;
            start.recv().map_err(|_| gone())?
        }
    }

    static CONFINED: std::sync::Once = std::sync::Once::new();
    let filter = seccomp_filters
        .get("vmm")
        .ok_or_else(|| StartMicrovmError::MissingSeccompFilters("vmm".to_string()))?
        .clone();
    let mut spawned = Ok(());
    CONFINED.call_once(|| {
        let (asks, asked) = mpsc::channel::<Start>();
        let spawning = std::thread::Builder::new()
            .name("fc_extent_spawn".into())
            .spawn(move || {
                // An alternate stack for the fatal signals' handlers (TASK-137).
                crate::signal_handler::install_signal_stack();
                if let Err(err) = crate::seccomp::apply_filter(&filter) {
                    panic!("Failed to set the VMM's seccomp filter on the extent spawner: {err}");
                }
                // Each thread with an alternate stack for the fatal signals' handlers, which the
                // VMM's filter lets it map (TASK-137).
                while let Ok((name, run, started)) = asked.recv() {
                    let run = move || {
                        crate::signal_handler::install_signal_stack();
                        run()
                    };
                    let _ =
                        started.send(std::thread::Builder::new().name(name).spawn(run).map(drop));
                }
            });
        spawned = spawning.map(|_| cladefs::thread::set_spawner(Spawner(Mutex::new(asks))));
    });
    spawned.map_err(StartMicrovmError::ExtentThreads)
}

/// Attaches the extent-store devices `configs` describes, with their DAX windows, over virtio-PCI,
/// which `pci_enabled` says the VM's devices are on: a window is a BAR of its device's, which the
/// MMIO transport has no way to describe, so the devices are refused on it. On x86-64, KVM maps the
/// windows' pages for the guest as the extent daemon maps them, with a vCPU of their own, whose ID
/// follows the guest's `vcpu_count` vCPUs'. Each device has a request queue per vCPU (TASK-276).
/// cladefs board 14666: a device whose ID is that of one of `pmem_windows`, the memory backend's
/// pmem devices, has that device's memory as its window, which the guest's driver claims, as the
/// kernel's command line lists it (`virtio_extent.windows`), rather than `virtio_pmem`.
#[cfg(feature = "cladefs")]
#[allow(clippy::too_many_arguments)]
fn attach_extent_devices(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    configs: &[CladefsDeviceConfig],
    pmem_windows: &HashMap<String, crate::devices::virtio::extent::PmemWindow>,
    event_manager: &mut EventManager,
    pci_enabled: bool,
) -> Result<(), StartMicrovmError> {
    use crate::devices::virtio::extent::Extent;

    if configs.is_empty() {
        return Ok(());
    }
    if !pci_enabled {
        return Err(StartMicrovmError::ExtentDevicesNeedPci);
    }
    let kvm_vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
    let memory_backend = kvm_vm.memory_backend().cloned();
    let mut windows = Vec::new();
    for config in configs {
        let id = config.id.clone();
        let pmem_window = pmem_windows.get(&id).copied();
        windows.extend(pmem_window.map(|window| format!("{:#x}", window.start)));
        let extent = Extent::new(config.clone(), pmem_window, memory_backend.clone())?;
        let device = Arc::new(Mutex::new(extent));
        device_manager.attach_boot_virtio_device(vm, id, device, cmdline, event_manager, false)?;
    }
    if !windows.is_empty() {
        cmdline.insert_str(format!("virtio_extent.windows={}", windows.join(",")))?;
    }
    Ok(())
}

fn attach_fs_devices(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    configs: &[FsConfig],
    event_manager: &mut EventManager,
) -> Result<(), StartMicrovmError> {
    for config in configs {
        let id = config.fs_id.clone();
        let device = Arc::new(Mutex::new(Fs::new(config.clone())?));
        device_manager.attach_boot_virtio_device(vm, id, device, cmdline, event_manager, false)?;
    }
    Ok(())
}

fn attach_unixsock_vsock_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    unix_vsock: &Arc<Mutex<Vsock<VsockUnixBackend>>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let id = String::from(unix_vsock.lock().expect("Poisoned lock").id());
    // The device mutex mustn't be locked here otherwise it will deadlock.
    device_manager.attach_boot_virtio_device(
        vm,
        id,
        unix_vsock.clone(),
        cmdline,
        event_manager,
        false,
    )
}

fn attach_balloon_device(
    device_manager: &mut DeviceManager,
    vm: &Vm,
    cmdline: &mut LoaderKernelCmdline,
    balloon: &Arc<Mutex<Balloon>>,
    event_manager: &mut EventManager,
) -> Result<(), AttachDeviceError> {
    let _kvm_vm = vm.as_kvm().ok_or(AttachDeviceError::NotSupported)?;
    let id = String::from(balloon.lock().expect("Poisoned lock").id());
    // The device mutex mustn't be locked here otherwise it will deadlock.
    device_manager.attach_boot_virtio_device(vm, id, balloon.clone(), cmdline, event_manager, false)
}

#[cfg(test)]
pub(crate) mod tests {

    use linux_loader::cmdline::Cmdline;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;
    use crate::device_manager::tests::{default_device_manager, default_device_manager_with_pci};
    use crate::devices::virtio::block::CacheType;
    use crate::devices::virtio::device::VirtioDeviceType;
    use crate::devices::virtio::rng::device::ENTROPY_DEV_ID;
    use crate::devices::virtio::vsock::VSOCK_DEV_ID;
    use crate::mmds::data_store::{Mmds, MmdsVersion};
    use crate::mmds::ns::MmdsNetworkStack;
    use crate::utils::mib_to_bytes;
    use crate::vmm_config::balloon::{BALLOON_DEV_ID, BalloonBuilder, BalloonDeviceConfig};
    use crate::vmm_config::boot_source::BootSourceConfig;
    use crate::vmm_config::drive::{BlockBuilder, BlockDeviceConfig};
    use crate::vmm_config::entropy::{EntropyDeviceBuilder, EntropyDeviceConfig};
    use crate::vmm_config::machine_config::MachineConfig;
    use crate::vmm_config::net::{NetBuilder, NetworkInterfaceConfig};
    use crate::vmm_config::pmem::{PmemBuilder, PmemConfig};
    use crate::vmm_config::vsock::tests::default_config;
    use crate::vmm_config::vsock::{VsockBuilder, VsockDeviceConfig};
    use crate::vstate::vm::Vm;
    use crate::vstate::vm::tests::setup_vm_with_memory;

    #[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
    #[test]
    fn test_pmem_width_boundaries() {
        use crate::devices::virtio::pmem::device::ConfigSpace;
        use kvm_bindings::CpuId;

        let cpu = |bits: u32| {
            let mut cpuid = CpuId::new(1).unwrap();
            let leaf = &mut cpuid.as_mut_slice()[0];
            leaf.function = 0x80000008;
            leaf.eax = (48 << 8) | bits;
            cpuid
        };
        let narrow = cpu(42);
        let wide = cpu(46);
        let size = 2 << 20;
        let limit = 1 << 42;
        let disk = |start| BackendPmem::restore(ConfigSpace { start, size }).unwrap();
        let mut pmem = HashMap::from([("root".into(), disk(limit - size))]);
        check_pmem_width(&pmem, &narrow, [&narrow]).unwrap();
        pmem.insert("data".into(), disk(limit));
        check_pmem_width(&pmem, &wide, [&wide]).unwrap();
        assert!(check_pmem_width(&pmem, &narrow, [&wide]).is_err());
        assert!(check_pmem_width(&pmem, &wide, [&narrow]).is_err());
        assert!(check_pmem_width(&pmem, &wide, [&CpuId::new(0).unwrap()]).is_err());
        pmem.insert("data".into(), disk(u64::MAX - size + 1));
        assert!(check_pmem_width(&pmem, &wide, [&wide]).is_err());
    }

    #[cfg(all(feature = "cladefs", target_arch = "x86_64"))]
    #[test]
    fn test_restore_rejects_pmem_past_a_saved_vcpu_limit() {
        use crate::devices::virtio::pmem::device::ConfigSpace;
        use crate::vstate::vcpu::VcpuState;

        // An out-of-range device must fail before restoring any vCPU state.
        // Give only the second vCPU a 42-bit limit. Keep the mapping small by
        // placing it at the first unreachable address.
        let mut snapshot = MicrovmState::default();
        for bits in [46, 42] {
            let mut state = VcpuState::default();
            let leaf = &mut state.cpuid.as_mut_slice()[0];
            leaf.function = 0x80000008;
            leaf.eax = bits;
            snapshot.vcpu_states.push(state);
        }
        let mut resources = VmResources::default();
        resources.machine_config.vcpu_count = 2;
        let config = ConfigSpace {
            start: 1 << 42,
            size: 2 << 20,
        };
        resources
            .pmem
            .backend
            .insert("disk".into(), BackendPmem::restore(config).unwrap());
        let result = build_microvm_from_snapshot(
            &InstanceInfo::default(),
            &mut EventManager::new().unwrap(),
            snapshot,
            vec![],
            None,
            None,
            &crate::seccomp::get_empty_filters(),
            &mut resources,
            false,
        );
        assert!(matches!(
            result,
            Err(BuildMicrovmFromSnapshotError::CreateMicrovmAndVcpus(
                StartMicrovmError::PmemAddressWidth(_)
            ))
        ));
    }

    #[test]
    fn test_kvm_vcpu_count() {
        let with_vcpus = |vcpu_count| MachineConfig {
            vcpu_count,
            ..Default::default()
        };

        // At and below the KVM limit is accepted and narrows to u8.
        assert_eq!(kvm_vcpu_count(&with_vcpus(1)).unwrap(), 1);
        assert_eq!(
            u16::from(kvm_vcpu_count(&with_vcpus(MAX_SUPPORTED_KVM_VCPUS)).unwrap()),
            MAX_SUPPORTED_KVM_VCPUS
        );

        // Above the KVM limit is rejected (even though the API accepts it).
        let over = MAX_SUPPORTED_KVM_VCPUS + 1;
        assert!(matches!(
            kvm_vcpu_count(&with_vcpus(over)),
            Err(StartMicrovmError::TooManyVcpus { requested, max })
                if requested == over && max == MAX_SUPPORTED_KVM_VCPUS
        ));
    }

    #[derive(Debug)]
    pub(crate) struct CustomBlockConfig {
        drive_id: String,
        is_root_device: bool,
        partuuid: Option<String>,
        is_read_only: bool,
        cache_type: CacheType,
    }

    impl CustomBlockConfig {
        pub(crate) fn new(
            drive_id: String,
            is_root_device: bool,
            partuuid: Option<String>,
            is_read_only: bool,
            cache_type: CacheType,
        ) -> Self {
            CustomBlockConfig {
                drive_id,
                is_root_device,
                partuuid,
                is_read_only,
                cache_type,
            }
        }
    }

    fn cmdline_contains(cmdline: &Cmdline, slug: &str) -> bool {
        // The following unwraps can never fail; the only way any of these methods
        // would return an `Err` is if one of the following conditions is met:
        //    1. The command line is empty: We just added things to it, and if insertion of an
        //       argument goes wrong, then `Cmdline::insert` would have already returned `Err`.
        //    2. There's a spurious null character somewhere in the command line: The
        //       `Cmdline::insert` methods verify that this is not the case.
        //    3. The `CString` is not valid UTF8: It just got created from a `String`, which was
        //       valid UTF8.

        cmdline
            .as_cstring()
            .unwrap()
            .into_string()
            .unwrap()
            .contains(slug)
    }

    pub(crate) fn default_kernel_cmdline() -> Cmdline {
        build_cmdline(DEFAULT_KERNEL_CMDLINE).unwrap()
    }

    pub(crate) fn default_vmm() -> Vmm {
        let mut vm = setup_vm_with_memory(mib_to_bytes(128));

        let _ = vm.create_vcpus(1).unwrap();

        Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig::default(),
            boot_source_config: BootSourceConfig::default(),
            memory_backend: None,
            shutdown_exit_code: None,
            vm: Vm::Kvm(Arc::new(vm)),
            device_manager: default_device_manager(),
        }
    }

    pub(crate) fn default_vmm_with_pci() -> Vmm {
        let mut vm = setup_vm_with_memory(mib_to_bytes(128));

        let _ = vm.create_vcpus(1).unwrap();

        let vm = Arc::new(vm);
        let device_manager = default_device_manager_with_pci(&vm);

        Vmm {
            instance_info: InstanceInfo::default(),
            machine_config: MachineConfig::default(),
            boot_source_config: BootSourceConfig::default(),
            memory_backend: None,
            shutdown_exit_code: None,
            vm: Vm::Kvm(vm),
            device_manager,
        }
    }

    pub(crate) fn insert_block_devices(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        custom_block_cfgs: Vec<CustomBlockConfig>,
    ) -> Vec<TempFile> {
        let mut block_dev_configs = BlockBuilder::new();
        let mut block_files = Vec::new();
        for custom_block_cfg in custom_block_cfgs {
            block_files.push(TempFile::new().unwrap());

            let block_device_config = BlockDeviceConfig {
                drive_id: String::from(&custom_block_cfg.drive_id),
                partuuid: custom_block_cfg.partuuid,
                is_root_device: custom_block_cfg.is_root_device,
                cache_type: custom_block_cfg.cache_type,

                is_read_only: Some(custom_block_cfg.is_read_only),
                discard: None,
                path_on_host: Some(
                    block_files
                        .last()
                        .unwrap()
                        .as_path()
                        .to_str()
                        .unwrap()
                        .to_string(),
                ),
                rate_limiter: None,
                file_engine_type: None,
                blk_size: None,
                topology: None,

                socket: None,
                dmb_size_mib: None,
            };

            block_dev_configs
                .insert(block_device_config, false)
                .unwrap();
        }

        attach_block_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            block_dev_configs.devices.iter(),
            event_manager,
        )
        .unwrap();
        block_files
    }

    pub(crate) fn insert_net_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        net_config: NetworkInterfaceConfig,
    ) {
        let mut net_builder = NetBuilder::new();
        net_builder.build(net_config).unwrap();

        let res = attach_net_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            net_builder.iter(),
            event_manager,
        );
        res.unwrap();
    }

    pub(crate) fn insert_net_device_with_mmds(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        net_config: NetworkInterfaceConfig,
        mmds_version: MmdsVersion,
    ) {
        let mut net_builder = NetBuilder::new();
        net_builder.build(net_config).unwrap();
        let net = net_builder.iter().next().unwrap();
        let mut mmds = Mmds::default();
        mmds.set_version(mmds_version);
        net.lock().unwrap().configure_mmds_network_stack(
            MmdsNetworkStack::default_ipv4_addr(),
            Arc::new(Mutex::new(mmds)),
        );

        attach_net_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            net_builder.iter(),
            event_manager,
        )
        .unwrap();
    }

    pub(crate) fn insert_vsock_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        vsock_config: VsockDeviceConfig,
    ) {
        let vsock_dev_id = VSOCK_DEV_ID.to_owned();
        let vsock = VsockBuilder::create_unixsock_vsock(vsock_config).unwrap();
        let vsock = Arc::new(Mutex::new(vsock));

        attach_unixsock_vsock_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &vsock,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Vsock, &vsock_dev_id)
                .is_some()
        );
    }

    pub(crate) fn insert_entropy_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        entropy_config: EntropyDeviceConfig,
    ) {
        let mut builder = EntropyDeviceBuilder::new();
        let entropy = builder.build(entropy_config).unwrap();

        attach_entropy_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &entropy,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Rng, ENTROPY_DEV_ID)
                .is_some()
        );
    }

    pub(crate) fn insert_pmem_devices(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        configs: Vec<PmemConfig>,
    ) -> Vec<TempFile> {
        let mut builder = PmemBuilder::default();
        let mut files = Vec::new();
        for mut config in configs {
            let tmp_file = TempFile::new().unwrap();
            tmp_file.as_file().set_len(0x20_0000).unwrap();
            let tmp_file_path = tmp_file.as_path().to_str().unwrap().to_string();
            files.push(tmp_file);
            config.path_on_host = tmp_file_path;
            builder.build(config, false).unwrap();
        }

        attach_pmem_devices(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &builder.configs,
            &mut HashMap::new(),
            event_manager,
        )
        .unwrap();
        files
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn insert_vmgenid_device(vmm: &mut Vmm) {
        vmm.device_manager
            .attach_vmgenid_device(vmm.vm.as_kvm().unwrap())
            .unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    pub(crate) fn insert_vmclock_device(vmm: &mut Vmm) {
        vmm.device_manager
            .attach_vmclock_device(vmm.vm.as_kvm().unwrap())
            .unwrap();
    }

    pub(crate) fn insert_balloon_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        balloon_config: BalloonDeviceConfig,
    ) {
        let mut builder = BalloonBuilder::new();
        builder.set(balloon_config).unwrap();
        let balloon = builder.get().unwrap();

        attach_balloon_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            balloon,
            event_manager,
        )
        .unwrap();

        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Balloon, BALLOON_DEV_ID)
                .is_some()
        );
    }

    #[test]
    fn test_attach_net_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let network_interface = NetworkInterfaceConfig {
            iface_id: String::from("netif"),
            host_dev_name: String::from("hostname"),
            guest_mac: None,
            mtu: None,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            dmb_size_mib: None,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_net_device(
            &mut vmm,
            &mut cmdline,
            &mut event_manager,
            network_interface.clone(),
        );

        // We can not attach it once more.
        let mut net_builder = NetBuilder::new();
        net_builder.build(network_interface).unwrap_err();
    }

    #[test]
    fn test_attach_block_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");

        // Use case 1: root block device is not specified through PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                true,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda ro"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 2: root block device is specified through PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                Some("0eaa91a0-01".to_string()),
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 3: root block device is not added at all.
        {
            let drive_id = String::from("non_root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                false,
                Some("0eaa91a0-01".to_string()),
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(!cmdline_contains(&cmdline, "root=PARTUUID="));
            assert!(!cmdline_contains(&cmdline, "root=/dev/vda"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 4: rw root block device and other rw and ro drives.
        {
            let block_configs = vec![
                CustomBlockConfig::new(
                    String::from("root"),
                    true,
                    Some("0eaa91a0-01".to_string()),
                    false,
                    CacheType::Unsafe,
                ),
                CustomBlockConfig::new(
                    String::from("secondary"),
                    false,
                    None,
                    true,
                    CacheType::Unsafe,
                ),
                CustomBlockConfig::new(
                    String::from("third"),
                    false,
                    None,
                    false,
                    CacheType::Unsafe,
                ),
            ];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);

            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "root")
                    .is_some()
            );
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "secondary")
                    .is_some()
            );
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, "third")
                    .is_some()
            );

            // Check if these three block devices are inserted in kernel_cmdline.
            #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
            assert!(cmdline_contains(
                &cmdline,
                "virtio_mmio.device=4K@0xc0001000:5 virtio_mmio.device=4K@0xc0002000:6 \
                 virtio_mmio.device=4K@0xc0003000:7"
            ));
        }

        // Use case 5: root block device is rw.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                false,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 6: root block device is ro, with PARTUUID.
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                Some("0eaa91a0-01".to_string()),
                true,
                CacheType::Unsafe,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=PARTUUID=0eaa91a0-01 ro"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }

        // Use case 7: root block device is rw with flush enabled
        {
            let drive_id = String::from("root");
            let block_configs = vec![CustomBlockConfig::new(
                drive_id.clone(),
                true,
                None,
                false,
                CacheType::Writeback,
            )];
            let mut vmm = default_vmm();
            let mut cmdline = default_kernel_cmdline();
            insert_block_devices(&mut vmm, &mut cmdline, &mut event_manager, block_configs);
            assert!(cmdline_contains(&cmdline, "root=/dev/vda rw"));
            assert!(
                vmm.device_manager
                    .get_virtio_device(VirtioDeviceType::Block, drive_id.as_str())
                    .is_some()
            );
        }
    }

    #[test]
    fn test_attach_pmem_devices() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");

        let id = String::from("root");
        let configs = vec![PmemConfig {
            id: id.clone(),
            path_on_host: "".into(),
            root_device: true,
            read_only: true,
            ..Default::default()
        }];
        let mut vmm = default_vmm();
        let mut cmdline = default_kernel_cmdline();
        _ = insert_pmem_devices(&mut vmm, &mut cmdline, &mut event_manager, configs);
        assert!(cmdline_contains(&cmdline, "root=/dev/pmem0 ro"));
        assert!(
            vmm.device_manager
                .get_virtio_device(VirtioDeviceType::Pmem, id.as_str())
                .is_some()
        );
    }

    #[test]
    fn test_attach_boot_timer_device() {
        let mut vmm = default_vmm();
        let request_ts = TimestampUs::default();

        let res = vmm
            .device_manager
            .attach_boot_timer_device(vmm.vm.as_kvm().unwrap(), request_ts);
        res.unwrap();
        assert!(
            vmm.device_manager
                .mmio_platform_devices
                .boot_timer
                .is_some()
        );
    }

    #[test]
    fn test_attach_balloon_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let balloon_config = BalloonDeviceConfig {
            amount_mib: 0,
            deflate_on_oom: false,
            stats_polling_interval_s: 0,
            free_page_hinting: false,
            free_page_reporting: false,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_balloon_device(&mut vmm, &mut cmdline, &mut event_manager, balloon_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    #[test]
    fn test_attach_entropy_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let entropy_config = EntropyDeviceConfig::default();

        let mut cmdline = default_kernel_cmdline();
        insert_entropy_device(&mut vmm, &mut cmdline, &mut event_manager, entropy_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    #[test]
    fn test_attach_vsock_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let mut tmp_sock_file = TempFile::new().unwrap();
        tmp_sock_file.remove().unwrap();
        let vsock_config = default_config(&tmp_sock_file);

        let mut cmdline = default_kernel_cmdline();
        insert_vsock_device(&mut vmm, &mut cmdline, &mut event_manager, vsock_config);
        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }

    pub(crate) fn insert_virtio_mem_device(
        vmm: &mut Vmm,
        cmdline: &mut Cmdline,
        event_manager: &mut EventManager,
        config: MemoryHotplugConfig,
    ) {
        attach_virtio_mem_device(
            &mut vmm.device_manager,
            &vmm.vm,
            cmdline,
            &config,
            event_manager,
            GuestAddress(512 << 30),
        )
        .unwrap();
    }

    #[test]
    fn test_attach_virtio_mem_device() {
        let mut event_manager = EventManager::new().expect("Unable to create EventManager");
        let mut vmm = default_vmm();

        let config = MemoryHotplugConfig {
            total_size_mib: 1024,
            block_size_mib: 2,
            slot_size_mib: 128,
        };

        let mut cmdline = default_kernel_cmdline();
        insert_virtio_mem_device(&mut vmm, &mut cmdline, &mut event_manager, config);

        // Check if the vsock device is described in kernel_cmdline.
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        assert!(cmdline_contains(
            &cmdline,
            "virtio_mmio.device=4K@0xc0001000:5"
        ));
    }
}
