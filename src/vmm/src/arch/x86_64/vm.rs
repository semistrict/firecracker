// Copyright 2025 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use kvm_bindings::{
    KVM_CAP_X86_DISABLE_EXITS, KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER,
    KVM_IRQCHIP_PIC_SLAVE, KVM_PIT_SPEAKER_DUMMY, KVM_X86_DISABLE_EXITS_PAUSE, MsrList,
    kvm_clock_data, kvm_enable_cap, kvm_irqchip, kvm_pit_config, kvm_pit_state2,
};
use kvm_ioctls::Cap;
use serde::{Deserialize, Serialize};

use crate::arch::x86_64::msr::MsrError;
use crate::logger::warn;
use crate::snapshot::Persist;
use crate::utils::u64_to_usize;
use crate::vstate::bus::Bus;
use crate::vstate::kvm::Kvm;
use crate::vstate::memory::{GuestMemoryExtension, GuestMemoryState};
use crate::vstate::resources::{ResourceAllocator, ResourceAllocatorState};
use crate::vstate::vm::{VmCommon, VmError};

/// Error type for [`KvmVm::restore_state`]
#[allow(missing_docs)]
#[cfg(target_arch = "x86_64")]
#[derive(Debug, PartialEq, Eq, thiserror::Error, displaydoc::Display)]
pub enum KvmVmError {
    /// Failed to check KVM capability (0): {1}
    CheckCapability(Cap, kvm_ioctls::Error),
    /// Set PIT2 error: {0}
    SetPit2(kvm_ioctls::Error),
    /// Set clock error: {0}
    SetClock(kvm_ioctls::Error),
    /// Set IrqChipPicMaster error: {0}
    SetIrqChipPicMaster(kvm_ioctls::Error),
    /// Set IrqChipPicSlave error: {0}
    SetIrqChipPicSlave(kvm_ioctls::Error),
    /// Set IrqChipIoAPIC error: {0}
    SetIrqChipIoAPIC(kvm_ioctls::Error),
    /// Failed to get KVM vm pit state: {0}
    VmGetPit2(kvm_ioctls::Error),
    /// Failed to get KVM vm clock: {0}
    VmGetClock(kvm_ioctls::Error),
    /// Failed to get KVM vm irqchip: {0}
    VmGetIrqChip(kvm_ioctls::Error),
    /// Failed to set KVM vm irqchip: {0}
    VmSetIrqChip(kvm_ioctls::Error),
    /// Failed to get MSR index list to save into snapshots: {0}
    GetMsrsToSave(MsrError),
    /// Failed during KVM_SET_TSS_ADDRESS: {0}
    SetTssAddress(kvm_ioctls::Error),
    /// This host's KVM can not disable the exits at PAUSE.
    PauseExitsNotSupported,
    /// Failed to disable the exits at PAUSE: {0}
    DisablePauseExits(kvm_ioctls::Error),
    /// Failed to restore resource allocator: {0}
    ResourceAllocator(#[from] vm_allocator::Error),
}

/// Structure representing the current architecture's understand of what a "virtual machine" is.
#[derive(Debug)]
pub struct KvmVm {
    /// Architecture independent parts of a vm
    pub common: VmCommon,
    msrs_to_save: MsrList,
    /// Size in bytes requiring to hold the dynamically-sized `kvm_xsave` struct.
    ///
    /// `None` if `KVM_CAP_XSAVE2` not supported.
    xsave2_size: Option<usize>,
    /// Whether host KVM advertises `KVM_CLOCK_REALTIME` in `KVM_CAP_ADJUST_CLOCK`, cached before
    /// seccomp installation so `save_state()` does not invoke `KVM_CHECK_EXTENSION` post-boot.
    clock_realtime_supported: bool,
    /// Port IO bus
    pub pio_bus: Arc<Bus>,
}

impl KvmVm {
    /// Create a new `KvmVm` struct.
    pub fn new(kvm: Kvm) -> Result<KvmVm, VmError> {
        let common = Self::create_common(kvm)?;
        let msrs_to_save = common
            .kvm
            .msrs_to_save()
            .map_err(KvmVmError::GetMsrsToSave)?;

        // `KVM_CAP_XSAVE2` was introduced to support dynamically-sized XSTATE buffer in kernel
        // v5.17. `KVM_GET_EXTENSION(KVM_CAP_XSAVE2)` returns the required size in byte if
        // supported; otherwise returns 0.
        // https://github.com/torvalds/linux/commit/be50b2065dfa3d88428fdfdc340d154d96bf6848
        //
        // Cache the value in order not to call it at each vCPU creation.
        let xsave2_size = match common.fd.check_extension_int(Cap::Xsave2) {
            // Catch all negative values just in case although the possible negative return value
            // of ioctl() is only -1.
            ..=-1 => {
                return Err(VmError::Arch(KvmVmError::CheckCapability(
                    Cap::Xsave2,
                    vmm_sys_util::errno::Error::last(),
                )));
            }
            0 => None,
            // SAFETY: Safe because negative values are handled above.
            ret => Some(usize::try_from(ret).unwrap()),
        };

        // Cache `KVM_CAP_ADJUST_CLOCK` support before seccomp is installed so `save_state()` can
        // populate `KVM_CLOCK_REALTIME` when `KVM_GET_CLOCK` omits it (for example when KVM
        // disables `use_master_clock` or the host clocksource is not TSC) without issuing a
        // post-boot `KVM_CHECK_EXTENSION` ioctl.
        let clock_realtime_supported = match common.kvm.fd.check_extension_int(Cap::AdjustClock) {
            ..=-1 => {
                return Err(VmError::Arch(KvmVmError::CheckCapability(
                    Cap::AdjustClock,
                    vmm_sys_util::errno::Error::last(),
                )));
            }
            ret => ret.cast_unsigned() & KVM_CLOCK_REALTIME != 0,
        };

        common
            .fd
            .set_tss_address(u64_to_usize(crate::arch::x86_64::layout::KVM_TSS_ADDRESS))
            .map_err(KvmVmError::SetTssAddress)?;

        let pio_bus = Arc::new(Bus::new());

        Ok(KvmVm {
            common,
            msrs_to_save,
            xsave2_size,
            clock_realtime_supported,
            pio_bus,
        })
    }

    /// Stops KVM from exiting at the guest's `PAUSE`s
    /// ([`MachineConfig::disable_pause_exits`](crate::vmm_config::machine_config::MachineConfig)).
    /// KVM refuses it once the VM has a vCPU.
    pub fn disable_pause_exits(&self) -> Result<(), KvmVmError> {
        let offered = self
            .fd()
            .check_extension_raw(KVM_CAP_X86_DISABLE_EXITS.into());
        // A negative value is an error of the ioctl, which offers nothing.
        if offered < 0 || offered.cast_unsigned() & KVM_X86_DISABLE_EXITS_PAUSE == 0 {
            return Err(KvmVmError::PauseExitsNotSupported);
        }
        let cap = kvm_enable_cap {
            cap: KVM_CAP_X86_DISABLE_EXITS,
            args: [KVM_X86_DISABLE_EXITS_PAUSE.into(), 0, 0, 0],
            ..Default::default()
        };
        self.fd()
            .enable_cap(&cap)
            .map_err(KvmVmError::DisablePauseExits)
    }

    /// Pre-vCPU creation setup.
    pub fn arch_pre_create_vcpus(&mut self, _: u8) -> Result<(), KvmVmError> {
        // For x86_64 we need to create the interrupt controller before calling `KVM_CREATE_VCPUS`
        self.setup_irqchip()
    }

    /// Post-vCPU creation setup.
    pub fn arch_post_create_vcpus(&mut self, _: u8) -> Result<(), KvmVmError> {
        Ok(())
    }

    /// Restores the KVM VM state.
    ///
    /// # Errors
    ///
    /// When:
    /// - [`kvm_ioctls::VmFd::set_pit`] errors.
    /// - [`kvm_ioctls::VmFd::set_clock`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    /// - [`kvm_ioctls::VmFd::set_irqchip`] errors.
    pub fn restore_state(
        &mut self,
        state: &VmState,
        clock_realtime: bool,
    ) -> Result<(), KvmVmError> {
        self.fd()
            .set_pit2(&state.pitstate)
            .map_err(KvmVmError::SetPit2)?;
        let mut clock = state.clock;
        clock.flags = resolved_restore_clock_flags(&clock, clock_realtime);
        self.fd().set_clock(&clock).map_err(KvmVmError::SetClock)?;
        self.fd()
            .set_irqchip(&state.pic_master)
            .map_err(KvmVmError::SetIrqChipPicMaster)?;
        self.fd()
            .set_irqchip(&state.pic_slave)
            .map_err(KvmVmError::SetIrqChipPicSlave)?;
        self.fd()
            .set_irqchip(&state.ioapic)
            .map_err(KvmVmError::SetIrqChipIoAPIC)?;
        self.common.resource_allocator =
            Mutex::new(ResourceAllocator::restore((), &state.resource_allocator)?);
        Ok(())
    }

    /// Creates the irq chip and an in-kernel device model for the PIT.
    pub fn setup_irqchip(&self) -> Result<(), KvmVmError> {
        self.fd()
            .create_irq_chip()
            .map_err(KvmVmError::VmSetIrqChip)?;
        // We need to enable the emulation of a dummy speaker port stub so that writing to port 0x61
        // (i.e. KVM_SPEAKER_BASE_ADDRESS) does not trigger an exit to user space.
        let pit_config = kvm_pit_config {
            flags: KVM_PIT_SPEAKER_DUMMY,
            ..Default::default()
        };
        self.fd()
            .create_pit2(pit_config)
            .map_err(KvmVmError::VmSetIrqChip)
    }

    /// Saves and returns the KVM VM state.
    pub fn save_state(&self) -> Result<VmState, KvmVmError> {
        let pitstate = self.fd().get_pit2().map_err(KvmVmError::VmGetPit2)?;

        let clock = save_clock_with_realtime(
            || self.fd().get_clock().map_err(KvmVmError::VmGetClock),
            current_realtime_ns,
            Instant::now,
            self.clock_realtime_supported,
        )?;

        let mut pic_master = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_MASTER,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut pic_master)
            .map_err(KvmVmError::VmGetIrqChip)?;

        let mut pic_slave = kvm_irqchip {
            chip_id: KVM_IRQCHIP_PIC_SLAVE,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut pic_slave)
            .map_err(KvmVmError::VmGetIrqChip)?;

        let mut ioapic = kvm_irqchip {
            chip_id: KVM_IRQCHIP_IOAPIC,
            ..Default::default()
        };
        self.fd()
            .get_irqchip(&mut ioapic)
            .map_err(KvmVmError::VmGetIrqChip)?;

        Ok(VmState {
            memory: self.common.guest_memory.describe(),
            resource_allocator: self.resource_allocator().save(),
            pitstate,
            clock,
            pic_master,
            pic_slave,
            ioapic,
        })
    }

    /// Gets the list of MSRs to save when creating snapshots
    pub fn msrs_to_save(&self) -> &[u32] {
        self.msrs_to_save.as_slice()
    }

    /// Gets the size (in bytes) of the `kvm_xsave` struct.
    pub fn xsave2_size(&self) -> Option<usize> {
        self.xsave2_size
    }
}

/// Resolves the `KVM_SET_CLOCK` flags for restoring `clock`.
///
/// When `clock_realtime` is requested and the snapshot carries `KVM_CLOCK_REALTIME` with a
/// non-zero `realtime` timestamp, returns `KVM_CLOCK_REALTIME` so KVM advances kvmclock by the
/// elapsed wall-clock time. If the snapshot lacks `KVM_CLOCK_REALTIME` (or has `realtime == 0`) —
/// for instance a legacy snapshot taken on a host where Linux KVM's `KVM_GET_CLOCK` omitted
/// `KVM_CLOCK_REALTIME` because `use_master_clock` was false — logs a warning and falls back to
/// `0` instead of failing restore.
fn resolved_restore_clock_flags(clock: &kvm_clock_data, clock_realtime: bool) -> u32 {
    if !clock_realtime {
        return 0;
    }
    if clock.flags & KVM_CLOCK_REALTIME == 0 || clock.realtime == 0 {
        warn!(
            "clock_realtime requested but not present in the snapshot state; \
             restoring kvmclock without KVM_CLOCK_REALTIME"
        );
        0
    } else {
        KVM_CLOCK_REALTIME
    }
}

/// Target monotonic window between `KVM_GET_CLOCK` and `CLOCK_REALTIME` when synthesizing
/// `KVM_CLOCK_REALTIME` in userspace.
const CLOCK_REALTIME_SAMPLE_TARGET_GAP: Duration = Duration::from_millis(1);
/// Maximum acceptable monotonic window across retries; if every retry exceeds this, omit
/// `KVM_CLOCK_REALTIME` rather than persisting a severely skewed `(clock, realtime)` pair.
const CLOCK_REALTIME_SAMPLE_MAX_GAP: Duration = Duration::from_millis(100);
/// Maximum attempts to obtain a tightly bracketed `(KVM_GET_CLOCK, CLOCK_REALTIME)` pair.
const CLOCK_REALTIME_SAMPLE_ATTEMPTS: usize = 8;

fn current_realtime_ns() -> Option<u64> {
    let since_epoch = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    let realtime_ns = u64::try_from(since_epoch.as_nanos()).ok()?;
    (realtime_ns > 0).then_some(realtime_ns)
}

/// Captures `KVM_GET_CLOCK` and ensures `KVM_CLOCK_REALTIME` + `clock.realtime` are populated
/// when host KVM supports `KVM_CLOCK_REALTIME` (Linux >= 5.16), even if `KVM_GET_CLOCK` omitted
/// them (which Linux `arch/x86/kvm/x86.c` does whenever `use_master_clock` is false or the host
/// clocksource is not TSC).
///
/// Because KVM's host-derived kvmclock continues ticking while vCPUs are paused, the fallback
/// brackets `get_clock()` and `CLOCK_REALTIME` with monotonic `Instant` reads and retries up to
/// [`CLOCK_REALTIME_SAMPLE_ATTEMPTS`] times so a scheduling stall between the two reads cannot
/// skew the saved `(clock, realtime)` pair.
fn save_clock_with_realtime<G, S, T, E>(
    mut get_clock: G,
    mut sample_realtime: S,
    mut monotonic_now: T,
    clock_realtime_supported: bool,
) -> Result<kvm_clock_data, E>
where
    G: FnMut() -> Result<kvm_clock_data, E>,
    S: FnMut() -> Option<u64>,
    T: FnMut() -> Instant,
{
    let mut best: Option<(kvm_clock_data, Duration)> = None;
    let mut last_raw = None;

    for _ in 0..CLOCK_REALTIME_SAMPLE_ATTEMPTS {
        let start = monotonic_now();
        let mut clock = get_clock()?;
        if (clock.flags & KVM_CLOCK_REALTIME != 0 && clock.realtime != 0)
            || !clock_realtime_supported
        {
            return Ok(clock);
        }
        let realtime = sample_realtime();
        let end = monotonic_now();
        let gap = end.saturating_duration_since(start);
        last_raw = Some(clock);

        if let Some(realtime_ns) = realtime.filter(|&ns| ns > 0) {
            clock.realtime = realtime_ns;
            clock.flags |= KVM_CLOCK_REALTIME;
            if gap <= CLOCK_REALTIME_SAMPLE_TARGET_GAP {
                return Ok(clock);
            }
            if best.is_none_or(|(_, best_gap)| gap < best_gap) {
                best = Some((clock, gap));
            }
        }
    }

    if let Some((clock, gap)) = best {
        if gap <= CLOCK_REALTIME_SAMPLE_MAX_GAP {
            return Ok(clock);
        }
        warn!(
            "skipping userspace KVM_CLOCK_REALTIME fallback after {} attempts: tightest sampling \
             window {:?} exceeded {:?}",
            CLOCK_REALTIME_SAMPLE_ATTEMPTS, gap, CLOCK_REALTIME_SAMPLE_MAX_GAP
        );
    }

    let mut raw = last_raw.expect("CLOCK_REALTIME_SAMPLE_ATTEMPTS is non-zero");
    // Ensure we never persist `KVM_CLOCK_REALTIME` with a zero timestamp if the raw `KVM_GET_CLOCK`
    // read carried that invalid combination and userspace sampling could not replace it.
    raw.flags &= !KVM_CLOCK_REALTIME;
    raw.realtime = 0;
    Ok(raw)
}

#[derive(Default, Deserialize, Serialize)]
/// Structure holding VM kvm state.
pub struct VmState {
    /// guest memory state
    pub memory: GuestMemoryState,
    /// resource allocator
    pub resource_allocator: ResourceAllocatorState,
    pitstate: kvm_pit_state2,
    clock: kvm_clock_data,
    // TODO: rename this field to adopt inclusive language once Linux updates it, too.
    pic_master: kvm_irqchip,
    // TODO: rename this field to adopt inclusive language once Linux updates it, too.
    pic_slave: kvm_irqchip,
    ioapic: kvm_irqchip,
}

impl fmt::Debug for VmState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VmState")
            .field("pitstate", &self.pitstate)
            .field("clock", &self.clock)
            .field("pic_master", &"?")
            .field("pic_slave", &"?")
            .field("ioapic", &"?")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use kvm_bindings::{
        KVM_CLOCK_REALTIME, KVM_IRQCHIP_IOAPIC, KVM_IRQCHIP_PIC_MASTER, KVM_IRQCHIP_PIC_SLAVE,
        KVM_PIT_SPEAKER_DUMMY,
    };
    use kvm_ioctls::Cap;
    use std::time::SystemTime;

    use crate::arch::KvmVmError;
    use crate::vstate::vm::VmState;
    use crate::vstate::vm::tests::{setup_vm, setup_vm_with_memory};

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state() {
        let vm = setup_vm();
        // Irqchips, clock and pitstate are not configured so trying to save state should fail.
        vm.save_state().unwrap_err();

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let vm_state = vm.save_state().unwrap();
        assert_eq!(
            vm_state.pitstate.flags | KVM_PIT_SPEAKER_DUMMY,
            KVM_PIT_SPEAKER_DUMMY
        );
        assert_eq!(vm_state.pic_master.chip_id, KVM_IRQCHIP_PIC_MASTER);
        assert_eq!(vm_state.pic_slave.chip_id, KVM_IRQCHIP_PIC_SLAVE);
        assert_eq!(vm_state.ioapic.chip_id, KVM_IRQCHIP_IOAPIC);

        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        vm.restore_state(&vm_state, false).unwrap();
    }

    #[test]
    fn test_disable_pause_exits_before_vcpus_only() {
        let mut vm = setup_vm();
        vm.disable_pause_exits().unwrap();
        vm.create_vcpus(2).unwrap();

        let mut vm = setup_vm();
        vm.create_vcpus(1).unwrap();
        assert_eq!(
            vm.disable_pause_exits(),
            Err(KvmVmError::DisablePauseExits(kvm_ioctls::Error::new(
                libc::EINVAL
            )))
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_save_clock_with_realtime() {
        use std::time::{Duration, Instant};

        use kvm_bindings::{KVM_CLOCK_TSC_STABLE, kvm_clock_data};

        let base = Instant::now();

        // 1. KVM-provided KVM_CLOCK_REALTIME is preserved verbatim in a single read without
        //    sampling userspace CLOCK_REALTIME.
        let mut get_calls = 0usize;
        let mut rt_calls = 0usize;
        let already = super::save_clock_with_realtime(
            || {
                get_calls += 1;
                Ok::<_, ()>(kvm_clock_data {
                    clock: 1234,
                    flags: KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME,
                    realtime: 9_876_543_210,
                    ..Default::default()
                })
            },
            || {
                rt_calls += 1;
                Some(111)
            },
            || base,
            true,
        )
        .unwrap();
        assert_eq!(get_calls, 1);
        assert_eq!(rt_calls, 0);
        assert_eq!(already.flags, KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME);
        assert_eq!(already.realtime, 9_876_543_210);

        // 2. Missing KVM_CLOCK_REALTIME is left untouched when host KVM lacks support.
        let unsupported = super::save_clock_with_realtime(
            || {
                Ok::<_, ()>(kvm_clock_data {
                    clock: 1234,
                    flags: 0,
                    realtime: 0,
                    ..Default::default()
                })
            },
            || Some(9_876_543_210),
            || base,
            false,
        )
        .unwrap();
        assert_eq!(unsupported.flags, 0);
        assert_eq!(unsupported.realtime, 0);

        // 3. A wide scheduling stall between KVM_GET_CLOCK and CLOCK_REALTIME triggers a retry
        //    and selects the subsequent tightly bracketed sample.
        let attempt = std::cell::Cell::new(0usize);
        let mut ticks = [
            base,
            base + Duration::from_secs(3), // attempt 1 stalled 3s -> retry
            base + Duration::from_secs(3),
            base + Duration::from_secs(3) + Duration::from_micros(20), // attempt 2 tight -> win
        ]
        .into_iter();
        let retried = super::save_clock_with_realtime(
            || {
                let n = attempt.get() + 1;
                attempt.set(n);
                Ok::<_, ()>(kvm_clock_data {
                    clock: 1000 * n as u64,
                    flags: 0,
                    realtime: 0,
                    ..Default::default()
                })
            },
            || Some(5_000_000_000 + attempt.get() as u64),
            || ticks.next().unwrap(),
            true,
        )
        .unwrap();
        assert_eq!(attempt.get(), 2);
        assert_eq!(retried.clock, 2000);
        assert_eq!(retried.flags, KVM_CLOCK_REALTIME);
        assert_eq!(retried.realtime, 5_000_000_002);

        // 4. If every retry exceeds CLOCK_REALTIME_SAMPLE_MAX_GAP, omit KVM_CLOCK_REALTIME rather
        //    than persisting a severely skewed pair (and clear any invalid KVM_CLOCK_REALTIME with
        //    realtime == 0 from the raw read).
        let mut step = 0u64;
        let stalled = super::save_clock_with_realtime(
            || {
                Ok::<_, ()>(kvm_clock_data {
                    clock: 4242,
                    flags: KVM_CLOCK_REALTIME,
                    realtime: 0,
                    ..Default::default()
                })
            },
            || Some(8_000_000_000),
            || {
                let t = base + Duration::from_secs(step);
                step += 1;
                t
            },
            true,
        )
        .unwrap();
        assert_eq!(stalled.clock, 4242);
        assert_eq!(stalled.flags, 0);
        assert_eq!(stalled.realtime, 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_resolved_restore_clock_flags() {
        use kvm_bindings::{KVM_CLOCK_TSC_STABLE, kvm_clock_data};

        let with_rt = kvm_clock_data {
            clock: 1234,
            flags: KVM_CLOCK_TSC_STABLE | KVM_CLOCK_REALTIME,
            realtime: 9_876_543_210,
            ..Default::default()
        };
        assert_eq!(
            super::resolved_restore_clock_flags(&with_rt, true),
            KVM_CLOCK_REALTIME
        );
        assert_eq!(super::resolved_restore_clock_flags(&with_rt, false), 0);

        let without_rt = kvm_clock_data {
            clock: 1234,
            flags: 0,
            realtime: 0,
            ..Default::default()
        };
        assert_eq!(super::resolved_restore_clock_flags(&without_rt, true), 0);
        assert_eq!(super::resolved_restore_clock_flags(&without_rt, false), 0);

        let zero_rt = kvm_clock_data {
            clock: 1234,
            flags: KVM_CLOCK_REALTIME,
            realtime: 0,
            ..Default::default()
        };
        assert_eq!(super::resolved_restore_clock_flags(&zero_rt, true), 0);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state_kvm_clock_realtime() {
        use std::time::Instant;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let clock_realtime_supported = vm
            .kvm()
            .fd
            .check_extension_int(Cap::AdjustClock)
            .cast_unsigned()
            & KVM_CLOCK_REALTIME
            != 0;
        let tolerance_ns: u64 = 500_000_000;

        let mut vm_state = vm.save_state().unwrap();
        if vm_state.clock.flags & KVM_CLOCK_REALTIME != 0 {
            assert!(
                vm_state.clock.realtime > 0,
                "KVM_CLOCK_REALTIME must always be paired with a non-zero realtime timestamp"
            );
        } else {
            assert_eq!(
                vm_state.clock.realtime, 0,
                "omitted KVM_CLOCK_REALTIME should leave realtime == 0"
            );
        }

        // Snapshot without KVM_CLOCK_REALTIME restores cleanly with clock_realtime=true by
        // falling back to flags=0 (resuming kvmclock from snapshot time without jumping).
        vm_state.clock.flags &= !KVM_CLOCK_REALTIME;
        vm_state.clock.realtime = 0;

        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let started = Instant::now();
        vm.restore_state(&vm_state, true).unwrap();
        let after_fallback = vm.fd().get_clock().unwrap();
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap();
        assert!(
            after_fallback.clock >= vm_state.clock.clock,
            "restored kvmclock moved backwards: saved={}, after={}",
            vm_state.clock.clock,
            after_fallback.clock
        );
        assert!(
            after_fallback.clock.saturating_sub(vm_state.clock.clock)
                <= elapsed_ns.saturating_add(tolerance_ns),
            "fallback restore without KVM_CLOCK_REALTIME jumped kvmclock: saved={}, after={}, elapsed_ns={elapsed_ns}",
            vm_state.clock.clock,
            after_fallback.clock
        );

        // Snapshot with KVM_CLOCK_REALTIME set but realtime=0 also falls back cleanly instead of
        // jumping kvmclock by ~50+ years.
        vm_state.clock.flags |= KVM_CLOCK_REALTIME;
        vm_state.clock.realtime = 0;
        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let started = Instant::now();
        vm.restore_state(&vm_state, true).unwrap();
        let after_zero_rt = vm.fd().get_clock().unwrap();
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap();
        assert!(
            after_zero_rt.clock >= vm_state.clock.clock,
            "restored kvmclock moved backwards on zero realtime: saved={}, after={}",
            vm_state.clock.clock,
            after_zero_rt.clock
        );
        assert!(
            after_zero_rt.clock.saturating_sub(vm_state.clock.clock)
                <= elapsed_ns.saturating_add(tolerance_ns),
            "zero realtime should fall back instead of jumping kvmclock: saved={}, after={}, elapsed_ns={elapsed_ns}",
            vm_state.clock.clock,
            after_zero_rt.clock
        );

        // Snapshot with valid realtime 5 seconds in the past still restores with
        // KVM_CLOCK_REALTIME and advances kvmclock by the elapsed wall-clock delta.
        let offset_ns: u64 = 5_000_000_000;
        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        let started = Instant::now();
        let now_ns: u64 = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
            .try_into()
            .unwrap();
        vm_state.clock.flags |= KVM_CLOCK_REALTIME;
        vm_state.clock.realtime = now_ns.saturating_sub(offset_ns);

        let res = vm.restore_state(&vm_state, true);
        if clock_realtime_supported {
            res.unwrap();
            let after_rt = vm.fd().get_clock().unwrap();
            let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap();
            let min_expected = vm_state
                .clock
                .clock
                .saturating_add(offset_ns)
                .saturating_sub(tolerance_ns);
            let max_expected = vm_state
                .clock
                .clock
                .saturating_add(offset_ns)
                .saturating_add(elapsed_ns)
                .saturating_add(tolerance_ns);
            assert!(
                after_rt.clock >= min_expected && after_rt.clock <= max_expected,
                "expected KVM_CLOCK_REALTIME to advance kvmclock by ~5s (bounds {min_expected}..={max_expected}): saved={}, after={}, elapsed_ns={elapsed_ns}",
                vm_state.clock.clock,
                after_rt.clock
            );
        } else {
            assert!(matches!(res, Err(KvmVmError::SetClock(err)) if err.errno() == libc::EINVAL));
        }

        // Restoring the same realtime snapshot with clock_realtime=false does not advance kvmclock.
        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let started = Instant::now();
        vm.restore_state(&vm_state, false).unwrap();
        let after_no_rt = vm.fd().get_clock().unwrap();
        let elapsed_ns = u64::try_from(started.elapsed().as_nanos()).unwrap();
        assert!(
            after_no_rt.clock >= vm_state.clock.clock,
            "restored kvmclock moved backwards with clock_realtime=false: saved={}, after={}",
            vm_state.clock.clock,
            after_no_rt.clock
        );
        assert!(
            after_no_rt.clock.saturating_sub(vm_state.clock.clock)
                <= elapsed_ns.saturating_add(tolerance_ns),
            "clock_realtime=false should not advance kvmclock by elapsed wall time: saved={}, after={}, elapsed_ns={elapsed_ns}",
            vm_state.clock.clock,
            after_no_rt.clock
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vm_save_restore_state_bad_irqchip() {
        use kvm_bindings::KVM_NR_IRQCHIPS;

        let vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let mut vm_state = vm.save_state().unwrap();

        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();

        // Try to restore an invalid PIC Master chip ID
        let orig_master_chip_id = vm_state.pic_master.chip_id;
        vm_state.pic_master.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
        vm_state.pic_master.chip_id = orig_master_chip_id;

        // Try to restore an invalid PIC Slave chip ID
        let orig_slave_chip_id = vm_state.pic_slave.chip_id;
        vm_state.pic_slave.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
        vm_state.pic_slave.chip_id = orig_slave_chip_id;

        // Try to restore an invalid IOPIC chip ID
        vm_state.ioapic.chip_id = KVM_NR_IRQCHIPS;
        vm.restore_state(&vm_state, false).unwrap_err();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_vmstate_serde() {
        let mut vm = setup_vm_with_memory(0x1000);
        vm.setup_irqchip().unwrap();
        let state = vm.save_state().unwrap();

        // Test direct bitcode serialization
        let serialized_data = bitcode::serialize(&state).unwrap();
        let restored_state: VmState = bitcode::deserialize(&serialized_data).unwrap();

        vm.restore_state(&restored_state, false).unwrap();
    }
}
