use std::ffi::c_void;
use std::ptr;

use crate::hv::{HvExit, HvIpa, HvMemoryFlags, HvReg, HvReturn, HvSysReg, HvVcpu, HV_SUCCESS};

const HV_GIC_REDISTRIBUTOR_REG_GICR_ISPENDR0: u32 = 0x10200;

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RawExitReason {
    Canceled = 0,
    Exception = 1,
    VTimerActivated = 2,
    Unknown = 3,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawExitException {
    syndrome: u64,
    virtual_address: u64,
    physical_address: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct RawVcpuExit {
    reason: RawExitReason,
    exception: RawExitException,
}

#[link(name = "Hypervisor", kind = "framework")]
extern "C" {
    fn hv_vm_create(config: *mut c_void) -> HvReturn;
    fn hv_vm_destroy() -> HvReturn;
    fn hv_vm_map(addr: *mut c_void, ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;
    fn hv_vm_unmap(ipa: HvIpa, size: usize) -> HvReturn;
    fn hv_vm_protect(ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> HvReturn;

    fn hv_vcpu_create(
        vcpu: *mut HvVcpu,
        exit: *mut *const RawVcpuExit,
        config: *mut c_void,
    ) -> HvReturn;
    fn hv_vcpu_destroy(vcpu: HvVcpu) -> HvReturn;
    fn hv_vcpu_run(vcpu: HvVcpu) -> HvReturn;
    fn hv_vcpus_exit(vcpus: *const HvVcpu, count: u32) -> HvReturn;
    fn hv_vcpu_get_reg(vcpu: HvVcpu, reg: HvReg, value: *mut u64) -> HvReturn;
    fn hv_vcpu_set_reg(vcpu: HvVcpu, reg: HvReg, value: u64) -> HvReturn;
    fn hv_vcpu_get_sys_reg(vcpu: HvVcpu, reg: HvSysReg, value: *mut u64) -> HvReturn;
    fn hv_vcpu_set_sys_reg(vcpu: HvVcpu, reg: HvSysReg, value: u64) -> HvReturn;
    fn hv_vcpu_set_vtimer_mask(vcpu: HvVcpu, masked: bool) -> HvReturn;
    fn hv_vcpu_set_vtimer_offset(vcpu: HvVcpu, offset: u64) -> HvReturn;
    fn hv_vcpu_get_vtimer_offset(vcpu: HvVcpu, offset: *mut u64) -> HvReturn;

    fn hv_gic_config_create() -> *mut c_void;
    fn hv_gic_config_set_distributor_base(cfg: *mut c_void, base: HvIpa) -> HvReturn;
    fn hv_gic_config_set_redistributor_base(cfg: *mut c_void, base: HvIpa) -> HvReturn;
    fn hv_gic_create(cfg: *mut c_void) -> HvReturn;
    fn hv_gic_set_spi(intid: u32, level: bool) -> HvReturn;
    fn hv_gic_set_redistributor_reg(vcpu: HvVcpu, reg: u32, value: u64) -> HvReturn;
    fn hv_gic_get_icc_reg(vcpu: HvVcpu, reg: u16, value: *mut u64) -> HvReturn;
    fn hv_gic_set_icc_reg(vcpu: HvVcpu, reg: u16, value: u64) -> HvReturn;
    fn hv_gic_state_create() -> *mut c_void;
    fn hv_gic_state_get_size(state: *mut c_void, size: *mut usize) -> HvReturn;
    fn hv_gic_state_get_data(state: *mut c_void, data: *mut c_void) -> HvReturn;
    fn hv_gic_set_state(data: *const c_void, size: usize) -> HvReturn;
    fn hv_gic_reset() -> HvReturn;
    fn hv_gic_get_distributor_reg(reg: u16, value: *mut u64) -> HvReturn;
    fn hv_gic_get_redistributor_reg(vcpu: HvVcpu, reg: u32, value: *mut u64) -> HvReturn;

    fn os_release(obj: *mut c_void);
    fn mach_absolute_time() -> u64;

    fn pataka_get_simd(vcpu: HvVcpu, reg: u32, out: *mut u8) -> HvReturn;
    fn pataka_set_simd(vcpu: HvVcpu, reg: u32, input: *const u8) -> HvReturn;
}

#[inline]
fn check(rc: HvReturn, op: &str) -> Result<(), String> {
    if rc == HV_SUCCESS {
        Ok(())
    } else {
        Err(format!("{op} failed: 0x{:08x}", rc as u32))
    }
}

pub struct Vm;

impl Vm {
    pub fn create() -> Result<Self, String> {
        check(unsafe { hv_vm_create(ptr::null_mut()) }, "hv_vm_create")?;
        Ok(Self)
    }

    pub fn create_gic(&self, dist_base: HvIpa, redist_base: HvIpa) -> Result<(), String> {
        unsafe {
            let cfg = hv_gic_config_create();
            if cfg.is_null() {
                return Err("hv_gic_config_create returned null".to_string());
            }
            let r1 = hv_gic_config_set_distributor_base(cfg, dist_base);
            let r2 = hv_gic_config_set_redistributor_base(cfg, redist_base);
            let r3 = if r1 == HV_SUCCESS && r2 == HV_SUCCESS {
                hv_gic_create(cfg)
            } else if r1 != HV_SUCCESS {
                r1
            } else {
                r2
            };
            os_release(cfg);
            check(r3, "hv_gic_create")
        }
    }

    pub fn set_spi(&self, intid: u32, level: bool) -> Result<(), String> {
        check(unsafe { hv_gic_set_spi(intid, level) }, "hv_gic_set_spi")
    }

    pub fn save_gic_state(&self) -> Result<Vec<u8>, String> {
        unsafe {
            let st = hv_gic_state_create();
            if st.is_null() {
                return Err("hv_gic_state_create returned null".to_string());
            }
            let mut sz = 0usize;
            let r1 = hv_gic_state_get_size(st, &mut sz);
            if r1 != HV_SUCCESS {
                os_release(st);
                return Err(format!("hv_gic_state_get_size failed: 0x{:08x}", r1 as u32));
            }
            let mut buf = vec![0u8; sz];
            let r2 = hv_gic_state_get_data(st, buf.as_mut_ptr().cast());
            os_release(st);
            check(r2, "hv_gic_state_get_data")?;
            Ok(buf)
        }
    }

    pub fn restore_gic_state(&self, data: &[u8]) -> Result<(), String> {
        check(
            unsafe { hv_gic_set_state(data.as_ptr().cast(), data.len()) },
            "hv_gic_set_state",
        )
    }

    /// The shared GIC registers this guest can change: those for interrupts 32 to 63 (the UART
    /// is the only device). Takes microseconds, where `save_gic_state` takes 5 ms. Equal here
    /// and in every `Vcpu::gic_regs` means an equal saved state.
    pub fn gic_regs(&self) -> Option<Vec<u64>> {
        // CTLR, IGROUPR1, ISENABLER1, ISPENDR1, ISACTIVER1, ICFGR2-3, IROUTER33, IPRIORITYR8-15
        let regs = [0x0u16, 0x84, 0x104, 0x204, 0x304, 0xc08, 0xc0c, 0x6108].into_iter().chain((0x420..0x440).step_by(4));
        regs.map(|r| {
            let mut v = 0u64;
            (unsafe { hv_gic_get_distributor_reg(r, &mut v) } == HV_SUCCESS).then_some(v)
        })
        .collect()
    }

    pub fn reset_gic(&self) -> Result<(), String> {
        check(unsafe { hv_gic_reset() }, "hv_gic_reset")
    }

    pub fn map(
        &self,
        host_addr: *mut c_void,
        ipa: HvIpa,
        size: usize,
        flags: HvMemoryFlags,
    ) -> Result<(), String> {
        check(unsafe { hv_vm_map(host_addr, ipa, size, flags) }, "hv_vm_map")
    }

    pub fn unmap(&self, ipa: HvIpa, size: usize) -> Result<(), String> {
        check(unsafe { hv_vm_unmap(ipa, size) }, "hv_vm_unmap")
    }

    /// Change stage-2 permissions of an already-mapped range (used for write tracking).
    pub fn protect(&self, ipa: HvIpa, size: usize, flags: HvMemoryFlags) -> Result<(), String> {
        check(unsafe { hv_vm_protect(ipa, size, flags) }, "hv_vm_protect")
    }

    /// Whether `protect` can be used to track guest writes on this backend.
    pub const WRITE_TRACKING: bool = true;
    /// More than one vCPU.
    pub const SMP: bool = true;
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = unsafe { hv_vm_destroy() };
    }
}

pub struct Vcpu {
    id: HvVcpu,
    exit: *const RawVcpuExit,
}

impl Vcpu {
    pub fn create(_vm: &Vm) -> Result<Self, String> {
        let mut id: HvVcpu = 0;
        let mut exit: *const RawVcpuExit = ptr::null();
        check(
            unsafe { hv_vcpu_create(&mut id, &mut exit, ptr::null_mut()) },
            "hv_vcpu_create",
        )?;
        Ok(Self { id, exit })
    }

    #[inline]
    pub fn id(&self) -> HvVcpu {
        self.id
    }

    #[inline]
    pub fn run(&self) -> Result<HvExit, String> {
        check(unsafe { hv_vcpu_run(self.id) }, "hv_vcpu_run")?;
        let raw = unsafe { &*self.exit };
        Ok(match raw.reason {
            RawExitReason::Canceled => HvExit::Canceled,
            RawExitReason::Exception => HvExit::Exception {
                syndrome: raw.exception.syndrome,
                virtual_address: raw.exception.virtual_address,
                physical_address: raw.exception.physical_address,
            },
            RawExitReason::VTimerActivated => HvExit::VTimerActivated,
            RawExitReason::Unknown => HvExit::Unknown,
        })
    }

    #[inline]
    pub fn finish_mmio_read(&self, _val: u64) {}

    pub fn force_exit(ids: &[HvVcpu]) {
        unsafe {
            let _ = hv_vcpus_exit(ids.as_ptr(), ids.len() as u32);
        }
    }

    #[inline]
    pub fn get_reg(&self, reg: HvReg) -> Result<u64, String> {
        let mut val = 0u64;
        check(unsafe { hv_vcpu_get_reg(self.id, reg, &mut val) }, "hv_vcpu_get_reg")?;
        Ok(val)
    }

    #[inline]
    pub fn set_reg(&self, reg: HvReg, val: u64) -> Result<(), String> {
        check(unsafe { hv_vcpu_set_reg(self.id, reg, val) }, "hv_vcpu_set_reg")
    }

    #[inline]
    pub fn get_sys_reg(&self, reg: HvSysReg) -> Result<u64, String> {
        let mut val = 0u64;
        check(
            unsafe { hv_vcpu_get_sys_reg(self.id, reg, &mut val) },
            "hv_vcpu_get_sys_reg",
        )?;
        Ok(val)
    }

    #[inline]
    pub fn set_sys_reg(&self, reg: HvSysReg, val: u64) -> Result<(), String> {
        check(
            unsafe { hv_vcpu_set_sys_reg(self.id, reg, val) },
            "hv_vcpu_set_sys_reg",
        )
    }

    #[inline]
    pub fn set_vtimer_mask(&self, masked: bool) -> Result<(), String> {
        check(unsafe { hv_vcpu_set_vtimer_mask(self.id, masked) }, "hv_vcpu_set_vtimer_mask")
    }

    #[inline]
    pub fn get_guest_cntvct(&self) -> Result<u64, String> {
        let mut off = 0u64;
        check(unsafe { hv_vcpu_get_vtimer_offset(self.id, &mut off) }, "hv_vcpu_get_vtimer_offset")?;
        Ok(unsafe { mach_absolute_time() }.saturating_sub(off))
    }

    /// The timer offset at which the guest's counter reads `guest_cntvct` now.
    pub fn vtimer_offset(guest_cntvct: u64) -> u64 {
        unsafe { mach_absolute_time() }.saturating_sub(guest_cntvct)
    }

    /// This vCPU's own GIC registers. Only its own thread may read them.
    pub fn gic_regs(&self) -> Option<Vec<u64>> {
        // IGROUPR0, ISENABLER0, ISPENDR0, ISACTIVER0, ICFGR0-1, IPRIORITYR0-7
        let regs = [0x10080u32, 0x10100, 0x10200, 0x10300, 0x10c00, 0x10c04].into_iter().chain((0x10400..0x10420).step_by(4));
        regs.map(|r| {
            let mut v = 0u64;
            (unsafe { hv_gic_get_redistributor_reg(self.id, r, &mut v) } == HV_SUCCESS).then_some(v)
        })
        .collect()
    }

    #[inline]
    pub fn set_vtimer_offset(&self, off: u64) -> Result<(), String> {
        check(unsafe { hv_vcpu_set_vtimer_offset(self.id, off) }, "hv_vcpu_set_vtimer_offset")
    }

    #[inline]
    pub fn pend_ppi(&self, ppi_intid: u32) -> Result<(), String> {
        let mask = 1u64 << ppi_intid;
        check(
            unsafe { hv_gic_set_redistributor_reg(self.id, HV_GIC_REDISTRIBUTOR_REG_GICR_ISPENDR0, mask) },
            "hv_gic_set_redistributor_reg",
        )
    }

    #[inline]
    pub fn get_icc_reg(&self, reg: u16) -> Result<u64, String> {
        let mut val = 0u64;
        check(unsafe { hv_gic_get_icc_reg(self.id, reg, &mut val) }, "hv_gic_get_icc_reg")?;
        Ok(val)
    }

    #[inline]
    pub fn set_icc_reg(&self, reg: u16, val: u64) -> Result<(), String> {
        check(unsafe { hv_gic_set_icc_reg(self.id, reg, val) }, "hv_gic_set_icc_reg")
    }

    #[inline]
    pub fn get_simd(&self, idx: u32) -> Result<[u8; 16], String> {
        let mut val = [0u8; 16];
        check(unsafe { pataka_get_simd(self.id, idx, val.as_mut_ptr()) }, "pataka_get_simd")?;
        Ok(val)
    }

    #[inline]
    pub fn set_simd(&self, idx: u32, val: [u8; 16]) -> Result<(), String> {
        check(unsafe { pataka_set_simd(self.id, idx, val.as_ptr()) }, "pataka_set_simd")
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        let _ = unsafe { hv_vcpu_destroy(self.id) };
    }
}
