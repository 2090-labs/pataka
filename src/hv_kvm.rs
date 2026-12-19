use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Once;

use crate::hv::{HvExit, HvIpa, HvMemoryFlags, HvReg, HvSysReg, HvVcpu};

const O_RDWR: i32 = 2;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const MAP_SHARED: i32 = 0x1;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
const SIGUSR1: i32 = 10;
const EINTR: i32 = 4;

const KVM_CREATE_VM: usize = 0x0000_ae01;
const KVM_GET_VCPU_MMAP_SIZE: usize = 0x0000_ae04;
const KVM_CREATE_VCPU: usize = 0x0000_ae41;
const KVM_SET_USER_MEMORY_REGION: usize = 0x4020_ae46;
const KVM_IRQ_LINE: usize = 0x4008_ae61;
const KVM_RUN: usize = 0x0000_ae80;
const KVM_GET_ONE_REG: usize = 0x4010_aeab;
const KVM_SET_ONE_REG: usize = 0x4010_aeac;
const KVM_ARM_VCPU_INIT: usize = 0x4020_aeae;
const KVM_ARM_PREFERRED_TARGET: usize = 0x8020_aeaf;
const KVM_CREATE_DEVICE: usize = 0xc00c_aee0;
const KVM_SET_DEVICE_ATTR: usize = 0x4018_aee1;
const KVM_GET_DEVICE_ATTR: usize = 0x4018_aee2;

const KVM_DEV_TYPE_ARM_VGIC_V3: u32 = 7;
const KVM_DEV_ARM_VGIC_GRP_ADDR: u32 = 0;
const KVM_DEV_ARM_VGIC_GRP_DIST_REGS: u32 = 1;
const KVM_DEV_ARM_VGIC_GRP_NR_IRQS: u32 = 3;
const KVM_DEV_ARM_VGIC_GRP_CTRL: u32 = 4;
const KVM_DEV_ARM_VGIC_GRP_REDIST_REGS: u32 = 5;
const KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS: u32 = 6;
const KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO: u32 = 7;

const KVM_VGIC_V3_ADDR_TYPE_DIST: u64 = 2;
const KVM_VGIC_V3_ADDR_TYPE_REDIST: u64 = 3;
const KVM_DEV_ARM_VGIC_CTRL_INIT: u64 = 0;
const KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES: u64 = 3;

const KVM_ARM_IRQ_TYPE_SPI: u32 = 1 << 24;

const KVM_ARM_VCPU_PSCI_0_2: u32 = 1 << 2;
const KVM_ARM_VCPU_PTRAUTH_ADDRESS: u32 = 1 << 5;
const KVM_ARM_VCPU_PTRAUTH_GENERIC: u32 = 1 << 6;

const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_INTR: u32 = 10;
const KVM_EXIT_SYSTEM_EVENT: u32 = 24;
const KVM_EXIT_ARM_NISV: u32 = 28;

const KVM_REG_ARM64: u64 = 0x6000_0000_0000_0000;
const KVM_REG_SIZE_U32: u64 = 0x0020_0000_0000_0000;
const KVM_REG_SIZE_U64: u64 = 0x0030_0000_0000_0000;
const KVM_REG_SIZE_U128: u64 = 0x0040_0000_0000_0000;
const KVM_REG_ARM_CORE: u64 = 0x0010 << 16;
const KVM_REG_ARM64_SYSREG: u64 = 0x0013 << 16;

const KVM_REG_ARM_TIMER_CVAL: u64 = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | 0xdf02;
const KVM_REG_ARM_TIMER_CNT: u64 = KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | 0xdf1a;

const GIC_STATE_MAGIC: &[u8; 4] = b"KVG3";

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
struct KvmVcpuInit {
    target: u32,
    features: [u32; 7],
}

#[repr(C)]
struct KvmOneReg {
    id: u64,
    addr: u64,
}

#[repr(C)]
struct KvmCreateDevice {
    typ: u32,
    fd: u32,
    flags: u32,
}

#[repr(C)]
struct KvmDeviceAttr {
    flags: u32,
    group: u32,
    attr: u64,
    addr: u64,
}

#[repr(C)]
struct KvmIrqLevel {
    irq: u32,
    level: u32,
}

extern "C" {
    fn open(path: *const std::ffi::c_char, oflag: i32, ...) -> i32;
    fn close(fd: i32) -> i32;
    fn ioctl(fd: i32, req: usize, ...) -> i32;
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn signal(sig: i32, handler: usize) -> usize;
    fn siginterrupt(sig: i32, flag: i32) -> i32;
}

extern "C" fn noop_sig_handler(_sig: i32) {}

static SIG_ONCE: Once = Once::new();

fn install_signal() {
    SIG_ONCE.call_once(|| unsafe {
        let _ = signal(SIGUSR1, noop_sig_handler as *const () as usize);
        let _ = siginterrupt(SIGUSR1, 1);
    });
}

fn core_reg_id(word_off: u64, size_bits: u64) -> u64 {
    KVM_REG_ARM64 | size_bits | KVM_REG_ARM_CORE | word_off
}

fn sysreg_id(code16: u16) -> u64 {
    KVM_REG_ARM64 | KVM_REG_SIZE_U64 | KVM_REG_ARM64_SYSREG | (code16 as u64)
}

fn last_err(op: &str) -> String {
    format!("{op} failed: {}", std::io::Error::last_os_error())
}

pub struct Vm {
    kvm_fd: i32,
    vm_fd: i32,
    gic_fd: AtomicI32,
    gic_init: AtomicBool,
}

impl Vm {
    pub fn create() -> Result<Self, String> {
        install_signal();
        let kvm_fd = unsafe { open(c"/dev/kvm".as_ptr(), O_RDWR) };
        if kvm_fd < 0 {
            return Err(last_err("open /dev/kvm"));
        }
        let vm_fd = unsafe { ioctl(kvm_fd, KVM_CREATE_VM, 0usize) };
        if vm_fd < 0 {
            unsafe { close(kvm_fd) };
            return Err(last_err("KVM_CREATE_VM"));
        }
        Ok(Self {
            kvm_fd,
            vm_fd,
            gic_fd: AtomicI32::new(-1),
            gic_init: AtomicBool::new(false),
        })
    }

    pub fn create_gic(&self, dist_base: HvIpa, redist_base: HvIpa) -> Result<(), String> {
        let mut dev = KvmCreateDevice {
            typ: KVM_DEV_TYPE_ARM_VGIC_V3,
            fd: 0,
            flags: 0,
        };
        if unsafe { ioctl(self.vm_fd, KVM_CREATE_DEVICE, &mut dev) } < 0 {
            return Err(last_err("KVM_CREATE_DEVICE VGIC_V3"));
        }
        let gfd = dev.fd as i32;
        self.gic_fd.store(gfd, Ordering::Release);

        let mut d_base = dist_base;
        let attr_dist = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V3_ADDR_TYPE_DIST,
            addr: (&mut d_base as *mut u64) as u64,
        };
        if unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &attr_dist) } < 0 {
            return Err(last_err("VGIC set DIST addr"));
        }

        let mut r_base = redist_base;
        let attr_redist = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_ADDR,
            attr: KVM_VGIC_V3_ADDR_TYPE_REDIST,
            addr: (&mut r_base as *mut u64) as u64,
        };
        if unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &attr_redist) } < 0 {
            return Err(last_err("VGIC set REDIST addr"));
        }

        let mut nr_irqs: u32 = 64;
        let attr_irqs = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_NR_IRQS,
            attr: 0,
            addr: (&mut nr_irqs as *mut u32) as u64,
        };
        if unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &attr_irqs) } < 0 {
            return Err(last_err("VGIC set NR_IRQS"));
        }
        Ok(())
    }

    fn finalize_gic(&self) -> Result<(), String> {
        let gfd = self.gic_fd.load(Ordering::Acquire);
        if gfd < 0 || self.gic_init.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        let attr_init = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_CTRL_INIT,
            addr: 0,
        };
        if unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &attr_init) } < 0 {
            return Err(last_err("VGIC CTRL_INIT"));
        }
        Ok(())
    }

    pub fn set_spi(&self, intid: u32, level: bool) -> Result<(), String> {
        let lvl = KvmIrqLevel {
            irq: KVM_ARM_IRQ_TYPE_SPI | (intid & 0xffff),
            level: u32::from(level),
        };
        if unsafe { ioctl(self.vm_fd, KVM_IRQ_LINE, &lvl) } < 0 {
            return Err(last_err("KVM_IRQ_LINE"));
        }
        Ok(())
    }

    fn dist_offsets() -> Vec<u32> {
        let mut offs = vec![0x0010u32, 0x0084, 0x0104, 0x0204, 0x0304, 0x0c08, 0x0c0c];
        for o in (0x0420u32..=0x043c).step_by(4) {
            offs.push(o);
        }
        for o in (0x6100u32..=0x61fc).step_by(4) {
            offs.push(o);
        }
        offs
    }

    fn redist_offsets() -> Vec<u32> {
        let mut offs = vec![
            0x0000u32, 0x0014, 0x0070, 0x0074, 0x0078, 0x007c,
            0x10080, 0x10100, 0x10200, 0x10300, 0x10c00, 0x10c04,
        ];
        for o in (0x10400u32..=0x1041c).step_by(4) {
            offs.push(o);
        }
        offs
    }

    fn get_dev_u32(gfd: i32, group: u32, attr: u64) -> Result<u32, String> {
        let mut val = 0u32;
        let da = KvmDeviceAttr {
            flags: 0,
            group,
            attr,
            addr: (&mut val as *mut u32) as u64,
        };
        if unsafe { ioctl(gfd, KVM_GET_DEVICE_ATTR, &da) } < 0 {
            return Err(last_err("KVM_GET_DEVICE_ATTR"));
        }
        Ok(val)
    }

    fn set_dev_u32(gfd: i32, group: u32, attr: u64, mut val: u32) -> Result<(), String> {
        let da = KvmDeviceAttr {
            flags: 0,
            group,
            attr,
            addr: (&mut val as *mut u32) as u64,
        };
        if unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &da) } < 0 {
            return Err(last_err("KVM_SET_DEVICE_ATTR"));
        }
        Ok(())
    }

    pub fn save_gic_state(&self) -> Result<Vec<u8>, String> {
        let gfd = self.gic_fd.load(Ordering::Acquire);
        if gfd < 0 {
            return Ok(Vec::new());
        }
        let save_lpi = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CTRL,
            attr: KVM_DEV_ARM_VGIC_SAVE_PENDING_TABLES,
            addr: 0,
        };
        let _ = unsafe { ioctl(gfd, KVM_SET_DEVICE_ATTR, &save_lpi) };

        let mut out = Vec::with_capacity(2048);
        out.extend_from_slice(GIC_STATE_MAGIC);

        let ctlr = Self::get_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, 0x0000)?;
        out.extend_from_slice(&ctlr.to_le_bytes());

        let dist = Self::dist_offsets();
        let redist = Self::redist_offsets();
        let level_attr = (1u64 << 10) | 32u64; // VGIC_LEVEL_INFO_LINE_LEVEL=0 (Wait: info=0 is line_level, shifted? No, attr line_level check)
        let _ = level_attr;

        out.extend_from_slice(&(dist.len() as u32).to_le_bytes());
        for off in dist {
            let v = Self::get_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64)?;
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        out.extend_from_slice(&(redist.len() as u32).to_le_bytes());
        for off in redist {
            let v = Self::get_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, off as u64)?;
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&v.to_le_bytes());
        }
        let spi_lvl = Self::get_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, 32).unwrap_or(0);
        out.extend_from_slice(&spi_lvl.to_le_bytes());
        Ok(out)
    }

    /// No quick way to read these here: the state is always saved in full.
    pub fn gic_regs(&self) -> Option<Vec<u64>> {
        None
    }

    pub fn restore_gic_state(&self, data: &[u8]) -> Result<(), String> {
        let gfd = self.gic_fd.load(Ordering::Acquire);
        if gfd < 0 || data.len() < 16 || &data[0..4] != GIC_STATE_MAGIC {
            return Ok(());
        }
        let mut p = 4;
        let read_u32 = |b: &[u8], o: &mut usize| -> u32 {
            let v = u32::from_le_bytes(b[*o..*o + 4].try_into().unwrap());
            *o += 4;
            v
        };
        let ctlr = read_u32(data, &mut p);
        let ndist = read_u32(data, &mut p) as usize;
        for _ in 0..ndist {
            let off = read_u32(data, &mut p);
            let v = read_u32(data, &mut p);
            Self::set_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, off as u64, v)?;
        }
        let nredist = read_u32(data, &mut p) as usize;
        for _ in 0..nredist {
            let off = read_u32(data, &mut p);
            let v = read_u32(data, &mut p);
            Self::set_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_REDIST_REGS, off as u64, v)?;
        }
        let spi_lvl = read_u32(data, &mut p);
        let _ = Self::set_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_LEVEL_INFO, 32, spi_lvl);
        Self::set_dev_u32(gfd, KVM_DEV_ARM_VGIC_GRP_DIST_REGS, 0x0000, ctlr)?;
        Ok(())
    }

    pub fn map(
        &self,
        host_addr: *mut c_void,
        ipa: HvIpa,
        size: usize,
        _flags: HvMemoryFlags,
    ) -> Result<(), String> {
        let reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: ipa,
            memory_size: size as u64,
            userspace_addr: host_addr as u64,
        };
        if unsafe { ioctl(self.vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) } < 0 {
            return Err(last_err("KVM_SET_USER_MEMORY_REGION map"));
        }
        Ok(())
    }

    pub fn unmap(&self, ipa: HvIpa, _size: usize) -> Result<(), String> {
        let reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: ipa,
            memory_size: 0,
            userspace_addr: 0,
        };
        if unsafe { ioctl(self.vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) } < 0 {
            return Err(last_err("KVM_SET_USER_MEMORY_REGION unmap"));
        }
        Ok(())
    }

    /// KVM has no per-page stage-2 protect call; checkpoints fall back to scanning.
    pub fn protect(&self, _ipa: HvIpa, _size: usize, _flags: HvMemoryFlags) -> Result<(), String> {
        Err("stage-2 protect is not supported on the KVM backend".to_string())
    }

    pub const WRITE_TRACKING: bool = false;
    /// One vCPU only: this backend wires its interrupt controller for CPU 0.
    pub const SMP: bool = false;
}

impl Drop for Vm {
    fn drop(&mut self) {
        let gfd = self.gic_fd.load(Ordering::Acquire);
        if gfd >= 0 {
            unsafe { close(gfd) };
        }
        unsafe {
            close(self.vm_fd);
            close(self.kvm_fd);
        }
    }
}

pub struct Vcpu {
    vcpu_fd: i32,
    gic_fd: i32,
    run_ptr: *mut u8,
    run_len: usize,
    has_ptrauth: bool,
}

impl Vcpu {
    pub fn create(vm: &Vm) -> Result<Self, String> {
        let mmap_size = unsafe { ioctl(vm.kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0usize) };
        if mmap_size <= 0 {
            return Err(last_err("KVM_GET_VCPU_MMAP_SIZE"));
        }
        let vcpu_fd = unsafe { ioctl(vm.vm_fd, KVM_CREATE_VCPU, 0usize) };
        if vcpu_fd < 0 {
            return Err(last_err("KVM_CREATE_VCPU"));
        }
        let mut init = KvmVcpuInit {
            target: 0,
            features: [0; 7],
        };
        if unsafe { ioctl(vm.vm_fd, KVM_ARM_PREFERRED_TARGET, &mut init) } < 0 {
            unsafe { close(vcpu_fd) };
            return Err(last_err("KVM_ARM_PREFERRED_TARGET"));
        }
        init.features[0] =
            KVM_ARM_VCPU_PSCI_0_2 | KVM_ARM_VCPU_PTRAUTH_ADDRESS | KVM_ARM_VCPU_PTRAUTH_GENERIC;
        let mut has_ptrauth = true;
        if unsafe { ioctl(vcpu_fd, KVM_ARM_VCPU_INIT, &init) } < 0 {
            init.features[0] = KVM_ARM_VCPU_PSCI_0_2;
            has_ptrauth = false;
            if unsafe { ioctl(vcpu_fd, KVM_ARM_VCPU_INIT, &init) } < 0 {
                unsafe { close(vcpu_fd) };
                return Err(last_err("KVM_ARM_VCPU_INIT"));
            }
        }
        vm.finalize_gic()?;

        let run_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                mmap_size as usize,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                vcpu_fd,
                0,
            )
        };
        if run_ptr == MAP_FAILED {
            unsafe { close(vcpu_fd) };
            return Err(last_err("mmap kvm_run"));
        }

        Ok(Self {
            vcpu_fd,
            gic_fd: vm.gic_fd.load(Ordering::Acquire),
            run_ptr: run_ptr.cast(),
            run_len: mmap_size as usize,
            has_ptrauth,
        })
    }

    #[inline]
    pub fn id(&self) -> HvVcpu {
        crate::lockdown::thread_id()
    }

    pub fn force_exit(ids: &[HvVcpu]) {
        for id in ids.iter().filter(|id| **id != 0) {
            crate::lockdown::signal_thread(*id, SIGUSR1);
        }
    }

    #[inline]
    pub fn run(&self) -> Result<HvExit, String> {
        let rc = unsafe { ioctl(self.vcpu_fd, KVM_RUN, 0usize) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                return Ok(HvExit::Canceled);
            }
            return Err(format!("KVM_RUN failed: {err}"));
        }
        unsafe {
            let reason = ptr::read_volatile(self.run_ptr.add(8) as *const u32);
            Ok(match reason {
                KVM_EXIT_MMIO => {
                    let ipa = ptr::read_volatile(self.run_ptr.add(32) as *const u64);
                    let mut buf = [0u8; 8];
                    ptr::copy_nonoverlapping(self.run_ptr.add(40), buf.as_mut_ptr(), 8);
                    let len = ptr::read_volatile(self.run_ptr.add(48) as *const u32) as u8;
                    let is_write = ptr::read_volatile(self.run_ptr.add(52)) != 0;
                    HvExit::Mmio {
                        ipa,
                        len,
                        is_write,
                        val: u64::from_le_bytes(buf),
                    }
                }
                KVM_EXIT_SYSTEM_EVENT | KVM_EXIT_SHUTDOWN => HvExit::SystemOff,
                KVM_EXIT_INTR => HvExit::Canceled,
                KVM_EXIT_ARM_NISV => {
                    let esr_iss = ptr::read_volatile(self.run_ptr.add(32) as *const u64);
                    let fault_ipa = ptr::read_volatile(self.run_ptr.add(40) as *const u64);
                    HvExit::Exception {
                        syndrome: esr_iss,
                        virtual_address: 0,
                        physical_address: fault_ipa,
                    }
                }
                _ => HvExit::Unknown,
            })
        }
    }

    #[inline]
    pub fn finish_mmio_read(&self, val: u64) {
        let b = val.to_le_bytes();
        unsafe {
            ptr::copy_nonoverlapping(b.as_ptr(), self.run_ptr.add(40), 8);
        }
    }

    fn one_reg_get_u64(&self, id: u64) -> Result<u64, String> {
        let mut val = 0u64;
        let reg = KvmOneReg {
            id,
            addr: (&mut val as *mut u64) as u64,
        };
        if unsafe { ioctl(self.vcpu_fd, KVM_GET_ONE_REG, &reg) } < 0 {
            return Err(last_err(&format!("KVM_GET_ONE_REG 0x{id:x}")));
        }
        Ok(val)
    }

    fn one_reg_set_u64(&self, id: u64, mut val: u64) -> Result<(), String> {
        let reg = KvmOneReg {
            id,
            addr: (&mut val as *mut u64) as u64,
        };
        if unsafe { ioctl(self.vcpu_fd, KVM_SET_ONE_REG, &reg) } < 0 {
            return Err(last_err(&format!("KVM_SET_ONE_REG 0x{id:x}")));
        }
        Ok(())
    }

    fn reg_id_and_is_u32(reg: HvReg) -> (u64, bool) {
        match reg {
            HvReg::Pc => (core_reg_id(64, KVM_REG_SIZE_U64), false),
            HvReg::Cpsr => (core_reg_id(66, KVM_REG_SIZE_U64), false),
            HvReg::Fpsr => (core_reg_id(210, KVM_REG_SIZE_U32), true),
            HvReg::Fpcr => (core_reg_id(211, KVM_REG_SIZE_U32), true),
            r => (core_reg_id((r as u64) * 2, KVM_REG_SIZE_U64), false),
        }
    }

    pub fn get_reg(&self, reg: HvReg) -> Result<u64, String> {
        let (id, is_u32) = Self::reg_id_and_is_u32(reg);
        if is_u32 {
            let mut val = 0u32;
            let r = KvmOneReg {
                id,
                addr: (&mut val as *mut u32) as u64,
            };
            if unsafe { ioctl(self.vcpu_fd, KVM_GET_ONE_REG, &r) } < 0 {
                return Err(last_err("KVM_GET_ONE_REG u32"));
            }
            Ok(val as u64)
        } else {
            self.one_reg_get_u64(id)
        }
    }

    pub fn set_reg(&self, reg: HvReg, val: u64) -> Result<(), String> {
        let (id, is_u32) = Self::reg_id_and_is_u32(reg);
        if is_u32 {
            let mut v = val as u32;
            let r = KvmOneReg {
                id,
                addr: (&mut v as *mut u32) as u64,
            };
            if unsafe { ioctl(self.vcpu_fd, KVM_SET_ONE_REG, &r) } < 0 {
                return Err(last_err("KVM_SET_ONE_REG u32"));
            }
            Ok(())
        } else {
            self.one_reg_set_u64(id, val)
        }
    }

    fn sysreg_id_for(reg: HvSysReg) -> u64 {
        match reg {
            HvSysReg::SpEl0 => core_reg_id(62, KVM_REG_SIZE_U64),
            HvSysReg::SpEl1 => core_reg_id(68, KVM_REG_SIZE_U64),
            HvSysReg::ElrEl1 => core_reg_id(70, KVM_REG_SIZE_U64),
            HvSysReg::SpsrEl1 => core_reg_id(72, KVM_REG_SIZE_U64),
            HvSysReg::CntvCvalEl0 => KVM_REG_ARM_TIMER_CVAL,
            other => sysreg_id(other as u16),
        }
    }

    fn is_ptrauth_reg(reg: HvSysReg) -> bool {
        matches!(
            reg,
            HvSysReg::ApiakeyloEl1
                | HvSysReg::ApiakeyhiEl1
                | HvSysReg::ApibkeyloEl1
                | HvSysReg::ApibkeyhiEl1
                | HvSysReg::ApdakeyloEl1
                | HvSysReg::ApdakeyhiEl1
                | HvSysReg::ApdbkeyloEl1
                | HvSysReg::ApdbkeyhiEl1
                | HvSysReg::ApgakeyloEl1
                | HvSysReg::ApgakeyhiEl1
        )
    }

    pub fn get_sys_reg(&self, reg: HvSysReg) -> Result<u64, String> {
        if !self.has_ptrauth && Self::is_ptrauth_reg(reg) {
            return Ok(0);
        }
        self.one_reg_get_u64(Self::sysreg_id_for(reg))
    }

    pub fn set_sys_reg(&self, reg: HvSysReg, val: u64) -> Result<(), String> {
        if !self.has_ptrauth && Self::is_ptrauth_reg(reg) {
            return Ok(());
        }
        if reg == HvSysReg::MpidrEl1 {
            // MPIDR_EL1 is fixed by vCPU topology on single-vCPU KVM
            return Ok(());
        }
        self.one_reg_set_u64(Self::sysreg_id_for(reg), val)
    }

    #[inline]
    pub fn set_vtimer_mask(&self, _masked: bool) -> Result<(), String> {
        Ok(())
    }

    #[inline]
    pub fn get_guest_cntvct(&self) -> Result<u64, String> {
        self.one_reg_get_u64(KVM_REG_ARM_TIMER_CNT)
    }

    pub fn gic_regs(&self) -> Option<Vec<u64>> {
        None
    }

    /// KVM takes the counter value itself, not an offset.
    pub fn vtimer_offset(guest_cntvct: u64) -> u64 {
        guest_cntvct
    }

    #[inline]
    pub fn set_vtimer_offset(&self, guest_cntvct: u64) -> Result<(), String> {
        self.one_reg_set_u64(KVM_REG_ARM_TIMER_CNT, guest_cntvct)
    }

    #[inline]
    pub fn pend_ppi(&self, _ppi_intid: u32) -> Result<(), String> {
        Ok(())
    }

    pub fn get_icc_reg(&self, reg: u16) -> Result<u64, String> {
        if self.gic_fd < 0 {
            return Ok(0);
        }
        let mut val = 0u64;
        let da = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS,
            attr: reg as u64,
            addr: (&mut val as *mut u64) as u64,
        };
        if unsafe { ioctl(self.gic_fd, KVM_GET_DEVICE_ATTR, &da) } < 0 {
            return Err(last_err(&format!("VGIC get ICC 0x{reg:x}")));
        }
        Ok(val)
    }

    pub fn set_icc_reg(&self, reg: u16, mut val: u64) -> Result<(), String> {
        if self.gic_fd < 0 {
            return Ok(());
        }
        let da = KvmDeviceAttr {
            flags: 0,
            group: KVM_DEV_ARM_VGIC_GRP_CPU_SYSREGS,
            attr: reg as u64,
            addr: (&mut val as *mut u64) as u64,
        };
        if unsafe { ioctl(self.gic_fd, KVM_SET_DEVICE_ATTR, &da) } < 0 {
            return Err(last_err(&format!("VGIC set ICC 0x{reg:x}")));
        }
        Ok(())
    }

    pub fn get_simd(&self, idx: u32) -> Result<[u8; 16], String> {
        let mut val = [0u8; 16];
        let reg = KvmOneReg {
            id: core_reg_id(82 + (idx as u64) * 4, KVM_REG_SIZE_U128),
            addr: val.as_mut_ptr() as u64,
        };
        if unsafe { ioctl(self.vcpu_fd, KVM_GET_ONE_REG, &reg) } < 0 {
            return Err(last_err("KVM_GET_ONE_REG simd"));
        }
        Ok(val)
    }

    pub fn set_simd(&self, idx: u32, mut val: [u8; 16]) -> Result<(), String> {
        let reg = KvmOneReg {
            id: core_reg_id(82 + (idx as u64) * 4, KVM_REG_SIZE_U128),
            addr: val.as_mut_ptr() as u64,
        };
        if unsafe { ioctl(self.vcpu_fd, KVM_SET_ONE_REG, &reg) } < 0 {
            return Err(last_err("KVM_SET_ONE_REG simd"));
        }
        Ok(())
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.run_ptr.cast(), self.run_len);
            close(self.vcpu_fd);
        }
    }
}
