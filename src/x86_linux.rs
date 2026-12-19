use std::ffi::c_void;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::ptr;
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::{Duration, Instant};

use crate::arena::{
    build_arena_page_list, read_raw_output, read_task_output, write_task_to_arena,
    write_task_to_arena_with_flags, RawOutput, TaskOutput, DOORBELL_BASE, DOORBELL_SIZE, DOORBELL_YIELD_OFF, INITRD_IPA,
    RAM_BASE_IPA,
};
use crate::host::{handle_fs_rpc, handle_net_rpc, Host};
use crate::mem::{host_page_kib, GuestMemory, KnownBlocks, SparseDelta};
use crate::net_proxy::{NetPolicy, NetProxy};

pub type ArchCpuSnapshot = X86Snapshot;

pub struct Turn {
    pub output: RawOutput,
    pub stats: LinuxStats,
    /// The guest is ready for another turn (else it has exited).
    pub yielded: bool,
    /// The turn reused the hot VM (no restore).
    pub hot: bool,
}

/// A checkpoint: what `WarmLinuxSlot::finish_checkpoint` takes from the VM after a turn.
pub struct Captured {
    pub cpu: ArchCpuSnapshot,
    pub delta: SparseDelta,
    /// Not used here (see `linux.rs`): KVM guests do not trap on their first writes.
    pub hot_pages: Option<Vec<u32>>,
}

pub fn write_hot_pages(_: &Path, _: &[u32]) {}

#[derive(Default)]
pub struct LinuxStats {
    pub vm_ms: f64,
    pub gic_ms: f64,
    pub load_ms: f64,
    pub vcpu_ms: f64,
    pub regs_ms: f64,
    pub first_msg_ms: Option<f64>,
    pub total_ms: f64,
    pub run_ms: f64,
    pub capture_ms: f64,
    pub exits: u64,
    pub tx_bytes: usize,
    pub dirty_pages: usize,
    pub resident_pages: usize,
    pub task_pa: u64,
}

const O_RDWR: i32 = 2;
const PROT_READ: i32 = 0x1;
const PROT_WRITE: i32 = 0x2;
const MAP_SHARED: i32 = 0x1;
const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
const SIGUSR1: i32 = 10;
const EINTR: i32 = 4;

const KVM_CREATE_VM: usize = 0x0000_ae01;
const KVM_GET_MSR_INDEX_LIST: usize = 0xc004_ae02;
const KVM_GET_VCPU_MMAP_SIZE: usize = 0x0000_ae04;
const KVM_GET_SUPPORTED_CPUID: usize = 0xc008_ae05;
const KVM_CREATE_VCPU: usize = 0x0000_ae41;
const KVM_SET_USER_MEMORY_REGION: usize = 0x4020_ae46;
const KVM_SET_TSS_ADDR: usize = 0x0000_ae47;
const KVM_SET_IDENTITY_MAP_ADDR: usize = 0x4008_ae48;
const KVM_CREATE_IRQCHIP: usize = 0x0000_ae60;
const KVM_IRQ_LINE: usize = 0x4008_ae61;
const KVM_GET_IRQCHIP: usize = 0xc208_ae62;
const KVM_SET_IRQCHIP: usize = 0x8208_ae63;
const KVM_CREATE_PIT2: usize = 0x4040_ae77;
const KVM_SET_CLOCK: usize = 0x4030_ae7b;
const KVM_GET_CLOCK: usize = 0x8030_ae7c;
const KVM_RUN: usize = 0x0000_ae80;
const KVM_GET_REGS: usize = 0x8090_ae81;
const KVM_SET_REGS: usize = 0x4090_ae82;
const KVM_GET_SREGS: usize = 0x8138_ae83;
const KVM_SET_SREGS: usize = 0x4138_ae84;
const KVM_GET_MSRS: usize = 0xc008_ae88;
const KVM_SET_MSRS: usize = 0x4008_ae89;
const KVM_GET_FPU: usize = 0x81a0_ae8c;
const KVM_SET_FPU: usize = 0x41a0_ae8d;
const KVM_GET_LAPIC: usize = 0x8400_ae8e;
const KVM_SET_LAPIC: usize = 0x4400_ae8f;
const KVM_SET_CPUID2: usize = 0x4008_ae90;
const KVM_GET_MP_STATE: usize = 0x8004_ae98;
const KVM_SET_MP_STATE: usize = 0x4004_ae99;
const KVM_SET_GUEST_DEBUG: usize = 0x4048_ae9b;
const KVM_GET_PIT2: usize = 0x8070_ae9f;
const KVM_SET_PIT2: usize = 0x4070_aea0;
const KVM_CHECK_EXTENSION: usize = 0x0000_ae03;
const KVM_GET_XSAVE: usize = 0x9000_aea4;
const KVM_SET_XSAVE: usize = 0x5000_aea5;
const KVM_GET_XCRS: usize = 0x8188_aea6;
const KVM_SET_XCRS: usize = 0x4188_aea7;
const KVM_GET_XSAVE2: usize = 0x9000_aecf;
const KVM_CAP_XSAVE2: usize = 208;

const KVM_EXIT_IO: u32 = 2;
const KVM_EXIT_DEBUG: u32 = 4;
const KVM_EXIT_HLT: u32 = 5;
const KVM_EXIT_MMIO: u32 = 6;
const KVM_EXIT_SHUTDOWN: u32 = 8;
const KVM_EXIT_INTR: u32 = 10;
const KVM_EXIT_SYSTEM_EVENT: u32 = 24;

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
struct KvmPitConfig {
    flags: u32,
    pad: [u32; 15],
}

#[repr(C)]
struct KvmIrqLevel {
    irq: u32,
    level: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmIrqchip {
    chip_id: u32,
    pad: u32,
    chip: [u8; 512],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmPitState2 {
    data: [u8; 112],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmClockData {
    clock: u64,
    flags: u32,
    pad0: u32,
    realtime: u64,
    host_tsc: u64,
    pad: [u32; 4],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmRegs {
    rax: u64,
    rbx: u64,
    rcx: u64,
    rdx: u64,
    rsi: u64,
    rdi: u64,
    rsp: u64,
    rbp: u64,
    r8: u64,
    r9: u64,
    r10: u64,
    r11: u64,
    r12: u64,
    r13: u64,
    r14: u64,
    r15: u64,
    rip: u64,
    rflags: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSegment {
    base: u64,
    limit: u32,
    selector: u16,
    typ: u8,
    present: u8,
    dpl: u8,
    db: u8,
    s: u8,
    l: u8,
    g: u8,
    avl: u8,
    unusable: u8,
    padding: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmDtable {
    base: u64,
    limit: u16,
    padding: [u16; 3],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmSregs {
    cs: KvmSegment,
    ds: KvmSegment,
    es: KvmSegment,
    fs: KvmSegment,
    gs: KvmSegment,
    ss: KvmSegment,
    tr: KvmSegment,
    ldt: KvmSegment,
    gdt: KvmDtable,
    idt: KvmDtable,
    cr0: u64,
    cr2: u64,
    cr3: u64,
    cr4: u64,
    cr8: u64,
    efer: u64,
    apic_base: u64,
    interrupt_bitmap: [u64; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmFpu {
    data: [u8; 416],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmXcrs {
    data: [u8; 392],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct KvmLapicState {
    regs: [u8; 1024],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmCpuidEntry2 {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [u32; 3],
}

#[repr(C)]
struct KvmCpuid2Buf {
    nent: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; 256],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmMsrEntry {
    index: u32,
    reserved: u32,
    data: u64,
}

#[repr(C)]
struct KvmMsrListBuf {
    nmsrs: u32,
    indices: [u32; 512],
}

#[repr(C)]
struct KvmMsrsBuf {
    nmsrs: u32,
    pad: u32,
    entries: [KvmMsrEntry; 512],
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

#[repr(C)]
struct KvmGuestDebug {
    control: u32,
    pad: u32,
    debugreg: [u64; 8],
}

fn install_signal() {
    SIG_ONCE.call_once(|| unsafe {
        let _ = signal(SIGUSR1, noop_sig_handler as *const () as usize);
        let _ = siginterrupt(SIGUSR1, 1);
    });
}

fn last_err(op: &str) -> String {
    format!("{op} failed: {}", std::io::Error::last_os_error())
}

#[derive(Clone, Default)]
struct Com1 {
    ier: u8,
    lcr: u8,
    mcr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_pending: bool,
    tx_bytes: usize,
    saw_output: bool,
}

impl Com1 {
    fn from_regs(regs: [u8; 7]) -> Self {
        Self {
            ier: regs[0],
            lcr: regs[1],
            mcr: regs[2],
            scr: regs[3],
            dll: regs[4],
            dlm: regs[5],
            thre_pending: regs[6] != 0,
            tx_bytes: 0,
            saw_output: false,
        }
    }

    fn regs(&self) -> [u8; 7] {
        [
            self.ier,
            self.lcr,
            self.mcr,
            self.scr,
            self.dll,
            self.dlm,
            u8::from(self.thre_pending),
        ]
    }

    fn irq_pending(&self) -> bool {
        self.thre_pending && (self.ier & 0x02) != 0
    }

    fn read(&mut self, reg: u16) -> u8 {
        let dlab = (self.lcr & 0x80) != 0;
        match reg {
            0 if dlab => self.dll,
            0 => 0,
            1 if dlab => self.dlm,
            1 => self.ier,
            2 => {
                if self.irq_pending() {
                    self.thre_pending = false;
                    0xc2
                } else {
                    0xc1
                }
            }
            3 => self.lcr,
            4 => self.mcr,
            5 => 0x60, // THRE | TEMT
            6 => 0xb0,
            7 => self.scr,
            _ => 0,
        }
    }

    fn write(&mut self, reg: u16, val: u8, quiet: bool) {
        let dlab = (self.lcr & 0x80) != 0;
        match reg {
            0 if dlab => self.dll = val,
            0 => {
                self.tx_bytes += 1;
                self.saw_output = true;
                self.thre_pending = true;
                if !quiet {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&[val]);
                    if val == b'\n' {
                        let _ = out.flush();
                    }
                }
            }
            1 if dlab => self.dlm = val,
            1 => {
                self.ier = val;
                if (val & 0x02) != 0 {
                    self.thre_pending = true;
                }
            }
            2 => {}
            3 => self.lcr = val,
            4 => self.mcr = val,
            7 => self.scr = val,
            _ => {}
        }
    }
}

struct KvmX86 {
    kvm_fd: i32,
    vm_fd: i32,
    vcpu_fd: i32,
    run_ptr: *mut u8,
    run_len: usize,
}

impl KvmX86 {
    fn create(ram_opt: Option<&GuestMemory>, ram_size: usize) -> Result<Self, String> {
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
        if unsafe { ioctl(vm_fd, KVM_SET_TSS_ADDR, 0xfffb_d000usize) } < 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_SET_TSS_ADDR"));
        }
        let id_addr: u64 = 0xfffb_c000;
        if unsafe { ioctl(vm_fd, KVM_SET_IDENTITY_MAP_ADDR, &id_addr) } < 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_SET_IDENTITY_MAP_ADDR"));
        }
        if unsafe { ioctl(vm_fd, KVM_CREATE_IRQCHIP, 0usize) } < 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_CREATE_IRQCHIP"));
        }
        let pit_cfg = KvmPitConfig {
            flags: 0,
            pad: [0; 15],
        };
        if unsafe { ioctl(vm_fd, KVM_CREATE_PIT2, &pit_cfg) } < 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_CREATE_PIT2"));
        }

        if let Some(ram) = ram_opt {
            let reg = KvmUserspaceMemoryRegion {
                slot: 0,
                flags: 0,
                guest_phys_addr: RAM_BASE_IPA,
                memory_size: ram_size as u64,
                userspace_addr: ram.as_ptr() as u64,
            };
            if unsafe { ioctl(vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) } < 0 {
                unsafe {
                    close(vm_fd);
                    close(kvm_fd);
                }
                return Err(last_err("KVM_SET_USER_MEMORY_REGION"));
            }
        }

        let mmap_size = unsafe { ioctl(kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0usize) };
        if mmap_size <= 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_GET_VCPU_MMAP_SIZE"));
        }
        let vcpu_fd = unsafe { ioctl(vm_fd, KVM_CREATE_VCPU, 0usize) };
        if vcpu_fd < 0 {
            unsafe {
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_CREATE_VCPU"));
        }

        let mut cpuid = KvmCpuid2Buf {
            nent: 256,
            padding: 0,
            entries: [KvmCpuidEntry2::default(); 256],
        };
        if unsafe { ioctl(kvm_fd, KVM_GET_SUPPORTED_CPUID, &mut cpuid) } < 0 {
            unsafe {
                close(vcpu_fd);
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_GET_SUPPORTED_CPUID"));
        }
        for e in &mut cpuid.entries[..cpuid.nent.min(256) as usize] {
            if e.function == 1 {
                e.ecx |= 1 << 31; // hypervisor bit
            }
        }
        if unsafe { ioctl(vcpu_fd, KVM_SET_CPUID2, &cpuid) } < 0 {
            unsafe {
                close(vcpu_fd);
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("KVM_SET_CPUID2"));
        }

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
            unsafe {
                close(vcpu_fd);
                close(vm_fd);
                close(kvm_fd);
            }
            return Err(last_err("mmap kvm_run"));
        }

        Ok(Self {
            kvm_fd,
            vm_fd,
            vcpu_fd,
            run_ptr: run_ptr.cast(),
            run_len: mmap_size as usize,
        })
    }

    fn map_ram(&self, ram: &GuestMemory) -> Result<(), String> {
        let reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: RAM_BASE_IPA,
            memory_size: ram.len() as u64,
            userspace_addr: ram.as_ptr() as u64,
        };
        if unsafe { ioctl(self.vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) } < 0 {
            return Err(last_err("KVM_SET_USER_MEMORY_REGION map"));
        }
        Ok(())
    }

    fn unmap_ram(&self) {
        let reg = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: RAM_BASE_IPA,
            memory_size: 0,
            userspace_addr: 0,
        };
        let _ = unsafe { ioctl(self.vm_fd, KVM_SET_USER_MEMORY_REGION, &reg) };
    }

    fn set_irq(&self, irq: u32, level: bool) -> Result<(), String> {
        let lvl = KvmIrqLevel {
            irq,
            level: u32::from(level),
        };
        if unsafe { ioctl(self.vm_fd, KVM_IRQ_LINE, &lvl) } < 0 {
            return Err(last_err("KVM_IRQ_LINE"));
        }
        Ok(())
    }

    fn force_exit(thread_id: u64) {
        crate::lockdown::signal_thread(thread_id, SIGUSR1);
    }
}

impl Drop for KvmX86 {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.run_ptr.cast(), self.run_len);
            close(self.vcpu_fd);
            close(self.vm_fd);
            close(self.kvm_fd);
        }
    }
}

const X86_SNAP_MAGIC: &[u8; 8] = b"NVX86_02";

#[derive(Clone)]
pub struct X86Snapshot {
    ram_size: u64,
    task_pa: u64,
    com1: [u8; 7],
    prev_irq: bool,
    clock: KvmClockData,
    irqchips: [KvmIrqchip; 3],
    pit: KvmPitState2,
    lapic: KvmLapicState,
    sregs: KvmSregs,
    regs: KvmRegs,
    fpu: KvmFpu,
    xcrs: KvmXcrs,
    xsave: Vec<u8>,
    msrs: Vec<KvmMsrEntry>,
}

impl X86Snapshot {
    fn capture(kvm: &KvmX86, ram_size: u64, task_pa: u64, com1: [u8; 7], prev_irq: bool) -> Result<Self, String> {
        let mut clock = KvmClockData {
            clock: 0,
            flags: 0,
            pad0: 0,
            realtime: 0,
            host_tsc: 0,
            pad: [0; 4],
        };
        if unsafe { ioctl(kvm.vm_fd, KVM_GET_CLOCK, &mut clock) } < 0 {
            return Err(last_err("KVM_GET_CLOCK"));
        }
        let mut irqchips = [KvmIrqchip {
            chip_id: 0,
            pad: 0,
            chip: [0; 512],
        }; 3];
        for id in 0..3u32 {
            irqchips[id as usize].chip_id = id;
            if unsafe { ioctl(kvm.vm_fd, KVM_GET_IRQCHIP, &mut irqchips[id as usize]) } < 0 {
                return Err(last_err("KVM_GET_IRQCHIP"));
            }
        }
        let mut pit = KvmPitState2 { data: [0; 112] };
        if unsafe { ioctl(kvm.vm_fd, KVM_GET_PIT2, &mut pit) } < 0 {
            return Err(last_err("KVM_GET_PIT2"));
        }
        let mut lapic = KvmLapicState { regs: [0; 1024] };
        if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_LAPIC, &mut lapic) } < 0 {
            return Err(last_err("KVM_GET_LAPIC"));
        }
        let mut sregs = KvmSregs::default();
        if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
            return Err(last_err("KVM_GET_SREGS"));
        }
        let mut regs = KvmRegs::default();
        if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_REGS, &mut regs) } < 0 {
            return Err(last_err("KVM_GET_REGS"));
        }
        let mut fpu = KvmFpu { data: [0; 416] };
        if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_FPU, &mut fpu) } < 0 {
            return Err(last_err("KVM_GET_FPU"));
        }
        let mut xcrs = KvmXcrs { data: [0; 392] };
        let _ = unsafe { ioctl(kvm.vcpu_fd, KVM_GET_XCRS, &mut xcrs) };
        let xsave_ext = unsafe { ioctl(kvm.vm_fd, KVM_CHECK_EXTENSION, KVM_CAP_XSAVE2) };
        let xsave_sz = if xsave_ext > 4096 { xsave_ext as usize } else { 4096 };
        let mut xsave = vec![0u8; xsave_sz];
        if xsave_ext > 0 {
            if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_XSAVE2, xsave.as_mut_ptr()) } < 0 {
                xsave.clear();
            }
        } else if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_XSAVE, xsave.as_mut_ptr()) } < 0 {
            xsave.clear();
        }

        let mut list = KvmMsrListBuf {
            nmsrs: 512,
            indices: [0; 512],
        };
        let mut msrs = Vec::new();
        if unsafe { ioctl(kvm.kvm_fd, KVM_GET_MSR_INDEX_LIST, &mut list) } >= 0 {
            let n = (list.nmsrs as usize).min(512);
            for &idx in &list.indices[..n] {
                let mut buf = KvmMsrsBuf {
                    nmsrs: 1,
                    pad: 0,
                    entries: [KvmMsrEntry::default(); 512],
                };
                buf.entries[0].index = idx;
                if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_MSRS, &mut buf) } == 1
                    && unsafe { ioctl(kvm.vcpu_fd, KVM_SET_MSRS, &buf) } == 1
                {
                    msrs.push(buf.entries[0]);
                }
            }
        }

        Ok(Self {
            ram_size,
            task_pa,
            com1,
            prev_irq,
            clock,
            irqchips,
            pit,
            lapic,
            sregs,
            regs,
            fpu,
            xcrs,
            xsave,
            msrs,
        })
    }

    fn restore(&self, kvm: &KvmX86) -> Result<(), String> {
        let mut clk = self.clock;
        clk.flags = 0;
        let _ = unsafe { ioctl(kvm.vm_fd, KVM_SET_CLOCK, &clk) };
        for chip in &self.irqchips {
            if unsafe { ioctl(kvm.vm_fd, KVM_SET_IRQCHIP, chip) } < 0 {
                return Err(last_err("KVM_SET_IRQCHIP"));
            }
        }
        if unsafe { ioctl(kvm.vm_fd, KVM_SET_PIT2, &self.pit) } < 0 {
            return Err(last_err("KVM_SET_PIT2"));
        }
        if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_LAPIC, &self.lapic) } < 0 {
            return Err(last_err("KVM_SET_LAPIC"));
        }
        if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_SREGS, &self.sregs) } < 0 {
            return Err(last_err("KVM_SET_SREGS"));
        }
        let _ = unsafe { ioctl(kvm.vcpu_fd, KVM_SET_XCRS, &self.xcrs) };
        if !self.xsave.is_empty() {
            if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_XSAVE, self.xsave.as_ptr()) } < 0 {
                return Err(last_err("KVM_SET_XSAVE"));
            }
        } else if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_FPU, &self.fpu) } < 0 {
            return Err(last_err("KVM_SET_FPU"));
        }
        if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_REGS, &self.regs) } < 0 {
            return Err(last_err("KVM_SET_REGS"));
        }
        if !self.msrs.is_empty() {
            let mut off = 0usize;
            while off < self.msrs.len() {
                let take = (self.msrs.len() - off).min(512);
                let mut buf = KvmMsrsBuf {
                    nmsrs: take as u32,
                    pad: 0,
                    entries: [KvmMsrEntry::default(); 512],
                };
                buf.entries[..take].copy_from_slice(&self.msrs[off..off + take]);
                let rc = unsafe { ioctl(kvm.vcpu_fd, KVM_SET_MSRS, &buf) };
                if rc < 0 {
                    return Err(last_err("KVM_SET_MSRS"));
                }
                off += take;
            }
        }
        Ok(())
    }

    pub fn save_state_file(&self, state_path: &Path) -> Result<(), String> {
        if let Some(parent) = state_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        fs::write(state_path, self.to_bytes()).map_err(|e| format!("write {}: {e}", state_path.display()))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8192);
        b.extend_from_slice(X86_SNAP_MAGIC);
        b.extend_from_slice(&self.ram_size.to_le_bytes());
        b.extend_from_slice(&self.task_pa.to_le_bytes());
        b.extend_from_slice(&self.com1);
        b.push(u8::from(self.prev_irq));
        fn push_pod<T>(v: &mut Vec<u8>, x: &T) {
            let s = unsafe { core::slice::from_raw_parts((x as *const T).cast::<u8>(), size_of::<T>()) };
            v.extend_from_slice(s);
        }
        push_pod(&mut b, &self.clock);
        for c in &self.irqchips {
            push_pod(&mut b, c);
        }
        push_pod(&mut b, &self.pit);
        push_pod(&mut b, &self.lapic);
        push_pod(&mut b, &self.sregs);
        push_pod(&mut b, &self.regs);
        push_pod(&mut b, &self.fpu);
        push_pod(&mut b, &self.xcrs);
        b.extend_from_slice(&(self.xsave.len() as u32).to_le_bytes());
        b.extend_from_slice(&self.xsave);
        b.extend_from_slice(&(self.msrs.len() as u32).to_le_bytes());
        for m in &self.msrs {
            push_pod(&mut b, m);
        }
        b
    }

    fn save_dir(&self, dir: &Path, ram: &[u8]) -> Result<(), String> {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        self.save_state_file(&dir.join("snap.state"))?;
        crate::mem::write_sparse(&dir.join("snap.mem"), ram)
    }

    pub fn load_state_file(state_path: &Path) -> Result<Self, String> {
        Self::from_bytes(&fs::read(state_path).map_err(|e| format!("read {}: {e}", state_path.display()))?)
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        if b.len() < 32 || &b[0..8] != X86_SNAP_MAGIC {
            return Err("invalid x86 snapshot magic".to_string());
        }
        let mut o = 8usize;
        fn take<'a>(buf: &'a [u8], p: &mut usize, n: usize) -> Result<&'a [u8], String> {
            let end = p.checked_add(n).ok_or("x86 snapshot offset overflow")?;
            let s = buf.get(*p..end).ok_or("truncated x86 snap.state")?;
            *p = end;
            Ok(s)
        }
        let read_u64 = |buf: &[u8], p: &mut usize| -> Result<u64, String> {
            Ok(u64::from_le_bytes(take(buf, p, 8)?.try_into().unwrap()))
        };
        let ram_size = read_u64(b, &mut o)?;
        let task_pa = read_u64(b, &mut o)?;
        let mut com1 = [0u8; 7];
        com1.copy_from_slice(take(b, &mut o, 7)?);
        let prev_irq = take(b, &mut o, 1)?[0] != 0;

        unsafe fn take_pod<T: Copy>(buf: &[u8], p: &mut usize) -> Result<T, String> {
            let sz = size_of::<T>();
            let s = take(buf, p, sz)?;
            Ok(ptr::read_unaligned(s.as_ptr().cast::<T>()))
        }

        let (clock, irqchips, pit, lapic, sregs, regs, fpu, xcrs, xsave, msrs) = unsafe {
            let clock: KvmClockData = take_pod(b, &mut o)?;
            let irqchips = [
                take_pod::<KvmIrqchip>(b, &mut o)?,
                take_pod::<KvmIrqchip>(b, &mut o)?,
                take_pod::<KvmIrqchip>(b, &mut o)?,
            ];
            let pit: KvmPitState2 = take_pod(b, &mut o)?;
            let lapic: KvmLapicState = take_pod(b, &mut o)?;
            let sregs: KvmSregs = take_pod(b, &mut o)?;
            let regs: KvmRegs = take_pod(b, &mut o)?;
            let fpu: KvmFpu = take_pod(b, &mut o)?;
            let xcrs: KvmXcrs = take_pod(b, &mut o)?;
            let xsave_len = u32::from_le_bytes(take(b, &mut o, 4)?.try_into().unwrap()) as usize;
            if xsave_len > 65536 {
                return Err(format!("x86 snapshot xsave_len {xsave_len} exceeds limit"));
            }
            let xsave = take(b, &mut o, xsave_len)?.to_vec();
            let nmsrs = u32::from_le_bytes(take(b, &mut o, 4)?.try_into().unwrap()) as usize;
            if nmsrs > 4096 {
                return Err(format!("x86 snapshot nmsrs {nmsrs} exceeds limit"));
            }
            let mut msrs = Vec::with_capacity(nmsrs);
            for _ in 0..nmsrs {
                msrs.push(take_pod::<KvmMsrEntry>(b, &mut o)?);
            }
            (clock, irqchips, pit, lapic, sregs, regs, fpu, xcrs, xsave, msrs)
        };

        Ok(Self {
            ram_size,
            task_pa,
            com1,
            prev_irq,
            clock,
            irqchips,
            pit,
            lapic,
            sregs,
            regs,
            fpu,
            xcrs,
            xsave,
            msrs,
        })
    }

    fn load_dir(dir: &Path) -> Result<(Self, File), String> {
        let snap = Self::load_state_file(&dir.join("snap.state"))?;
        let mem_file = File::open(dir.join("snap.mem")).map_err(|e| format!("open snap.mem: {e}"))?;
        Ok((snap, mem_file))
    }
}

fn setup_bzimage(
    ram: &mut [u8],
    bz: &[u8],
    initrd: Option<&[u8]>,
    bootargs: &str,
) -> Result<u64, String> {
    if bz.len() < 0x260 || &bz[0x202..0x206] != b"HdrS" {
        return Err("invalid x86_64 bzImage (missing HdrS)".to_string());
    }
    let setup_sects = if bz[0x1f1] == 0 { 4 } else { bz[0x1f1] as usize };
    let payload_off = (setup_sects + 1) * 512;
    let code32_start = u32::from_le_bytes(bz[0x214..0x218].try_into().unwrap()) as u64;
    let entry_64 = code32_start + 0x200;

    let kslice = &bz[payload_off..];
    let dst_off = code32_start as usize;
    if dst_off + kslice.len() > ram.len() {
        return Err("bzImage exceeds RAM".to_string());
    }
    ram[dst_off..dst_off + kslice.len()].copy_from_slice(kslice);

    let (initrd_addr, initrd_len) = if let Some(rd) = initrd {
        let rd_off = INITRD_IPA as usize;
        if rd_off + rd.len() > ram.len() {
            return Err("initrd exceeds RAM".to_string());
        }
        ram[rd_off..rd_off + rd.len()].copy_from_slice(rd);
        (INITRD_IPA as u32, rd.len() as u32)
    } else {
        (0u32, 0u32)
    };

    // Write kernel cmdline at 0x20000
    let cmd_off = 0x20000usize;
    let cb = bootargs.as_bytes();
    ram[cmd_off..cmd_off + cb.len()].copy_from_slice(cb);
    ram[cmd_off + cb.len()] = 0;

    // Zero-page boot_params at 0x7000
    let zp = 0x7000usize;
    ram[zp..zp + 4096].fill(0);
    let hdr_end = (0x202 + bz[0x201] as usize).min(0x290).min(bz.len());
    ram[zp + 0x1f1..zp + hdr_end].copy_from_slice(&bz[0x1f1..hdr_end]);
    ram[zp + 0x210] = 0xff; // type_of_loader = undefined
    ram[zp + 0x211] |= 0x81; // LOADED_HIGH | CAN_USE_HEAP
    ram[zp + 0x218..zp + 0x21c].copy_from_slice(&initrd_addr.to_le_bytes());
    ram[zp + 0x21c..zp + 0x220].copy_from_slice(&initrd_len.to_le_bytes());
    ram[zp + 0x228..zp + 0x22c].copy_from_slice(&(cmd_off as u32).to_le_bytes());
    ram[zp + 0x238..zp + 0x23c].copy_from_slice(&(cb.len() as u32).to_le_bytes());

    // E820 memory map: 0..0x9fc00 and 0x100000..ram.len()
    ram[zp + 0x1e8] = 2;
    let write_e820 = |buf: &mut [u8], idx: usize, addr: u64, size: u64, typ: u32| {
        let base = zp + 0x2d0 + idx * 20;
        buf[base..base + 8].copy_from_slice(&addr.to_le_bytes());
        buf[base + 8..base + 16].copy_from_slice(&size.to_le_bytes());
        buf[base + 16..base + 20].copy_from_slice(&typ.to_le_bytes());
    };
    write_e820(ram, 0, 0, 0x9fc00, 1);
    write_e820(ram, 1, 0x100000, (ram.len() - 0x100000) as u64, 1);

    // GDT at 0x500: __BOOT_CS = 0x10, __BOOT_DS = 0x18 (Linux 64-bit boot protocol), TSS = 0x20
    let gdt = 0x500usize;
    let gdt_entries: [u64; 5] = [
        0,
        0,
        0x00af_9a00_0000_ffff, // 0x10 __BOOT_CS (64-bit exec/read)
        0x00cf_9200_0000_ffff, // 0x18 __BOOT_DS (flat read/write)
        0x0000_8b00_0000_0067, // 0x20 32-bit busy TSS
    ];
    for (i, e) in gdt_entries.iter().enumerate() {
        ram[gdt + i * 8..gdt + i * 8 + 8].copy_from_slice(&e.to_le_bytes());
    }

    // Identity 4-level page tables at 0x9000..0xc000 covering 0..1 GiB (2 MiB pages)
    ram[0x9000..0xc000].fill(0);
    ram[0x9000..0x9008].copy_from_slice(&0xa003u64.to_le_bytes());
    ram[0xa000..0xa008].copy_from_slice(&0xb003u64.to_le_bytes());
    for i in 0..512u64 {
        let entry = (i << 21) | 0x83; // P | RW | PS
        let off = 0xb000 + (i as usize) * 8;
        ram[off..off + 8].copy_from_slice(&entry.to_le_bytes());
    }

    Ok(entry_64)
}

fn configure_boot_vcpu(kvm: &KvmX86, entry_64: u64) -> Result<(), String> {
    let mut sregs = KvmSregs::default();
    if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_SREGS, &mut sregs) } < 0 {
        return Err(last_err("KVM_GET_SREGS boot"));
    }
    let code_seg = KvmSegment {
        base: 0,
        limit: 0xffff_ffff,
        selector: 0x10,
        typ: 0xb,
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: 1,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    let data_seg = KvmSegment {
        base: 0,
        limit: 0xffff_ffff,
        selector: 0x18,
        typ: 0x3,
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.tr = KvmSegment {
        base: 0,
        limit: 0xffff,
        selector: 0x20,
        typ: 0xb,
        present: 1,
        dpl: 0,
        db: 0,
        s: 0,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    };
    sregs.gdt = KvmDtable {
        base: 0x500,
        limit: 0x27,
        padding: [0; 3],
    };
    sregs.cr0 = 0x8005_0033; // PG | AM | WP | NE | ET | MP | PE
    sregs.cr3 = 0x9000;
    sregs.cr4 = 0x20; // PAE
    sregs.efer = 0x501; // LMA | LME | SCE

    if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_SREGS, &sregs) } < 0 {
        return Err(last_err("KVM_SET_SREGS boot"));
    }

    let mut regs = KvmRegs::default();
    regs.rip = entry_64;
    regs.rsi = 0x7000;
    regs.rsp = 0x8ff0;
    regs.rflags = 0x2;
    if unsafe { ioctl(kvm.vcpu_fd, KVM_SET_REGS, &regs) } < 0 {
        return Err(last_err("KVM_SET_REGS boot"));
    }
    let mut mp: u32 = 0;
    if unsafe { ioctl(kvm.vcpu_fd, KVM_GET_MP_STATE, &mut mp) } == 0 && mp != 0 {
        eprintln!("[x86] initial mp_state was {mp}, forcing RUNNABLE (0)");
        let zero: u32 = 0;
        let _ = unsafe { ioctl(kvm.vcpu_fd, KVM_SET_MP_STATE, &zero) };
    }
    if std::env::var("NV_X86_DBG").is_ok() {
        let dbg = KvmGuestDebug {
            control: 0x0000_0003, // KVM_GUESTDBG_ENABLE | KVM_GUESTDBG_SINGLESTEP
            pad: 0,
            debugreg: [0; 8],
        };
        let rc = unsafe { ioctl(kvm.vcpu_fd, KVM_SET_GUEST_DEBUG, &dbg) };
        eprintln!("[x86] KVM_SET_GUEST_DEBUG rc={rc} mp={mp}");
    }
    Ok(())
}

fn run_x86_loop(
    kvm: &KvmX86,
    ram: &mut GuestMemory,
    arena_pages: &[u64],
    host: &mut dyn Host,
    com1: &mut Com1,
    mut prev_irq: bool,
    t0: Instant,
    snap_out_dir: Option<&Path>,
    quiet: bool,
) -> Result<(Option<Duration>, u64, i32, u64, bool), String> {
    let mut first_msg_at: Option<Duration> = None;
    let mut exits = 0u64;
    let mut task_pa = 0u64;

    let done_pair = Arc::new((Mutex::new(false), Condvar::new()));
    let wd_pair = Arc::clone(&done_pair);
    let tid = crate::lockdown::thread_id();
    let wd_handle = std::thread::spawn(move || {
        let (lock, cvar) = &*wd_pair;
        let mut left = crate::arena::turn_timeout();
        let Ok(mut done) = lock.lock() else { return };
        while !*done {
            match cvar.wait_timeout_while(done, left, |d| !*d) {
                Ok((g, _)) => done = g,
                Err(_) => return,
            }
            if !*done {
                KvmX86::force_exit(tid);
                // Again shortly, in case the vCPU was not in the guest just now.
                left = Duration::from_millis(50);
            }
        }
    });

    struct WatchdogGuard {
        pair: Arc<(Mutex<bool>, Condvar)>,
        handle: Option<std::thread::JoinHandle<()>>,
    }
    impl Drop for WatchdogGuard {
        fn drop(&mut self) {
            let (lock, cvar) = &*self.pair;
            if let Ok(mut done) = lock.lock() {
                *done = true;
                cvar.notify_all();
            }
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }
    let _guard = WatchdogGuard {
        pair: done_pair,
        handle: Some(wd_handle),
    };

    loop {
        let rc = unsafe { ioctl(kvm.vcpu_fd, KVM_RUN, 0usize) };
        exits += 1;
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                let mut regs = KvmRegs::default();
                let mut sregs = KvmSregs::default();
                unsafe {
                    let _ = ioctl(kvm.vcpu_fd, KVM_GET_REGS, &mut regs);
                    let _ = ioctl(kvm.vcpu_fd, KVM_GET_SREGS, &mut sregs);
                }
                return Err(format!(
                    "timeout/canceled after {:.1}ms (exits={exits}, rip=0x{:x}, rsp=0x{:x}, cr0=0x{:x}, cr2=0x{:x}, cr3=0x{:x}, efer=0x{:x}, tx={})",
                    t0.elapsed().as_secs_f64() * 1e3,
                    regs.rip,
                    regs.rsp,
                    sregs.cr0,
                    sregs.cr2,
                    sregs.cr3,
                    sregs.efer,
                    com1.tx_bytes
                ));
            }
            return Err(format!("KVM_RUN failed: {err}"));
        }

        let reason = unsafe { ptr::read_volatile(kvm.run_ptr.add(8) as *const u32) };
        match reason {
            KVM_EXIT_IO => unsafe {
                let dir = ptr::read_volatile(kvm.run_ptr.add(32));
                let size = ptr::read_volatile(kvm.run_ptr.add(33));
                let port = ptr::read_volatile(kvm.run_ptr.add(34) as *const u16);
                let count = ptr::read_volatile(kvm.run_ptr.add(36) as *const u32);
                let data_off = ptr::read_volatile(kvm.run_ptr.add(40) as *const u64) as usize;
                let data_ptr = kvm.run_ptr.add(data_off);

                if (0x3f8..=0x3ff).contains(&port) {
                    let reg = port - 0x3f8;
                    if dir == 1 {
                        for i in 0..count as usize {
                            com1.write(reg, *data_ptr.add(i * size as usize), quiet);
                        }
                        if first_msg_at.is_none() && com1.saw_output {
                            first_msg_at = Some(t0.elapsed());
                        }
                    } else {
                        let v = com1.read(reg);
                        ptr::write_bytes(data_ptr, 0, size as usize);
                        *data_ptr = v;
                    }
                    let irq = com1.irq_pending();
                    if irq != prev_irq {
                        kvm.set_irq(4, irq)?;
                        prev_irq = irq;
                    }
                } else if dir == 1 && (port == 0x64 || port == 0xcf9) {
                    let v = *data_ptr;
                    if (port == 0x64 && v == 0xfe) || (port == 0xcf9 && (v & 0x06) != 0) {
                        return Ok((first_msg_at, exits, 0, task_pa, false));
                    }
                } else if dir == 0 {
                    let fill = if (0xcf8..=0xcff).contains(&port) { 0xff } else { 0x00 };
                    ptr::write_bytes(data_ptr, fill, (size as usize) * (count as usize));
                }
            },
            KVM_EXIT_MMIO => unsafe {
                let ipa = ptr::read_volatile(kvm.run_ptr.add(32) as *const u64);
                let len = ptr::read_volatile(kvm.run_ptr.add(48) as *const u32);
                let is_write = ptr::read_volatile(kvm.run_ptr.add(52)) != 0;
                let mut buf = [0u8; 8];
                ptr::copy_nonoverlapping(kvm.run_ptr.add(40), buf.as_mut_ptr(), 8);
                let mask = match len {
                    1 => 0xffu32,
                    2 => 0xffffu32,
                    _ => 0xffff_ffffu32,
                };
                let wval = (u64::from_le_bytes(buf) as u32) & mask;

                if ipa >= DOORBELL_BASE && ipa < DOORBELL_BASE + DOORBELL_SIZE {
                    let off = ipa - DOORBELL_BASE;
                    if !is_write {
                        ptr::write_bytes(kvm.run_ptr.add(40), 0, 8);
                    } else if off == 0 {
                        if let Some(snap_dir) = snap_out_dir {
                            let snap = X86Snapshot::capture(
                                kvm,
                                ram.len() as u64,
                                task_pa,
                                com1.regs(),
                                prev_irq,
                            )?;
                            snap.save_dir(snap_dir, ram.as_slice())?;
                            return Ok((first_msg_at, exits, 0, task_pa, false));
                        }
                    } else if off == 8 {
                        return Ok((first_msg_at, exits, wval as i32, task_pa, false));
                    } else if off == crate::arena::DOORBELL_FS_OFF {
                        handle_fs_rpc(ram.as_mut_slice(), arena_pages, host, &mut |_, _, _| {})?;
                    } else if off == 16 {
                        handle_net_rpc(ram.as_mut_slice(), arena_pages, host, &mut |_, _, _| {})?;
                    } else if off == 20 {
                        task_pa = (task_pa & 0xffff_ffff_0000_0000) | (wval as u64);
                    } else if off == 24 {
                        task_pa = (task_pa & 0x0000_0000_ffff_ffff) | ((wval as u64) << 32);
                    } else if off == DOORBELL_YIELD_OFF {
                        return Ok((first_msg_at, exits, wval as i32, task_pa, true));
                    }
                } else if !is_write {
                    ptr::write_bytes(kvm.run_ptr.add(40), 0, 8);
                }
            },
            KVM_EXIT_SYSTEM_EVENT | KVM_EXIT_HLT => {
                return Ok((first_msg_at, exits, 0, task_pa, false));
            }
            KVM_EXIT_SHUTDOWN => {
                let (mut regs, mut sregs) = (KvmRegs::default(), KvmSregs::default());
                unsafe {
                    let _ = ioctl(kvm.vcpu_fd, KVM_GET_REGS, &mut regs);
                    let _ = ioctl(kvm.vcpu_fd, KVM_GET_SREGS, &mut sregs);
                }
                return Err(format!(
                    "the guest crashed (triple fault, exits={exits}, rip=0x{:x}, rsp=0x{:x}, cr2=0x{:x}, cr3=0x{:x})",
                    regs.rip, regs.rsp, sregs.cr2, sregs.cr3
                ));
            }
            KVM_EXIT_DEBUG => {
                let mut regs = KvmRegs::default();
                unsafe { let _ = ioctl(kvm.vcpu_fd, KVM_GET_REGS, &mut regs); }
                eprintln!("[x86 dbg] step#{exits} rip=0x{:x} rsp=0x{:x} rax=0x{:x} rsi=0x{:x}", regs.rip, regs.rsp, regs.rax, regs.rsi);
                if exits >= 8 {
                    let dbg = KvmGuestDebug { control: 0, pad: 0, debugreg: [0; 8] };
                    unsafe { let _ = ioctl(kvm.vcpu_fd, KVM_SET_GUEST_DEBUG, &dbg); }
                }
            }
            KVM_EXIT_INTR => {
                return Err(format!("KVM_EXIT_INTR after {:.1}ms", t0.elapsed().as_secs_f64() * 1e3));
            }
            other => {
                return Err(format!("unexpected x86 KVM exit reason {other}"));
            }
        }
    }
}

pub fn x86_selftest() -> Result<(), String> {
    let mut ram = GuestMemory::alloc_anon(2 * 1024 * 1024)?;
    {
        let s = ram.as_mut_slice();
        // GDT at 0x500
        let gdt: [u64; 5] = [0, 0, 0x00af_9a00_0000_ffff, 0x00cf_9200_0000_ffff, 0x0000_8b00_0000_0067];
        for (i, e) in gdt.iter().enumerate() {
            s[0x500 + i * 8..0x508 + i * 8].copy_from_slice(&e.to_le_bytes());
        }
        // Identity page tables 0..2 MiB at 0x9000..0xc000
        s[0x9000..0x9008].copy_from_slice(&0xa003u64.to_le_bytes());
        s[0xa000..0xa008].copy_from_slice(&0xb003u64.to_le_bytes());
        s[0xb000..0xb008].copy_from_slice(&0x0083u64.to_le_bytes());
        // 64-bit stub at 0x1000: mov dx, 0x3f8; mov al, 'X'; out dx, al; mov al, '\n'; out dx, al; mov dx, 0x64; mov al, 0xfe; out dx, al; hlt
        let code: &[u8] = &[
            0x66, 0xba, 0xf8, 0x03, // mov dx, 0x3f8
            0xb0, b'X',             // mov al, 'X'
            0xee,                   // out dx, al
            0xb0, b'\n',            // mov al, '\n'
            0xee,                   // out dx, al
            0x66, 0xba, 0x64, 0x00, // mov dx, 0x64
            0xb0, 0xfe,             // mov al, 0xfe
            0xee,                   // out dx, al
            0xf4,                   // hlt
        ];
        s[0x1000..0x1000 + code.len()].copy_from_slice(code);
    }
    let kvm = KvmX86::create(Some(&ram), ram.len())?;
    configure_boot_vcpu(&kvm, 0x1000)?;
    let mut com1 = Com1::default();
    let mut net = NetProxy::new(NetPolicy::DenyAll);
    let t0 = Instant::now();
    let (_, exits, _, _, _) = run_x86_loop(&kvm, &mut ram, &[], &mut net, &mut com1, false, t0, None, false)?;
    eprintln!("[x86-selftest] OK exits={exits} time={:.3}ms", t0.elapsed().as_secs_f64() * 1e3);
    Ok(())
}

pub fn boot_linux(
    image_path: &Path,
    initrd_path: Option<&Path>,
    bootargs: &str,
    snap_out_dir: Option<&Path>,
    quiet: bool,
    size: crate::arena::VmSize,
) -> Result<LinuxStats, String> {
    let mem_size = size.check(false)?;
    let image = fs::read(image_path).map_err(|e| format!("read {}: {e}", image_path.display()))?;
    let initrd_bytes = match initrd_path {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };

    let t0 = Instant::now();
    let mut ram = GuestMemory::alloc_anon(mem_size)?;
    let entry_64 = setup_bzimage(ram.as_mut_slice(), &image, initrd_bytes.as_deref(), bootargs)?;
    let t_load = t0.elapsed();

    let kvm = KvmX86::create(Some(&ram), ram.len())?;
    let t_vm = t0.elapsed();
    configure_boot_vcpu(&kvm, entry_64)?;
    let t_vcpu = t0.elapsed();

    let mut com1 = Com1::default();
    let mut net = NetProxy::new(NetPolicy::DenyAll);
    let (first_msg_at, exits, _rc, task_pa, _) =
        run_x86_loop(&kvm, &mut ram, &[], &mut net, &mut com1, false, t0, snap_out_dir, quiet)?;
    let (res, modp) = ram.resident_and_modified_pages();

    Ok(LinuxStats {
        vm_ms: (t_vm - t_load).as_secs_f64() * 1e3,
        gic_ms: 0.0,
        load_ms: t_load.as_secs_f64() * 1e3,
        vcpu_ms: (t_vcpu - t_vm).as_secs_f64() * 1e3,
        regs_ms: 0.0,
        first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
        total_ms: t0.elapsed().as_secs_f64() * 1e3,
        run_ms: 0.0,
        capture_ms: 0.0,
        exits,
        tx_bytes: com1.tx_bytes,
        dirty_pages: modp,
        resident_pages: res,
        task_pa,
    })
}

/// A VM kept live between turns: RAM mapped, vCPU parked at its yield point.
/// `at` is the checkpoint id whose state it holds.
struct HotWorld {
    at: u64,
    ram: GuestMemory,
    com1: Com1,
    prev_irq: bool,
    /// What differs from the base snapshot as of the last checkpoint.
    known: KnownBlocks,
    /// The checkpoint at `at` has not been taken yet (see `finish_checkpoint`).
    unfinished: bool,
}

pub struct TurnArgs<'a> {
    /// Checkpoint id the turn starts from. If the hot VM is parked there it is reused as is.
    pub at: u64,
    /// CPU state and memory of `at`, when the hot VM is elsewhere. Not needed for checkpoint
    /// 0, the base snapshot.
    pub restore: Option<(X86Snapshot, SparseDelta)>,
    pub mode: u64,
    pub flags: u64,
    pub cmd: &'a [u8],
    pub workspace_bundle: &'a [u8],
    /// Answers the guest's file and network requests.
    pub host: &'a mut dyn Host,
    /// Keep the VM hot afterwards, as checkpoint `pin_as`; `finish_checkpoint` then takes it.
    pub pin_as: Option<u64>,
    /// A soft turn (tunnel traffic): keep the VM hot at `at` without a checkpoint of its own.
    /// Its changes stay in the hot VM and land in the next real turn's checkpoint.
    pub soft: bool,
    /// `K=V` lines for this turn's environment (see `arena::ENV_OFF`).
    pub env: &'a str,
}

pub struct WarmLinuxSlot {
    snap: X86Snapshot,
    pages: Vec<u64>,
    mem_file: File,
    base_ro: GuestMemory,
    kvm: KvmX86,
    hot: Mutex<Option<HotWorld>>,
}

struct MapGuard<'a> {
    kvm: &'a KvmX86,
    armed: bool,
}

impl Drop for MapGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.kvm.unmap_ram();
        }
    }
}

impl WarmLinuxSlot {
    pub fn open(snap_dir: &Path) -> Result<Self, String> {
        let (snap, mem_file) = X86Snapshot::load_dir(snap_dir)?;
        let base_ro = GuestMemory::map_readonly_file(&mem_file, snap.ram_size as usize)?;
        let pages = build_arena_page_list(base_ro.as_slice(), snap.task_pa)?;
        let kvm = KvmX86::create(None, snap.ram_size as usize)?;
        Ok(Self { snap, pages, mem_file, base_ro, kvm, hot: Mutex::new(None) })
    }

    /// `open`, with the VM ready at the base snapshot (checkpoint 0) before the first turn asks.
    pub fn open_ready(snap_dir: &Path) -> Result<Self, String> {
        let slot = Self::open(snap_dir)?;
        let hot = slot.load(0, &slot.snap, None)?;
        *slot.hot.lock().unwrap() = Some(hot);
        Ok(slot)
    }

    /// Map guest RAM as of a checkpoint and load the CPU; the VM is then parked at `at`.
    fn load(&self, at: u64, cpu: &X86Snapshot, delta: Option<SparseDelta>) -> Result<HotWorld, String> {
        let mut ram = GuestMemory::map_cow_file(&self.mem_file, self.snap.ram_size as usize)?;
        if let Some(d) = &delta {
            d.apply(&mut ram)?;
        }
        self.kvm.map_ram(&ram)?;
        let mut guard = MapGuard { kvm: &self.kvm, armed: true };
        cpu.restore(&self.kvm)?;
        let _ = self.kvm.set_irq(4, cpu.prev_irq);
        guard.armed = false;
        let known = delta.map(|d| d.pages.into_iter().collect()).unwrap_or_default();
        Ok(HotWorld { at, ram, com1: Com1::from_regs(cpu.com1), prev_irq: cpu.prev_irq, known, unfinished: false })
    }

    /// Take checkpoint `at`, which the last turn ended in, once the turn's reply is out. The
    /// VM must still be parked there. KVM has no cheap per-page write trap, so what changed is
    /// found by comparing privately modified pages with what was known.
    pub fn finish_checkpoint(&self, at: u64) -> Result<Captured, String> {
        let mut g = self.hot.lock().unwrap();
        let Some(h) = g.as_mut().filter(|h| h.at == at && h.unfinished) else {
            return Err(format!("cannot finish checkpoint #{at}: the VM is not parked there"));
        };
        let cpu = X86Snapshot::capture(&self.kvm, h.ram.len() as u64, self.snap.task_pa, h.com1.regs(), h.prev_irq)?;
        let delta = SparseDelta::extract_incremental(&h.ram, &self.base_ro, &mut h.known);
        h.unfinished = false;
        Ok(Captured { cpu, delta, hot_pages: None })
    }

    fn evict_locked(&self, g: &mut Option<HotWorld>) {
        if g.take().is_some() {
            self.kvm.unmap_ram();
        }
    }

    /// Run one turn. Reuses the hot VM when it is parked at `a.at`; otherwise loads
    /// `a.restore` first.
    pub fn run_world_turn(&self, a: TurnArgs<'_>) -> Result<Turn, String> {
        let pin_as = if a.soft { Some(a.at) } else { a.pin_as };
        let mut g = self.hot.lock().unwrap();
        let t0 = Instant::now();
        if g.as_ref().is_some_and(|h| h.unfinished) {
            return Err("the last turn's checkpoint was not finished".to_string());
        }
        let reuse = matches!(g.as_ref(), Some(h) if h.at == a.at);
        let mut h = if reuse {
            g.take().unwrap()
        } else {
            self.evict_locked(&mut g);
            match a.restore {
                Some((cpu, delta)) => self.load(a.at, &cpu, Some(delta))?,
                None if a.at == 0 => self.load(0, &self.snap, None)?,
                None => return Err(format!("the VM is not parked at checkpoint #{}", a.at)),
            }
        };
        let mut guard = MapGuard { kvm: &self.kvm, armed: true };
        let t_load = t0.elapsed();
        write_task_to_arena_with_flags(h.ram.as_mut_slice(), &self.pages, a.mode, a.flags, a.cmd, a.workspace_bundle, a.env)?;
        let t_regs = t0.elapsed();

        let run_res = run_x86_loop(&self.kvm, &mut h.ram, &self.pages, a.host, &mut h.com1, h.prev_irq, t0, None, true);
        let t_run = t0.elapsed();
        let output = read_raw_output(h.ram.as_slice(), &self.pages);
        let (first_msg_at, exits, _rc, _, yielded) = run_res?;
        let tx_bytes = h.com1.tx_bytes;
        let mut dirty_pages = 0;
        if let (Some(id), true) = (pin_as, yielded) {
            guard.armed = false;
            h.prev_irq = h.com1.irq_pending();
            h.unfinished = !a.soft;
            h.at = id;
            *g = Some(h);
        } else {
            dirty_pages = h.ram.resident_and_modified_pages().1;
        }
        let stats = LinuxStats {
            load_ms: t_load.as_secs_f64() * 1e3,
            regs_ms: (t_regs - t_load).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            run_ms: (t_run - t_regs).as_secs_f64() * 1e3,
            capture_ms: (t0.elapsed() - t_run).as_secs_f64() * 1e3,
            exits,
            tx_bytes,
            dirty_pages,
            ..Default::default()
        };
        Ok(Turn { output, stats, yielded, hot: reuse })
    }

    pub fn ram_size(&self) -> usize {
        self.snap.ram_size as usize
    }

    /// Write the hot VM out as a base snapshot of its own (`pataka build`) to `mem`, a new
    /// sparse file of `ram_size`, and `state`.
    pub fn save_hot(&self, state: &File, mem: &File) -> Result<(), String> {
        let g = self.hot.lock().unwrap();
        let h = g.as_ref().ok_or("no running VM to save")?;
        let cpu = X86Snapshot::capture(&self.kvm, h.ram.len() as u64, self.snap.task_pa, h.com1.regs(), h.prev_irq)?;
        (&*state).write_all(&cpu.to_bytes()).and_then(|()| crate::mem::write_sparse_to(mem, h.ram.as_slice())).map_err(|e| format!("save snapshot: {e}"))
    }

    /// Stateless one-shot run from the base snapshot (`linux-bench`). Evicts the hot VM.
    pub fn run_task(&self, mode: u64, cmd: &[u8], env: &str, host: &mut dyn Host) -> Result<(TaskOutput, LinuxStats), String> {
        let mut g = self.hot.lock().unwrap();
        self.evict_locked(&mut g);
        let t0 = Instant::now();
        let mut ram = GuestMemory::map_cow_file(&self.mem_file, self.snap.ram_size as usize)?;
        write_task_to_arena(ram.as_mut_slice(), &self.pages, mode, cmd, &[], env)?;
        self.kvm.map_ram(&ram)?;
        let guard = MapGuard { kvm: &self.kvm, armed: true };
        let t_load = t0.elapsed();

        self.snap.restore(&self.kvm)?;
        let _ = self.kvm.set_irq(4, self.snap.prev_irq);
        let t_regs = t0.elapsed();

        let mut com1 = Com1::from_regs(self.snap.com1);
        let run_res = run_x86_loop(&self.kvm, &mut ram, &self.pages, host, &mut com1, self.snap.prev_irq, t0, None, true);
        let output = read_task_output(ram.as_slice(), &self.pages);
        let (res, modp) = ram.resident_and_modified_pages();
        drop(guard);

        let (first_msg_at, exits, _rc, _, _) = run_res?;
        let stats = LinuxStats {
            load_ms: t_load.as_secs_f64() * 1e3,
            regs_ms: (t_regs - t_load).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            exits,
            tx_bytes: com1.tx_bytes,
            dirty_pages: modp,
            resident_pages: res,
            ..Default::default()
        };
        Ok((output, stats))
    }
}

pub fn restore_linux_arena(
    snap_dir: &Path,
    mode: u64,
    cmd: &[u8],
    workspace_bundle: &[u8],
    net_policy: &NetPolicy,
    quiet: bool,
) -> Result<(TaskOutput, LinuxStats), String> {
    let (snap, mem_file) = X86Snapshot::load_dir(snap_dir)?;
    let image = crate::image::of_snapshot(snap_dir)?;
    let t0 = Instant::now();
    let mut ram = GuestMemory::map_cow_file(&mem_file, snap.ram_size as usize)?;
    let pages = build_arena_page_list(ram.as_slice(), snap.task_pa)?;
    write_task_to_arena(ram.as_mut_slice(), &pages, mode, cmd, workspace_bundle, &image.env)?;
    let kvm = KvmX86::create(Some(&ram), ram.len())?;
    let t_vm = t0.elapsed();

    snap.restore(&kvm)?;
    let t_regs = t0.elapsed();

    let mut com1 = Com1::from_regs(snap.com1);
    let mut net = NetProxy::for_image(net_policy.clone(), &image);
    let (first_msg_at, exits, _rc, _, _) = run_x86_loop(
        &kvm,
        &mut ram,
        &pages,
        &mut net,
        &mut com1,
        snap.prev_irq,
        t0,
        None,
        quiet,
    )?;
    let output = read_task_output(ram.as_slice(), &pages);
    let (res, modp) = ram.resident_and_modified_pages();

    Ok((
        output,
        LinuxStats {
            vm_ms: t_vm.as_secs_f64() * 1e3,
            gic_ms: 0.0,
            load_ms: 0.0,
            vcpu_ms: 0.0,
            regs_ms: (t_regs - t_vm).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            run_ms: 0.0,
            capture_ms: 0.0,
            exits,
            tx_bytes: com1.tx_bytes,
            dirty_pages: modp,
            resident_pages: res,
            task_pa: 0,
        },
    ))
}

pub fn bench_linux(snap_dir: &Path, mode: u64, cmd: &[u8], iters: usize) -> Result<(), String> {
    let mut fresh_totals = Vec::with_capacity(iters);
    let mut last_dirty = (0usize, 0usize);
    let mut last_exits = 0u64;

    for _ in 0..iters {
        let (_, s) = restore_linux_arena(snap_dir, mode, cmd, &[], &NetPolicy::DenyAll, true)?;
        fresh_totals.push(s.total_ms);
        last_dirty = (s.resident_pages, s.dirty_pages);
        last_exits = s.exits;
    }

    let slot = WarmLinuxSlot::open(snap_dir)?;
    let image = crate::image::of_snapshot(snap_dir)?;
    let mut warm_totals = Vec::with_capacity(iters);
    for _ in 0..iters {
        let (_, s) = slot.run_task(mode, cmd, &image.env, &mut NetProxy::for_image(NetPolicy::DenyAll, &image))?;
        warm_totals.push(s.total_ms);
    }

    let avg = |v: &[f64]| v.iter().sum::<f64>() / v.len().max(1) as f64;
    let min = |v: &[f64]| v.iter().copied().fold(f64::INFINITY, f64::min);
    let pk = host_page_kib();

    println!("\n=== Arena Linux Snapshot Benchmark ({iters} iters, exits={last_exits}) ===");
    println!(
        "Fresh VM + IRQCHIP CoW restore:  min {:7.3} ms | avg {:7.3} ms",
        min(&fresh_totals),
        avg(&fresh_totals),
    );
    println!(
        "Warm VM + IRQCHIP slot reset:    min {:7.3} ms | avg {:7.3} ms",
        min(&warm_totals),
        avg(&warm_totals),
    );
    println!(
        "Memory footprint per run:        {} resident pages ({} MiB), {} dirty/modified pages ({} KiB)",
        last_dirty.0,
        (last_dirty.0 * pk) / 1024,
        last_dirty.1,
        last_dirty.1 * pk,
    );
    Ok(())
}
