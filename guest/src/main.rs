#![no_std]
#![no_main]

use core::arch::{asm, naked_asm};
use core::panic::PanicInfo;

const HVC_WRITE: u64 = 0x01;
const HVC_SNAPSHOT: u64 = 0x02;
const HVC_RECV_TASK: u64 = 0x03;
const HVC_EXIT: u64 = 0x04;

// Pre-warmed runtime state (256 KiB) initialized before snapshot
static mut WARM_TABLE: [u64; 32768] = [0; 32768];

unsafe extern "C" {
    static mut __bss_start: u64;
    static mut __bss_end: u64;
    static __stack_top: u8;
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub unsafe extern "C" fn _start() -> ! {
    naked_asm!(
        // Enable FP/SIMD in EL1
        "mov x0, #(3 << 20)",
        "msr cpacr_el1, x0",
        "isb",
        // Set stack pointer
        "adrp x0, __stack_top",
        "add x0, x0, :lo12:__stack_top",
        "mov sp, x0",
        // Zero BSS
        "adrp x1, __bss_start",
        "add x1, x1, :lo12:__bss_start",
        "adrp x2, __bss_end",
        "add x2, x2, :lo12:__bss_end",
        "1:",
        "cmp x1, x2",
        "b.hs 2f",
        "str xzr, [x1], #8",
        "b 1b",
        "2:",
        "bl {entry}",
        "3:",
        "wfi",
        "b 3b",
        entry = sym rust_main,
    );
}

#[inline(always)]
fn hvc(call: u64, arg1: u64, arg2: u64) -> u64 {
    let ret: u64;
    unsafe {
        asm!(
            "hvc #0",
            inout("x0") call => ret,
            in("x1") arg1,
            in("x2") arg2,
            options(nostack),
        );
    }
    ret
}

#[inline(always)]
fn write_str(s: &[u8]) {
    let _ = hvc(HVC_WRITE, s.as_ptr() as u64, s.len() as u64);
}

fn write_hex_u64(val: u64, out: &mut [u8; 16]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for i in 0..16 {
        let shift = (15 - i) * 4;
        out[i] = HEX[((val >> shift) & 0xf) as usize];
    }
}

#[no_mangle]
pub extern "C" fn rust_main() -> ! {
    // Warm up runtime state (256 KiB) before snapshot checkpoint
    unsafe {
        let ptr = core::ptr::addr_of_mut!(WARM_TABLE) as *mut u64;
        for i in 0..32768usize {
            ptr.add(i)
                .write_volatile((i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
        }
    }

    // Snapshot checkpoint: host captures VM here; restores resume directly after!
    let _ = hvc(HVC_SNAPSHOT, 0, 0);

    // Fetch task payload injected by host
    let mut task_buf = [0u8; 256];
    let n = hvc(HVC_RECV_TASK, task_buf.as_mut_ptr() as u64, task_buf.len() as u64) as usize;
    let task = &task_buf[..n.min(task_buf.len())];

    // Touch pre-warmed state + compute FNV-1a hash of task
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in task {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    let warm_mix = unsafe {
        let ptr = core::ptr::addr_of!(WARM_TABLE) as *const u64;
        ptr.add((hash as usize) & 32767).read_volatile()
    };
    hash ^= warm_mix;

    let mut hex = [0u8; 16];
    write_hex_u64(hash, &mut hex);

    let mut out = [0u8; 320];
    let prefix = b"guest ok task=";
    let mid = b" hash=0x";
    let mut pos = 0;
    out[pos..pos + prefix.len()].copy_from_slice(prefix);
    pos += prefix.len();
    out[pos..pos + task.len()].copy_from_slice(task);
    pos += task.len();
    out[pos..pos + mid.len()].copy_from_slice(mid);
    pos += mid.len();
    out[pos..pos + 16].copy_from_slice(&hex);
    pos += 16;
    out[pos] = b'\n';
    pos += 1;

    write_str(&out[..pos]);
    let _ = hvc(HVC_EXIT, 0, 0);
    loop {
        unsafe { asm!("wfi") };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    write_str(b"guest panic\n");
    let _ = hvc(HVC_EXIT, 1, 0);
    loop {
        unsafe { asm!("wfi") };
    }
}
