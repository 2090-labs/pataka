use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::arena::{
    build_arena_page_list, read_raw_output, read_task_output, write_task_to_arena,
    write_task_to_arena_with_flags, PreWrite, RawOutput, TaskOutput, CMD_OFF, DOORBELL_BASE, DOORBELL_SIZE, DOORBELL_YIELD_OFF, DTB_IPA, INITRD_IPA,
    IN_BUNDLE_OFF, RAM_BASE_IPA,
};
use crate::cpus::{Cpus, Power};
use crate::fdt::build_linux_fdt;
use crate::hv::{
    HvExit, HvReg, Vcpu, Vm, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE,
};
use crate::host::{handle_fs_rpc, handle_net_rpc, Host};
use crate::mem::{host_page_kib, DirtyTracker, GuestMemory, KnownBlocks, SparseDelta};
use crate::net_proxy::{NetPolicy, NetProxy};
use crate::pl011::{Pl011, UartEvent, PL011_BASE, PL011_SIZE, PL011_SPI_INTID};
use crate::snapshot::CpuSnapshot;

pub type ArchCpuSnapshot = CpuSnapshot;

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
    /// A new list of the pages first turns write (see `HotPages`), if it changed.
    pub hot_pages: Option<Vec<u32>>,
}

const GICD_BASE: u64 = 0x0800_0000;
const GICR_BASE: u64 = 0x080A_0000;
const INITIAL_CPSR_EL1H: u64 = 0x3c5;
const ARM64_IMAGE_MAGIC: u32 = 0x644d_5241;

#[derive(Default)]
pub struct LinuxStats {
    pub vm_ms: f64,
    pub gic_ms: f64,
    pub load_ms: f64,
    pub vcpu_ms: f64,
    pub regs_ms: f64,
    pub first_msg_ms: Option<f64>,
    pub total_ms: f64,
    /// Guest run time (vCPU entry to yield) and checkpoint capture time, for world turns.
    pub run_ms: f64,
    pub capture_ms: f64,
    pub exits: u64,
    pub tx_bytes: usize,
    pub dirty_pages: usize,
    pub resident_pages: usize,
    pub task_pa: u64,
}

fn reg_from_srt(srt: u64) -> Option<HvReg> {
    if srt < 31 {
        HvReg::from_u32(srt as u32)
    } else {
        None
    }
}

/// What to do after one vCPU exit.
pub enum Step {
    Go,
    /// The guest exited, shut down, or (with `yielded`) finished a turn.
    Stop { yielded: bool },
    /// The guest is ready to be saved as a base snapshot.
    Snapshot,
    /// PSCI CPU_OFF: this vCPU sleeps until another one turns it on.
    Off,
}

pub struct Stopped {
    pub yielded: bool,
    pub snapshot: bool,
    pub exits: u64,
    pub task_pa: u64,
    pub first_msg_at: Option<Duration>,
}

/// Everything the vCPUs share. One vCPU at a time handles an exit.
pub struct Machine<'a> {
    vm: &'a Vm,
    ram: &'a mut GuestMemory,
    arena_pages: &'a [u64],
    host: &'a mut dyn Host,
    uart: &'a mut Pl011,
    prev_irq: bool,
    track: Option<&'a mut DirtyTracker>,
    power: &'a Power,
    t0: Instant,
    /// Stop at DOORBELL_SNAPSHOT (booting) instead of ignoring it.
    snapshot: bool,
    quiet: bool,
    pub task_pa: u64,
    pub first_msg_at: Option<Duration>,
}

type Serve = fn(&mut [u8], &[u64], &mut dyn Host, PreWrite) -> Result<(), String>;

impl Machine<'_> {
    /// Answer what the guest has asked the host for.
    fn serve(&mut self, serve: Serve) -> Result<(), String> {
        let (track, pages) = (&mut self.track, self.arena_pages);
        let mut pre = |ram: &[u8], off, len| {
            if let Some(t) = track.as_deref_mut() {
                t.note_host_range(ram, pages, RAM_BASE_IPA, off, len);
            }
        };
        serve(self.ram.as_mut_slice(), pages, self.host, &mut pre)
    }

    pub fn handle(&mut self, vcpu: &Vcpu, exit: HvExit) -> Result<Step, String> {
        match exit {
            HvExit::SystemOff => {
                return Ok(Step::Stop { yielded: false });
            }
            HvExit::Mmio {
                ipa,
                len,
                is_write,
                val,
            } => {
                let mask = match len {
                    1 => 0xff,
                    2 => 0xffff,
                    _ => 0xffff_ffff,
                };
                if ipa >= DOORBELL_BASE && ipa < DOORBELL_BASE + DOORBELL_SIZE {
                    let off = ipa - DOORBELL_BASE;
                    let wval = (val as u32) & mask;
                    if !is_write {
                        vcpu.finish_mmio_read(0);
                    } else if off == 0 {
                        if self.snapshot { return Ok(Step::Snapshot); }
                    } else if off == 8 {
                        return Ok(Step::Stop { yielded: false });
                    } else if off == crate::arena::DOORBELL_FS_OFF {
                        self.serve(handle_fs_rpc)?;
                    } else if off == 16 {
                        self.serve(handle_net_rpc)?;
                    } else if off == 20 {
                        self.task_pa = (self.task_pa & 0xffff_ffff_0000_0000) | (wval as u64);
                    } else if off == 24 {
                        self.task_pa = (self.task_pa & 0x0000_0000_ffff_ffff) | ((wval as u64) << 32);
                    } else if off == DOORBELL_YIELD_OFF {
                        return Ok(Step::Stop { yielded: true });
                    }
                    return Ok(Step::Go);
                }
                let mut event: Option<UartEvent> = None;
                if ipa >= PL011_BASE && ipa < PL011_BASE + PL011_SIZE {
                    let off = ipa - PL011_BASE;
                    if is_write {
                        event = self.uart.write(off, (val as u32) & mask, self.quiet);
                        if self.first_msg_at.is_none() && self.uart.saw_output {
                            self.first_msg_at = Some(self.t0.elapsed());
                        }
                    } else {
                        vcpu.finish_mmio_read(self.uart.read(off) as u64);
                    }
                    let irq = self.uart.irq_pending();
                    if irq != self.prev_irq {
                        self.vm.set_spi(PL011_SPI_INTID, irq)?;
                        self.prev_irq = irq;
                    }
                } else if !is_write {
                    vcpu.finish_mmio_read(0);
                }
                if let Some(ev) = event {
                    match ev {
                        UartEvent::TaskPa(pa) => self.task_pa = pa,
                        UartEvent::Snapshot => {
                            if self.snapshot { return Ok(Step::Snapshot); }
                        }
                        UartEvent::Exit(_) => return Ok(Step::Stop { yielded: false }),
                    }
                }
            }
            HvExit::Exception {
                syndrome: syn,
                virtual_address: va,
                physical_address: pa,
            } => {
                let ec = (syn >> 26) & 0x3f;
                match ec {
                    0x24 => {
                        let ipa = pa;
                        let isv = (syn >> 24) & 1;
                        let sas = (syn >> 22) & 3;
                        let srt = (syn >> 16) & 0x1f;
                        let wnr = (syn >> 6) & 1;

                        // A write to write-protected guest RAM: record the page, lift the
                        // protection and retry the same instruction.
                        if let Some(t) = self.track.as_deref_mut() {
                            let ram_end = RAM_BASE_IPA + self.ram.len() as u64;
                            if ipa >= RAM_BASE_IPA && ipa < ram_end {
                                let ps = t.page_size() as u64;
                                let page = ((ipa - RAM_BASE_IPA) / ps) as u32;
                                t.note_write(page, self.ram.as_slice());
                                self.vm.protect(RAM_BASE_IPA + page as u64 * ps, ps as usize, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC)?;
                                return Ok(Step::Go);
                            }
                        }

                        if isv == 0 {
                            let pc = vcpu.get_reg(HvReg::Pc)?;
                            return Err(format!(
                                "data abort without ISV at pc=0x{pc:x} ipa=0x{ipa:x} syn=0x{syn:x}"
                            ));
                        }

                        if ipa >= DOORBELL_BASE && ipa < DOORBELL_BASE + DOORBELL_SIZE {
                            let off = ipa - DOORBELL_BASE;
                            let val = if wnr == 1 {
                                match reg_from_srt(srt) {
                                    Some(r) => vcpu.get_reg(r)? as u32,
                                    None => 0,
                                }
                            } else {
                                if let Some(r) = reg_from_srt(srt) {
                                    vcpu.set_reg(r, 0)?;
                                }
                                0
                            };
                            let pc = vcpu.get_reg(HvReg::Pc)?;
                            vcpu.set_reg(HvReg::Pc, pc + 4)?;

                            if wnr == 1 && off == 0 {
                                if self.snapshot { return Ok(Step::Snapshot); }
                            } else if wnr == 1 && off == 8 {
                                return Ok(Step::Stop { yielded: false });
                            } else if wnr == 1 && off == crate::arena::DOORBELL_FS_OFF {
                                self.serve(handle_fs_rpc)?;
                            } else if wnr == 1 && off == 16 {
                                self.serve(handle_net_rpc)?;
                            } else if wnr == 1 && off == 20 {
                                self.task_pa = (self.task_pa & 0xffff_ffff_0000_0000) | (val as u64);
                            } else if wnr == 1 && off == 24 {
                                self.task_pa = (self.task_pa & 0x0000_0000_ffff_ffff) | ((val as u64) << 32);
                            } else if wnr == 1 && off == DOORBELL_YIELD_OFF {
                                return Ok(Step::Stop { yielded: true });
                            }
                            return Ok(Step::Go);
                        }

                        let mut event: Option<UartEvent> = None;
                        if ipa >= PL011_BASE && ipa < PL011_BASE + PL011_SIZE {
                            let off = ipa - PL011_BASE;
                            if wnr == 1 {
                                let val = match reg_from_srt(srt) {
                                    Some(r) => vcpu.get_reg(r)? as u32,
                                    None => 0,
                                };
                                let mask = match sas {
                                    0 => 0xff,
                                    1 => 0xffff,
                                    _ => 0xffff_ffff,
                                };
                                event = self.uart.write(off, val & mask, self.quiet);
                                if self.first_msg_at.is_none() && self.uart.saw_output {
                                    self.first_msg_at = Some(self.t0.elapsed());
                                }
                            } else {
                                let val = self.uart.read(off) as u64;
                                if let Some(r) = reg_from_srt(srt) {
                                    vcpu.set_reg(r, val)?;
                                }
                            }
                            let irq = self.uart.irq_pending();
                            if irq != self.prev_irq {
                                self.vm.set_spi(PL011_SPI_INTID, irq)?;
                                self.prev_irq = irq;
                            }
                        } else if wnr == 0 {
                            if let Some(r) = reg_from_srt(srt) {
                                vcpu.set_reg(r, 0)?;
                            }
                        }

                        let pc = vcpu.get_reg(HvReg::Pc)?;
                        vcpu.set_reg(HvReg::Pc, pc + 4)?;

                        if let Some(ev) = event {
                            match ev {
                                UartEvent::TaskPa(pa) => {
                                    self.task_pa = pa;
                                }
                                UartEvent::Snapshot => {
                                    if self.snapshot { return Ok(Step::Snapshot); }
                                }
                                UartEvent::Exit(_) => {
                                    return Ok(Step::Stop { yielded: false });
                                }
                            }
                        }
                    }
                    0x16 => {
                        let fn_id = vcpu.get_reg(HvReg::X0)? as u32;
                        let ret: u64 = match fn_id {
                            0x8400_0000 => 0x0001_0000,
                            0x8000_0000 => 0x0001_0001,
                            0x8400_0008 | 0x8400_0009 => {
                                return Ok(Step::Stop { yielded: false });
                            }
                            0x8400_0002 => return Ok(Step::Off),
                            0x8400_0003 | 0xc400_0003 => {
                                let (entry, ctx) = (vcpu.get_reg(HvReg::X2)?, vcpu.get_reg(HvReg::X3)?);
                                self.power.turn_on(vcpu.get_reg(HvReg::X1)?, entry, ctx) as u64
                            }
                            0x8400_0004 | 0xc400_0004 => self.power.affinity(vcpu.get_reg(HvReg::X1)?) as u64,
                            0x8400_000a | 0xc400_000a => {
                                let arg = vcpu.get_reg(HvReg::X1)? as u32;
                                match arg {
                                    0x8400_0000 | 0x8400_0002 | 0x8400_0003 | 0xc400_0003 | 0x8400_0004 | 0xc400_0004 | 0x8400_0008 | 0x8400_0009 => 0,
                                    _ => (-1i64) as u64,
                                }
                            }
                            _ => (-1i64) as u64,
                        };
                        vcpu.set_reg(HvReg::X0, ret)?;
                    }
                    0x01 => {
                        let pc = vcpu.get_reg(HvReg::Pc)?;
                        vcpu.set_reg(HvReg::Pc, pc + 4)?;
                    }
                    0x18 => {
                        let dir = syn & 1;
                        let rt = (syn >> 5) & 0x1f;
                        if dir == 1 {
                            if let Some(r) = reg_from_srt(rt) {
                                vcpu.set_reg(r, 0)?;
                            }
                        }
                        let pc = vcpu.get_reg(HvReg::Pc)?;
                        vcpu.set_reg(HvReg::Pc, pc + 4)?;
                    }
                    _ => {
                        let pc = vcpu.get_reg(HvReg::Pc)?;
                        return Err(format!(
                            "unhandled Linux exception EC=0x{ec:02x} syn=0x{syn:x} pc=0x{pc:x} va=0x{va:x} ipa=0x{pa:x}",
                        ));
                    }
                }
            }
            other => {
                return Err(format!("unexpected exit reason: {other:?}"));
            }
        }
        Ok(Step::Go)
    }
}


pub fn boot_linux(
    image_path: &Path,
    initrd_path: Option<&Path>,
    bootargs: &str,
    snap_out_dir: Option<&Path>,
    quiet: bool,
    size: crate::arena::VmSize,
) -> Result<LinuxStats, String> {
    let mem_size = size.check(Vm::SMP)?;
    let image = fs::read(image_path).map_err(|e| format!("read {}: {e}", image_path.display()))?;
    if image.len() < 64 {
        return Err("Linux Image too small".to_string());
    }
    let magic = u32::from_le_bytes(image[0x38..0x3c].try_into().unwrap());
    if magic != ARM64_IMAGE_MAGIC {
        return Err(format!("invalid ARM64 Image magic 0x{magic:08x}"));
    }
    let text_offset = u64::from_le_bytes(image[0x08..0x10].try_into().unwrap());
    let flags = u64::from_le_bytes(image[0x18..0x20].try_into().unwrap());
    let load_off = if (flags & (1 << 3)) != 0 && text_offset == 0 {
        0
    } else {
        text_offset
    } as usize;

    let initrd_bytes = match initrd_path {
        Some(p) => Some(fs::read(p).map_err(|e| format!("read {}: {e}", p.display()))?),
        None => None,
    };

    let t0 = Instant::now();
    let vm = Vm::create()?;
    let t_vm = t0.elapsed();

    vm.create_gic(GICD_BASE, GICR_BASE)?;
    let t_gic = t0.elapsed();

    let mut ram = GuestMemory::alloc_anon(mem_size)?;
    {
        let slice = ram.as_mut_slice();
        if load_off + image.len() > (DTB_IPA - RAM_BASE_IPA) as usize {
            return Err("Linux Image is too large".to_string());
        }
        slice[load_off..load_off + image.len()].copy_from_slice(&image);

        let initrd_range = if let Some(ref rd) = initrd_bytes {
            let rd_off = (INITRD_IPA - RAM_BASE_IPA) as usize;
            if rd_off + rd.len() > mem_size {
                return Err(format!("the initramfs does not fit in {} MiB of RAM", size.ram_mib));
            }
            slice[rd_off..rd_off + rd.len()].copy_from_slice(rd);
            Some((INITRD_IPA, INITRD_IPA + rd.len() as u64))
        } else {
            None
        };

        let dtb = build_linux_fdt(
            RAM_BASE_IPA,
            mem_size as u64,
            size.cpus,
            GICD_BASE,
            GICR_BASE,
            PL011_BASE,
            initrd_range,
            bootargs,
        );
        let dtb_off = (DTB_IPA - RAM_BASE_IPA) as usize;
        slice[dtb_off..dtb_off + dtb.len()].copy_from_slice(&dtb);
    }

    vm.map(
        ram.as_ptr(),
        RAM_BASE_IPA,
        ram.len(),
        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
    )?;
    let t_load = t0.elapsed();

    let cpus = Cpus::create(&vm, size.cpus)?;
    let vcpu = &cpus.boot;
    vcpu.set_reg(HvReg::Pc, RAM_BASE_IPA + load_off as u64)?;
    vcpu.set_reg(HvReg::X0, DTB_IPA)?;
    vcpu.set_reg(HvReg::X1, 0)?;
    vcpu.set_reg(HvReg::X2, 0)?;
    vcpu.set_reg(HvReg::X3, 0)?;
    vcpu.set_reg(HvReg::Cpsr, INITIAL_CPSR_EL1H)?;
    let t_vcpu = t0.elapsed();

    let mut uart = Pl011::new();
    let mut net = NetProxy::new(NetPolicy::DenyAll);
    let stop = cpus.run(&mut Machine {
        vm: &vm,
        ram: &mut ram,
        arena_pages: &[],
        host: &mut net,
        uart: &mut uart,
        prev_irq: false,
        track: None,
        power: cpus.power(),
        t0,
        snapshot: snap_out_dir.is_some(),
        quiet,
        task_pa: 0,
        first_msg_at: None,
    })?;
    let (first_msg_at, exits, task_pa) = (stop.first_msg_at, stop.exits, stop.task_pa);
    if let (Some(dir), true) = (snap_out_dir, stop.snapshot) {
        let snap = cpus.capture(Some(&vm), task_pa, uart.regs(), uart.irq_pending(), ram.len() as u64)?;
        snap.save_dir(dir, ram.as_slice())?;
    }
    let (res, modp) = ram.resident_and_modified_pages();
    Ok(LinuxStats {
        vm_ms: t_vm.as_secs_f64() * 1e3,
        gic_ms: (t_gic - t_vm).as_secs_f64() * 1e3,
        load_ms: (t_load - t_gic).as_secs_f64() * 1e3,
        vcpu_ms: (t_vcpu - t_load).as_secs_f64() * 1e3,
        regs_ms: 0.0,
        first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
        total_ms: t0.elapsed().as_secs_f64() * 1e3,
        run_ms: 0.0,
        capture_ms: 0.0,
        exits,
        tx_bytes: uart.tx_bytes,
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
    uart: Pl011,
    prev_irq: bool,
    tracker: DirtyTracker,
    /// Without write tracking: what differs from the base snapshot as of the last checkpoint.
    known: KnownBlocks,
    /// The checkpoint at `at` has not been taken yet (see `finish_checkpoint`).
    unfinished: bool,
    /// The last turn started from the base snapshot.
    from_base: bool,
}

pub struct TurnArgs<'a> {
    /// Checkpoint id the turn starts from. If the hot VM is parked there it is reused as is.
    pub at: u64,
    /// CPU state and memory of `at`, when the hot VM is elsewhere. Not needed for checkpoint
    /// 0, the base snapshot.
    pub restore: Option<(CpuSnapshot, SparseDelta)>,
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
    snap: CpuSnapshot,
    pages: Vec<u64>,
    mem_file: File,
    base_ro: GuestMemory,
    cpus: Cpus,
    vm: Arc<Vm>,
    hot: Mutex<Option<HotWorld>>,
    hot_pages: Mutex<Vec<u32>>,
}

struct MapGuard<'a> {
    vm: &'a Vm,
    ipa: u64,
    len: usize,
    armed: bool,
}

impl Drop for MapGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.vm.unmap(self.ipa, self.len);
        }
    }
}

const RX: u64 = HV_MEMORY_READ | HV_MEMORY_EXEC;
const RWX: u64 = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;

/// The pages turns from the base snapshot write, kept next to it in `snap.hot` (u32 page
/// numbers after the page size). Opening them for writing before a turn saves a trap each.
/// Only a hint: a wrong or missing list costs time, nothing else.
const MAX_HOT_PAGES: usize = 8192;

fn read_hot_pages(snap_dir: &Path) -> Vec<u32> {
    let b = fs::read(snap_dir.join("snap.hot")).unwrap_or_default();
    let words: Vec<u32> = b.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    match words.split_first() {
        Some((ps, rest)) if *ps as usize == crate::mem::host_page_size() && rest.len() <= MAX_HOT_PAGES => rest.to_vec(),
        _ => Vec::new(),
    }
}

pub fn write_hot_pages(snap_dir: &Path, pages: &[u32]) {
    if pages.len() > MAX_HOT_PAGES {
        return;
    }
    let ps = crate::mem::host_page_size() as u32;
    let bytes: Vec<u8> = std::iter::once(&ps).chain(pages).flat_map(|p| p.to_le_bytes()).collect();
    let tmp = snap_dir.join(format!("snap.hot.{}", std::process::id()));
    if fs::write(&tmp, bytes).is_ok() && fs::rename(&tmp, snap_dir.join("snap.hot")).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// `known` with what a first turn wrote, if it missed a good part of that.
fn learn_hot_pages(known: &[u32], wrote: &[u32]) -> Option<Vec<u32>> {
    let mut all: std::collections::BTreeSet<u32> = known.iter().copied().collect();
    let before = all.len();
    all.extend(wrote);
    let new = all.len() - before;
    (new > 0 && new * 8 >= wrote.len() && all.len() <= MAX_HOT_PAGES).then(|| all.into_iter().collect())
}

/// Set the stage-2 permissions of `pages`, coalescing runs into one call each.
fn protect(vm: &Vm, ps: usize, mut pages: Vec<u32>, flags: u64) -> Result<(), String> {
    let ps = ps as u64;
    pages.sort_unstable();
    let mut i = 0;
    while i < pages.len() {
        let start = pages[i];
        let mut end = start;
        while i + 1 < pages.len() && pages[i + 1] == end + 1 {
            i += 1;
            end = pages[i];
        }
        vm.protect(RAM_BASE_IPA + start as u64 * ps, ((end - start + 1) as u64 * ps) as usize, flags)?;
        i += 1;
    }
    Ok(())
}

impl WarmLinuxSlot {
    pub fn open(snap_dir: &Path) -> Result<Self, String> {
        let (snap, mem_file) = CpuSnapshot::load_state(snap_dir)?;
        let vm = Arc::new(Vm::create()?);
        vm.create_gic(GICD_BASE, GICR_BASE)?;
        let cpus = Cpus::create(&vm, snap.others.len() as u32 + 1)?;
        cpus.preload_gic(&vm, &snap.gic_state);
        let base_ro = GuestMemory::map_readonly_file(&mem_file, snap.ram_size as usize)?;
        let pages = build_arena_page_list(base_ro.as_slice(), snap.task_pa)?;
        Ok(Self {
            snap,
            pages,
            mem_file,
            base_ro,
            cpus,
            vm,
            hot: Mutex::new(None),
            hot_pages: Mutex::new(read_hot_pages(snap_dir)),
        })
    }

    /// `open`, with the VM ready at the base snapshot (checkpoint 0) before the first turn asks.
    pub fn open_ready(snap_dir: &Path) -> Result<Self, String> {
        let slot = Self::open(snap_dir)?;
        let hot = slot.load(0, &slot.snap, None)?;
        *slot.hot.lock().unwrap() = Some(hot);
        Ok(slot)
    }

    /// Take checkpoint `at`, which the last turn ended in, once the turn's reply is out. The
    /// VM must still be parked there.
    pub fn finish_checkpoint(&self, at: u64) -> Result<Captured, String> {
        let mut g = self.hot.lock().unwrap();
        let Some(h) = g.as_mut().filter(|h| h.at == at && h.unfinished) else {
            return Err(format!("cannot finish checkpoint #{at}: the VM is not parked there"));
        };
        let cpu = self.cpus.capture(Some(&self.vm), self.snap.task_pa, h.uart.regs(), h.prev_irq, h.ram.len() as u64)?;
        let mut hot_pages = None;
        let delta = if Vm::WRITE_TRACKING {
            if h.from_base {
                let mut known = self.hot_pages.lock().unwrap();
                hot_pages = learn_hot_pages(&known, &h.tracker.pages());
                if let Some(p) = &hot_pages {
                    known.clone_from(p);
                }
            }
            let (delta, idle) = h.tracker.checkpoint(h.ram.as_slice(), self.base_ro.as_slice());
            protect(&self.vm, h.tracker.page_size(), idle, RX)?;
            delta
        } else {
            SparseDelta::extract_incremental(&h.ram, &self.base_ro, &mut h.known)
        };
        h.unfinished = false;
        Ok(Captured { cpu, delta, hot_pages })
    }

    fn evict_locked(&self, g: &mut Option<HotWorld>) {
        if let Some(old) = g.take() {
            let _ = self.vm.unmap(self.snap.ram_base, old.ram.len());
        }
    }

    /// Map guest RAM as of a checkpoint and load the CPUs; the VM is then parked at `at`.
    /// Guest RAM is write-protected except the pages turns usually write, see `HotPages`.
    fn load(&self, at: u64, cpu: &CpuSnapshot, delta: Option<SparseDelta>) -> Result<HotWorld, String> {
        if cpu.needs_gic() {
            return Err("checkpoint CPU state is incomplete (GIC state missing)".to_string());
        }
        let mut ram = GuestMemory::map_cow_file(&self.mem_file, self.snap.ram_size as usize)?;
        if let Some(d) = &delta {
            d.apply(&mut ram)?;
        }
        let mut tracker = DirtyTracker::new(ram.len(), delta.is_none());
        let mut hot = Vec::new();
        let mut open = Vec::new();
        if Vm::WRITE_TRACKING {
            hot = self.hot_pages.lock().unwrap().clone();
            hot.retain(|&p| tracker.expect_write(p, ram.as_slice()));
            // Open the small gaps too: one call for a longer run is cheaper than two calls.
            for &p in &hot {
                let from = open.last().map_or(p, |&l| if p > l && p - l <= 3 { l + 1 } else { p });
                open.extend((from..p).filter(|&g| tracker.expect_write(g, ram.as_slice())));
                open.push(p);
            }
        }
        let (at_host, len, ps) = (ram.as_ptr(), ram.len(), tracker.page_size());
        let mut guard = MapGuard { vm: &self.vm, ipa: self.snap.ram_base, len, armed: false };
        ram.make_private(&hot, || {
            self.vm.map(at_host, self.snap.ram_base, len, if Vm::WRITE_TRACKING { RX } else { RWX })?;
            guard.armed = true;
            protect(&self.vm, ps, open, RWX)?;
            self.cpus.restore(&self.vm, cpu)
        })?;
        let _ = self.vm.set_spi(PL011_SPI_INTID, cpu.prev_irq);
        guard.armed = false;
        let known = if Vm::WRITE_TRACKING { Default::default() } else { delta.map(|d| d.pages.into_iter().collect()).unwrap_or_default() };
        Ok(HotWorld { known, at, ram, uart: Pl011::from_regs(cpu.pl011_regs), prev_irq: cpu.prev_irq, tracker, unfinished: false, from_base: false })
    }

    /// Run one turn. Reuses the hot VM when it is parked at `a.at` (no remap, no register
    /// restore, no memory scan); otherwise loads `a.restore` first.
    /// Guest RAM is mapped write-protected, so a checkpoint costs only the pages written.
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
        let mut guard = MapGuard { vm: &self.vm, ipa: self.snap.ram_base, len: h.ram.len(), armed: true };
        let t_load = t0.elapsed();

        for (off, len) in [(0, CMD_OFF), (CMD_OFF, a.cmd.len()), (IN_BUNDLE_OFF, a.workspace_bundle.len())] {
            h.tracker.note_host_range(h.ram.as_slice(), &self.pages, RAM_BASE_IPA, off, len);
        }
        write_task_to_arena_with_flags(h.ram.as_mut_slice(), &self.pages, a.mode, a.flags, a.cmd, a.workspace_bundle, a.env)?;
        let t_regs = t0.elapsed();

        let run_res = self.cpus.run(&mut Machine {
            vm: &self.vm,
            ram: &mut h.ram,
            arena_pages: &self.pages,
            host: a.host,
            uart: &mut h.uart,
            prev_irq: h.prev_irq,
            track: if Vm::WRITE_TRACKING { Some(&mut h.tracker) } else { None },
            power: self.cpus.power(),
            t0,
            snapshot: false,
            quiet: true,
            task_pa: 0,
            first_msg_at: None,
        });
        let t_run = t0.elapsed();
        let output = read_raw_output(h.ram.as_slice(), &self.pages);
        let Stopped { first_msg_at, exits, yielded, .. } = run_res?;
        if yielded && pin_as.is_some() {
            // It would otherwise fail later, when the checkpoint is taken.
            self.cpus.check_settled()?;
        }
        let stats = LinuxStats {
            load_ms: t_load.as_secs_f64() * 1e3,
            regs_ms: (t_regs - t_load).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            run_ms: (t_run - t_regs).as_secs_f64() * 1e3,
            capture_ms: (t0.elapsed() - t_run).as_secs_f64() * 1e3,
            exits,
            tx_bytes: h.uart.tx_bytes,
            dirty_pages: h.tracker.pages().len(),
            ..Default::default()
        };
        if let (Some(id), true) = (pin_as, yielded) {
            guard.armed = false;
            h.prev_irq = h.uart.irq_pending();
            h.unfinished = !a.soft;
            h.from_base = h.at == 0;
            h.at = id;
            *g = Some(h);
        }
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
        let cpu = self.cpus.capture(Some(&self.vm), self.snap.task_pa, h.uart.regs(), h.prev_irq, h.ram.len() as u64)?;
        (&*state).write_all(&cpu.to_bytes()).and_then(|()| crate::mem::write_sparse_to(mem, h.ram.as_slice())).map_err(|e| format!("save snapshot: {e}"))
    }

    /// Stateless one-shot run from the base snapshot (`linux-bench`). Evicts the hot VM.
    pub fn run_task(&self, mode: u64, cmd: &[u8], env: &str, host: &mut dyn Host) -> Result<(TaskOutput, LinuxStats), String> {
        let mut g = self.hot.lock().unwrap();
        self.evict_locked(&mut g);
        let t0 = Instant::now();
        let mut ram = GuestMemory::map_cow_file(&self.mem_file, self.snap.ram_size as usize)?;
        write_task_to_arena(ram.as_mut_slice(), &self.pages, mode, cmd, &[], env)?;
        self.vm.map(ram.as_ptr(), self.snap.ram_base, ram.len(), RWX)?;
        let guard = MapGuard { vm: &self.vm, ipa: self.snap.ram_base, len: ram.len(), armed: true };
        let t_load = t0.elapsed();

        self.cpus.restore(&self.vm, &self.snap)?;
        let _ = self.vm.set_spi(PL011_SPI_INTID, self.snap.prev_irq);
        let t_regs = t0.elapsed();

        let mut uart = Pl011::from_regs(self.snap.pl011_regs);
        let run_res = self.cpus.run(&mut Machine {
            vm: &self.vm,
            ram: &mut ram,
            arena_pages: &self.pages,
            host,
            uart: &mut uart,
            prev_irq: self.snap.prev_irq,
            track: None,
            power: self.cpus.power(),
            t0,
            snapshot: false,
            quiet: true,
            task_pa: 0,
            first_msg_at: None,
        });
        let output = read_task_output(ram.as_slice(), &self.pages);
        let (res, modp) = ram.resident_and_modified_pages();
        drop(guard);

        let Stopped { first_msg_at, exits, .. } = run_res?;
        let stats = LinuxStats {
            load_ms: t_load.as_secs_f64() * 1e3,
            regs_ms: (t_regs - t_load).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            exits,
            tx_bytes: uart.tx_bytes,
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
    let (snap, mem_file) = CpuSnapshot::load_state(snap_dir)?;
    let image = crate::image::of_snapshot(snap_dir)?;

    let t0 = Instant::now();
    let vm = Vm::create()?;
    let t_vm = t0.elapsed();

    vm.create_gic(GICD_BASE, GICR_BASE)?;
    let t_gic = t0.elapsed();

    let mut ram = GuestMemory::map_cow_file(&mem_file, snap.ram_size as usize)?;
    let pages = build_arena_page_list(ram.as_slice(), snap.task_pa)?;
    write_task_to_arena(ram.as_mut_slice(), &pages, mode, cmd, workspace_bundle, &image.env)?;
    vm.map(
        ram.as_ptr(),
        snap.ram_base,
        ram.len(),
        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
    )?;
    let t_load = t0.elapsed();

    let cpus = Cpus::create(&vm, snap.others.len() as u32 + 1)?;
    let t_vcpu = t0.elapsed();

    cpus.restore(&vm, &snap)?;
    let t_regs = t0.elapsed();

    let mut uart = Pl011::from_regs(snap.pl011_regs);
    let mut net = NetProxy::for_image(net_policy.clone(), &image);
    let Stopped { first_msg_at, exits, .. } = cpus.run(&mut Machine {
        vm: &vm,
        ram: &mut ram,
        arena_pages: &pages,
        host: &mut net,
        uart: &mut uart,
        prev_irq: snap.prev_irq,
        track: None,
        power: cpus.power(),
        t0,
        snapshot: false,
        quiet,
        task_pa: 0,
        first_msg_at: None,
    })?;
    let output = read_task_output(ram.as_slice(), &pages);
    let (res, modp) = ram.resident_and_modified_pages();

    Ok((
        output,
        LinuxStats {
            vm_ms: t_vm.as_secs_f64() * 1e3,
            gic_ms: (t_gic - t_vm).as_secs_f64() * 1e3,
            load_ms: (t_load - t_gic).as_secs_f64() * 1e3,
            vcpu_ms: (t_vcpu - t_load).as_secs_f64() * 1e3,
            regs_ms: (t_regs - t_vcpu).as_secs_f64() * 1e3,
            first_msg_ms: first_msg_at.map(|d| d.as_secs_f64() * 1e3),
            total_ms: t0.elapsed().as_secs_f64() * 1e3,
            run_ms: 0.0,
            capture_ms: 0.0,
            exits,
            tx_bytes: uart.tx_bytes,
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

    println!("\n=== Arena Linux Snapshot Benchmark ({iters} iters, exits={last_exits}) ===");
    println!(
        "Fresh VM + GIC CoW restore:  min {:7.3} ms | avg {:7.3} ms",
        min(&fresh_totals),
        avg(&fresh_totals),
    );
    println!(
        "Warm VM + GIC slot reset:    min {:7.3} ms | avg {:7.3} ms",
        min(&warm_totals),
        avg(&warm_totals),
    );
    let pk = host_page_kib();
    println!(
        "Memory footprint per run:    {} resident pages ({} MiB), {} dirty/modified pages ({} KiB)",
        last_dirty.0,
        (last_dirty.0 * pk) / 1024,
        last_dirty.1,
        last_dirty.1 * pk,
    );
    Ok(())
}
