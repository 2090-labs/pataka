mod arena;
#[cfg(target_arch = "aarch64")]
mod cpus;
#[cfg(target_arch = "aarch64")]
mod elf;
#[cfg(target_arch = "aarch64")]
mod fdt;
#[cfg(target_arch = "aarch64")]
mod hv;
mod host;
mod hostfs;
mod image;
mod json;
#[cfg(target_arch = "aarch64")]
mod linux;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "x86_linux.rs"]
mod linux;
mod lockdown;
mod mcp;
mod mem;
mod net_proxy;
mod preview;
mod queue;
mod serve;
#[cfg(target_arch = "aarch64")]
mod pl011;
#[cfg(target_arch = "aarch64")]
mod snapshot;
mod store;
mod vm;
mod wire;
mod world;

use std::env;
use std::path::Path;
use std::process;
#[cfg(target_arch = "aarch64")]
use std::time::{Duration, Instant};

#[cfg(target_arch = "aarch64")]
use hv::{HvExit, HvReg, Vcpu, Vm, HV_MEMORY_EXEC, HV_MEMORY_READ, HV_MEMORY_WRITE};
use mem::host_page_kib;
#[cfg(target_arch = "aarch64")]
use mem::GuestMemory;
#[cfg(target_arch = "aarch64")]
use snapshot::CpuSnapshot;

#[cfg(target_arch = "aarch64")]
const RAM_BASE_IPA: u64 = 0x4000_0000;
#[cfg(target_arch = "aarch64")]
const DEFAULT_RAM_SIZE: usize = 8 * 1024 * 1024; // 8 MiB stripped microVM RAM

#[cfg(target_arch = "aarch64")]
const HVC_WRITE: u64 = 0x01;
#[cfg(target_arch = "aarch64")]
const HVC_SNAPSHOT: u64 = 0x02;
#[cfg(target_arch = "aarch64")]
const HVC_RECV_TASK: u64 = 0x03;
#[cfg(target_arch = "aarch64")]
const HVC_EXIT: u64 = 0x04;
#[cfg(target_arch = "aarch64")]
const INITIAL_CPSR_EL1H: u64 = 0x3c5;

#[cfg(target_arch = "aarch64")]
struct RunStats {
    first_msg_at: Option<Duration>,
    total: Duration,
    exits: u64,
    exit_code: u64,
    resident_pages: usize,
    modified_pages: usize,
}

#[cfg(target_arch = "aarch64")]
fn run_vcpu_loop(
    vcpu: &Vcpu,
    ram: &mut GuestMemory,
    t0: Instant,
    task_payload: &[u8],
    snap_out_dir: Option<&Path>,
    quiet: bool,
) -> Result<RunStats, String> {
    let mut first_msg_at = None;
    let mut exits = 0u64;

    loop {
        let exit = vcpu.run()?;
        exits += 1;

        match exit {
            HvExit::Exception {
                syndrome,
                virtual_address,
                physical_address,
            } => {
                let ec = (syndrome >> 26) & 0x3f;
                if ec == 0x16 {
                    // HVC #imm16 from AArch64
                    let call = vcpu.get_reg(HvReg::X0)?;
                    match call {
                        HVC_WRITE => {
                            let buf_ipa = vcpu.get_reg(HvReg::X1)?;
                            let len = vcpu.get_reg(HvReg::X2)? as usize;
                            let off = buf_ipa
                                .checked_sub(RAM_BASE_IPA)
                                .ok_or("HVC_WRITE addr below RAM")?
                                as usize;
                            let slice = ram
                                .as_slice()
                                .get(off..off + len)
                                .ok_or("HVC_WRITE out of bounds")?;
                            if first_msg_at.is_none() {
                                first_msg_at = Some(t0.elapsed());
                            }
                            let text = String::from_utf8_lossy(slice);
                            if !quiet {
                                print!("{text}");
                            }
                            vcpu.set_reg(HvReg::X0, len as u64)?;
                        }
                        HVC_SNAPSHOT => {
                            if let Some(snap_dir) = snap_out_dir {
                                let snap = CpuSnapshot::capture(vcpu, RAM_BASE_IPA, ram.len() as u64)?;
                                snap.save_dir(snap_dir, ram.as_slice())?;
                                let (res, modp) = ram.resident_and_modified_pages();
                                return Ok(RunStats {
                                    first_msg_at,
                                    total: t0.elapsed(),
                                    exits,
                                    exit_code: 0,
                                    resident_pages: res,
                                    modified_pages: modp,
                                });
                            } else {
                                vcpu.set_reg(HvReg::X0, 0)?;
                            }
                        }
                        HVC_RECV_TASK => {
                            let buf_ipa = vcpu.get_reg(HvReg::X1)?;
                            let cap = vcpu.get_reg(HvReg::X2)? as usize;
                            let off = buf_ipa
                                .checked_sub(RAM_BASE_IPA)
                                .ok_or("HVC_RECV_TASK addr below RAM")?
                                as usize;
                            let n = task_payload.len().min(cap);
                            let dst = ram
                                .as_mut_slice()
                                .get_mut(off..off + n)
                                .ok_or("HVC_RECV_TASK out of bounds")?;
                            dst.copy_from_slice(&task_payload[..n]);
                            vcpu.set_reg(HvReg::X0, n as u64)?;
                        }
                        HVC_EXIT => {
                            let code = vcpu.get_reg(HvReg::X1)?;
                            let (res, modp) = ram.resident_and_modified_pages();
                            return Ok(RunStats {
                                first_msg_at,
                                total: t0.elapsed(),
                                exits,
                                exit_code: code,
                                resident_pages: res,
                                modified_pages: modp,
                            });
                        }
                        other => {
                            return Err(format!("unknown HVC call 0x{other:x}"));
                        }
                    }
                } else {
                    let pc = vcpu.get_reg(HvReg::Pc)?;
                    return Err(format!(
                        "unexpected guest exception EC=0x{ec:02x} syndrome=0x{syndrome:x} pc=0x{pc:x} va=0x{virtual_address:x} ipa=0x{physical_address:x}",
                    ));
                }
            }
            other => {
                return Err(format!("unexpected exit reason: {other:?}"));
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn run_cold(
    elf_path: &Path,
    task: &[u8],
    snap_dir: Option<&Path>,
    quiet: bool,
) -> Result<(Duration, Duration, Duration, RunStats), String> {
    let t0 = Instant::now();
    let vm = Vm::create()?;
    let t_vm = t0.elapsed();

    let mut ram = GuestMemory::alloc_anon(DEFAULT_RAM_SIZE)?;
    let entry = elf::load_elf64_into_ram(elf_path, ram.as_mut_slice(), RAM_BASE_IPA)?;
    vm.map(
        ram.as_ptr(),
        RAM_BASE_IPA,
        ram.len(),
        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
    )?;
    let t_mem = t0.elapsed();

    let vcpu = Vcpu::create(&vm)?;
    vcpu.set_reg(HvReg::Pc, entry)?;
    vcpu.set_reg(HvReg::Cpsr, INITIAL_CPSR_EL1H)?;
    let t_vcpu = t0.elapsed();

    let stats = run_vcpu_loop(&vcpu, &mut ram, t0, task, snap_dir, quiet)?;
    Ok((t_vm, t_mem - t_vm, t_vcpu - t_mem, stats))
}

#[cfg(target_arch = "aarch64")]
fn run_restore_fresh_vm(
    snap_dir: &Path,
    task: &[u8],
    quiet: bool,
) -> Result<(Duration, Duration, Duration, Duration, RunStats), String> {
    let (snap, mem_file) = CpuSnapshot::load_state(snap_dir)?;

    let t0 = Instant::now();
    let vm = Vm::create()?;
    let t_vm = t0.elapsed();

    let mut ram = GuestMemory::map_cow_file(&mem_file, snap.ram_size as usize)?;
    vm.map(
        ram.as_ptr(),
        snap.ram_base,
        ram.len(),
        HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
    )?;
    let t_mem = t0.elapsed();

    let vcpu = Vcpu::create(&vm)?;
    let t_vcpu = t0.elapsed();

    snap.restore(&vcpu)?;
    let t_regs = t0.elapsed();

    let stats = run_vcpu_loop(&vcpu, &mut ram, t0, task, None, quiet)?;
    Ok((t_vm, t_mem - t_vm, t_vcpu - t_mem, t_regs - t_vcpu, stats))
}

#[cfg(target_arch = "aarch64")]
fn run_bench(elf_path: &Path, snap_dir: &Path, iters: usize) -> Result<(), String> {
    let (_, _, _, snap_stats) = run_cold(elf_path, b"", Some(snap_dir), true)?;
    println!(
        "Snapshot created: {} (pre-snap boot: {:.3} ms, resident pages: {} = {} KiB)",
        snap_dir.display(),
        snap_stats.total.as_secs_f64() * 1e3,
        snap_stats.resident_pages,
        snap_stats.resident_pages * host_page_kib(),
    );

    let (snap, mem_file) = CpuSnapshot::load_state(snap_dir)?;

    let mut cold_totals = Vec::with_capacity(iters);
    let mut cold_first = Vec::with_capacity(iters);
    for i in 0..iters {
        let task = format!("agent-task-{i}");
        let (_, _, _, s) = run_cold(elf_path, task.as_bytes(), None, true)?;
        cold_totals.push(s.total);
        if let Some(fm) = s.first_msg_at {
            cold_first.push(fm);
        }
    }

    let mut restore_totals = Vec::with_capacity(iters);
    let mut restore_first = Vec::with_capacity(iters);
    let mut last_dirty = (0usize, 0usize);
    for i in 0..iters {
        let task = format!("agent-task-{i}");
        let (_, _, _, _, s) = run_restore_fresh_vm(snap_dir, task.as_bytes(), true)?;
        restore_totals.push(s.total);
        if let Some(fm) = s.first_msg_at {
            restore_first.push(fm);
        }
        last_dirty = (s.resident_pages, s.modified_pages);
    }

    // Warm-VM CoW slot reset (persistent VM + vCPU, remap MAP_PRIVATE file + restore regs)
    let vm = Vm::create()?;
    let vcpu = Vcpu::create(&vm)?;
    let mut warm_totals = Vec::with_capacity(iters);
    let mut warm_first = Vec::with_capacity(iters);
    for i in 0..iters {
        let task = format!("agent-task-{i}");
        let t0 = Instant::now();
        let mut ram = GuestMemory::map_cow_file(&mem_file, snap.ram_size as usize)?;
        vm.map(
            ram.as_ptr(),
            snap.ram_base,
            ram.len(),
            HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC,
        )?;
        snap.restore(&vcpu)?;
        let s = run_vcpu_loop(&vcpu, &mut ram, t0, task.as_bytes(), None, true)?;
        vm.unmap(snap.ram_base, ram.len())?;
        warm_totals.push(s.total);
        if let Some(fm) = s.first_msg_at {
            warm_first.push(fm);
        }
    }

    let avg_ms = |v: &[Duration]| -> f64 {
        v.iter().map(|d| d.as_secs_f64() * 1e3).sum::<f64>() / v.len().max(1) as f64
    };
    let min_ms = |v: &[Duration]| -> f64 {
        v.iter().map(|d| d.as_secs_f64() * 1e3).fold(f64::INFINITY, f64::min)
    };

    println!("\n=== Benchmark ({iters} iterations, Apple Silicon Hypervisor.framework) ===");
    println!(
        "Cold boot (fresh VM + ELF + boot):   min {:7.3} ms | avg {:7.3} ms | first_msg avg {:7.3} ms",
        min_ms(&cold_totals),
        avg_ms(&cold_totals),
        avg_ms(&cold_first),
    );
    println!(
        "CoW snapshot restore (fresh VM):     min {:7.3} ms | avg {:7.3} ms | first_msg avg {:7.3} ms",
        min_ms(&restore_totals),
        avg_ms(&restore_totals),
        avg_ms(&restore_first),
    );
    println!(
        "CoW snapshot reset (warm VM slot):   min {:7.3} ms | avg {:7.3} ms | first_msg avg {:7.3} ms",
        min_ms(&warm_totals),
        avg_ms(&warm_totals),
        avg_ms(&warm_first),
    );
    println!(
        "Memory footprint per CoW restore:    {} resident pages ({} KiB), {} modified/dirty pages ({} KiB) out of {} MiB IPA",
        last_dirty.0,
        last_dirty.0 * host_page_kib(),
        last_dirty.1,
        last_dirty.1 * host_page_kib(),
        DEFAULT_RAM_SIZE / (1024 * 1024),
    );

    Ok(())
}

fn parse_build(args: &[String]) -> Result<image::BuildOpts, String> {
    let (mut image, mut dockerfile, mut context, mut out, mut base, mut target) = (None, None, None, None, None, None);
    let (mut prewarm, mut ready_ports, mut build_args) = (Vec::new(), Vec::new(), Vec::new());
    let mut allow_net = "*".to_string();
    let mut step_timeout = 1800;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |long: &str, short: &str| -> Option<Result<String, String>> {
            if let Some(v) = a.strip_prefix(long).and_then(|r| r.strip_prefix('=')) {
                return Some(Ok(v.to_string()));
            }
            (a == long || (!short.is_empty() && a == short)).then(|| it.next().cloned().ok_or(format!("{a} needs a value")))
        };
        if let Some(v) = value("--file", "-f") {
            dockerfile = Some(Path::new(&v?).to_path_buf());
        } else if let Some(v) = value("--output", "-o") {
            out = Some(Path::new(&v?).to_path_buf());
        } else if let Some(v) = value("--base", "") {
            base = Some(Path::new(&v?).to_path_buf());
        } else if let Some(v) = value("--target", "") {
            target = Some(v?);
        } else if let Some(v) = value("--allow-net", "") {
            allow_net = v?;
        } else if let Some(v) = value("--prewarm", "") {
            prewarm.push(v?);
        } else if let Some(v) = value("--ready-port", "") {
            ready_ports.push(v?.parse().map_err(|_| "--ready-port needs a port number")?);
        } else if let Some(v) = value("--step-timeout", "") {
            step_timeout = v?.parse().ok().filter(|s| *s > 0).ok_or("--step-timeout needs a number of seconds")?;
        } else if let Some(v) = value("--build-arg", "") {
            let v = v?;
            let (k, v) = v.split_once('=').ok_or("--build-arg needs NAME=VALUE")?;
            build_args.push((k.to_string(), v.to_string()));
        } else if a.starts_with('-') {
            return Err(format!("unknown flag {a}"));
        } else if dockerfile.is_some() {
            context = Some(Path::new(a).to_path_buf());
        } else {
            image = Some(a.clone());
        }
    }
    if dockerfile.is_some() && image.is_some() {
        // `pataka build <context> -f Dockerfile`
        context = image.take().map(|p| Path::new(&p).to_path_buf());
    }
    let context = context
        .or_else(|| dockerfile.as_ref().and_then(|d| d.parent()).map(Path::to_path_buf))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new(".").to_path_buf());
    Ok(image::BuildOpts {
        image,
        dockerfile,
        context,
        target,
        base_snap: base.ok_or("--base=<snap_dir> is needed: the plain guest snapshot to build on")?,
        out: out.ok_or("-o <out_dir> is needed")?,
        allow_net,
        prewarm,
        ready_ports,
        build_args,
        step_timeout,
    })
}

/// VMs that worlds may have at once, unless --vms says otherwise.
const DEFAULT_VMS: usize = 8;

fn parse_vms(v: &str) -> Result<usize, String> {
    v.parse().ok().filter(|n| *n > 0).ok_or_else(|| "--vms needs a number above 0".to_string())
}

const USAGE: &str = "\
Pataka: Linux microVMs for AI agents, with undo, branches and held writes.

For agents (<snap> is the guest the installer made, ~/.local/share/pataka/snap):
  pataka mcp <snap> [workspace] [options]      MCP server on stdin and stdout
  pataka serve <snap> [workspace] [options]    MCP over HTTP, a REST API and branch previews
      --allow-net=domains|*|none   what worlds may reach (default none)
      --shadow-net                 hold POST, PUT, PATCH and DELETE until a person replays them
      --secret=NAME=VALUE@host     add a secret to requests to that host; the guest never has it
      --state=DIR                  save worlds in DIR
      --vms=N                      VMs kept at once (default 8)
      --db=host:port|postgres://.. database the guest finds on 127.0.0.1:5432
  serve also takes:
      --listen=127.0.0.1:7070 --preview=127.0.0.1:7777|off --token=T (or PATAKA_TOKEN)

Guests:
  pataka build <image | -f Dockerfile [context]> --base=<snap> -o <out_snap>
      [--prewarm=CMD] [--ready-port=N] [--build-arg=K=V] [--target=STAGE] [--allow-net=..]
  pataka linux-snap <kernel> <initramfs> <out_snap> [--ram=MiB] [--cpus=1..8]

For trying things out (these run in this process, without the lockdown):
  pataka linux-run <snap> <command> [domains|*]
  pataka linux-py <snap> <code> [domains|*]
  pataka linux-bench <snap> <command> [iterations]

  pataka --version";

fn main() {
    let mut args: Vec<String> = env::args().collect();
    // --ram and --cpus belong to the commands that boot a kernel.
    let mut size = arena::VmSize::default();
    if args.get(1).is_some_and(|c| c.starts_with("linux")) {
        args.retain(|a| {
            let (n, bad) = match (a.strip_prefix("--ram="), a.strip_prefix("--cpus=")) {
                (Some(v), _) => (v.parse().map(|v| size.ram_mib = v).is_ok(), a),
                (_, Some(v)) => (v.parse().map(|v| size.cpus = v).is_ok(), a),
                _ => return true,
            };
            if !n {
                eprintln!("error: {bad}: not a number");
                process::exit(1);
            }
            false
        });
    }
    match args.get(1).map(String::as_str) {
        Some("--version" | "-V" | "version") => {
            println!("pataka {}", env!("CARGO_PKG_VERSION"));
            return;
        }
        Some("--help" | "-h" | "help") => {
            println!("{USAGE}");
            return;
        }
        Some("x86-selftest") => {}
        _ if args.len() < 3 => {
            eprintln!("{USAGE}");
            process::exit(1);
        }
        _ => {}
    }

    let res = match args[1].as_str() {
        #[cfg(target_arch = "aarch64")]
        "cold" => {
            let task = args.get(3).map(|s| s.as_bytes()).unwrap_or(b"hello-agent");
            run_cold(Path::new(&args[2]), task, None, false).map(|(t_vm, t_mem, t_vcpu, s)| {
                eprintln!(
                    "\n[cold] vm={:.3}ms map+elf={:.3}ms vcpu={:.3}ms first_msg={:.3}ms total={:.3}ms exits={} rc={} dirty_pages={}",
                    t_vm.as_secs_f64() * 1e3,
                    t_mem.as_secs_f64() * 1e3,
                    t_vcpu.as_secs_f64() * 1e3,
                    s.first_msg_at.unwrap_or_default().as_secs_f64() * 1e3,
                    s.total.as_secs_f64() * 1e3,
                    s.exits,
                    s.exit_code,
                    s.modified_pages,
                );
            })
        }
        #[cfg(target_arch = "aarch64")]
        "snapshot" => {
            let snap_dir = args.get(3).ok_or("missing snap_dir").unwrap();
            run_cold(Path::new(&args[2]), b"", Some(Path::new(snap_dir)), false).map(
                |(t_vm, t_mem, t_vcpu, s)| {
                    eprintln!(
                        "\n[snapshot] vm={:.3}ms map+elf={:.3}ms vcpu={:.3}ms snap_ready={:.3}ms resident_pages={} ({} KiB)",
                        t_vm.as_secs_f64() * 1e3,
                        t_mem.as_secs_f64() * 1e3,
                        t_vcpu.as_secs_f64() * 1e3,
                        s.total.as_secs_f64() * 1e3,
                        s.resident_pages,
                        s.resident_pages * host_page_kib(),
                    );
                },
            )
        }
        #[cfg(target_arch = "aarch64")]
        "restore" => {
            let task = args.get(3).map(|s| s.as_bytes()).unwrap_or(b"agent-eval");
            run_restore_fresh_vm(Path::new(&args[2]), task, false).map(
                |(t_vm, t_mem, t_vcpu, t_regs, s)| {
                    eprintln!(
                        "\n[restore] vm={:.3}ms cow_map={:.3}ms vcpu={:.3}ms regs={:.3}ms first_msg={:.3}ms total={:.3}ms exits={} rc={} resident={}KiB dirty={}KiB",
                        t_vm.as_secs_f64() * 1e3,
                        t_mem.as_secs_f64() * 1e3,
                        t_vcpu.as_secs_f64() * 1e3,
                        t_regs.as_secs_f64() * 1e3,
                        s.first_msg_at.unwrap_or_default().as_secs_f64() * 1e3,
                        s.total.as_secs_f64() * 1e3,
                        s.exits,
                        s.exit_code,
                        s.resident_pages * host_page_kib(),
                        s.modified_pages * host_page_kib(),
                    );
                },
            )
        }
        #[cfg(target_arch = "aarch64")]
        "bench" => {
            let snap_dir = args.get(3).map(String::as_str).unwrap_or("snap");
            let iters = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(20);
            run_bench(Path::new(&args[2]), Path::new(snap_dir), iters)
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        "x86-selftest" => linux::x86_selftest(),
        "linux" => {
            let image = Path::new(&args[2]);
            let initrd = args.get(3).filter(|s| !s.is_empty() && *s != "-").map(Path::new);
            #[cfg(target_arch = "aarch64")]
            let default_args = "console=ttyAMA0 earlycon=pl011,0x09000000 rdinit=/init";
            #[cfg(target_arch = "x86_64")]
            let default_args = "console=ttyS0 pci=off acpi=off reboot=k panic=1 rdinit=/init";
            let bootargs = args
                .get(4)
                .map(String::as_str)
                .unwrap_or(default_args);
            linux::boot_linux(image, initrd, bootargs, None, false, size).map(|s| {
                eprintln!(
                    "\n[linux] vm={:.3}ms gic={:.3}ms load={:.3}ms vcpu={:.3}ms first_msg={:.3}ms total={:.3}ms exits={} tx={}B resident={}KiB dirty={}KiB",
                    s.vm_ms,
                    s.gic_ms,
                    s.load_ms,
                    s.vcpu_ms,
                    s.first_msg_ms.unwrap_or(0.0),
                    s.total_ms,
                    s.exits,
                    s.tx_bytes,
                    s.resident_pages * host_page_kib(),
                    s.dirty_pages * host_page_kib(),
                );
            })
        }
        "linux-snap" => {
            let image = Path::new(&args[2]);
            let initrd = Path::new(&args[3]);
            let snap_dir = Path::new(&args[4]);
            #[cfg(target_arch = "aarch64")]
            let default_args = "console=ttyAMA0 rdinit=/init quiet";
            #[cfg(target_arch = "x86_64")]
            let default_args = "console=ttyS0 pci=off acpi=off reboot=k panic=1 rdinit=/init quiet";
            let bootargs = args
                .get(5)
                .map(String::as_str)
                .unwrap_or(default_args);
            linux::boot_linux(image, Some(initrd), bootargs, Some(snap_dir), false, size).map(|s| {
                eprintln!(
                    "\n[linux-snap] task_pa=0x{:x} total={:.3}ms exits={} resident={}KiB dirty={}KiB",
                    s.task_pa,
                    s.total_ms,
                    s.exits,
                    s.resident_pages * host_page_kib(),
                    s.dirty_pages * host_page_kib(),
                );
            })
        }
        "linux-run" => {
            let snap_dir = Path::new(&args[2]);
            let cmd = args.get(3).map(String::as_bytes).unwrap_or(b"uname -a");
            let net_policy = net_proxy::NetPolicy::from_arg(args.get(4).map(String::as_str).unwrap_or("none"));
            linux::restore_linux_arena(snap_dir, arena::MODE_SHELL, cmd, &[], &net_policy, false).map(
                |(out, s)| {
                    if !out.stdout.is_empty() {
                        print!("{}", out.stdout);
                    }
                    if !out.stderr.is_empty() {
                        eprint!("{}", out.stderr);
                    }
                    eprintln!(
                        "\n[linux-run] vm={:.3}ms gic={:.3}ms cow_map={:.3}ms vcpu={:.3}ms regs={:.3}ms total={:.3}ms exits={} rc={} resident={}KiB dirty={}KiB",
                        s.vm_ms,
                        s.gic_ms,
                        s.load_ms,
                        s.vcpu_ms,
                        s.regs_ms,
                        s.total_ms,
                        s.exits,
                        out.exit_code,
                        s.resident_pages * host_page_kib(),
                        s.dirty_pages * host_page_kib(),
                    );
                },
            )
        }
        "linux-py" => {
            let snap_dir = Path::new(&args[2]);
            let code = args
                .get(3)
                .map(String::as_bytes)
                .unwrap_or(b"import numpy as np; print(np.mean([1,2,3,4]))");
            let net_policy = net_proxy::NetPolicy::from_arg(args.get(4).map(String::as_str).unwrap_or("none"));
            linux::restore_linux_arena(snap_dir, arena::MODE_PYTHON, code, &[], &net_policy, false).map(
                |(out, s)| {
                    if !out.stdout.is_empty() {
                        print!("{}", out.stdout);
                    }
                    if !out.stderr.is_empty() {
                        eprint!("{}", out.stderr);
                    }
                    eprintln!(
                        "\n[linux-py] vm={:.3}ms gic={:.3}ms cow_map={:.3}ms vcpu={:.3}ms regs={:.3}ms total={:.3}ms exits={} rc={} resident={}KiB dirty={}KiB",
                        s.vm_ms,
                        s.gic_ms,
                        s.load_ms,
                        s.vcpu_ms,
                        s.regs_ms,
                        s.total_ms,
                        s.exits,
                        out.exit_code,
                        s.resident_pages * host_page_kib(),
                        s.dirty_pages * host_page_kib(),
                    );
                },
            )
        }
        "linux-bench" => {
            let snap_dir = Path::new(&args[2]);
            let cmd = args.get(3).map(String::as_bytes).unwrap_or(b"echo ok");
            let iters = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(10);
            linux::bench_linux(snap_dir, arena::MODE_SHELL, cmd, iters)
        }
        "build" => parse_build(&args[2..]).and_then(image::build),
        // One world's VM, started by the commands below (see `vm.rs`).
        "world-vm" => vm::process(Path::new(&args[2]), args.get(3).map(Path::new)),
        "mcp" => {
            let snap_dir = Path::new(&args[2]);
            let mut ws_dir: Option<&Path> = None;
            let mut allow_net = "none";
            let mut shadow_net = false;
            let mut secrets = Vec::new();
            let mut parse_err: Option<String> = None;
            let (mut db, mut state, mut vms) = (None, None, DEFAULT_VMS);
            for a in &args[3..] {
                if let Some(v) = a.strip_prefix("--vms=") {
                    match parse_vms(v) {
                        Ok(n) => vms = n,
                        Err(e) => parse_err = Some(e),
                    }
                } else if let Some(v) = a.strip_prefix("--state=") {
                    state = Some(Path::new(v));
                } else if let Some(v) = a.strip_prefix("--db=") {
                    db = Some(v);
                } else if let Some(v) = a.strip_prefix("--allow-net=") {
                    allow_net = v;
                } else if a == "--shadow-net" {
                    shadow_net = true;
                } else if let Some(spec) = a.strip_prefix("--secret=") {
                    match net_proxy::SecretRule::parse(spec) {
                        Ok(r) => secrets.push(r),
                        Err(e) => {
                            parse_err = Some(e);
                            break;
                        }
                    }
                } else if ws_dir.is_none() {
                    ws_dir = Some(Path::new(a));
                }
            }
            if let Some(e) = parse_err {
                Err(e)
            } else {
                world::WorldManager::open(snap_dir, ws_dir, allow_net, shadow_net, secrets, vms).and_then(|mgr| {
                    state.map_or(Ok(()), |d| mgr.use_state(d))?;
                    db.map_or(Ok(()), |d| mgr.set_main_db(d))?;
                    mcp::serve_mcp(&mgr, ws_dir)
                })
            }
        }
        "serve" => {
            if args.len() < 3 {
                Err("usage: pataka serve <snap_dir> [workspace_dir] [--state=DIR] [--vms=N] [--listen=127.0.0.1:7070] [--preview=127.0.0.1:7777|off] [--db=host:port|postgres://..|forkbase] [--token=T] [--allow-net=..] [--shadow-net] [--secret=NAME=VAL@host]".to_string())
            } else {
                let mut cfg = serve::ServeConfig {
                    snap_dir: Path::new(&args[2]).to_path_buf(),
                    ws_dir: None,
                    allow_net: "none".to_string(),
                    shadow_net: false,
                    secrets: Vec::new(),
                    listen: "127.0.0.1:7070".to_string(),
                    token: std::env::var("PATAKA_TOKEN").ok().filter(|t| !t.is_empty()),
                    preview: Some("127.0.0.1:7777".to_string()),
                    db: None,
                    state: None,
                    vms: DEFAULT_VMS,
                };
                let mut err = None;
                for a in &args[3..] {
                    if let Some(v) = a.strip_prefix("--listen=") {
                        cfg.listen = v.to_string();
                    } else if let Some(v) = a.strip_prefix("--preview=") {
                        cfg.preview = if v == "off" { None } else { Some(v.to_string()) };
                    } else if let Some(v) = a.strip_prefix("--vms=") {
                        match parse_vms(v) {
                            Ok(n) => cfg.vms = n,
                            Err(e) => err = Some(e),
                        }
                    } else if let Some(v) = a.strip_prefix("--state=") {
                        cfg.state = Some(Path::new(v).to_path_buf());
                    } else if let Some(v) = a.strip_prefix("--db=") {
                        cfg.db = Some(v.to_string());
                    } else if let Some(v) = a.strip_prefix("--token=") {
                        cfg.token = Some(v.to_string());
                    } else if let Some(v) = a.strip_prefix("--allow-net=") {
                        cfg.allow_net = v.to_string();
                    } else if a == "--shadow-net" {
                        cfg.shadow_net = true;
                    } else if let Some(spec) = a.strip_prefix("--secret=") {
                        match net_proxy::SecretRule::parse(spec) {
                            Ok(r) => cfg.secrets.push(r),
                            Err(e) => err = Some(e),
                        }
                    } else if a.starts_with("--") {
                        err = Some(format!("unknown flag {a}"));
                    } else if cfg.ws_dir.is_none() {
                        cfg.ws_dir = Some(Path::new(a).to_path_buf());
                    }
                }
                let is_local = |a: &str| a.starts_with("127.") || a.starts_with("localhost") || a.starts_with("[::1]");
                let non_local = !is_local(&cfg.listen);
                if err.is_none() && cfg.preview.as_deref().is_some_and(|p| !is_local(p)) {
                    err = Some("previews have no login, so --preview must stay on localhost".to_string());
                }
                if err.is_none() && non_local && cfg.token.is_none() {
                    err = Some("refusing to listen beyond localhost without --token (or PATAKA_TOKEN)".to_string());
                }
                match err {
                    Some(e) => Err(e),
                    None => serve::serve(cfg),
                }
            }
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}
