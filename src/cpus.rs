//! The virtual CPUs of one VM. A vCPU can only be used from the thread that created it, so
//! CPU 0 belongs to the caller's thread and every further one gets a thread of its own. They
//! run together during a turn and are all stopped before anything reads or saves their state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::arena::RAM_BASE_IPA;
use crate::hv::{HvExit, HvReg, HvSysReg, HvVcpu, Vcpu, Vm};
use crate::linux::{Machine, Step, Stopped};
use crate::snapshot::{CpuSnapshot, VcpuState};

pub const MAX_CPUS: u32 = 8;
const INITIAL_CPSR_EL1H: u64 = 0x3c5;
/// SCTLR_EL1 with the MMU and caches off, as PSCI CPU_ON promises.
const SCTLR_RESET: u64 = 0x30d0_0800;
const MPIDR_BASE: u64 = 0x8000_0000;

/// Which vCPUs are on (PSCI), and start requests not picked up yet.
pub struct Power {
    online: Vec<AtomicBool>,
    starts: Mutex<Vec<Option<(u64, u64)>>>,
    changed: Condvar,
}

impl Power {
    fn new(n: usize) -> Self {
        Self {
            online: (0..n).map(|i| AtomicBool::new(i == 0)).collect(),
            starts: Mutex::new(vec![None; n]),
            changed: Condvar::new(),
        }
    }

    fn index(&self, mpidr: u64) -> Option<usize> {
        let aff = mpidr & 0xff_00ff_ffff;
        (aff < self.online.len() as u64).then_some(aff as usize)
    }

    /// PSCI CPU_ON.
    pub fn turn_on(&self, mpidr: u64, entry: u64, ctx: u64) -> i64 {
        let Some(i) = self.index(mpidr) else { return -2 }; // INVALID_PARAMETERS
        let mut s = self.starts.lock().unwrap();
        if self.online[i].load(Ordering::SeqCst) {
            return -4; // ALREADY_ON
        }
        if s[i].is_some() {
            return -5; // ON_PENDING
        }
        s[i] = Some((entry, ctx));
        self.changed.notify_all();
        0
    }

    /// PSCI AFFINITY_INFO: 0 on, 1 off, 2 starting.
    pub fn affinity(&self, mpidr: u64) -> i64 {
        let Some(i) = self.index(mpidr) else { return -2 };
        if self.starts.lock().unwrap()[i].is_some() {
            2
        } else if self.online[i].load(Ordering::SeqCst) {
            0
        } else {
            1
        }
    }
}

/// One run of the VM, from entry until a vCPU stops it.
struct Run<'a> {
    machine: Mutex<&'a mut Machine<'a>>,
    power: &'a Power,
    ids: &'a [HvVcpu],
    stop: AtomicBool,
    watchdog: &'a Watchdog,
    exits: AtomicU64,
    /// Yielded, ready for a base snapshot.
    result: Mutex<Option<Result<(bool, bool), String>>>,
}

impl Run<'_> {
    fn finish(&self, r: Result<(bool, bool), String>) {
        self.result.lock().unwrap().get_or_insert(r);
        {
            // Under the lock, so a vCPU about to sleep cannot miss it.
            let _g = self.power.starts.lock().unwrap();
            self.stop.store(true, Ordering::SeqCst);
            self.power.changed.notify_all();
        }
        // A vCPU not inside the guest right now leaves at its next entry instead.
        if self.ids.len() > 1 {
            Vcpu::force_exit(self.ids);
        }
    }

    /// Run `vcpu` (CPU `me`) until the VM stops.
    fn drive(&self, vcpu: &Vcpu, me: usize) {
        if let Err(e) = self.drive_inner(vcpu, me) {
            self.finish(Err(e));
        }
    }

    fn drive_inner(&self, vcpu: &Vcpu, me: usize) -> Result<(), String> {
        vcpu.set_vtimer_mask(false)?;
        let mut vtimer_masked = false;
        loop {
            if !self.power.online[me].load(Ordering::SeqCst) {
                let mut s = self.power.starts.lock().unwrap();
                while s[me].is_none() && !self.stop.load(Ordering::SeqCst) {
                    s = self.power.changed.wait(s).unwrap();
                }
                if let Some((entry, ctx)) = s[me] {
                    vcpu.set_sys_reg(HvSysReg::SctlrEl1, SCTLR_RESET)?;
                    vcpu.set_sys_reg(HvSysReg::CntvCtlEl0, 0)?;
                    vcpu.set_reg(HvReg::Pc, entry)?;
                    vcpu.set_reg(HvReg::X0, ctx)?;
                    vcpu.set_reg(HvReg::Cpsr, INITIAL_CPSR_EL1H)?;
                    self.power.online[me].store(true, Ordering::SeqCst);
                    s[me] = None;
                }
            }
            if self.stop.load(Ordering::SeqCst) {
                return Ok(());
            }
            if vtimer_masked {
                let ctl = vcpu.get_sys_reg(HvSysReg::CntvCtlEl0)?;
                if (ctl & 0x1) == 0 || (ctl & 0x2) != 0 || (ctl & 0x4) == 0 {
                    vcpu.set_vtimer_mask(false)?;
                    vtimer_masked = false;
                }
            }
            let exit = vcpu.run()?;
            self.exits.fetch_add(1, Ordering::Relaxed);
            match exit {
                HvExit::VTimerActivated => {
                    vcpu.pend_ppi(27)?;
                    vtimer_masked = true;
                }
                HvExit::Canceled => {
                    if !self.stop.load(Ordering::SeqCst) && self.watchdog.fired.load(Ordering::SeqCst) {
                        let pc = vcpu.get_reg(HvReg::Pc)?;
                        let secs = crate::arena::turn_timeout().as_secs();
                        return Err(format!(
                            "timeout: the turn ran longer than {secs} s and was stopped (PATAKA_TURN_TIMEOUT sets the limit; cpu{me} pc=0x{pc:x})"
                        ));
                    }
                }
                exit => {
                    let step = self.machine.lock().unwrap().handle(vcpu, exit)?;
                    match step {
                        Step::Go => {}
                        Step::Stop { yielded } => self.finish(Ok((yielded, false))),
                        Step::Snapshot => self.finish(Ok((false, true))),
                        Step::Off => self.power.online[me].store(false, Ordering::SeqCst),
                    }
                }
            }
        }
    }
}

/// Stops a turn that runs too long. One thread for the life of the VM, so a turn does not
/// wait for a thread to start.
struct Watchdog {
    state: Mutex<Watch>,
    changed: Condvar,
    fired: AtomicBool,
}

#[derive(Default)]
struct Watch {
    /// When the current turn must end.
    deadline: Option<Instant>,
    /// When the thread looks next (never, if none).
    wakes: Option<Instant>,
    quit: bool,
}

impl Watchdog {
    fn spawn(ids: Vec<HvVcpu>) -> Result<Arc<Self>, String> {
        let w = Arc::new(Self { state: Mutex::default(), changed: Condvar::new(), fired: AtomicBool::new(false) });
        let me = Arc::clone(&w);
        std::thread::Builder::new().name("watchdog".into()).spawn(move || me.watch(&ids)).map_err(|e| format!("start watchdog: {e}"))?;
        Ok(w)
    }

    fn watch(&self, ids: &[HvVcpu]) {
        let mut g = self.state.lock().unwrap();
        while !g.quit {
            g.wakes = g.deadline;
            let Some(d) = g.deadline else {
                g = self.changed.wait(g).unwrap();
                continue;
            };
            let left = d.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.fired.store(true, Ordering::SeqCst);
                // Again shortly, in case a vCPU was not in the guest just now.
                Vcpu::force_exit(ids);
                g.deadline = Some(Instant::now() + Duration::from_millis(50));
            } else {
                g = self.changed.wait_timeout(g, left).unwrap().0;
            }
        }
    }

    fn start(&self) {
        let d = Instant::now() + crate::arena::turn_timeout();
        self.fired.store(false, Ordering::SeqCst);
        let mut g = self.state.lock().unwrap();
        g.deadline = Some(d);
        if !g.wakes.is_some_and(|w| w <= d) {
            self.changed.notify_all();
        }
    }

    /// The thread finds out when it next wakes.
    fn stop(&self) {
        self.state.lock().unwrap().deadline = None;
    }
}

enum Cmd {
    /// Address of a `Run` that outlives the command.
    Run(usize),
    Save,
    SaveIcc,
    GicRegs,
    /// Address of a `VcpuState` to load: system registers first, the rest after the GIC.
    LoadSys(usize, u64),
    LoadRest(usize, u64),
}

type Reply = Result<Option<VcpuState>, String>;

struct Other {
    cmd: Option<Sender<Cmd>>,
    reply: Receiver<Reply>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Other {
    fn send(&self, c: Cmd) -> Result<(), String> {
        self.cmd.as_ref().unwrap().send(c).map_err(|_| "a vCPU thread is gone".to_string())
    }
    fn wait(&self) -> Reply {
        self.reply.recv().map_err(|_| "a vCPU thread is gone".to_string())?
    }
}

pub struct Cpus {
    pub boot: Vcpu,
    others: Vec<Other>,
    ids: Vec<HvVcpu>,
    power: Arc<Power>,
    watchdog: Arc<Watchdog>,
    /// The interrupt controller state last saved or loaded.
    gic: Arc<Mutex<Option<KnownGic>>>,
}

impl Cpus {
    /// Create `n` vCPUs; CPU 0 stays on this thread, which must be the one that uses `Cpus`.
    pub fn create(vm: &Vm, n: u32) -> Result<Self, String> {
        if n == 0 || n > MAX_CPUS || (n > 1 && !Vm::SMP) {
            return Err(format!("{n} CPUs are not supported here"));
        }
        let boot = Vcpu::create(vm)?;
        let power = Arc::new(Power::new(n as usize));
        let mut ids = vec![boot.id()];
        let mut others = Vec::new();
        for i in 1..n as usize {
            let (cmd, rx) = channel::<Cmd>();
            let (tx, reply) = channel::<Reply>();
            let (id_tx, id_rx) = channel::<Result<HvVcpu, String>>();
            let vm_at = vm as *const Vm as usize;
            let thread = std::thread::Builder::new()
                .name(format!("vcpu{i}"))
                .spawn(move || {
                    // `create` waits for the id below, so `vm` is alive here.
                    let vm = unsafe { &*(vm_at as *const Vm) };
                    let vcpu = match Vcpu::create(vm).and_then(|v| v.set_sys_reg(HvSysReg::MpidrEl1, MPIDR_BASE | i as u64).map(|()| v)) {
                        Ok(v) => v,
                        Err(e) => {
                            let _ = id_tx.send(Err(e));
                            return;
                        }
                    };
                    let _ = id_tx.send(Ok(vcpu.id()));
                    for c in rx {
                        // The sender waits for the reply, so the addresses stay valid.
                        let r = match c {
                            Cmd::Run(run) => {
                                unsafe { &*(run as *const Run) }.drive(&vcpu, i);
                                Ok(None)
                            }
                            Cmd::Save => VcpuState::registers(&vcpu).map(Some),
                            Cmd::SaveIcc => VcpuState::icc(&vcpu).map(|icc| Some(VcpuState { icc, ..Default::default() })),
                            Cmd::GicRegs => Ok(Some(VcpuState { gic: vcpu.gic_regs(), ..Default::default() })),
                            Cmd::LoadSys(s, offset) => unsafe { &*(s as *const VcpuState) }.load_sys(&vcpu, offset).map(|()| None),
                            Cmd::LoadRest(s, cntvct) => unsafe { &*(s as *const VcpuState) }.load_rest(&vcpu, cntvct).map(|()| None),
                        };
                        if tx.send(r).is_err() {
                            break;
                        }
                    }
                })
                .map_err(|e| format!("start vCPU thread: {e}"))?;
            ids.push(id_rx.recv().map_err(|_| "vCPU thread died".to_string())??);
            others.push(Other { cmd: Some(cmd), reply, thread: Some(thread) });
        }
        boot.set_sys_reg(HvSysReg::MpidrEl1, MPIDR_BASE)?;
        let watchdog = Watchdog::spawn(ids.clone())?;
        Ok(Self { boot, others, ids, power, watchdog, gic: Arc::default() })
    }

    /// Start loading the interrupt controller state the VM will need first. It takes 4 ms on
    /// its own; a `restore` that comes sooner waits for it.
    pub fn preload_gic(&self, vm: &Arc<Vm>, state: &Arc<Vec<u8>>) {
        let (gic, vm, state) = (Arc::clone(&self.gic), Arc::clone(vm), Arc::clone(state));
        let (tx, locked) = channel();
        std::thread::spawn(move || {
            let mut g = gic.lock().unwrap();
            let _ = tx.send(());
            if vm.restore_gic_state(&state).is_ok() {
                *g = Some(KnownGic { state, regs: None, preloaded: true }); // else `restore` tries again
            }
        });
        let _ = locked.recv();
    }

    fn gic_regs(&self, vm: &Vm) -> Option<Vec<u64>> {
        let mut all = vm.gic_regs()?;
        all.extend(self.boot.gic_regs()?);
        for o in &self.others {
            o.send(Cmd::GicRegs).ok()?;
            all.extend(o.wait().ok()??.gic?);
        }
        Some(all)
    }

    fn save_gic(&self, vm: &Vm) -> Result<Arc<Vec<u8>>, String> {
        let regs = self.gic_regs(vm);
        let mut g = self.gic.lock().unwrap();
        if let (Some(_), Some(k)) = (&regs, g.as_ref()) {
            if k.regs == regs {
                k.check(vm)?;
                return Ok(Arc::clone(&k.state));
            }
        }
        let state = Arc::new(vm.save_gic_state()?);
        *g = Some(KnownGic { state: Arc::clone(&state), regs, preloaded: false });
        Ok(state)
    }

    /// Load a saved state, unless it is in place already.
    fn load_gic(&self, vm: &Vm, state: &Arc<Vec<u8>>) -> Result<(), String> {
        let mut g = self.gic.lock().unwrap();
        if let Some(k) = g.as_mut().filter(|k| Arc::ptr_eq(&k.state, state) || k.state == *state) {
            if k.preloaded {
                // No vCPU has run since, so it is still in place.
                (k.preloaded, k.regs) = (false, self.gic_regs(vm));
                return k.check(vm);
            }
            if k.regs.is_some() && k.regs == self.gic_regs(vm) {
                return k.check(vm);
            }
        }
        *g = None;
        vm.restore_gic_state(state)?;
        *g = Some(KnownGic { state: Arc::clone(state), regs: self.gic_regs(vm), preloaded: false });
        Ok(())
    }

    pub fn power(&self) -> &Power {
        &self.power
    }

    /// Run the VM until it stops by itself or the turn timeout passes.
    /// Every vCPU is out of the guest afterwards, whatever happened.
    pub fn run<'a>(&'a self, machine: &'a mut Machine<'a>) -> Result<Stopped, String> {
        let run = Run {
            machine: Mutex::new(machine),
            power: &self.power,
            ids: &self.ids,
            stop: AtomicBool::new(false),
            watchdog: &self.watchdog,
            exits: AtomicU64::new(0),
            result: Mutex::new(None),
        };
        let at = &run as *const Run as usize;
        self.watchdog.start();
        let started = self.others.iter().take_while(|o| o.send(Cmd::Run(at)).is_ok()).count();
        if started < self.others.len() {
            run.finish(Err("a vCPU thread is gone".to_string()));
        }
        run.drive(&self.boot, 0);
        for o in &self.others[..started] {
            let _ = o.wait();
        }
        self.watchdog.stop();
        let (yielded, snapshot) = run.result.into_inner().unwrap().unwrap_or_else(|| Err("the VM stopped for no reason".to_string()))?;
        let m = run.machine.into_inner().unwrap();
        let exits = run.exits.load(Ordering::Relaxed);
        Ok(Stopped { yielded, snapshot, exits, task_pa: m.task_pa, first_msg_at: m.first_msg_at })
    }

    /// No CPU is being turned on, so `capture` will work.
    pub fn check_settled(&self) -> Result<(), String> {
        match self.power.starts.lock().unwrap().iter().any(Option::is_some) {
            true => Err("a CPU was still starting; run the turn again".to_string()),
            false => Ok(()),
        }
    }

    /// Registers of every vCPU, and with `vm` the interrupt controller and clock too
    /// (else add them with `complete`).
    pub fn capture(&self, vm: Option<&Vm>, task_pa: u64, pl011_regs: [u32; 7], prev_irq: bool, ram_size: u64) -> Result<CpuSnapshot, String> {
        for o in &self.others {
            o.send(Cmd::Save)?;
        }
        let mut snap = CpuSnapshot::capture_full(&self.boot, None, task_pa, pl011_regs, prev_irq, RAM_BASE_IPA, ram_size)?;
        let starts = self.power.starts.lock().unwrap().clone();
        for (i, o) in self.others.iter().enumerate() {
            let mut st = o.wait()?.ok_or("no vCPU state")?;
            st.online = self.power.online[i + 1].load(Ordering::SeqCst);
            if starts[i + 1].is_some() {
                return Err("a CPU was still starting; run the turn again".to_string());
            }
            snap.others.push(st);
        }
        if let Some(vm) = vm {
            self.complete(vm, &mut snap)?;
        }
        Ok(snap)
    }

    /// Add the GIC state, ICC registers and virtual counter to a register-only snapshot.
    pub fn complete(&self, vm: &Vm, snap: &mut CpuSnapshot) -> Result<(), String> {
        // Sampled before the GIC, so the clock cannot drift past a timer's deadline.
        let cntvct = self.boot.get_guest_cntvct()?;
        snap.fill_gic(&self.boot, self.save_gic(vm)?, cntvct)?;
        for (o, st) in self.others.iter().zip(&mut snap.others) {
            o.send(Cmd::SaveIcc)?;
            st.icc = o.wait()?.ok_or("no vCPU state")?.icc;
        }
        Ok(())
    }

    /// Load a snapshot into the stopped vCPUs.
    pub fn restore(&self, vm: &Vm, snap: &CpuSnapshot) -> Result<(), String> {
        if snap.others.len() != self.others.len() {
            return Err(format!("the checkpoint has {} CPUs, this VM {}", snap.others.len() + 1, self.ids.len()));
        }
        // One offset for all: their clocks must agree.
        let offset = Vcpu::vtimer_offset(snap.guest_cntvct);
        let all = |cmd: &dyn Fn(usize) -> Cmd| -> Result<(), String> {
            for (o, st) in self.others.iter().zip(&snap.others) {
                o.send(cmd(st as *const VcpuState as usize))?;
            }
            let replies: Vec<Reply> = self.others.iter().map(Other::wait).collect();
            replies.into_iter().try_for_each(|r| r.map(|_| ()))
        };
        all(&|at| Cmd::LoadSys(at, offset))?;
        snap.restore_at(&self.boot, offset, || self.load_gic(vm, &snap.gic_state))?;
        all(&|at| Cmd::LoadRest(at, snap.guest_cntvct))?;
        self.power.starts.lock().unwrap().fill(None);
        for (i, st) in snap.others.iter().enumerate() {
            self.power.online[i + 1].store(st.online, Ordering::SeqCst);
        }
        Ok(())
    }
}

/// The VM's interrupt controller. Saving or loading all of it takes about 5 ms, but between
/// turns it is nearly always the same, which its registers tell in microseconds.
struct KnownGic {
    state: Arc<Vec<u8>>,
    /// The registers that go with it, if this host can read them.
    regs: Option<Vec<u64>>,
    /// Loaded by `preload_gic`, and no vCPU has run yet.
    preloaded: bool,
}

impl KnownGic {
    fn check(&self, vm: &Vm) -> Result<(), String> {
        if check_gic() && vm.save_gic_state()? != *self.state {
            return Err("PATAKA_GIC_CHECK: equal registers, different GIC state".to_string());
        }
        Ok(())
    }
}

/// Debugging: compare every shortcut around the GIC with a full save.
fn check_gic() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("PATAKA_GIC_CHECK").is_some())
}

impl Drop for Cpus {
    fn drop(&mut self) {
        self.watchdog.state.lock().unwrap().quit = true;
        self.watchdog.changed.notify_all();
        for o in &mut self.others {
            o.cmd = None; // ends the thread's loop, which destroys its vCPU
            if let Some(t) = o.thread.take() {
                let _ = t.join();
            }
        }
    }
}
