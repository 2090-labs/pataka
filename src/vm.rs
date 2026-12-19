//! One process per VM (`pataka world-vm`), so that worlds run side by side and a guest that
//! breaks out of its VM finds itself in a process with nothing in it (see `lockdown.rs`).
//!
//! The main process holds everything else: the worlds, their checkpoints, the workspace and
//! image files, secrets, the network. It starts a VM process with a socket as its stdin, no
//! other open file and an empty environment, and the two exchange messages:
//!
//!   main process  RUN, then answers to FILE and NET while the turn runs; FINISH; SAVE
//!   VM process    READY once; FILE and NET; DONE or FAILED; FINISHED; SAVED
//!
//! A VM process serves one world from one starting state and is never given to another. What it
//! says is the guest's word: the main process checks lengths, keeps the CPU state and memory
//! it gets as bytes it never looks into, and answers only for that world's files and hosts.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::arena::{turn_timeout, RawOutput, FS_RPC_DATA_MAX, NET_RPC_DATA_MAX};
use crate::host::{FsCall, Host};
use crate::linux::{write_hot_pages, ArchCpuSnapshot, TurnArgs, WarmLinuxSlot};
use crate::mem::{create_sparse, PackedDelta, SparseDelta};
use crate::wire::{In, Out};

/// Both ends must speak the same language: the program may be replaced on disk while the main
/// process runs.
const VERSION: u64 = 1;

const RUN: u8 = 1;
const ANSWER: u8 = 2;
const FINISH: u8 = 3;
const SAVE: u8 = 4;

const READY: u8 = 11;
const FILE: u8 = 12;
const NET: u8 = 13;
const DONE: u8 = 14;
const FAILED: u8 = 15;
const FINISHED: u8 = 16;
const SAVED: u8 = 17;

/// How much longer than the turn timeout a VM process may stay silent.
const GRACE: Duration = Duration::from_secs(15);

/// A message: length, kind, content.
const HEAD: usize = 9;

fn message(kind: u8) -> Out {
    let mut o = Out(vec![0; HEAD]);
    o.0[8] = kind;
    o
}

fn send(mut s: &UnixStream, mut m: Out) -> std::io::Result<()> {
    let n = (m.0.len() - HEAD) as u64;
    m.0[..8].copy_from_slice(&n.to_le_bytes());
    s.write_all(&m.0)
}

/// Read one message of at most `max(kind)` bytes. Memory grows only with what really arrives.
fn receive(mut s: &UnixStream, max: impl Fn(u8) -> u64) -> std::io::Result<(u8, Vec<u8>)> {
    let mut h = [0u8; HEAD];
    s.read_exact(&mut h)?;
    let (n, kind) = (u64::from_le_bytes(h[..8].try_into().unwrap()), h[8]);
    if n > max(kind) {
        return Err(std::io::Error::other(format!("a message of {n} bytes (kind {kind}) is not allowed")));
    }
    let mut b = Vec::with_capacity(n.min(1 << 20) as usize);
    s.take(n).read_to_end(&mut b)?;
    match b.len() as u64 == n {
        true => Ok((kind, b)),
        false => Err(std::io::ErrorKind::UnexpectedEof.into()),
    }
}

// --- CPU state ---

const CPU_BLOCK: usize = 32;

/// CPU state as what differs from the snapshot's, which is most of it equal: kind 1 with blocks
/// (number, bytes), or kind 0 with the whole state.
fn pack_cpu(cpu: &[u8], base: &[u8]) -> Vec<u8> {
    if cpu.len() != base.len() {
        return [&[0], cpu].concat();
    }
    let mut out = vec![1];
    for (i, (a, b)) in cpu.chunks(CPU_BLOCK).zip(base.chunks(CPU_BLOCK)).enumerate() {
        if a != b {
            out.extend_from_slice(&(i as u32).to_le_bytes());
            out.extend_from_slice(a);
        }
    }
    out
}

fn unpack_cpu(packed: &[u8], base: &[u8]) -> Result<Vec<u8>, String> {
    let (kind, mut diff) = packed.split_first().ok_or("no CPU state")?;
    if *kind == 0 {
        return Ok(diff.to_vec());
    }
    let mut cpu = base.to_vec();
    while !diff.is_empty() {
        let (i, rest) = diff.split_at_checked(4).ok_or("cut short")?;
        let at = u32::from_le_bytes(i.try_into().unwrap()) as usize * CPU_BLOCK;
        let to = cpu.get_mut(at..).filter(|t| !t.is_empty()).ok_or("bad CPU state")?;
        let n = to.len().min(CPU_BLOCK);
        let (new, rest) = rest.split_at_checked(n).ok_or("cut short")?;
        to[..n].copy_from_slice(new);
        diff = rest;
    }
    Ok(cpu)
}

// --- Messages ---

/// One turn.
pub struct Run<'a> {
    /// Checkpoint id the turn starts from.
    pub at: u64,
    /// CPU state and memory of `at`, unless the VM is parked there or it is 0, the snapshot.
    pub restore: Option<(&'a [u8], &'a [u8])>,
    pub mode: u64,
    pub flags: u64,
    pub cmd: &'a [u8],
    pub bundle: &'a [u8],
    pub env: &'a str,
    /// Keep the VM, parked at this new checkpoint; `finish` then takes it.
    pub pin_as: Option<u64>,
    /// Keep the VM at `at`, without a checkpoint.
    pub soft: bool,
}

impl<'a> Run<'a> {
    fn encode(&self) -> Out {
        let mut o = message(RUN);
        let (cpu, delta) = self.restore.unwrap_or_default();
        o.num(self.at).num(self.mode).num(self.flags).num(self.pin_as.map_or(0, |p| p + 1)).num(self.soft as u64);
        o.bytes(self.cmd).bytes(self.env.as_bytes()).bytes(self.bundle).bytes(cpu).bytes(delta);
        o
    }

    fn decode(b: &'a [u8]) -> Result<Self, String> {
        let mut r = In(b);
        let (at, mode, flags, pin_as, soft) = (r.num()?, r.num()?, r.num()?, r.num()?.checked_sub(1), r.num()? != 0);
        let (cmd, env, bundle, cpu, delta) = (r.bytes()?, r.bytes()?, r.bytes()?, r.bytes()?, r.bytes()?);
        let env = std::str::from_utf8(env).map_err(|_| "bad text")?;
        Ok(Self { at, restore: (!cpu.is_empty()).then_some((cpu, delta)), mode, flags, cmd, bundle, env, pin_as, soft })
    }
}

/// What a turn left behind.
#[derive(Default)]
pub struct Done {
    pub output: RawOutput,
    /// The guest is ready for another turn (else it has exited, and its VM is gone).
    pub yielded: bool,
    /// The VM was already in place.
    pub hot: bool,
    pub exits: u64,
    pub dirty_pages: u64,
    pub run_ms: f64,
    pub capture_ms: f64,
}

impl Done {
    fn encode(&self) -> Out {
        let (mut o, out) = (message(DONE), &self.output);
        o.num(self.yielded as u64).num(self.hot as u64).num(self.exits).num(self.dirty_pages);
        o.num(self.run_ms.to_bits()).num(self.capture_ms.to_bits());
        o.num(out.mode).num(out.exit_code as u32 as u64).num(out.bundle_len);
        o.bytes(&out.stdout).bytes(&out.stderr).bytes(&out.bundle);
        o
    }

    fn decode(b: &[u8]) -> Result<Self, String> {
        let mut r = In(b);
        let ms = |n: u64| Some(f64::from_bits(n)).filter(|m| m.is_finite()).unwrap_or(0.0);
        Ok(Self {
            yielded: r.num()? != 0,
            hot: r.num()? != 0,
            exits: r.num()?,
            dirty_pages: r.num()?,
            run_ms: ms(r.num()?),
            capture_ms: ms(r.num()?),
            output: RawOutput {
                mode: r.num()?,
                exit_code: r.num()? as u32 as i32,
                bundle_len: r.num()?,
                stdout: r.bytes()?.to_vec(),
                stderr: r.bytes()?.to_vec(),
                bundle: r.bytes()?.to_vec(),
            },
        })
    }
}

// --- Main process ---

/// A VM process, seen from the main process. Dropping it ends the process.
pub struct Vm {
    child: Option<Child>,
    sock: UnixStream,
    snap_dir: PathBuf,
    ram: u64,
}

/// Ends a VM process while another thread waits for it.
pub struct Stopper(UnixStream);

impl Stopper {
    pub fn stop(&self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
    }
}

impl Vm {
    /// Start a VM at the snapshot in `snap_dir` and wait until it is ready. With `save`, `save`
    /// will write the VM out as a snapshot in that folder.
    pub fn start(snap_dir: &Path, save: Option<&Path>) -> Result<Self, String> {
        let err = |e: std::io::Error| format!("start a VM process: {e}");
        let ram = std::fs::metadata(snap_dir.join("snap.mem")).map_err(|e| format!("{} is not a guest snapshot (snap.mem: {e})", snap_dir.display()))?.len();
        let (sock, theirs) = UnixStream::pair().map_err(err)?;
        for s in [&sock, &theirs] {
            set_buffers(s);
        }
        // The running program, even if its file was replaced.
        let exe = if cfg!(target_os = "linux") { PathBuf::from("/proc/self/exe") } else { std::env::current_exe().map_err(err)? };
        let trace = std::env::var_os("PATAKA_TRACE");
        let mut c = Command::new(exe);
        c.arg("world-vm").arg(snap_dir).args(save);
        // No secrets: neither the environment nor any argument of the main process. Not its
        // terminal either, nor its process group, so Ctrl-C goes to the main process alone.
        c.env_clear().env("PATAKA_TURN_TIMEOUT", turn_timeout().as_secs().to_string());
        for k in ["PATAKA_TRACE", "PATAKA_GIC_CHECK"] {
            c.envs(std::env::var_os(k).map(|v| (k, v)));
        }
        c.process_group(0).stdin(Stdio::from(OwnedFd::from(theirs))).stdout(Stdio::null());
        c.stderr(if trace.is_some() { Stdio::inherit() } else { Stdio::null() });
        let child = c.spawn().map_err(err)?;
        let vm = Self { child: Some(child), sock, snap_dir: snap_dir.to_path_buf(), ram };
        vm.sock.set_read_timeout(Some(Duration::from_secs(120))).map_err(err)?;
        let ready = vm.expect(READY)?;
        if In(&ready).num() != Ok(VERSION) {
            return Err("pataka was replaced by another version while it was running; restart it".into());
        }
        vm.sock.set_read_timeout(Some(turn_timeout() + GRACE)).map_err(err)?;
        Ok(vm)
    }

    pub fn stopper(&self) -> Result<Stopper, String> {
        self.sock.try_clone().map(Stopper).map_err(|e| format!("VM process: {e}"))
    }

    fn send(&self, m: Out) -> Result<(), String> {
        send(&self.sock, m).map_err(|_| "the VM process has ended".to_string())
    }

    fn receive(&self) -> Result<(u8, Vec<u8>), String> {
        let max = |kind| match kind {
            FILE => 64 << 10,
            NET => NET_RPC_DATA_MAX as u64 + 64,
            FAILED => 64 << 10,
            // Output and changed files, as large as the arena's regions for them.
            DONE => 32 << 20,
            // All of memory changed, in blocks with a number each, and the CPU state.
            FINISHED => self.ram + self.ram / 128 + (32 << 20),
            _ => 64,
        };
        receive(&self.sock, max).map_err(|e| match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => "the VM process stopped answering".to_string(),
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset => "the VM process has ended".to_string(),
            _ => format!("the VM process: {e}"),
        })
    }

    fn expect(&self, kind: u8) -> Result<Vec<u8>, String> {
        match self.receive()? {
            (k, b) if k == kind => Ok(b),
            (FAILED, b) => Err(String::from_utf8_lossy(&b).into_owned()),
            (k, _) => Err(format!("the VM process sent message {k} out of turn")),
        }
    }

    /// Run a turn, serving the guest's requests through `host`. After an error the VM is in no
    /// known state: drop it.
    pub fn run(&mut self, r: &Run, host: &mut dyn Host) -> Result<Done, String> {
        self.send(r.encode())?;
        // The VM process watches the clock itself. This is for one that no longer does.
        let mut limit = Instant::now() + turn_timeout() + GRACE;
        loop {
            let (kind, b) = self.receive()?;
            let mut m = In(&b);
            let t = Instant::now();
            let (ret, data) = match kind {
                DONE => return Done::decode(&b),
                FILE => {
                    let mut num = || m.num();
                    let (op, mount, off, size) = (num()?, num()?, num()?, num()?);
                    host.fs(&FsCall { op, mount, off, size, path: String::from_utf8_lossy(m.bytes()?).into_owned() })
                }
                NET => host.net(m.num()?, m.num()?, m.num()?, m.bytes()?),
                FAILED => return Err(String::from_utf8_lossy(&b).into_owned()),
                k => return Err(format!("the VM process sent message {k} out of turn")),
            };
            let mut a = message(ANSWER);
            a.num(ret as u64).bytes(&data);
            self.send(a)?;
            if Instant::now() > limit {
                return Err("the VM process ran past its time limit".into());
            }
            limit += t.elapsed();
        }
    }

    /// Take the checkpoint the last turn ended in: CPU state (as `pack_cpu` made it) and what
    /// changed in memory.
    pub fn finish(&mut self, at: u64) -> Result<(Vec<u8>, PackedDelta), String> {
        let mut m = message(FINISH);
        m.num(at);
        self.send(m)?;
        let b = self.expect(FINISHED)?;
        let mut r = In(&b);
        let (cpu, hot) = (r.bytes()?, r.bytes()?);
        if !hot.is_empty() {
            let pages: Vec<u32> = hot.chunks_exact(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
            write_hot_pages(&self.snap_dir, &pages);
        }
        Ok((cpu.to_vec(), PackedDelta::new(r.bytes()?.to_vec())?))
    }

    /// The process may have been killed while its VM sat idle, for want of memory say.
    pub fn alive(&mut self) -> bool {
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    }

    /// Write the VM out as a snapshot, into the folder given to `start`.
    pub fn save(&mut self) -> Result<(), String> {
        self.send(message(SAVE))?;
        self.expect(SAVED).map(drop)
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.sock.shutdown(std::net::Shutdown::Both);
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            // Giving back the guest's memory takes a moment; nobody has to wait for that.
            std::thread::spawn(move || c.wait());
        }
    }
}

/// VMs started ahead of need: a new world gets its VM at once, and another is started for the
/// next one.
pub struct Spares {
    snap_dir: PathBuf,
    state: Mutex<SpareState>,
    changed: Condvar,
}

#[derive(Default)]
struct SpareState {
    ready: Vec<Result<Vm, String>>,
    starting: usize,
    waiting: usize,
}

impl Spares {
    pub fn new(snap_dir: &Path) -> Arc<Self> {
        Arc::new(Self { snap_dir: snap_dir.to_path_buf(), state: Mutex::default(), changed: Condvar::new() })
    }

    /// Start one now, to learn whether the snapshot works.
    pub fn add(&self) -> Result<(), String> {
        let vm = Vm::start(&self.snap_dir, None)?;
        self.state.lock().unwrap().ready.push(Ok(vm));
        Ok(())
    }

    /// A VM at the snapshot.
    pub fn take(self: &Arc<Self>) -> Result<Vm, String> {
        let mut s = self.state.lock().unwrap();
        s.waiting += 1;
        loop {
            // One for everyone waiting, and one to spare.
            while s.ready.len() + s.starting <= s.waiting {
                s.starting += 1;
                let me = Arc::clone(self);
                std::thread::spawn(move || {
                    let vm = Vm::start(&me.snap_dir, None);
                    let mut s = me.state.lock().unwrap();
                    s.starting -= 1;
                    if vm.is_ok() || s.waiting > 0 {
                        s.ready.push(vm);
                    }
                    me.changed.notify_all();
                });
            }
            match s.ready.pop() {
                Some(mut vm) => {
                    if vm.as_mut().map_or(true, Vm::alive) {
                        s.waiting -= 1;
                        return vm;
                    }
                }
                None => s = self.changed.wait(s).unwrap(),
            }
        }
    }

    pub fn clear(&self) {
        self.state.lock().unwrap().ready.clear();
    }
}

/// File contents travel in messages of up to 1 MiB; the default buffer holds 8 KiB.
fn set_buffers(s: &UnixStream) {
    extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, val: *const i32, len: u32) -> i32;
    }
    let (level, names) = if cfg!(target_os = "macos") { (0xffff, [0x1001, 0x1002]) } else { (1, [7, 8]) };
    for n in names {
        unsafe { setsockopt(s.as_raw_fd(), level, n, &(1 << 20), 4) };
    }
}

// --- VM process ---

/// Asks the main process for what the guest wants.
struct Remote<'a>(&'a UnixStream);

impl Remote<'_> {
    fn ask(&self, m: Out) -> (i64, Vec<u8>) {
        let r = send(self.0, m).and_then(|()| receive(self.0, |_| FS_RPC_DATA_MAX.max(NET_RPC_DATA_MAX) as u64 + 64));
        let Ok((ANSWER, b)) = r else { std::process::exit(0) }; // the main process is gone
        let mut r = In(&b);
        match (r.num(), r.bytes()) {
            (Ok(ret), Ok(data)) => (ret as i64, data.to_vec()),
            _ => std::process::exit(1),
        }
    }
}

impl Host for Remote<'_> {
    fn fs(&mut self, c: &FsCall) -> (i64, Vec<u8>) {
        let mut m = message(FILE);
        m.num(c.op).num(c.mount).num(c.off).num(c.size).bytes(c.path.as_bytes());
        self.ask(m)
    }

    fn net(&mut self, op: u64, fd: u64, arg: u64, data: &[u8]) -> (i64, Vec<u8>) {
        let mut m = message(NET);
        m.num(op).num(fd).num(arg).bytes(data);
        self.ask(m)
    }
}

/// `pataka world-vm <snapshot> [folder to save a snapshot in]`, with the socket as stdin.
pub fn process(snap_dir: &Path, save: Option<&Path>) -> Result<(), String> {
    close_other_files();
    let sock: &'static UnixStream = Box::leak(Box::new(unsafe { UnixStream::from_raw_fd(0) }));
    let fail = |e: &str| {
        let mut m = message(FAILED);
        m.0.extend_from_slice(&e.as_bytes()[..e.len().min(4096)]);
        let _ = send(sock, m);
    };
    std::panic::set_hook(Box::new(move |p| {
        eprintln!("{p}");
        fail(&format!("the VM process failed: {p}"));
    }));
    let r = serve(sock, snap_dir, save, &fail);
    if let Err(e) = &r {
        fail(e);
    }
    r
}

fn serve(sock: &'static UnixStream, snap_dir: &Path, save: Option<&Path>, fail: &dyn Fn(&str)) -> Result<(), String> {
    let slot = WarmLinuxSlot::open_ready(snap_dir)?;
    let base = std::fs::read(snap_dir.join("snap.state")).map_err(|e| format!("read snap.state: {e}"))?;
    let files = match save {
        Some(d) => Some((File::create(d.join("snap.state")).map_err(|e| e.to_string())?, create_sparse(&d.join("snap.mem"), slot.ram_size())?)),
        None => None,
    };
    #[cfg(target_os = "linux")]
    crate::mem::pagemap();
    end_with_main_process(sock);
    crate::lockdown::lock_down()?;

    let mut m = message(READY);
    m.num(VERSION);
    let gone = |_| "the main process is gone".to_string();
    send(sock, m).map_err(gone)?;
    loop {
        let Ok((kind, b)) = receive(sock, |_| u64::MAX) else { return Ok(()) };
        let answer = match kind {
            RUN => run(&slot, &base, &b, sock),
            FINISH => finish(&slot, &base, In(&b).num()?),
            SAVE => {
                let (state, mem) = files.as_ref().ok_or("not started to save a snapshot")?;
                slot.save_hot(state, mem).map(|()| message(SAVED))
            }
            k => Err(format!("unknown message {k}")),
        };
        match answer {
            Ok(m) => send(sock, m).map_err(gone)?,
            Err(e) => fail(&e),
        }
    }
}

fn run(slot: &WarmLinuxSlot, base: &[u8], b: &[u8], sock: &UnixStream) -> Result<Out, String> {
    let r = Run::decode(b)?;
    let restore = match r.restore {
        Some((cpu, delta)) => Some((ArchCpuSnapshot::from_bytes(&unpack_cpu(cpu, base)?)?, SparseDelta::from_bytes(delta)?)),
        None => None,
    };
    let t = slot.run_world_turn(TurnArgs {
        at: r.at,
        restore,
        mode: r.mode,
        flags: r.flags,
        cmd: r.cmd,
        workspace_bundle: r.bundle,
        host: &mut Remote(sock),
        pin_as: r.pin_as,
        soft: r.soft,
        env: r.env,
    })?;
    let s = t.stats;
    Ok(Done {
        output: t.output,
        yielded: t.yielded,
        hot: t.hot,
        exits: s.exits,
        dirty_pages: s.dirty_pages as u64,
        run_ms: s.run_ms,
        capture_ms: s.capture_ms,
    }
    .encode())
}

fn finish(slot: &WarmLinuxSlot, base: &[u8], at: u64) -> Result<Out, String> {
    let c = slot.finish_checkpoint(at)?;
    let hot: Vec<u8> = c.hot_pages.unwrap_or_default().iter().flat_map(|p| p.to_le_bytes()).collect();
    let mut m = message(FINISHED);
    m.bytes(&pack_cpu(&c.cpu.to_bytes(), base)).bytes(&hot).bytes(&c.delta.to_bytes());
    Ok(m)
}

/// Files another thread of the main process had open while this process was started, the
/// sockets of other VM processes among them.
fn close_other_files() {
    extern "C" {
        fn close(fd: i32) -> i32;
    }
    let listed = std::fs::read_dir("/dev/fd").map(|d| d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect());
    let open: Vec<i32> = listed.unwrap_or_else(|_| (3..4096).collect());
    for fd in open.into_iter().filter(|fd| *fd > 2) {
        unsafe { close(fd) };
    }
}

/// End this process when the main process goes, even in the middle of a turn.
fn end_with_main_process(sock: &'static UnixStream) {
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    extern "C" {
        fn poll(fds: *mut PollFd, n: usize, timeout_ms: i32) -> i32;
        fn _exit(code: i32) -> !;
    }
    const GONE: i16 = 0x8 | 0x10 | 0x20; // error, hang-up, not open
    std::thread::spawn(move || loop {
        let mut p = PollFd { fd: sock.as_raw_fd(), events: 0, revents: 0 };
        unsafe {
            if poll(&mut p, 1, -1) > 0 && p.revents & GONE != 0 {
                _exit(0);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_survive_the_trip_and_cuts_are_errors() {
        let r = Run { at: 7, restore: Some((b"cpu", b"delta")), mode: 2, flags: 5, cmd: b"ls", bundle: b"", env: "A=1\n", pin_as: Some(8), soft: false };
        let b = r.encode().0.split_off(HEAD);
        let d = Run::decode(&b).unwrap();
        assert_eq!((d.at, d.mode, d.flags, d.cmd, d.env, d.pin_as, d.soft, d.restore), (7, 2, 5, &b"ls"[..], "A=1\n", Some(8), false, r.restore));
        let done = Done { output: RawOutput { exit_code: -1, stdout: b"out".to_vec(), bundle_len: 9, ..Default::default() }, yielded: true, run_ms: f64::NAN, ..Default::default() };
        let e = done.encode().0.split_off(HEAD);
        let d = Done::decode(&e).unwrap();
        assert_eq!((d.output.exit_code, &d.output.stdout[..], d.output.bundle_len, d.yielded, d.hot, d.run_ms), (-1, &b"out"[..], 9, true, false, 0.0));
        for n in 0..b.len() {
            assert!(Run::decode(&b[..n]).is_err());
        }
        for n in 0..e.len() {
            assert!(Done::decode(&e[..n]).is_err());
        }
        // Any length field may lie; nothing may panic or allocate for it.
        for i in 0..e.len() / 8 {
            let mut bad = e.clone();
            bad[i * 8..i * 8 + 8].fill(0xff);
            let _ = Done::decode(&bad);
        }
    }

    #[test]
    fn a_message_too_long_or_cut_is_refused() {
        let (a, b) = UnixStream::pair().unwrap();
        let mut m = message(DONE);
        m.bytes(&[1; 100]);
        send(&a, m).unwrap();
        assert_eq!(receive(&b, |_| 108).unwrap(), (DONE, [&100u64.to_le_bytes()[..], &[1; 100]].concat()));
        (&a).write_all(&[&u64::MAX.to_le_bytes()[..], &[DONE]].concat()).unwrap();
        assert!(receive(&b, |_| 1 << 40).is_err());
        (&a).write_all(&[&(1u64 << 40).to_le_bytes()[..], &[DONE, 1, 2]].concat()).unwrap();
        drop(a);
        assert_eq!(receive(&b, |_| 1 << 40).unwrap_err().kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn cpu_state_packs_to_what_differs() {
        let base: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
        let mut cpu = base.clone();
        cpu[70] = 1;
        cpu[999] = 2;
        let p = pack_cpu(&cpu, &base);
        assert_eq!(p.len(), 1 + 4 + 32 + 4 + 1000 % 32);
        assert_eq!(unpack_cpu(&p, &base).unwrap(), cpu);
        assert_eq!(unpack_cpu(&pack_cpu(b"other", &base), &base).unwrap(), b"other");
        for n in [0, 3, 40, p.len() - 1] {
            assert!(unpack_cpu(&p[..n], &base).is_err(), "{n}");
        }
        assert!(unpack_cpu(&[1, 0xff, 0xff, 0xff, 0xff, 0], &base).is_err());
    }
}
