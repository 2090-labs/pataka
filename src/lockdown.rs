//! Lock a VM process down before its guest runs, so that a guest which breaks out of its VM
//! reaches nothing: no files, no network, no other process, no secrets. The process keeps its
//! VM, the snapshot it already has open, and the socket to the main process.
//!
//! macOS: the system sandbox with everything denied. Linux: a list of allowed system calls
//! (seccomp); anything else fails with EPERM. Neither can be undone by the process.

pub use os::*;

#[cfg(target_os = "macos")]
mod os {
    use std::ffi::{c_char, CStr, CString};

    extern "C" {
        fn sandbox_init(profile: *const c_char, flags: u64, error: *mut *mut c_char) -> i32;
    }

    /// `deny default` still lets a process read the arguments and environment of every other
    /// program of the same user. The second rule stops that.
    const PROFILE: &str = "(version 1)(deny default)(deny process-info*)";

    pub fn lock_down() -> Result<(), String> {
        let p = CString::new(PROFILE).unwrap();
        let mut e = std::ptr::null_mut();
        if unsafe { sandbox_init(p.as_ptr(), 0, &mut e) } == 0 {
            return Ok(());
        }
        let why = if e.is_null() { "unknown error".into() } else { unsafe { CStr::from_ptr(e) }.to_string_lossy() };
        Err(format!("cannot lock the VM process down: {why}"))
    }
}

#[cfg(target_os = "linux")]
mod os {
    use std::ffi::{c_long, c_ulong};

    extern "C" {
        fn syscall(nr: c_long, ...) -> c_long;
        fn prctl(op: i32, ...) -> i32;
        fn setrlimit(what: i32, lim: *const [u64; 2]) -> i32;
        fn getpid() -> i32;
    }

    #[cfg(target_arch = "x86_64")]
    mod nr {
        pub const AUDIT_ARCH: u32 = 0xc000_003e;
        pub const IOCTL: u32 = 16;
        pub const MMAP: u32 = 9;
        pub const MPROTECT: u32 = 10;
        pub const CLONE: u32 = 56;
        pub const CLONE3: u32 = 435;
        pub const TGKILL: u32 = 234;
        pub const GETTID: u32 = 186;
        pub const SECCOMP: u32 = 317;
        /// read write close poll lseek munmap brk rt_sigaction rt_sigprocmask rt_sigreturn
        /// pread64 pwrite64 readv writev sched_yield mremap mincore madvise nanosleep getpid
        /// sendto recvfrom sendmsg recvmsg shutdown exit sigaltstack gettid futex
        /// sched_getaffinity set_tid_address restart_syscall clock_gettime clock_nanosleep
        /// exit_group ppoll set_robust_list getrandom rseq
        pub const PLAIN: &[u32] = &[
            0, 1, 3, 7, 8, 11, 12, 13, 14, 15, 17, 18, 19, 20, 24, 25, 27, 28, 35, 39, 44, 45, 46, 47, 48, 60, 131, 186,
            202, 204, 218, 219, 228, 230, 231, 271, 273, 318, 334,
        ];
    }

    #[cfg(target_arch = "aarch64")]
    mod nr {
        pub const AUDIT_ARCH: u32 = 0xc000_00b7;
        pub const IOCTL: u32 = 29;
        pub const MMAP: u32 = 222;
        pub const MPROTECT: u32 = 226;
        pub const CLONE: u32 = 220;
        pub const CLONE3: u32 = 435;
        pub const TGKILL: u32 = 131;
        pub const GETTID: u32 = 178;
        pub const SECCOMP: u32 = 277;
        /// The same calls as on x86_64 (`poll` is `ppoll` here).
        pub const PLAIN: &[u32] = &[
            63, 64, 57, 73, 62, 215, 214, 134, 135, 139, 67, 68, 65, 66, 124, 216, 232, 233, 101, 172, 206, 207, 211, 212,
            210, 93, 132, 178, 98, 123, 96, 128, 113, 115, 94, 99, 278, 293,
        ];
    }

    const PR_SET_NAME: u32 = 15;
    const PR_SET_DUMPABLE: i32 = 4;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;
    const RLIMIT_CORE: i32 = 4;
    const PROT_EXEC: u32 = 4;
    /// What every thread has, and no new process: CLONE_VM | CLONE_THREAD.
    const THREAD: u32 = 0x100 | 0x10000;

    /// One instruction of the kernel's filter language.
    #[repr(C)]
    struct Op {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }

    const ALLOW: u32 = 0x7fff_0000;
    const DENY: u32 = 0x0005_0000 | 1; // EPERM
    const NO_SUCH_CALL: u32 = 0x0005_0000 | 38; // ENOSYS

    const fn op(code: u16, jt: u8, jf: u8, k: u32) -> Op {
        Op { code, jt, jf, k }
    }
    const fn load(at: u32) -> Op {
        op(0x20, 0, 0, at)
    }
    const fn ret(k: u32) -> Op {
        op(0x06, 0, 0, k)
    }
    /// The low half of argument `i` (both processors are little-endian).
    const fn arg(i: u32) -> Op {
        load(16 + 8 * i)
    }

    /// `nr == n`: run `body`, which ends in a `ret`.
    fn when(f: &mut Vec<Op>, n: u32, body: Vec<Op>) {
        f.push(op(0x15, 0, body.len() as u8, n));
        f.extend(body);
    }

    fn filter(pid: u32) -> Vec<Op> {
        let mut f = vec![load(4), op(0x15, 1, 0, nr::AUDIT_ARCH), ret(DENY), load(0)];
        for &n in nr::PLAIN {
            f.push(op(0x15, 0, 1, n));
            f.push(ret(ALLOW));
        }
        // ioctl: only KVM's (type 0xAE). arg1 >> 8 & 0xff.
        when(&mut f, nr::IOCTL, vec![arg(1), op(0x74, 0, 0, 8), op(0x54, 0, 0, 0xff), op(0x15, 0, 1, 0xae), ret(ALLOW), ret(DENY)]);
        // Memory, but no new code.
        for n in [nr::MMAP, nr::MPROTECT] {
            when(&mut f, n, vec![arg(2), op(0x45, 0, 1, PROT_EXEC), ret(DENY), ret(ALLOW)]);
        }
        // Threads, but no processes. clone3 hides its flags in memory; libc then uses clone.
        when(&mut f, nr::CLONE, vec![arg(0), op(0x54, 0, 0, THREAD), op(0x15, 0, 1, THREAD), ret(ALLOW), ret(DENY)]);
        when(&mut f, nr::CLONE3, vec![ret(NO_SUCH_CALL)]);
        when(&mut f, nr::TGKILL, vec![arg(0), op(0x15, 0, 1, pid), ret(ALLOW), ret(DENY)]);
        when(&mut f, if cfg!(target_arch = "x86_64") { 157 } else { 167 }, vec![arg(0), op(0x15, 0, 1, PR_SET_NAME), ret(ALLOW), ret(DENY)]);
        f.push(ret(DENY));
        f
    }

    pub fn lock_down() -> Result<(), String> {
        let err = |what: &str| format!("cannot lock the VM process down: {what}: {}", std::io::Error::last_os_error());
        let f = filter(unsafe { getpid() } as u32);
        #[repr(C)]
        struct Prog {
            len: u16,
            ops: *const Op,
        }
        let prog = Prog { len: f.len() as u16, ops: f.as_ptr() };
        unsafe {
            setrlimit(RLIMIT_CORE, &[0, 0]);
            if prctl(PR_SET_DUMPABLE, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) != 0 {
                return Err(err("dumpable"));
            }
            if prctl(PR_SET_NO_NEW_PRIVS, 1 as c_ulong, 0 as c_ulong, 0 as c_ulong, 0 as c_ulong) != 0 {
                return Err(err("no_new_privs"));
            }
            // SECCOMP_SET_MODE_FILTER, for every thread (TSYNC). It returns the id of a thread
            // it could not cover.
            match syscall(nr::SECCOMP as c_long, 1 as c_ulong, 1 as c_ulong, &prog as *const Prog) {
                0 => Ok(()),
                -1 => Err(err("seccomp")),
                _ => Err("cannot lock the VM process down: a thread is out of reach".into()),
            }
        }
    }

    pub fn thread_id() -> u64 {
        unsafe { syscall(nr::GETTID as c_long) as u64 }
    }

    /// Signal a thread of this process.
    pub fn signal_thread(tid: u64, sig: i32) {
        if tid != 0 {
            unsafe { syscall(nr::TGKILL as c_long, getpid() as c_long, tid as c_long, sig as c_long) };
        }
    }
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    const CHILD: &str = "PATAKA_TEST_LOCKED";

    /// Runs itself again as a process of its own, which locks itself down and tries things.
    #[test]
    fn a_locked_process_reaches_nothing() {
        if std::env::var_os(CHILD).is_some() {
            return tries();
        }
        let secret = std::env::temp_dir().join(format!("pataka_lock_{}", std::process::id()));
        std::fs::write(&secret, "x").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "lockdown::tests::a_locked_process_reaches_nothing", "--nocapture", "--test-threads=1"])
            .env(CHILD, format!("{} {}", listener.local_addr().unwrap(), secret.display()))
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && said.contains("LOCKED OK"), "{said}{}", String::from_utf8_lossy(&out.stderr));
        std::fs::remove_file(&secret).unwrap();
    }

    fn tries() {
        extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
            fn getppid() -> i32;
        }
        let v = std::env::var(CHILD).unwrap();
        let (addr, secret) = v.split_once(' ').unwrap();
        let held = std::fs::File::open(secret).unwrap();
        let parent = unsafe { getppid() };
        assert!(std::net::TcpStream::connect(addr).is_ok(), "reachable before");
        super::lock_down().unwrap();

        assert!(std::fs::File::open(secret).is_err(), "opens a file");
        assert!(std::fs::metadata(secret).is_err(), "sees a file");
        assert!(std::fs::read_dir("/").is_err(), "lists a folder");
        assert!(std::fs::write(format!("{secret}.new"), "x").is_err(), "creates a file");
        assert!(std::fs::remove_file(secret).is_err(), "deletes a file");
        assert!(std::net::TcpStream::connect(addr).is_err(), "connects");
        assert!(std::net::TcpListener::bind("127.0.0.1:0").is_err(), "listens");
        assert!(std::os::unix::net::UnixStream::connect("/var/run/syslog").is_err());
        assert!(Command::new("/bin/ls").output().is_err(), "starts a program");
        assert_eq!(unsafe { kill(parent, 0) }, -1, "signals another process");
        #[cfg(target_os = "macos")]
        {
            extern "C" {
                fn sysctl(mib: *const i32, n: u32, old: *mut u8, len: *mut usize, new: *const u8, new_len: usize) -> i32;
                fn proc_listallpids(buf: *mut u8, size: i32) -> i32;
            }
            let mut b = vec![0u8; 1 << 20];
            let mut len = b.len();
            let args = unsafe { sysctl([1, 49, parent].as_ptr(), 3, b.as_mut_ptr(), &mut len, std::ptr::null(), 0) };
            assert_eq!(args, -1, "reads another program's arguments");
            assert!(unsafe { proc_listallpids(b.as_mut_ptr(), b.len() as i32) } <= 0, "lists processes");
        }

        // What a VM process needs still works.
        use std::os::unix::fs::FileExt;
        assert_eq!(held.read_at(&mut [0u8; 1], 0).unwrap(), 1);
        assert_eq!(std::thread::spawn(|| vec![7u8; 8 << 20].len()).join().unwrap(), 8 << 20);
        let (mut a, mut b) = (b"hi".as_slice(), Vec::new());
        std::io::copy(&mut a, &mut b).unwrap();
        println!("LOCKED OK");
        use std::io::Write;
        std::io::stdout().flush().unwrap();
        std::process::exit(0);
    }
}
