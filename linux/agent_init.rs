use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ARENA_SIZE: usize = 32 * 1024 * 1024;
#[cfg(target_arch = "aarch64")]
const DOORBELL_BASE: u64 = 0x0901_0000;
#[cfg(target_arch = "x86_64")]
const DOORBELL_BASE: u64 = 0xd000_0000;
const DOORBELL_SIZE: usize = 4096;

const CMD_OFF: usize = 4096;
const CMD_MAX: usize = 1024 * 1024 - 4096;
const IN_BUNDLE_OFF: usize = 1024 * 1024;
const IN_BUNDLE_MAX: usize = 7 * 1024 * 1024;
const OUT_STDOUT_OFF: usize = 8 * 1024 * 1024;
const OUT_STDOUT_MAX: usize = 8 * 1024 * 1024;
const OUT_STDERR_OFF: usize = 16 * 1024 * 1024;
const OUT_STDERR_MAX: usize = 4 * 1024 * 1024;
const OUT_BUNDLE_OFF: usize = 20 * 1024 * 1024;
const OUT_BUNDLE_MAX: usize = 10 * 1024 * 1024;
const NET_RPC_OFF: usize = 31 * 1024 * 1024;
const NET_RPC_DATA_MAX: usize = 512 * 1024;

const NET_OP_CONNECT: u64 = 1;
const NET_OP_SEND: u64 = 2;
const NET_OP_RECV: u64 = 3;
const NET_OP_CLOSE: u64 = 4;
const NET_OP_HTTP: u64 = 5;
const NET_OP_HTTP_MORE: u64 = 6;
const ERR_EAGAIN: i64 = -11;

const MODE_PYTHON: u64 = 1;
const FLAG_KEEP_ALIVE: u64 = 1 << 0;
const FLAG_UNPACK_WS: u64 = 1 << 1;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 1;
const MAP_PRIVATE: i32 = 2;
const MAP_ANON: i32 = 0x20;
const MAP_FAILED: *mut u8 = !0usize as *mut u8;

extern "C" {
    fn mount(
        source: *const u8,
        target: *const u8,
        filesystemtype: *const u8,
        mountflags: usize,
        data: *const u8,
    ) -> i32;
    fn mmap(
        addr: *mut u8,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut u8;
    fn mlock(addr: *const u8, len: usize) -> i32;
    fn clock_settime(clk_id: i32, tp: *const [i64; 2]) -> i32;
}

struct NetChannel {
    shm_addr: usize,
    db_addr: usize,
    lock: Mutex<()>,
}

impl NetChannel {
    fn rpc(&self, op: u64, fd: u64, arg0: u64, data: &[u8]) -> (i64, Vec<u8>) {
        let _g = self.lock.lock().unwrap();
        let base = self.shm_addr as *mut u8;
        let db = self.db_addr as *mut u32;
        unsafe {
            let rpc_ptr = base.add(NET_RPC_OFF);
            ptr::write_volatile(rpc_ptr as *mut u64, op);
            ptr::write_volatile(rpc_ptr.add(8) as *mut u64, fd);
            ptr::write_volatile(rpc_ptr.add(16) as *mut u64, arg0);
            ptr::write_volatile(rpc_ptr.add(24) as *mut i64, 0);
            if !data.is_empty() {
                let n = data.len().min(NET_RPC_DATA_MAX);
                ptr::copy_nonoverlapping(data.as_ptr(), rpc_ptr.add(64), n);
            }
            // Ring DOORBELL_NET (+16)
            ptr::write_volatile(db.add(4), 1);
            let ret = ptr::read_volatile(rpc_ptr.add(24) as *const i64);
            let out = if (op == NET_OP_RECV || op == NET_OP_HTTP || op == NET_OP_HTTP_MORE) && ret > 0 {
                let n = (ret as usize).min(NET_RPC_DATA_MAX);
                core::slice::from_raw_parts(rpc_ptr.add(64), n).to_vec()
            } else {
                Vec::new()
            };
            (ret, out)
        }
    }

    fn connect(&self, host: &str, port: u16) -> i64 {
        let hb = host.as_bytes();
        let arg0 = ((hb.len() as u64) << 16) | (port as u64);
        self.rpc(NET_OP_CONNECT, 0, arg0, hb).0
    }

    fn send(&self, fd: u64, data: &[u8]) -> i64 {
        self.rpc(NET_OP_SEND, fd, data.len() as u64, data).0
    }

    fn recv(&self, fd: u64, max: usize) -> (i64, Vec<u8>) {
        self.rpc(NET_OP_RECV, fd, max.min(NET_RPC_DATA_MAX) as u64, &[])
    }

    fn close(&self, fd: u64) {
        let _ = self.rpc(NET_OP_CLOSE, fd, 0, &[]);
    }

    fn http_l7(
        &self,
        scheme: &str,
        method: &str,
        host: &str,
        port: u16,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Option<L7Resp> {
        let mut req = Vec::with_capacity(128 + body.len());
        let push_s16 = |v: &mut Vec<u8>, s: &str| {
            let b = s.as_bytes();
            let n = b.len().min(4096);
            v.extend_from_slice(&(n as u16).to_le_bytes());
            v.extend_from_slice(&b[..n]);
        };
        push_s16(&mut req, scheme);
        push_s16(&mut req, method);
        push_s16(&mut req, host);
        req.extend_from_slice(&port.to_le_bytes());
        let pb = path.as_bytes();
        let pl = pb.len().min(16384);
        req.extend_from_slice(&(pl as u32).to_le_bytes());
        req.extend_from_slice(&pb[..pl]);
        let hcnt = headers.len().min(64);
        req.extend_from_slice(&(hcnt as u16).to_le_bytes());
        for (k, v) in headers.iter().take(hcnt) {
            push_s16(&mut req, k);
            push_s16(&mut req, v);
        }
        let max_b = NET_RPC_DATA_MAX.saturating_sub(req.len() + 8);
        let bl = body.len().min(max_b);
        req.extend_from_slice(&(bl as u32).to_le_bytes());
        req.extend_from_slice(&body[..bl]);

        let (ret, raw) = self.rpc(NET_OP_HTTP, 0, req.len() as u64, &req);
        if ret <= 0 || raw.len() < 8 {
            return None;
        }
        let mut o = 0usize;
        let status = u16::from_le_bytes(raw.get(o..o + 2)?.try_into().ok()?);
        o += 2;
        let rc_hdrs = u16::from_le_bytes(raw.get(o..o + 2)?.try_into().ok()?) as usize;
        o += 2;
        let mut out_hdrs = Vec::with_capacity(rc_hdrs);
        for _ in 0..rc_hdrs {
            let kl = u16::from_le_bytes(raw.get(o..o + 2)?.try_into().ok()?) as usize;
            o += 2;
            let k = String::from_utf8_lossy(raw.get(o..o + kl)?).into_owned();
            o += kl;
            let vl = u16::from_le_bytes(raw.get(o..o + 2)?.try_into().ok()?) as usize;
            o += 2;
            let v = String::from_utf8_lossy(raw.get(o..o + vl)?).into_owned();
            o += vl;
            out_hdrs.push((k, v));
        }
        let rbody_len = u32::from_le_bytes(raw.get(o..o + 4)?.try_into().ok()?) as usize;
        o += 4;
        let body = raw.get(o..o + rbody_len)?.to_vec();
        o += rbody_len;
        let word = |o: usize| raw.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let total = word(o).unwrap_or(body.len() as u64);
        Some(L7Resp { status, headers: out_hdrs, body, total, more: word(o + 8).unwrap_or(0) })
    }
}

struct L7Resp {
    status: u16,
    headers: Vec<(String, String)>,
    /// The start of the body; `total` bytes in all, the rest fetched with id `more`.
    body: Vec<u8>,
    total: u64,
    more: u64,
}

fn is_loopback(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.starts_with("127.") || host == "::1" || host == "[::1]"
}

/// Copy both ways until both sides are done.
fn relay(a: TcpStream, b: TcpStream) {
    let (Ok(mut a2), Ok(mut b2)) = (a.try_clone(), b.try_clone()) else { return };
    let (mut a, mut b) = (a, b);
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut a2, &mut b2);
        let _ = b2.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut b, &mut a);
    let _ = a.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

/// Some clients use the proxy even for servers in the guest; connect those directly.
fn proxy_loopback(mut client: TcpStream, port: u16, first: &[u8]) {
    match TcpStream::connect(("127.0.0.1", port)) {
        Ok(mut s) => {
            if s.write_all(first).is_ok() {
                relay(client, s);
            }
        }
        Err(e) => {
            let m = format!("nothing listens on 127.0.0.1:{port}: {e}\n");
            let _ = client.write_all(format!("HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{m}", m.len()).as_bytes());
        }
    }
}

fn parse_host_port(target: &str, default_port: u16) -> Option<(String, u16)> {
    if let Some(rest) = target.strip_prefix('[') {
        let (h, p) = rest.split_once(']')?;
        let port = p
            .strip_prefix(':')
            .and_then(|s| s.parse().ok())
            .unwrap_or(default_port);
        return Some((h.to_string(), port));
    }
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse() {
            return Some((h.to_string(), port));
        }
    }
    Some((target.to_string(), default_port))
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 | 302 | 307 | 308 => "Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        502 => "Bad Gateway",
        _ => "Response",
    }
}

fn handle_proxy_client(mut client: TcpStream, chan: Arc<NetChannel>) {
    let mut req_buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        match client.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => {
                req_buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = req_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if req_buf.len() > 32768 {
                    return;
                }
            }
            Err(_) => return,
        }
    };

    let head_str = String::from_utf8_lossy(&req_buf[..header_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 {
        return;
    }
    let method = parts[0];
    let target = parts[1];

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            return;
        };
        if is_loopback(&host) {
            if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_ok() {
                proxy_loopback(client, port, &req_buf[header_end..]);
            }
            return;
        }
        let r = chan.connect(&host, port);
        if r < 0 {
            let _ = client.write_all(
                b"HTTP/1.1 403 Forbidden\r\nContent-Length: 28\r\nConnection: close\r\n\r\nblocked by pataka net policy",
            );
            return;
        }
        let fd = r as u64;
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            chan.close(fd);
            return;
        }
        let initial_send = &req_buf[header_end..];
        if !initial_send.is_empty() {
            let mut off = 0;
            while off < initial_send.len() {
                let n = chan.send(fd, &initial_send[off..]);
                if n == ERR_EAGAIN {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                }
                if n <= 0 {
                    chan.close(fd);
                    return;
                }
                off += n as usize;
            }
        }
        let _ = client.set_nonblocking(true);
        let mut cbuf = [0u8; 32768];
        let mut client_eof = false;
        loop {
            let mut active = false;
            if !client_eof {
                match client.read(&mut cbuf) {
                    Ok(0) => client_eof = true,
                    Ok(n) => {
                        active = true;
                        let mut off = 0;
                        while off < n {
                            let s = chan.send(fd, &cbuf[off..n]);
                            if s == ERR_EAGAIN {
                                std::thread::sleep(Duration::from_millis(1));
                                continue;
                            }
                            if s <= 0 {
                                chan.close(fd);
                                return;
                            }
                            off += s as usize;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => break,
                }
            }
            let (r, data) = chan.recv(fd, 65536);
            if r > 0 {
                active = true;
                let _ = client.set_nonblocking(false);
                if client.write_all(&data).is_err() {
                    break;
                }
                let _ = client.set_nonblocking(true);
            } else if r == 0 || r != ERR_EAGAIN {
                break;
            }
            if !active {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        chan.close(fd);
        return;
    }

    if let Some(rest) = target.strip_prefix("http://") {
        let (hp, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
        if let Some((_, port)) = parse_host_port(hp, 80).filter(|(h, _)| is_loopback(h)) {
            let path = if path.is_empty() { "/" } else { path };
            let mut first = format!("{method} {path} {}\r\n", parts[2]).into_bytes();
            first.extend_from_slice(&req_buf[first_line.len() + 2..]);
            return proxy_loopback(client, port, &first);
        }
    }

    // L7 HTTP/HTTPS gateway path (supports Shadow-Internet staging & Zero-Knowledge Secret Brokering)
    let mut hdrs = Vec::new();
    let mut content_len = 0usize;
    let mut host_hdr: Option<String> = None;
    let mut override_scheme: Option<String> = None;
    for l in head_str.split("\r\n").skip(1) {
        if let Some((k, v)) = l.split_once(':') {
            let kt = k.trim();
            let vt = v.trim();
            if kt.eq_ignore_ascii_case("Content-Length") {
                content_len = vt.parse().unwrap_or(0);
            } else if kt.eq_ignore_ascii_case("Host") {
                host_hdr = Some(vt.to_string());
            } else if kt.eq_ignore_ascii_case("X-Pataka-Scheme") {
                override_scheme = Some(vt.to_ascii_lowercase());
            } else if !kt.to_ascii_lowercase().starts_with("proxy-") {
                hdrs.push((kt.to_string(), vt.to_string()));
            }
        }
    }

    if content_len > NET_RPC_DATA_MAX - 65536 {
        let _ = client.write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 46\r\nConnection: close\r\n\r\npataka: request bodies are limited to 448 KiB\n");
        return;
    }
    let mut body = req_buf[header_end..].to_vec();
    let max_body = content_len.min(NET_RPC_DATA_MAX);
    while body.len() < max_body {
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => break,
        }
    }
    if body.len() > max_body && content_len > 0 {
        body.truncate(max_body);
    }

    let (scheme, host, port, path) = if let Some(rest) = target.strip_prefix("http://") {
        let (hp, p) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let sch = override_scheme.unwrap_or_else(|| "http".to_string());
        let def_port = if sch == "https" { 443 } else { 80 };
        let Some((h, pt)) = parse_host_port(hp, def_port) else {
            return;
        };
        (sch, h, pt, p.to_string())
    } else if let Some(rest) = target.strip_prefix("https://") {
        let (hp, p) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        };
        let Some((h, pt)) = parse_host_port(hp, 443) else {
            return;
        };
        ("https".to_string(), h, pt, p.to_string())
    } else {
        let sch = override_scheme.unwrap_or_else(|| "http".to_string());
        let def_port = if sch == "https" { 443 } else { 80 };
        let Some(hh) = host_hdr else { return };
        let Some((h, pt)) = parse_host_port(&hh, def_port) else {
            return;
        };
        (sch, h, pt, target.to_string())
    };

    let resp = chan.http_l7(&scheme, method, &host, port, &path, &hdrs, &body).unwrap_or_else(|| {
        let body = b"pataka L7 bridge error".to_vec();
        L7Resp { status: 502, headers: Vec::new(), total: body.len() as u64, body, more: 0 }
    });

    // An answer to HEAD announces a length it does not send.
    let head_len = resp.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).map(|(_, v)| v.clone());
    let length = head_len.filter(|_| method.eq_ignore_ascii_case("HEAD")).unwrap_or(resp.total.to_string());
    let mut wire = format!("HTTP/1.1 {} {}\r\n", resp.status, status_reason(resp.status)).into_bytes();
    for (k, v) in &resp.headers {
        if k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("connection") {
            continue;
        }
        wire.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }
    wire.extend_from_slice(format!("Content-Length: {length}\r\nConnection: close\r\n\r\n").as_bytes());
    wire.extend_from_slice(&resp.body);
    if client.write_all(&wire).is_err() {
        return;
    }
    let mut left = resp.total.saturating_sub(resp.body.len() as u64);
    while left > 0 {
        let (r, data) = chan.rpc(NET_OP_HTTP_MORE, resp.more, NET_RPC_DATA_MAX as u64, &[]);
        if r <= 0 || client.write_all(&data).is_err() {
            return; // the client sees a short body, not a wrong one
        }
        left = left.saturating_sub(data.len() as u64);
    }
}

fn start_local_proxy(chan: Arc<NetChannel>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:8888") else {
        return;
    };
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let c = Arc::clone(&chan);
            std::thread::spawn(move || handle_proxy_client(conn, c));
        }
    });
}

fn install_pcurl_helper() {
    let script = r#"#!/usr/bin/python3
import sys, urllib.request, http.client, urllib.parse

args = sys.argv[1:]
method = "GET"
headers = {}
body = None
url = None
i = 0
while i < len(args):
    a = args[i]
    if a in ("-X", "--request") and i + 1 < len(args):
        method = args[i + 1]; i += 2
    elif a in ("-H", "--header") and i + 1 < len(args):
        if ":" in args[i + 1]:
            k, v = args[i + 1].split(":", 1)
            headers[k.strip()] = v.strip()
        i += 2
    elif a in ("-d", "--data", "--data-raw") and i + 1 < len(args):
        body = args[i + 1].encode("utf-8")
        if method == "GET": method = "POST"
        i += 2
    elif not a.startswith("-"):
        url = a; i += 1
    else:
        i += 1

if not url:
    sys.stderr.write("usage: pcurl [-X METHOD] [-H 'K: V'] [-d BODY] URL\n")
    sys.exit(2)

u = urllib.parse.urlsplit(url)
if u.hostname in ("127.0.0.1", "localhost", "::1"):
    conn = http.client.HTTPConnection("127.0.0.1", u.port or 80, timeout=8)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    conn.request(method, path, body=body, headers=headers)
else:
    conn = http.client.HTTPConnection("127.0.0.1", 8888, timeout=10)
    hdrs = dict(headers)
    hdrs["Host"] = u.netloc
    hdrs["X-Pataka-Scheme"] = u.scheme or "https"
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    conn.request(method, path, body=body, headers=hdrs)

resp = conn.getresponse()
data = resp.read()
sys.stdout.buffer.write(data)
if resp.status >= 400:
    sys.exit(22)
"#;
    if fs::write("/bin/pcurl", script).is_ok() {
        let _ = fs::set_permissions("/bin/pcurl", fs::Permissions::from_mode(0o755));
    }
}

fn do_mount(src: &str, dst: &str, fstype: &str) {
    let _ = fs::create_dir_all(dst);
    let s = CString::new(src).unwrap();
    let d = CString::new(dst).unwrap();
    let f = CString::new(fstype).unwrap();
    unsafe {
        let _ = mount(
            s.as_ptr().cast(),
            d.as_ptr().cast(),
            f.as_ptr().cast(),
            0,
            ptr::null(),
        );
    }
}

fn mmap_phys(mem_fd: i32, phys: u64, size: usize) -> Result<*mut u8, String> {
    let p = unsafe {
        mmap(
            ptr::null_mut(),
            size,
            PROT_READ | PROT_WRITE,
            MAP_SHARED,
            mem_fd,
            phys as i64,
        )
    };
    if p == MAP_FAILED {
        Err(format!(
            "mmap /dev/mem 0x{phys:x} failed: {}",
            std::io::Error::last_os_error()
        ))
    } else {
        Ok(p)
    }
}

fn alloc_locked_pages(size: usize) -> Result<*mut u8, String> {
    let p = unsafe {
        mmap(
            ptr::null_mut(),
            size,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANON,
            -1,
            0,
        )
    };
    if p == MAP_FAILED {
        return Err("mmap anon failed".to_string());
    }
    unsafe {
        for off in (0..size).step_by(4096) {
            ptr::write_volatile(p.add(off), 0);
        }
        let _ = mlock(p, size);
    }
    Ok(p)
}

fn resolve_pfn_range(va: usize, pages: usize) -> Result<Vec<u64>, String> {
    let mut f = File::open("/proc/self/pagemap").map_err(|e| format!("open pagemap: {e}"))?;
    let vpn = va / 4096;
    f.seek(SeekFrom::Start((vpn * 8) as u64))
        .map_err(|e| format!("seek pagemap: {e}"))?;
    let mut raw = vec![0u8; pages * 8];
    f.read_exact(&mut raw).map_err(|e| format!("read pagemap: {e}"))?;
    let mut out = Vec::with_capacity(pages);
    for i in 0..pages {
        let entry = u64::from_le_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
        if (entry & (1u64 << 63)) == 0 {
            return Err(format!("page {i} not present: 0x{entry:016x}"));
        }
        let pfn = entry & ((1u64 << 55) - 1);
        out.push(pfn * 4096);
    }
    Ok(out)
}

fn setup_guest_arena() -> Result<(*mut u8, u64), String> {
    let arena_ptr = alloc_locked_pages(ARENA_SIZE)?;
    let num_pages = ARENA_SIZE / 4096;
    let data_pas = resolve_pfn_range(arena_ptr as usize, num_pages)?;

    let leaf_count = num_pages.div_ceil(512);
    let root_ptr = alloc_locked_pages(4096)?;
    let root_pa = resolve_pfn_range(root_ptr as usize, 1)?[0];

    let mut leaf_pas = Vec::with_capacity(leaf_count);
    for l in 0..leaf_count {
        let leaf_ptr = alloc_locked_pages(4096)?;
        let leaf_pa = resolve_pfn_range(leaf_ptr as usize, 1)?[0];
        leaf_pas.push(leaf_pa);
        let start = l * 512;
        let end = (start + 512).min(num_pages);
        unsafe {
            let dst = leaf_ptr as *mut u64;
            for (idx, &pa) in data_pas[start..end].iter().enumerate() {
                ptr::write_volatile(dst.add(idx), pa);
            }
        }
    }

    unsafe {
        let r = root_ptr as *mut u64;
        ptr::write_volatile(r, leaf_count as u64);
        ptr::write_volatile(r.add(1), ARENA_SIZE as u64);
        for (i, &lpa) in leaf_pas.iter().enumerate() {
            ptr::write_volatile(r.add(2 + i), lpa);
        }
        core::mem::forget(leaf_pas);
    }

    Ok((arena_ptr, root_pa))
}

fn unpack_bundle(buf: &[u8], dst_dir: &Path) {
    let _ = fs::remove_dir_all(dst_dir);
    let _ = fs::create_dir_all(dst_dir);
    let mut i = 0;
    while i + 8 <= buf.len() {
        let plen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + plen + 4 > buf.len() {
            break;
        }
        let rel = String::from_utf8_lossy(&buf[i..i + plen]).into_owned();
        i += plen;
        let dlen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + dlen > buf.len() {
            break;
        }
        let data = &buf[i..i + dlen];
        i += dlen;
        if rel.contains("..") || rel.starts_with('/') {
            continue;
        }
        let p = dst_dir.join(rel);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&p, data);
    }
}

fn pack_bundle(root: &Path, cur: &Path, out: &mut Vec<u8>, max_bytes: usize, truncated: &mut bool) {
    let Ok(rd) = fs::read_dir(cur) else { return };
    let mut entries: Vec<_> = rd.filter_map(|r| r.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    for ent in entries {
        let name = ent.file_name();
        if name == ".git" || name == "__pycache__" {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() {
            pack_bundle(root, &path, out, max_bytes, truncated);
        } else if meta.is_file() {
            if meta.len() > 2 * 1024 * 1024 {
                *truncated = true;
                continue;
            }
            let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            let Ok(data) = fs::read(&path) else { continue };
            let needed = 4 + rel.len() + 4 + data.len();
            if out.len() + needed > max_bytes {
                *truncated = true;
                continue;
            }
            out.extend_from_slice(&(rel.len() as u32).to_le_bytes());
            out.extend_from_slice(rel.as_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&data);
        }
    }
}

struct WarmPython {
    _child: Child,
    stdin: ChildStdin,
    stdout: ChildStdout,
}

fn start_warm_python() -> Option<WarmPython> {
    if !Path::new("/usr/bin/python3").exists() {
        return None;
    }
    let worker_code = r#"
import sys, os, io, json, math, csv, statistics, sqlite3, re, traceback, struct, subprocess, urllib.request, urllib.parse, http.client, html.parser
from pathlib import Path
try:
    import numpy as np
except Exception:
    np = None
try:
    import pandas as pd
except Exception:
    pd = None

# Route external HTTP & HTTPS through Pataka's L7 gateway (127.0.0.1:8888) so
# Zero-Knowledge Secret Brokering & Shadow-Internet Write Staging work transparently,
# while bypassing the proxy for guest-local 127.0.0.1 / localhost servers!
class _PatakaL7Handler(urllib.request.BaseHandler):
    def _do(self, req, scheme):
        u = urllib.parse.urlsplit(req.full_url)
        if u.hostname in ("127.0.0.1", "localhost", "::1"):
            conn = http.client.HTTPConnection("127.0.0.1", u.port or 80, timeout=req.timeout or 8)
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            hdrs = dict(req.header_items())
            conn.request(req.get_method(), path, body=req.data, headers=hdrs)
        else:
            conn = http.client.HTTPConnection("127.0.0.1", 8888, timeout=req.timeout or 10)
            hdrs = dict(req.header_items())
            hdrs["Host"] = u.netloc
            hdrs["X-Pataka-Scheme"] = scheme
            path = (u.path or "/") + (("?" + u.query) if u.query else "")
            conn.request(req.get_method(), path, body=req.data, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read()
        fp = io.BytesIO(body)
        if resp.status >= 400 and resp.status != 202:
            raise urllib.error.HTTPError(req.full_url, resp.status, resp.reason, resp.headers, fp)
        return urllib.response.addinfourl(fp, resp.headers, req.full_url, resp.status)
    def http_open(self, req):
        return self._do(req, "http")
    def https_open(self, req):
        return self._do(req, "https")

_opener = urllib.request.OpenerDirector()
_opener.add_handler(_PatakaL7Handler())
urllib.request.install_opener(_opener)

WORLD_NS = {
    "__name__": "__main__",
    "np": np,
    "pd": pd,
    "json": json,
    "math": math,
    "csv": csv,
    "statistics": statistics,
    "sqlite3": sqlite3,
    "re": re,
    "urllib": urllib,
    "Path": Path,
    "subprocess": subprocess,
    "__crash__": None,
}

def _record_crash(exc):
    frames = []
    last_locals = {}
    tb = exc.__traceback__
    while tb is not None:
        f = tb.tb_frame
        if f.f_code.co_filename != "<string>":
            snap = {}
            for k, v in list(f.f_locals.items()):
                if k == "WORLD_NS" or (k.startswith("__") and k.endswith("__")):
                    continue
                try:
                    snap[k] = repr(v)[:240]
                except Exception:
                    snap[k] = "<unrepr>"
            last_locals = {k: v for k, v in f.f_locals.items() if k != "WORLD_NS"}
            frames.append({
                "func": f.f_code.co_name,
                "file": f.f_code.co_filename,
                "line": tb.tb_lineno,
                "locals": snap,
            })
        tb = tb.tb_next
    WORLD_NS["__crash__"] = {
        "type": type(exc).__name__,
        "message": str(exc),
        "frames": frames,
        "locals": last_locals,
    }

sys.stdout.buffer.write(b"PYRDY\n")
sys.stdout.buffer.flush()
while True:
    hdr = sys.stdin.buffer.read(4)
    if not hdr or len(hdr) < 4:
        break
    n = struct.unpack("<I", hdr)[0]
    code = sys.stdin.buffer.read(n).decode("utf-8", "replace")
    os.chdir("/workspace")
    buf_out, buf_err = io.StringIO(), io.StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = buf_out, buf_err
    rc = 0
    try:
        exec(compile(code, "<sandbox>", "exec"), WORLD_NS)
    except SystemExit as e:
        if e.code is None:
            rc = 0
        elif isinstance(e.code, bool):
            rc = 1 if e.code else 0
        elif isinstance(e.code, int):
            rc = 0 if e.code == 0 else ((e.code & 0xff) or 1)
        else:
            print(e.code, file=buf_err)
            rc = 1
        if rc != 0:
            _record_crash(e)
    except Exception as e:
        _record_crash(e)
        traceback.print_exc(file=buf_err)
        rc = 1
    finally:
        sys.stdout, sys.stderr = old_out, old_err
    ob = buf_out.getvalue().encode("utf-8", "replace")
    eb = buf_err.getvalue().encode("utf-8", "replace")
    sys.stdout.buffer.write(struct.pack("<iII", rc, len(ob), len(eb)) + ob + eb)
    sys.stdout.buffer.flush()
"#;
    let mut child = Command::new("/usr/bin/python3")
        .args(["-u", "-c", worker_code])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .ok()?;
    let stdin = child.stdin.take()?;
    let mut stdout = child.stdout.take()?;
    let mut ready = [0u8; 6];
    if stdout.read_exact(&mut ready).is_err() || &ready != b"PYRDY\n" {
        return None;
    }
    Some(WarmPython {
        _child: child,
        stdin,
        stdout,
    })
}

fn run_warm_python(py: &mut WarmPython, code: &[u8]) -> Result<(i32, Vec<u8>, Vec<u8>), ()> {
    let len_bytes = (code.len() as u32).to_le_bytes();
    if py.stdin.write_all(&len_bytes).is_err()
        || py.stdin.write_all(code).is_err()
        || py.stdin.flush().is_err()
    {
        return Err(());
    }
    let mut hdr = [0u8; 12];
    if py.stdout.read_exact(&mut hdr).is_err() {
        return Err(());
    }
    let rc = i32::from_le_bytes(hdr[0..4].try_into().unwrap());
    let olen = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    let elen = u32::from_le_bytes(hdr[8..12].try_into().unwrap()) as usize;
    let mut ob = vec![0u8; olen];
    let mut eb = vec![0u8; elen];
    if py.stdout.read_exact(&mut ob).is_err() || py.stdout.read_exact(&mut eb).is_err() {
        return Err(());
    }
    Ok((rc, ob, eb))
}

/// Runs shell command redirecting stdout/stderr to tmpfs files rather than anonymous pipes,
/// so background daemons (`python3 -m http.server 3000 &`) never block command completion!
/// With `root` set (an image is mounted), the command runs chrooted into it.
fn run_shell_nonblocking_daemons(cmd_str: &str, root: Option<&str>, image_env: &[(String, String)]) -> (i32, Vec<u8>, Vec<u8>) {
    let out_path = "/tmp/.pataka_cmd.out";
    let err_path = "/tmp/.pataka_cmd.err";
    let Ok(out_f) = File::create(out_path) else {
        return (127, Vec::new(), b"create /tmp/.pataka_cmd.out failed".to_vec());
    };
    let Ok(err_f) = File::create(err_path) else {
        return (127, Vec::new(), b"create /tmp/.pataka_cmd.err failed".to_vec());
    };
    let mut command = Command::new("/bin/busybox");
    match root {
        Some(r) => {
            let wrapped = format!("cd /workspace 2>/dev/null; {cmd_str}");
            command.args(["chroot", r, "/bin/sh", "-c", &wrapped]);
            command.env("HOME", "/root");
            if !Path::new(&format!("{r}/etc/ssl/certs/ca-certificates.crt")).exists() {
                command.env_remove("SSL_CERT_FILE");
            }
            command.envs(image_env.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        None => {
            command.args(["sh", "-c", cmd_str]);
        }
    }
    let rc = match command
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .spawn()
    {
        Ok(mut child) => child.wait().ok().and_then(|s| s.code()).unwrap_or(1),
        Err(e) => {
            return (127, Vec::new(), format!("sh err: {e}").into_bytes());
        }
    };
    let stdout = fs::read(out_path).unwrap_or_default();
    let stderr = fs::read(err_path).unwrap_or_default();
    let _ = fs::remove_file(out_path);
    let _ = fs::remove_file(err_path);
    (rc, stdout, stderr)
}

// ---------------------------------------------------------------------------
// Lazy host filesystem: a FUSE daemon in the guest whose every request is answered by the
// host over the FS doorbell RPC. Requests carry the path, so the host keeps no state.
// Mounted read-only and used as the lower layer of an overlayfs whose upper layer is tmpfs.
// ---------------------------------------------------------------------------

const FS_RPC_OFF: usize = 30 * 1024 * 1024;
const FS_RPC_DATA_MAX: usize = 1024 * 1024 - 64;
const FS_OP_STAT: u64 = 1;
const FS_OP_READ: u64 = 2;
const FS_OP_READDIR: u64 = 3;
const FS_OP_READLINK: u64 = 4;
/// Per-turn environment in the header page: `[u32 len]` then `K=V` lines (`@K=V`: image only).
const ENV_OFF: usize = 256;
const ENV_MAX: usize = 4096 - ENV_OFF - 4;
const FLAG_LAZY_WS: u64 = 1 << 2;
const MODE_TUNNEL: u64 = 2;
/// Mount image roots (used by `pataka build`, see `Roots::run`).
const MODE_ROOTS: u64 = 3;
const FUSE_MAX_PAGES: u32 = 128; // 512 KiB reads, under the RPC data limit
const MS_RDONLY: usize = 1;
const MS_NOSUID: usize = 2;
const MS_NODEV: usize = 4;
const MS_BIND: usize = 4096;
const MS_REC: usize = 16384;
const OVL_SKIP: &[&str] = &[".git", "node_modules", "target", "__pycache__", ".venv", ".pataka"];

extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn lgetxattr(path: *const u8, name: *const u8, value: *mut u8, size: usize) -> isize;
    fn umount2(target: *const u8, flags: i32) -> i32;
    fn setsockopt(fd: i32, level: i32, name: i32, val: *const u8, len: u32) -> i32;
}

#[cfg(target_arch = "aarch64")]
const SYS_FINIT_MODULE: i64 = 273;
#[cfg(target_arch = "x86_64")]
const SYS_FINIT_MODULE: i64 = 313;

fn agent_log(msg: &str) {
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open("/tmp/.pataka_agent.log") {
        let _ = writeln!(f, "{msg}");
    }
}

fn load_module(name: &str) {
    let path = format!("/lib/modules/{name}.ko");
    let Ok(f) = File::open(&path) else {
        agent_log(&format!("module {path}: missing"));
        return;
    };
    let empty = b"\0";
    let r = unsafe { syscall(SYS_FINIT_MODULE, f.as_raw_fd() as i64, empty.as_ptr(), 0i64) };
    if r != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() != Some(17) {
            agent_log(&format!("finit_module {name}: {e}"));
        }
    }
}

fn mount_opts(src: &str, dst: &str, fstype: &str, flags: usize, data: &str) -> Result<(), String> {
    let _ = fs::create_dir_all(dst);
    let s = CString::new(src).unwrap();
    let d = CString::new(dst).unwrap();
    let f = CString::new(fstype).unwrap();
    let o = CString::new(data).unwrap();
    let r = unsafe {
        mount(
            s.as_ptr().cast(),
            d.as_ptr().cast(),
            f.as_ptr().cast(),
            flags,
            if data.is_empty() { ptr::null() } else { o.as_ptr().cast() },
        )
    };
    if r == 0 {
        Ok(())
    } else {
        Err(format!("mount {fstype} {src} -> {dst} ({data}): {}", std::io::Error::last_os_error()))
    }
}

struct FsChan {
    shm_addr: usize,
    db_addr: usize,
    lock: Mutex<()>,
}

#[derive(Clone, Copy, Default)]
struct HAttr {
    mode: u32,
    nlink: u32,
    size: u64,
    mtime: i64,
    mtime_ns: u32,
    uid: u16,
    gid: u16,
}

fn parse_hattr(b: &[u8]) -> HAttr {
    HAttr {
        mode: u32::from_le_bytes(b[0..4].try_into().unwrap()),
        nlink: u32::from_le_bytes(b[4..8].try_into().unwrap()),
        size: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        mtime: i64::from_le_bytes(b[16..24].try_into().unwrap()),
        mtime_ns: u32::from_le_bytes(b[24..28].try_into().unwrap()),
        uid: u16::from_le_bytes(b[28..30].try_into().unwrap()),
        gid: u16::from_le_bytes(b[30..32].try_into().unwrap()),
    }
}

impl FsChan {
    fn rpc(&self, op: u64, mount_id: u64, off: u64, size: u64, path: &str) -> (i64, Vec<u8>) {
        let _g = self.lock.lock().unwrap();
        let base = self.shm_addr as *mut u8;
        let db = self.db_addr as *mut u32;
        let pb = path.as_bytes();
        unsafe {
            let p = base.add(FS_RPC_OFF);
            ptr::write_volatile(p as *mut u64, op);
            ptr::write_volatile(p.add(8) as *mut u64, mount_id);
            ptr::write_volatile(p.add(16) as *mut u64, off);
            ptr::write_volatile(p.add(24) as *mut i64, -5);
            ptr::write_volatile(p.add(32) as *mut u64, size);
            ptr::write_volatile(p.add(40) as *mut u64, pb.len() as u64);
            ptr::copy_nonoverlapping(pb.as_ptr(), p.add(64), pb.len().min(FS_RPC_DATA_MAX));
            // Ring DOORBELL_FS (+32): the host answers before the vCPU resumes.
            ptr::write_volatile(db.add(8), 1);
            let ret = ptr::read_volatile(p.add(24) as *const i64);
            let out = if ret > 0 {
                core::slice::from_raw_parts(p.add(64), (ret as usize).min(FS_RPC_DATA_MAX)).to_vec()
            } else {
                Vec::new()
            };
            (ret, out)
        }
    }

    fn stat(&self, m: u64, path: &str) -> Result<HAttr, i32> {
        let (r, d) = self.rpc(FS_OP_STAT, m, 0, 0, path);
        if r < 0 {
            return Err(r as i32);
        }
        if d.len() < 32 {
            return Err(-5);
        }
        Ok(parse_hattr(&d))
    }

    fn list(&self, m: u64, path: &str) -> Result<Vec<(String, HAttr)>, i32> {
        let mut out = Vec::new();
        loop {
            let (r, d) = self.rpc(FS_OP_READDIR, m, out.len() as u64, 0, path);
            if r < 0 {
                return Err(r as i32);
            }
            if d.len() < 8 {
                return Err(-5);
            }
            let count = u32::from_le_bytes(d[0..4].try_into().unwrap()) as usize;
            let more = u32::from_le_bytes(d[4..8].try_into().unwrap());
            let mut o = 8;
            for _ in 0..count {
                if o + 34 > d.len() {
                    return Err(-5);
                }
                let a = parse_hattr(&d[o..o + 32]);
                let nl = u16::from_le_bytes(d[o + 32..o + 34].try_into().unwrap()) as usize;
                let name = String::from_utf8_lossy(&d[o + 34..o + 34 + nl]).into_owned();
                o += 34 + nl;
                out.push((name, a));
            }
            if more == 0 || count == 0 {
                return Ok(out);
            }
        }
    }
}

struct FuseNode {
    path: String,
    attr: HAttr,
}

struct FuseFs {
    chan: Arc<FsChan>,
    mount_id: u64,
    nodes: std::collections::HashMap<u64, FuseNode>,
    by_path: std::collections::HashMap<String, u64>,
    dirs: std::collections::HashMap<String, std::collections::HashMap<String, HAttr>>,
    open_dirs: std::collections::HashMap<u64, Vec<(String, u64, u32)>>,
    next_node: u64,
    next_fh: u64,
}

fn join_rel(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

fn fuse_attr_bytes(ino: u64, a: &HAttr) -> Vec<u8> {
    let mut b = Vec::with_capacity(88);
    b.extend_from_slice(&ino.to_le_bytes());
    b.extend_from_slice(&a.size.to_le_bytes());
    b.extend_from_slice(&a.size.div_ceil(512).to_le_bytes());
    for _ in 0..3 {
        b.extend_from_slice(&(a.mtime as u64).to_le_bytes());
    }
    for _ in 0..3 {
        b.extend_from_slice(&a.mtime_ns.to_le_bytes());
    }
    b.extend_from_slice(&a.mode.to_le_bytes());
    b.extend_from_slice(&a.nlink.max(1).to_le_bytes());
    b.extend_from_slice(&(a.uid as u32).to_le_bytes());
    b.extend_from_slice(&(a.gid as u32).to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // rdev
    b.extend_from_slice(&4096u32.to_le_bytes()); // blksize
    b.extend_from_slice(&0u32.to_le_bytes()); // flags
    b
}

const VALID_SECS: u64 = 86400;

fn entry_bytes(id: u64, attr: &HAttr) -> Vec<u8> {
    let mut b = Vec::with_capacity(128);
    b.extend_from_slice(&id.to_le_bytes());
    b.extend_from_slice(&0u64.to_le_bytes());
    b.extend_from_slice(&VALID_SECS.to_le_bytes());
    b.extend_from_slice(&VALID_SECS.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&fuse_attr_bytes(id, attr));
    b
}

impl FuseFs {
    fn node_for(&mut self, path: String, attr: HAttr) -> u64 {
        if let Some(&id) = self.by_path.get(&path) {
            if let Some(n) = self.nodes.get_mut(&id) {
                n.attr = attr;
            }
            return id;
        }
        let id = self.next_node;
        self.next_node += 1;
        self.by_path.insert(path.clone(), id);
        self.nodes.insert(id, FuseNode { path, attr });
        id
    }

    fn dir_listing(&mut self, dir: &str) -> Result<&std::collections::HashMap<String, HAttr>, i32> {
        if !self.dirs.contains_key(dir) {
            let list = self.chan.list(self.mount_id, dir)?;
            self.dirs.insert(dir.to_string(), list.into_iter().collect());
        }
        Ok(self.dirs.get(dir).unwrap())
    }

    fn entry_out(&mut self, path: String, attr: HAttr) -> Vec<u8> {
        let id = self.node_for(path, attr);
        entry_bytes(id, &attr)
    }

    /// Handle one request. Ok(None) means "send no reply" (FORGET and friends).
    fn handle(&mut self, opcode: u32, nodeid: u64, body: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        let rd32 = |o: usize| u32::from_le_bytes(body.get(o..o + 4).unwrap_or(&[0; 4]).try_into().unwrap());
        let rd64 = |o: usize| u64::from_le_bytes(body.get(o..o + 8).unwrap_or(&[0; 8]).try_into().unwrap());
        match opcode {
            26 => {
                // INIT
                let max_readahead = rd32(8);
                let kflags = rd32(12);
                // ASYNC_READ | DO_READDIRPLUS | PARALLEL_DIROPS | MAX_PAGES | CACHE_SYMLINKS
                let want = 1u32 | (1 << 13) | (1 << 18) | (1 << 22) | (1 << 23);
                let mut b = Vec::with_capacity(64);
                b.extend_from_slice(&7u32.to_le_bytes());
                b.extend_from_slice(&31u32.to_le_bytes());
                b.extend_from_slice(&max_readahead.to_le_bytes());
                b.extend_from_slice(&(want & kflags).to_le_bytes());
                b.extend_from_slice(&16u16.to_le_bytes()); // max_background
                b.extend_from_slice(&12u16.to_le_bytes()); // congestion_threshold
                b.extend_from_slice(&(128u32 * 1024).to_le_bytes()); // max_write
                b.extend_from_slice(&1u32.to_le_bytes()); // time_gran
                b.extend_from_slice(&(FUSE_MAX_PAGES as u16).to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes()); // map_alignment
                b.extend_from_slice(&0u32.to_le_bytes()); // flags2
                b.extend_from_slice(&0u32.to_le_bytes()); // max_stack_depth
                b.extend_from_slice(&[0u8; 24]); // unused
                Ok(Some(b))
            }
            1 => {
                // LOOKUP
                let name = String::from_utf8_lossy(body.split(|&c| c == 0).next().unwrap_or(&[])).into_owned();
                let parent = self.nodes.get(&nodeid).ok_or(-2)?.path.clone();
                let attr = self.dir_listing(&parent)?.get(&name).copied();
                match attr {
                    Some(a) => Ok(Some(self.entry_out(join_rel(&parent, &name), a))),
                    None => {
                        // Negative entry, cached by the kernel.
                        let mut b = vec![0u8; 128];
                        b[16..24].copy_from_slice(&VALID_SECS.to_le_bytes());
                        Ok(Some(b))
                    }
                }
            }
            2 | 36 | 42 => Ok(None), // FORGET, INTERRUPT, BATCH_FORGET
            3 => {
                // GETATTR
                let mut valid = VALID_SECS;
                if nodeid == 1 && self.mount_id == WORKSPACE {
                    if WORKSPACE_LIVE.load(std::sync::atomic::Ordering::SeqCst) {
                        let attr = self.chan.stat(WORKSPACE, "")?;
                        self.nodes.get_mut(&1).ok_or(-2)?.attr = attr;
                    } else {
                        valid = 0;
                    }
                }
                let n = self.nodes.get(&nodeid).ok_or(-2)?;
                let mut b = Vec::with_capacity(104);
                b.extend_from_slice(&valid.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&fuse_attr_bytes(nodeid, &n.attr));
                Ok(Some(b))
            }
            5 => {
                // READLINK
                let path = self.nodes.get(&nodeid).ok_or(-2)?.path.clone();
                let (r, d) = self.chan.rpc(FS_OP_READLINK, self.mount_id, 0, 0, &path);
                if r < 0 {
                    return Err(r as i32);
                }
                Ok(Some(d))
            }
            14 => {
                // OPEN
                let flags = rd32(0);
                if flags & 3 != 0 {
                    return Err(-30); // EROFS
                }
                let mut b = Vec::with_capacity(16);
                b.extend_from_slice(&0u64.to_le_bytes());
                b.extend_from_slice(&2u32.to_le_bytes()); // FOPEN_KEEP_CACHE
                b.extend_from_slice(&0u32.to_le_bytes());
                Ok(Some(b))
            }
            15 => {
                // READ
                let off = rd64(8);
                let size = (rd32(16) as usize).min(FS_RPC_DATA_MAX);
                let path = self.nodes.get(&nodeid).ok_or(-2)?.path.clone();
                let (r, d) = self.chan.rpc(FS_OP_READ, self.mount_id, off, size as u64, &path);
                if r < 0 {
                    return Err(r as i32);
                }
                Ok(Some(d))
            }
            17 => {
                // STATFS
                let mut b = Vec::with_capacity(80);
                for v in [1u64 << 24, 0, 0, 1 << 20, 0] {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                for v in [4096u32, 255, 4096, 0] {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                b.extend_from_slice(&[0u8; 24]);
                Ok(Some(b))
            }
            18 | 25 | 29 | 34 => {
                // RELEASE, FLUSH, RELEASEDIR, ACCESS
                if opcode == 29 {
                    let fh = rd64(0);
                    self.open_dirs.remove(&fh);
                }
                Ok(Some(Vec::new()))
            }
            27 => {
                // OPENDIR: snapshot the listing for READDIR offsets.
                let path = self.nodes.get(&nodeid).ok_or(-2)?.path.clone();
                let parent_ino = if path.is_empty() {
                    1
                } else {
                    let pp = path.rsplit_once('/').map(|(p, _)| p.to_string()).unwrap_or_default();
                    *self.by_path.get(&pp).unwrap_or(&1)
                };
                let mut ents: Vec<(String, u64, u32)> = vec![(".".into(), nodeid, 4), ("..".into(), parent_ino, 4)];
                let listing: Vec<(String, HAttr)> = self
                    .dir_listing(&path)?
                    .iter()
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                let mut listing = listing;
                listing.sort_by(|a, b| a.0.cmp(&b.0));
                for (name, a) in listing {
                    let dt = (a.mode >> 12) & 0xf; // S_IFMT >> 12 == DT_* value
                    let ino = self.node_for(join_rel(&path, &name), a);
                    ents.push((name, ino, dt));
                }
                let fh = self.next_fh;
                self.next_fh += 1;
                self.open_dirs.insert(fh, ents);
                let mut b = Vec::with_capacity(16);
                b.extend_from_slice(&fh.to_le_bytes());
                b.extend_from_slice(&2u32.to_le_bytes()); // FOPEN_KEEP_CACHE
                b.extend_from_slice(&0u32.to_le_bytes());
                Ok(Some(b))
            }
            28 | 44 => {
                // READDIR, READDIRPLUS (each entry led by its entry_out, so a walk needs no LOOKUPs)
                let fh = rd64(0);
                let off = rd64(8) as usize;
                let size = rd32(16) as usize;
                let ents = self.open_dirs.get(&fh).ok_or(-9)?;
                let plus = if opcode == 44 { 128 } else { 0 };
                let mut b = Vec::new();
                for (i, (name, ino, dt)) in ents.iter().enumerate().skip(off) {
                    let nb = name.as_bytes();
                    let rec = (24 + nb.len() + 7) & !7;
                    if b.len() + plus + rec > size {
                        break;
                    }
                    if plus > 0 {
                        match self.nodes.get(ino) {
                            Some(n) if i >= 2 => b.extend_from_slice(&entry_bytes(*ino, &n.attr)),
                            _ => b.resize(b.len() + plus, 0), // "." and "..": nodeid 0
                        }
                    }
                    b.extend_from_slice(&ino.to_le_bytes());
                    b.extend_from_slice(&((i + 1) as u64).to_le_bytes());
                    b.extend_from_slice(&(nb.len() as u32).to_le_bytes());
                    b.extend_from_slice(&dt.to_le_bytes());
                    b.extend_from_slice(nb);
                    b.resize(b.len() + (rec - 24 - nb.len()), 0);
                }
                Ok(Some(b))
            }
            38 => Ok(Some(Vec::new())), // DESTROY
            22 => Err(-61),             // GETXATTR: ENODATA
            23 => {
                // LISTXATTR: no attributes
                if rd32(0) == 0 {
                    Ok(Some(0u32.to_le_bytes().iter().chain([0u8; 4].iter()).copied().collect()))
                } else {
                    Ok(Some(Vec::new()))
                }
            }
            _ => Err(-38), // ENOSYS
        }
    }
}

fn fuse_serve(mut dev: File, mut fsys: FuseFs) {
    let mut buf = vec![0u8; 1024 * 1024 + 8192];
    loop {
        let n = match dev.read(&mut buf) {
            Ok(n) => n,
            Err(e) => {
                if e.raw_os_error() == Some(19) {
                    return; // ENODEV: unmounted
                }
                if e.raw_os_error() == Some(4) || e.raw_os_error() == Some(2) {
                    continue; // EINTR / ENOENT (interrupted request)
                }
                agent_log(&format!("fuse read: {e}"));
                return;
            }
        };
        if n < 40 {
            continue;
        }
        let opcode = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let unique = u64::from_le_bytes(buf[8..16].try_into().unwrap());
        let nodeid = u64::from_le_bytes(buf[16..24].try_into().unwrap());
        let res = fsys.handle(opcode, nodeid, &buf[40..n]);
        let (err, payload) = match res {
            Ok(None) => continue,
            Ok(Some(p)) => (0i32, p),
            Err(e) => (e, Vec::new()),
        };
        let mut out = Vec::with_capacity(16 + payload.len());
        out.extend_from_slice(&((16 + payload.len()) as u32).to_le_bytes());
        out.extend_from_slice(&err.to_le_bytes());
        out.extend_from_slice(&unique.to_le_bytes());
        out.extend_from_slice(&payload);
        let _ = dev.write(&out);
        if opcode == 38 {
            return;
        }
    }
}

/// Mount host mount `id` read-only at `target`, answered by a FUSE daemon thread.
fn mount_host(chan: &Arc<FsChan>, id: u64, target: &str) -> Result<(), String> {
    let root_attr = if id == WORKSPACE {
        // Mounted before the host serves anything; asked again at first use.
        HAttr { mode: 0o40755, nlink: 1, ..Default::default() }
    } else {
        chan.stat(id, "").map_err(|e| format!("host mount {id}: errno {e}"))?
    };
    let _ = fs::create_dir_all(target);
    let dev = OpenOptions::new().read(true).write(true).open("/dev/fuse").map_err(|e| format!("open /dev/fuse: {e}"))?;
    let opts = format!(
        "fd={},rootmode=40000,user_id=0,group_id=0,allow_other,max_read={}",
        dev.as_raw_fd(),
        FUSE_MAX_PAGES * 4096
    );
    mount_opts("pataka", target, "fuse.pataka", MS_RDONLY | MS_NOSUID | MS_NODEV, &opts)?;
    let mut fsys = FuseFs {
        chan: Arc::clone(chan),
        mount_id: id,
        nodes: Default::default(),
        by_path: Default::default(),
        dirs: Default::default(),
        open_dirs: Default::default(),
        next_node: 2,
        next_fh: 1,
    };
    fsys.nodes.insert(1, FuseNode { path: String::new(), attr: root_attr });
    fsys.by_path.insert(String::new(), 1);
    std::thread::spawn(move || fuse_serve(dev, fsys));
    Ok(())
}

/// Overlay `lowers` (top first) with a fresh tmpfs layer under `base`. Returns that layer's path.
fn mount_overlay(lowers: &str, base: &str, target: &str) -> Result<String, String> {
    let upper = format!("{base}/upper");
    let work = format!("{base}/work");
    for d in [&upper, &work, &target.to_string()] {
        let _ = fs::create_dir_all(d);
    }
    let ovl = format!("lowerdir={lowers},upperdir={upper},workdir={work}");
    if let Err(e) = mount_opts("overlay", target, "overlay", 0, &ovl) {
        // Kernels without trusted xattrs on tmpfs: fall back to user xattrs.
        mount_opts("overlay", target, "overlay", 0, &format!("{ovl},userxattr")).map_err(|e2| format!("{e}; {e2}"))?;
    }
    Ok(upper)
}

/// Pack the overlay upper layer: every change since mount, as a change list.
/// Entry data starts with a kind byte: F (mode u32 + bytes), L (symlink target), D (deleted), O (opaque dir).
fn pack_upper(root: &Path, cur: &Path, out: &mut Vec<u8>, max_bytes: usize, truncated: &mut bool) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let Ok(rd) = fs::read_dir(cur) else { return };
    let mut entries: Vec<_> = rd.filter_map(|r| r.ok()).collect();
    entries.sort_by_key(|e| e.file_name());
    let push = |out: &mut Vec<u8>, rel: &str, data: &[u8], truncated: &mut bool| {
        if out.len() + 8 + rel.len() + data.len() > max_bytes {
            *truncated = true;
            return;
        }
        out.extend_from_slice(&(rel.len() as u32).to_le_bytes());
        out.extend_from_slice(rel.as_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
    };
    for ent in entries {
        let name = ent.file_name();
        if OVL_SKIP.iter().any(|s| name == *s) {
            continue;
        }
        let path = ent.path();
        let Ok(meta) = fs::symlink_metadata(&path) else { continue };
        let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
        let ft = meta.file_type();
        if ft.is_char_device() && meta.rdev() == 0 {
            push(out, &rel, b"D", truncated);
        } else if ft.is_symlink() {
            if let Ok(t) = fs::read_link(&path) {
                let mut d = b"L".to_vec();
                d.extend_from_slice(t.to_string_lossy().as_bytes());
                push(out, &rel, &d, truncated);
            }
        } else if ft.is_dir() {
            let c = CString::new(path.to_string_lossy().as_bytes()).unwrap();
            let mut v = [0u8; 4];
            let opaque = ["trusted.overlay.opaque\0", "user.overlay.opaque\0"].iter().any(|n| unsafe {
                lgetxattr(c.as_ptr().cast(), n.as_ptr(), v.as_mut_ptr(), v.len()) == 1 && v[0] == b'y'
            });
            if opaque {
                push(out, &rel, b"O", truncated);
            }
            pack_upper(root, &path, out, max_bytes, truncated);
        } else if ft.is_file() {
            if meta.len() > 8 * 1024 * 1024 {
                *truncated = true;
                continue;
            }
            let Ok(data) = fs::read(&path) else { continue };
            let mut d = Vec::with_capacity(5 + data.len());
            d.push(b'F');
            d.extend_from_slice(&meta.mode().to_le_bytes());
            d.extend_from_slice(&data);
            push(out, &rel, &d, truncated);
        }
    }
}

/// The mount id the host resolves to the workspace of the world whose turn it is.
const WORKSPACE: u64 = 0xffff;
/// Where the workspace is mounted before the snapshot. The first turn of a world that has
/// one only binds it to /workspace.
const WORKSPACE_AT: &str = "/tmp/.pataka/ws";
static WORKSPACE_LIVE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Mount host mount `id` (FUSE) under an overlay with a tmpfs upper layer at `target`.
fn mount_lazy(chan: &Arc<FsChan>, id: u64, target: &str) -> Result<String, String> {
    let base = format!("/tmp/.pataka/m{id}");
    let lower = format!("{base}/lower");
    mount_host(chan, id, &lower)?;
    mount_overlay(&lower, &base, target)
}

fn unmount(path: &str) {
    if let Ok(c) = CString::new(path) {
        unsafe {
            umount2(c.as_ptr().cast(), 2); // MNT_DETACH
        }
    }
}

/// Image root filesystems, one per Dockerfile stage. `current` is the one commands run in;
/// it is part of the machine's state, so a snapshot of a built image resumes inside it.
#[derive(Default)]
struct Roots {
    current: Option<String>,
    /// Root path -> its overlay layers, top first.
    layers: std::collections::HashMap<String, String>,
}

impl Roots {
    /// One command, words separated by spaces:
    ///   image <mount id> <root>   new root over a host mount
    ///   stage <from root> <root>  new root over another one, which must not change any more
    ///   use <root>                run commands in that root
    ///   bind <id | root> <path>   show a host mount or another root at <path> in the current root
    ///   unbind <path>
    ///   drop <root>               unmount a root and free its layer
    ///   forget <mount id>         unmount an image nothing uses any more
    fn run(&mut self, chan: &Arc<FsChan>, cmd: &str) -> Result<(), String> {
        let w: Vec<&str> = cmd.split_whitespace().collect();
        let cur = self.current.clone().unwrap_or_default();
        match w.as_slice() {
            ["image", id, root] => {
                let n: u64 = id.parse().map_err(|_| "bad mount id")?;
                let lower = format!("/tmp/.pataka/img{n}");
                if !Path::new(&lower).exists() {
                    mount_host(chan, n, &lower)?;
                }
                self.start(lower, root)
            }
            ["stage", from, root] => {
                let lowers = self.layers.get(*from).cloned().ok_or("no such root")?;
                self.start(lowers, root)
            }
            ["use", root] if self.layers.contains_key(*root) => {
                self.current = Some(root.to_string());
                Ok(())
            }
            ["bind", what, path] => {
                let at = format!("{cur}{path}");
                match what.parse::<u64>() {
                    Ok(n) => mount_host(chan, n, &at),
                    Err(_) => mount_opts(what, &at, "", MS_BIND, ""),
                }
            }
            ["unbind", path] => {
                let at = format!("{cur}{path}");
                unmount(&at);
                fs::remove_dir(&at).map_err(|e| format!("{at}: {e}"))
            }
            ["drop", root] => {
                for sub in ["/proc", "/sys", "/dev", "/workspace", ""] {
                    unmount(&format!("{root}{sub}"));
                }
                self.layers.remove(*root);
                let _ = fs::remove_dir_all(format!("/tmp/.pataka/up{}", root.replace('/', "_")));
                Ok(())
            }
            ["forget", id] => {
                let lower = format!("/tmp/.pataka/img{id}");
                unmount(&lower);
                fs::remove_dir(&lower).map_err(|e| format!("{lower}: {e}"))
            }
            _ => Err(format!("unknown root command: {cmd}")),
        }
    }

    fn start(&mut self, lowers: String, root: &str) -> Result<(), String> {
        let base = format!("/tmp/.pataka/up{}", root.replace('/', "_"));
        let upper = mount_overlay(&lowers, &base, root)?;
        self.layers.insert(root.to_string(), format!("{upper}:{lowers}"));
        mount_opts("proc", &format!("{root}/proc"), "proc", 0, "")?;
        mount_opts("sysfs", &format!("{root}/sys"), "sysfs", 0, "")?;
        mount_opts("/dev", &format!("{root}/dev"), "", MS_BIND | MS_REC, "")?;
        mount_opts("/workspace", &format!("{root}/workspace"), "", MS_BIND | MS_REC, "")?;
        let _ = fs::create_dir_all(format!("{root}/tmp"));
        let _ = fs::create_dir_all(format!("{root}/etc"));
        let _ = fs::copy("/etc/hosts", format!("{root}/etc/hosts"));
        self.current = Some(root.to_string());
        Ok(())
    }

    /// /workspace was mounted again: show the new one inside the current root.
    fn rebind_workspace(&self) -> Result<(), String> {
        let Some(root) = &self.current else { return Ok(()) };
        let at = format!("{root}/workspace");
        unmount(&at);
        mount_opts("/workspace", &at, "", MS_BIND | MS_REC, "")
    }
}

// --- Tunnel turns: relay TCP bytes between the host and guest-local servers. ---

struct Tunnels {
    conns: std::collections::HashMap<u32, TcpStream>,
}

/// cmd: [wait_ms u32][n u32] then n ops [op u8][conn u32][port u16][len u32][data].
/// op 1 = open to 127.0.0.1:port, 2 = send, 3 = close, 4 = report closed if unknown. Reply (stdout): events
/// [conn u32][kind u8: 1 data, 2 closed, 3 connect failed][len u32][data].
fn run_tunnel(t: &mut Tunnels, cmd: &[u8], out_max: usize) -> Vec<u8> {
    let rd32 = |b: &[u8], o: usize| u32::from_le_bytes(b.get(o..o + 4).unwrap_or(&[0; 4]).try_into().unwrap());
    let mut ev = Vec::new();
    let event = |ev: &mut Vec<u8>, conn: u32, kind: u8, data: &[u8]| {
        ev.extend_from_slice(&conn.to_le_bytes());
        ev.push(kind);
        ev.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ev.extend_from_slice(data);
    };
    let wait_ms = rd32(cmd, 0) as u64;
    let n = rd32(cmd, 4) as usize;
    let mut o = 8;
    for _ in 0..n {
        if o + 11 > cmd.len() {
            break;
        }
        let op = cmd[o];
        let conn = rd32(cmd, o + 1);
        let port = u16::from_le_bytes([cmd[o + 5], cmd[o + 6]]);
        let len = rd32(cmd, o + 7) as usize;
        let data = &cmd[(o + 11).min(cmd.len())..(o + 11 + len).min(cmd.len())];
        o += 11 + len;
        match op {
            1 => match TcpStream::connect_timeout(&std::net::SocketAddr::from(([127, 0, 0, 1], port)), Duration::from_secs(2)) {
                Ok(s) => {
                    let _ = s.set_nonblocking(true);
                    let _ = s.set_nodelay(true);
                    t.conns.insert(conn, s);
                }
                Err(_) => event(&mut ev, conn, 3, b""),
            },
            2 => {
                if let Some(s) = t.conns.get_mut(&conn) {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                    if s.write_all(data).is_err() {
                        t.conns.remove(&conn);
                        event(&mut ev, conn, 2, b"");
                    } else if let Some(s) = t.conns.get(&conn) {
                        let _ = s.set_nonblocking(true);
                    }
                }
            }
            3 => {
                t.conns.remove(&conn);
            }
            4 if !t.conns.contains_key(&conn) => event(&mut ev, conn, 2, b""),
            _ => {}
        }
    }
    // Let the servers run; return as soon as output arrives and then goes quiet.
    let start = std::time::Instant::now();
    let mut last_data: Option<std::time::Instant> = None;
    let mut buf = vec![0u8; 65536];
    loop {
        let mut closed = Vec::new();
        for (&conn, s) in t.conns.iter_mut() {
            loop {
                if ev.len() + 9 + buf.len() > out_max {
                    break;
                }
                match s.read(&mut buf) {
                    Ok(0) => {
                        closed.push(conn);
                        break;
                    }
                    Ok(k) => {
                        // Servers that write headers and body separately otherwise wait 40 ms
                        // for a delayed ACK between the two (TCP_QUICKACK is one-shot).
                        let one = 1i32;
                        unsafe {
                            setsockopt(s.as_raw_fd(), 6, 12, (&raw const one).cast(), 4);
                        }
                        event(&mut ev, conn, 1, &buf[..k]);
                        last_data = Some(std::time::Instant::now());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        closed.push(conn);
                        break;
                    }
                }
            }
        }
        for c in closed {
            t.conns.remove(&c);
            event(&mut ev, c, 2, b"");
            last_data = Some(std::time::Instant::now());
        }
        let now = std::time::Instant::now();
        if let Some(l) = last_data {
            if now.duration_since(l) >= Duration::from_millis(3) {
                break;
            }
        }
        if now.duration_since(start) >= Duration::from_millis(wait_ms) || t.conns.is_empty() && last_data.is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    ev
}

// --- Database bridge: guest 127.0.0.1:5432 -> host -> the world's database branch. ---

fn start_db_bridge(chan: Arc<NetChannel>) {
    let Ok(listener) = TcpListener::bind("127.0.0.1:5432") else {
        return;
    };
    std::thread::spawn(move || {
        for conn in listener.incoming().flatten() {
            let c = Arc::clone(&chan);
            std::thread::spawn(move || db_relay(conn, c));
        }
    });
}

fn db_relay(mut client: TcpStream, chan: Arc<NetChannel>) {
    let r = chan.connect("pataka-db", 5432);
    if r < 0 {
        agent_log(&format!("db bridge: connect refused ({r}); no database attached to this world"));
        return;
    }
    let fd = r as u64;
    let _ = client.set_nonblocking(true);
    let mut cbuf = vec![0u8; 65536];
    let mut idle = 0u32;
    loop {
        let mut active = false;
        match client.read(&mut cbuf) {
            Ok(0) => break,
            Ok(n) => {
                active = true;
                let mut off = 0;
                while off < n {
                    let s = chan.send(fd, &cbuf[off..n]);
                    if s == ERR_EAGAIN {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    if s <= 0 {
                        chan.close(fd);
                        return;
                    }
                    off += s as usize;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        let (n, data) = chan.recv(fd, 65536);
        if n == 0 {
            break;
        } else if n > 0 {
            active = true;
            let _ = client.set_nonblocking(false);
            if client.write_all(&data).is_err() {
                break;
            }
            let _ = client.set_nonblocking(true);
        } else if n != ERR_EAGAIN {
            break;
        }
        if active {
            idle = 0;
        } else {
            idle = (idle + 1).min(20);
            std::thread::sleep(Duration::from_micros(200 * idle as u64));
        }
    }
    chan.close(fd);
}

fn main() {
    do_mount("proc", "/proc", "proc");
    do_mount("sysfs", "/sys", "sysfs");
    do_mount("devtmpfs", "/dev", "devtmpfs");
    // Holds every change to a lazily mounted tree, so it may use most of the RAM.
    if mount_opts("tmpfs", "/tmp", "tmpfs", 0, "size=85%").is_err() {
        do_mount("tmpfs", "/tmp", "tmpfs");
    }
    do_mount("tmpfs", "/workspace", "tmpfs");

    let _ = fs::create_dir_all("/etc");
    let _ = fs::write("/etc/hosts", "127.0.0.1 localhost\n::1 localhost\n");
    let _ = fs::create_dir_all("/bin");
    let _ = symlink("/bin/busybox", "/bin/sh");
    let _ = Command::new("/bin/busybox")
        .args(["--install", "-s", "/bin"])
        .status();
    let _ = Command::new("/bin/busybox")
        .args(["ifconfig", "lo", "127.0.0.1", "up"])
        .status();

    unsafe {
        std::env::set_var("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
        std::env::set_var("HOME", "/tmp");
        std::env::set_var("HTTP_PROXY", "http://127.0.0.1:8888");
        std::env::set_var("HTTPS_PROXY", "http://127.0.0.1:8888");
        std::env::set_var("http_proxy", "http://127.0.0.1:8888");
        std::env::set_var("https_proxy", "http://127.0.0.1:8888");
        std::env::set_var("NO_PROXY", "127.0.0.1,localhost,::1");
        std::env::set_var("no_proxy", "127.0.0.1,localhost,::1");
        std::env::set_var("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
    }

    install_pcurl_helper();
    // Loaded before the snapshot, so mounting a workspace later is only two mount calls.
    load_module("fuse");
    load_module("overlay");

    let (shm_ptr, root_pa) = match setup_guest_arena() {
        Ok(x) => x,
        Err(e) => {
            eprintln!("setup arena failed: {e}");
            println!("\x1b[NV_EXIT:1");
            return;
        }
    };

    let mem_file: File = match OpenOptions::new().read(true).write(true).open("/dev/mem") {
        Ok(f) => f,
        Err(e) => {
            eprintln!("open /dev/mem failed: {e}");
            println!("\x1b[NV_EXIT:1");
            return;
        }
    };
    let db_ptr = match mmap_phys(mem_file.as_raw_fd(), DOORBELL_BASE, DOORBELL_SIZE) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            println!("\x1b[NV_EXIT:1");
            return;
        }
    };

    let net_chan = Arc::new(NetChannel {
        shm_addr: shm_ptr as usize,
        db_addr: db_ptr as usize,
        lock: Mutex::new(()),
    });
    start_local_proxy(Arc::clone(&net_chan));
    start_db_bridge(Arc::clone(&net_chan));
    let fs_chan = Arc::new(FsChan {
        shm_addr: shm_ptr as usize,
        db_addr: db_ptr as usize,
        lock: Mutex::new(()),
    });
    let ready_ws = match mount_lazy(&fs_chan, WORKSPACE, WORKSPACE_AT) {
        Ok(upper) => Some(upper),
        Err(e) => {
            agent_log(&format!("workspace mount ahead of time: {e}"));
            None
        }
    };
    let mut lazy_upper: Option<String> = None;
    let mut roots = Roots::default();
    let mut tunnels = Tunnels { conns: Default::default() };
    let mut warm_py = start_warm_python();
    // Variables set for the last turn, and those the warm Python process has been told about.
    let mut turn_env: Vec<(String, String)> = Vec::new();
    let mut py_env: Vec<(String, String)> = Vec::new();

    {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "\x1b[NV_PA:{root_pa:x}");
        let _ = out.flush();
    }

    unsafe {
        ptr::write_volatile(shm_ptr.add(8) as *mut u64, 0);
        // Publish arena root_pa deterministically before DOORBELL_SNAPSHOT (+0)
        ptr::write_volatile((db_ptr as *mut u32).add(5), (root_pa & 0xffff_ffff) as u32);
        ptr::write_volatile((db_ptr as *mut u32).add(6), (root_pa >> 32) as u32);
        // Ring DOORBELL_SNAPSHOT (+0)
        ptr::write_volatile(db_ptr as *mut u32, 1);
    }

    // --- Multi-turn execution loop (resumed from base snapshot or any world checkpoint!) ---
    loop {
        let shm = unsafe { core::slice::from_raw_parts_mut(shm_ptr, ARENA_SIZE) };
        let seq = unsafe { ptr::read_volatile(shm_ptr.add(8) as *const u64) };
        if seq == 0 {
            unsafe { ptr::write_volatile(db_ptr.add(8) as *mut u32, 0) };
            return;
        }
        unsafe {
            ptr::write_volatile(shm_ptr.add(8) as *mut u64, 0);
        }

        let mode = unsafe { ptr::read_volatile(shm_ptr.add(16) as *const u64) };
        let cmd_len =
            (unsafe { ptr::read_volatile(shm_ptr.add(24) as *const u64) } as usize).min(CMD_MAX);
        let in_len = (unsafe { ptr::read_volatile(shm_ptr.add(32) as *const u64) } as usize)
            .min(IN_BUNDLE_MAX);
        let host_secs = unsafe { ptr::read_volatile(shm_ptr.add(40) as *const u64) };
        let flags = unsafe { ptr::read_volatile(shm_ptr.add(72) as *const u64) };

        if host_secs > 1_700_000_000 {
            let ts = [host_secs as i64, 0i64];
            unsafe {
                clock_settime(0, &ts);
            }
        }

        let env_len = u32::from_le_bytes(shm[ENV_OFF..ENV_OFF + 4].try_into().unwrap()) as usize;
        let env_txt = String::from_utf8_lossy(&shm[ENV_OFF + 4..ENV_OFF + 4 + env_len.min(ENV_MAX)]).into_owned();
        let mut new_env = Vec::new();
        let mut image_env = Vec::new();
        for (k, v) in env_txt.lines().filter_map(|l| l.split_once('=')) {
            match k.strip_prefix('@') {
                Some(k) => image_env.push((k.to_string(), v.to_string())),
                None => new_env.push((k.to_string(), v.to_string())),
            }
        }
        if new_env != turn_env {
            unsafe {
                for (k, _) in &turn_env {
                    std::env::remove_var(k);
                }
                for (k, v) in &new_env {
                    std::env::set_var(k, v);
                }
            }
            turn_env = new_env;
        }

        let ws = Path::new("/workspace");
        let mut setup_err = String::new();
        if (flags & FLAG_LAZY_WS) != 0 && lazy_upper.is_none() {
            let id = (flags >> 16) & 0xffff;
            let t0 = std::time::Instant::now();
            let mounted = match &ready_ws {
                Some(upper) => {
                    WORKSPACE_LIVE.store(true, std::sync::atomic::Ordering::SeqCst);
                    mount_opts(WORKSPACE_AT, "/workspace", "", MS_BIND, "").map(|()| upper.clone())
                }
                None => {
                    unmount("/workspace");
                    mount_lazy(&fs_chan, id, "/workspace")
                }
            };
            match mounted {
                Ok(up) => {
                    agent_log(&format!("lazy /workspace (mount {id}) in {:?}", t0.elapsed()));
                    lazy_upper = Some(up);
                    if let Err(e) = roots.rebind_workspace() {
                        setup_err.push_str(&format!("pataka: workspace in the image: {e}\n"));
                    }
                }
                Err(e) => {
                    setup_err.push_str(&format!("pataka: lazy workspace mount failed: {e}\n"));
                    do_mount("tmpfs", "/workspace", "tmpfs");
                }
            }
        }
        if (flags & FLAG_UNPACK_WS) != 0 && in_len > 0 {
            unpack_bundle(&shm[IN_BUNDLE_OFF..IN_BUNDLE_OFF + in_len], ws);
        } else {
            let _ = fs::create_dir_all(ws);
        }
        let _ = std::env::set_current_dir(ws);

        let cmd_bytes = shm[CMD_OFF..CMD_OFF + cmd_len].to_vec();
        let (rc, stdout, mut stderr) = if mode == MODE_TUNNEL {
            (0, run_tunnel(&mut tunnels, &cmd_bytes, OUT_STDOUT_MAX), Vec::new())
        } else if mode == MODE_ROOTS {
            match roots.run(&fs_chan, &String::from_utf8_lossy(&cmd_bytes)) {
                Ok(()) => (0, Vec::new(), Vec::new()),
                Err(e) => (1, Vec::new(), e.into_bytes()),
            }
        } else if mode == MODE_PYTHON {
            if warm_py.is_none() {
                warm_py = start_warm_python();
                py_env = turn_env.clone(); // inherited at spawn
            }
            if py_env != turn_env {
                let mut code = String::from("import os as _o\n");
                for (k, _) in &py_env {
                    code.push_str(&format!("_o.environ.pop({k:?}, None)\n"));
                }
                for (k, v) in &turn_env {
                    code.push_str(&format!("_o.environ[{k:?}] = {v:?}\n"));
                }
                code.push_str("del _o\n");
                if let Some(py) = warm_py.as_mut() {
                    let _ = run_warm_python(py, code.as_bytes());
                }
                py_env = turn_env.clone();
            }
            let py_res = match warm_py.as_mut() {
                Some(py) => run_warm_python(py, &cmd_bytes),
                None => Err(()),
            };
            match py_res {
                Ok(triple) => triple,
                Err(()) => {
                    warm_py = start_warm_python();
                    py_env = turn_env.clone();
                    let code = String::from_utf8_lossy(&cmd_bytes).into_owned();
                    match Command::new("/usr/bin/python3").args(["-c", &code]).output() {
                        Ok(o) => (o.status.code().unwrap_or(1), o.stdout, o.stderr),
                        Err(e) => (127, Vec::new(), format!("python3 err: {e}").into_bytes()),
                    }
                }
            }
        } else {
            let cmd_str = String::from_utf8_lossy(&cmd_bytes).into_owned();
            run_shell_nonblocking_daemons(&cmd_str, roots.current.as_deref(), &image_env)
        };
        if !setup_err.is_empty() {
            let mut e = setup_err.into_bytes();
            e.extend_from_slice(&stderr);
            stderr = e;
        }

        let out_len = stdout.len().min(OUT_STDOUT_MAX);
        let err_len = stderr.len().min(OUT_STDERR_MAX);
        shm[OUT_STDOUT_OFF..OUT_STDOUT_OFF + out_len].copy_from_slice(&stdout[..out_len]);
        shm[OUT_STDERR_OFF..OUT_STDERR_OFF + err_len].copy_from_slice(&stderr[..err_len]);

        let mut out_bundle = Vec::new();
        let mut out_truncated = false;
        if mode == MODE_TUNNEL {
            // Tunnel turns never touch files.
        } else if let Some(up) = lazy_upper.as_deref() {
            // Lazy workspace: only what changed (the overlay upper layer), as a change list.
            let magic = b"\0OVL1";
            out_bundle.extend_from_slice(&(magic.len() as u32).to_le_bytes());
            out_bundle.extend_from_slice(magic);
            out_bundle.extend_from_slice(&0u32.to_le_bytes());
            let up = Path::new(up);
            pack_upper(up, up, &mut out_bundle, OUT_BUNDLE_MAX, &mut out_truncated);
        } else {
            pack_bundle(ws, ws, &mut out_bundle, OUT_BUNDLE_MAX, &mut out_truncated);
        }
        let b_len = out_bundle.len().min(OUT_BUNDLE_MAX);
        shm[OUT_BUNDLE_OFF..OUT_BUNDLE_OFF + b_len].copy_from_slice(&out_bundle[..b_len]);
        let reported_b_len = if out_truncated { OUT_BUNDLE_MAX + 1 } else { b_len };

        unsafe {
            ptr::write_volatile(shm_ptr.add(40) as *mut u64, out_len as u64);
            ptr::write_volatile(shm_ptr.add(48) as *mut u64, err_len as u64);
            ptr::write_volatile(shm_ptr.add(56) as *mut u64, reported_b_len as u64);
            ptr::write_volatile(shm_ptr.add(64) as *mut i64, rc as i64);

            if (flags & FLAG_KEEP_ALIVE) != 0 {
                // Ring DOORBELL_YIELD (+28): host captures sparse checkpoint & pauses vCPU;
                // on resume (or forked branch resume), guest loops straight to next turn!
                ptr::write_volatile(db_ptr.add(28) as *mut u32, rc as u32);
            } else {
                // Ring DOORBELL_EXIT (+8): one-shot run finished
                ptr::write_volatile(db_ptr.add(8) as *mut u32, rc as u32);
                return;
            }
        }
    }
}
