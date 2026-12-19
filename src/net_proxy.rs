use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::json::{obj, Json};
use crate::arena::NET_RPC_DATA_MAX;
use crate::host::{FsCall, Host};

pub const NET_OP_CONNECT: u64 = 1;
pub const NET_OP_SEND: u64 = 2;
pub const NET_OP_RECV: u64 = 3;
pub const NET_OP_CLOSE: u64 = 4;
pub const NET_OP_HTTP: u64 = 5;
const NET_OP_HTTP_MORE: u64 = 6;

const ERR_EACCES: i64 = -13;
const ERR_EAGAIN: i64 = -11;
const ERR_EIO: i64 = -5;
const MAX_NET_CONNS: usize = 64;
/// Guest connections to the world's database get ids from here up, and live in
/// `NetConfig::db_conns` so they survive between turns (a psql session spans turns).
const DB_FD_BASE: u64 = 1 << 40;
/// Host name the guest's 127.0.0.1:5432 bridge connects to.
pub const DB_HOST: &str = "pataka-db";

/// Open database connections of one world. A fork inherits its parent's guest sockets, but
/// must not share the parent's database session: it starts with none of its own, so the stale
/// ids miss here and the guest sees a clean disconnect.
pub type DbConns = Arc<Mutex<HashMap<u64, TcpStream>>>;

#[derive(Clone, Debug)]
pub enum NetPolicy {
    DenyAll,
    AllowAllPublic,
    AllowDomains(Vec<String>),
}

impl NetPolicy {
    pub fn from_arg(s: &str) -> Self {
        let t = s.trim();
        if t.is_empty() || t == "none" {
            Self::DenyAll
        } else if t == "*" || t == "public" {
            Self::AllowAllPublic
        } else {
            let list = t
                .split(',')
                .map(|x| x.trim().to_ascii_lowercase())
                .filter(|x| !x.is_empty())
                .collect();
            Self::AllowDomains(list)
        }
    }

    pub fn allows_host(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        match self {
            Self::DenyAll => false,
            Self::AllowAllPublic => true,
            Self::AllowDomains(list) => list.iter().any(|pat| domain_matches(pat, &h)),
        }
    }
}

fn domain_matches(pat: &str, host_lower: &str) -> bool {
    if pat == "*" {
        return true;
    }
    if let Some(suf) = pat.strip_prefix("*.") {
        host_lower == suf || host_lower.ends_with(&format!(".{suf}"))
    } else {
        host_lower == pat
    }
}

#[derive(Clone, Debug)]
pub struct SecretRule {
    pub label: String,
    pub host_pattern: String,
    pub header_name: String,
    pub header_value: String,
}

impl SecretRule {
    /// Parses `TOKEN_NAME=secret_val@api.example.com` (injects `Authorization: Bearer secret_val`)
    /// or `Header-Name:secret_val@api.example.com` (injects `Header-Name: secret_val`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let (cred, host_raw) = spec
            .rsplit_once('@')
            .ok_or_else(|| "secret spec must be NAME=VALUE@host or Header:VALUE@host".to_string())?;
        let host_pattern = host_raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if host_pattern.is_empty() {
            return Err("secret spec has empty @host".to_string());
        }
        if let Some((hdr, val)) = cred.split_once(':') {
            let h = hdr.trim();
            if h.is_empty() || val.is_empty() {
                return Err("invalid Header:VALUE in secret spec".to_string());
            }
            Ok(Self {
                label: h.to_string(),
                host_pattern,
                header_name: h.to_string(),
                header_value: val.trim().to_string(),
            })
        } else if let Some((name, val)) = cred.split_once('=') {
            let n = name.trim();
            if n.is_empty() || val.is_empty() {
                return Err("invalid NAME=VALUE in secret spec".to_string());
            }
            Ok(Self {
                label: n.to_string(),
                host_pattern,
                header_name: "Authorization".to_string(),
                header_value: format!("Bearer {}", val.trim()),
            })
        } else {
            Err("secret spec must contain '=' or ':' before '@host'".to_string())
        }
    }

    pub fn matches_host(&self, host: &str) -> bool {
        let h = host.trim_end_matches('.').to_ascii_lowercase();
        domain_matches(&self.host_pattern, &h)
    }
}

#[derive(Clone, Debug)]
pub struct StagedHttpCall {
    pub id: u64,
    pub scheme: String,
    pub method: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub brokered_secrets: Vec<String>,
}

impl StagedHttpCall {
    pub fn to_json(&self) -> Json {
        let text = |s: &String| Json::Str(s.clone());
        obj(vec![
            ("id", Json::Num(self.id as f64)),
            ("scheme", text(&self.scheme)),
            ("method", text(&self.method)),
            ("host", text(&self.host)),
            ("port", Json::Num(self.port as f64)),
            ("path", text(&self.path)),
            ("headers", Json::Arr(self.headers.iter().map(|(k, v)| Json::Arr(vec![text(k), text(v)])).collect())),
            ("body_hex", Json::Str(self.body.iter().map(|b| format!("{b:02x}")).collect())),
            ("brokered_secrets", Json::Arr(self.brokered_secrets.iter().map(text).collect())),
        ])
    }

    pub fn from_json(j: &Json) -> Option<Self> {
        let text = |k: &str| j.get(k)?.as_str().map(str::to_string);
        let hex = text("body_hex")?;
        Some(Self {
            id: j.get("id")?.as_i64()? as u64,
            scheme: text("scheme")?,
            method: text("method")?,
            host: text("host")?,
            port: j.get("port")?.as_i64()? as u16,
            path: text("path")?,
            headers: j
                .get("headers")?
                .as_arr()?
                .iter()
                .map(|h| Some((h.as_arr()?.first()?.as_str()?.to_string(), h.as_arr()?.get(1)?.as_str()?.to_string())))
                .collect::<Option<_>>()?,
            body: (0..hex.len() / 2).map(|i| u8::from_str_radix(hex.get(i * 2..i * 2 + 2)?, 16).ok()).collect::<Option<_>>()?,
            brokered_secrets: j.get("brokered_secrets")?.as_arr()?.iter().map(|s| s.as_str().map(str::to_string)).collect::<Option<_>>()?,
        })
    }

    pub fn url(&self) -> String {
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            format!("{}://{}{}", self.scheme, self.host, self.path)
        } else {
            format!("{}://{}:{}{}", self.scheme, self.host, self.port, self.path)
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    pub policy: Option<NetPolicy>,
    pub shadow_writes: bool,
    pub secrets: Vec<SecretRule>,
    /// Staged writes so far, in all worlds. The next one's id is one more.
    pub staged: Arc<AtomicU64>,
    /// Host directories guests may mount lazily (read-only).
    pub mounts: crate::hostfs::MountTable,
    /// How many of them, from the first on, are the image's. Of the rest a guest sees only
    /// `workspace`. None: it sees all (`pataka build`).
    pub image_mounts: Option<usize>,
    /// The mount of the world's workspace, 0 if it has none.
    pub workspace: u64,
    /// `host:port` the world's guest 127.0.0.1:5432 is routed to (a database branch).
    pub db_upstream: Option<String>,
    pub db_conns: DbConns,
}

impl NetConfig {
    pub fn new(policy: NetPolicy) -> Self {
        Self {
            policy: Some(policy),
            ..Default::default()
        }
    }

    pub fn effective_policy(&self) -> NetPolicy {
        self.policy.clone().unwrap_or(NetPolicy::DenyAll)
    }
}

#[derive(Clone, Debug, Default)]
pub struct NetReceipt {
    pub live_requests: Vec<String>,
    pub staged_writes: Vec<StagedHttpCall>,
    pub blocked_requests: Vec<String>,
}

pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && o[0] != 0 // 0.0.0.0/8 ("this network", routes to localhost on Linux)
                && !(o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                && !(o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
                && !(o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking
                && (o[0] & 0xf0) != 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // NAT64 well-known prefix 64:ff9b::/96 and local-use 64:ff9b:1::/48 embed IPv4 in last 32 bits
            if seg[0] == 0x0064
                && seg[1] == 0xff9b
                && ((seg[2..6] == [0, 0, 0, 0]) || (seg[2] == 1 && seg[3..6] == [0, 0, 0]))
            {
                let embedded = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    seg[6] as u8,
                    (seg[7] >> 8) as u8,
                    seg[7] as u8,
                );
                return is_public_ip(IpAddr::V4(embedded));
            }
            seg[0] != 0 // 0000::/8 reserved / IPv4-compatible
                && (seg[0] & 0xfe00) != 0xfc00 // ULA fc00::/7 (includes AWS fd00:ec2::254)
                && (seg[0] & 0xffc0) != 0xfe80 // link-local fe80::/10
                && !(seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation 2001:db8::/32
        }
    }
}

fn is_safe_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
}

fn resolve_public_target(host: &str, port: u16) -> Result<SocketAddr, i64> {
    if !is_safe_hostname(host) {
        return Err(ERR_EACCES);
    }
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs().map_err(|_| ERR_EIO)?.collect();
    addrs
        .into_iter()
        .find(|a| is_public_ip(a.ip()))
        .ok_or(ERR_EACCES)
}

fn sanitize_hdr(s: &str) -> String {
    s.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

fn escape_curl_cfg(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            other => out.push(other),
        }
    }
    out
}

struct ParsedHttpReq {
    scheme: String,
    method: String,
    host: String,
    port: u16,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

fn decode_l7_req(buf: &[u8]) -> Option<ParsedHttpReq> {
    let mut o = 0usize;
    let take = |b: &[u8], off: &mut usize, n: usize| -> Option<Vec<u8>> {
        let end = off.checked_add(n)?;
        let s = b.get(*off..end)?;
        *off = end;
        Some(s.to_vec())
    };
    let rd_u16 = |b: &[u8], off: &mut usize| -> Option<u16> {
        Some(u16::from_le_bytes(take(b, off, 2)?.try_into().ok()?))
    };
    let rd_u32 = |b: &[u8], off: &mut usize| -> Option<u32> {
        Some(u32::from_le_bytes(take(b, off, 4)?.try_into().ok()?))
    };
    let rd_str16 = |b: &[u8], off: &mut usize| -> Option<String> {
        let n = rd_u16(b, off)? as usize;
        Some(String::from_utf8_lossy(&take(b, off, n)?).into_owned())
    };

    let scheme = rd_str16(buf, &mut o)?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let method = rd_str16(buf, &mut o)?.to_ascii_uppercase();
    let host = rd_str16(buf, &mut o)?.trim().to_string();
    let port = rd_u16(buf, &mut o)?;
    let path_len = rd_u32(buf, &mut o)? as usize;
    if path_len > 16384 {
        return None;
    }
    let mut path = String::from_utf8_lossy(&take(buf, &mut o, path_len)?).into_owned();
    if !path.starts_with('/') {
        path.insert(0, '/');
    }
    let hdr_cnt = rd_u16(buf, &mut o)? as usize;
    if hdr_cnt > 128 {
        return None;
    }
    let mut headers = Vec::with_capacity(hdr_cnt);
    for _ in 0..hdr_cnt {
        let k = sanitize_hdr(&rd_str16(buf, &mut o)?);
        let v = sanitize_hdr(&rd_str16(buf, &mut o)?);
        if !k.is_empty() {
            headers.push((k, v));
        }
    }
    let body_len = rd_u32(buf, &mut o)? as usize;
    if body_len > NET_RPC_DATA_MAX {
        return None;
    }
    let body = take(buf, &mut o, body_len)?;
    Some(ParsedHttpReq {
        scheme,
        method,
        host,
        port,
        path,
        headers,
        body,
    })
}

/// Status, headers, then `[u32 length][body]`, as much as one RPC carries. A caller that
/// sends more appends the total size and an id to fetch the rest with (NET_OP_HTTP_MORE).
fn encode_l7_resp(status: u16, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + body.len());
    out.extend_from_slice(&status.to_le_bytes());
    let hcnt = headers.len().min(64);
    out.extend_from_slice(&(hcnt as u16).to_le_bytes());
    for (k, v) in headers.iter().take(hcnt) {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        let kl = kb.len().min(512);
        let vl = vb.len().min(2048);
        out.extend_from_slice(&(kl as u16).to_le_bytes());
        out.extend_from_slice(&kb[..kl]);
        out.extend_from_slice(&(vl as u16).to_le_bytes());
        out.extend_from_slice(&vb[..vl]);
    }
    let max_body = NET_RPC_DATA_MAX.saturating_sub(out.len() + 64);
    let bl = body.len().min(max_body);
    out.extend_from_slice(&(bl as u32).to_le_bytes());
    out.extend_from_slice(&body[..bl]);
    out
}

pub fn execute_host_http(
    scheme: &str,
    method: &str,
    host: &str,
    port: u16,
    path: &str,
    guest_headers: &[(String, String)],
    secrets: &[SecretRule],
    body: &[u8],
) -> Result<(u16, Vec<(String, String)>, Vec<u8>, Vec<String>), String> {
    let target = resolve_public_target(host, port)
        .map_err(|_| format!("SSRF guard or DNS blocked {host}:{port}"))?;
    let pinned_ip = target.ip().to_string();
    let url = format!("{scheme}://{host}:{port}{path}");

    // Match host-side Zero-Knowledge Secrets for this destination domain
    let matched_secrets: Vec<&SecretRule> =
        secrets.iter().filter(|r| r.matches_host(host)).collect();
    let injected_names: Vec<String> = matched_secrets
        .iter()
        .map(|r| format!("{}->{}", r.label, r.header_name))
        .collect();

    struct TempBody(Option<std::path::PathBuf>);
    impl Drop for TempBody {
        fn drop(&mut self) {
            if let Some(ref p) = self.0 {
                let _ = fs::remove_file(p);
            }
        }
    }
    let temp_guard = if !body.is_empty() {
        let p = std::env::temp_dir().join(format!(
            "pataka_req_{}_{:?}_{}",
            std::process::id(),
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&p)
            .map_err(|e| format!("temp body: {e}"))?;
        f.write_all(body).map_err(|e| format!("write temp body: {e}"))?;
        TempBody(Some(p))
    } else {
        TempBody(None)
    };

    // Pass URL and ALL headers (especially secret headers) over stdin (`curl --config -`)
    // so secrets NEVER appear in `ps aux` command-line arguments.
    let mut cfg = String::new();
    cfg.push_str(&format!("url = \"{}\"\n", escape_curl_cfg(&url)));
    if method.eq_ignore_ascii_case("HEAD") {
        cfg.push_str("head\n"); // `request = HEAD` would wait for a body that never comes
    } else {
        cfg.push_str(&format!("request = \"{}\"\n", escape_curl_cfg(method)));
    }
    for (k, v) in guest_headers {
        let kl = k.to_ascii_lowercase();
        if kl == "host" || kl == "content-length" || kl == "transfer-encoding" || kl.starts_with("x-pataka-") {
            continue;
        }
        // Host secret overrides any guest-supplied header with the same name
        if matched_secrets
            .iter()
            .any(|s| s.header_name.eq_ignore_ascii_case(k))
        {
            continue;
        }
        cfg.push_str(&format!("header = \"{}: {}\"\n", escape_curl_cfg(k), escape_curl_cfg(v)));
    }
    for s in &matched_secrets {
        cfg.push_str(&format!(
            "header = \"{}: {}\"\n",
            escape_curl_cfg(&s.header_name),
            escape_curl_cfg(&s.header_value)
        ));
    }

    let mut cmd = Command::new("/usr/bin/curl");
    cmd.args([
        "-sS",
        "-i",
        "--http1.1",
        "--connect-timeout",
        "8",
        // Give up on a stalled transfer, not on a large one.
        "--speed-limit",
        "100",
        "--speed-time",
        "20",
        "--max-filesize",
        "1073741824",
        "--proto",
        "=http,https",
        "--noproxy",
        "*",
        "--resolve",
        &format!("{host}:{port}:{pinned_ip}"),
        "--config",
        "-",
    ]);
    if let Some(ref body_path) = temp_guard.0 {
        cmd.arg("--data-binary");
        cmd.arg(format!("@{}", body_path.display()));
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| format!("spawn curl: {e}"))?;
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(cfg.as_bytes());
    }
    let out = child.wait_with_output().map_err(|e| format!("wait curl: {e}"))?;
    drop(temp_guard);
    if !out.status.success() {
        return Err(format!(
            "upstream fetch failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }

    let raw = &out.stdout;
    let sep_len;
    let hdr_end = if let Some(p) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        sep_len = 4;
        p
    } else if let Some(p) = raw.windows(2).position(|w| w == b"\n\n") {
        sep_len = 2;
        p
    } else {
        return Ok((200, Vec::new(), raw.clone(), injected_names));
    };

    let head_txt = String::from_utf8_lossy(&raw[..hdr_end]);
    let mut lines = head_txt.lines();
    let status_line = lines.next().unwrap_or("HTTP/1.1 200 OK");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    let mut resp_headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim();
            if !kt.eq_ignore_ascii_case("transfer-encoding") {
                resp_headers.push((kt.to_string(), v.trim().to_string()));
            }
        }
    }
    let resp_body = raw[hdr_end + sep_len..].to_vec();
    Ok((status, resp_headers, resp_body, injected_names))
}

pub fn replay_staged_call(
    call: &StagedHttpCall,
    secrets: &[SecretRule],
) -> Result<(u16, String), String> {
    let (status, _hdrs, body, _) = execute_host_http(
        &call.scheme,
        &call.method,
        &call.host,
        call.port,
        &call.path,
        &call.headers,
        secrets,
        &call.body,
    )?;
    let preview = String::from_utf8_lossy(&body[..body.len().min(4096)]).into_owned();
    Ok((status, preview))
}

pub struct NetProxy {
    policy: NetPolicy,
    shadow_writes: bool,
    secrets: Vec<SecretRule>,
    staged: Arc<AtomicU64>,
    /// Bodies too large for one RPC: id -> (body, bytes already sent).
    l7_rest: HashMap<u64, (Vec<u8>, usize)>,
    next_fd: u64,
    conns: HashMap<u64, TcpStream>,
    pub receipt: NetReceipt,
    mounts: crate::hostfs::MountTable,
    image_mounts: Option<usize>,
    workspace: u64,
    db_upstream: Option<String>,
    db_conns: DbConns,
}

impl NetProxy {
    pub fn new(policy: NetPolicy) -> Self {
        Self::from_config(&NetConfig::new(policy))
    }

    /// For one command in a snapshot built from `image`, outside any world.
    pub fn for_image(policy: NetPolicy, image: &crate::image::Base) -> Self {
        Self::from_config(&NetConfig { mounts: image.mounts.clone(), ..NetConfig::new(policy) })
    }

    pub fn from_config(cfg: &NetConfig) -> Self {
        Self {
            policy: cfg.effective_policy(),
            shadow_writes: cfg.shadow_writes,
            secrets: cfg.secrets.clone(),
            staged: Arc::clone(&cfg.staged),
            next_fd: 1,
            l7_rest: HashMap::new(),
            conns: HashMap::new(),
            receipt: NetReceipt::default(),
            mounts: cfg.mounts.clone(),
            image_mounts: cfg.image_mounts,
            workspace: cfg.workspace,
            db_upstream: cfg.db_upstream.clone(),
            db_conns: Arc::clone(&cfg.db_conns),
        }
    }

    fn db_connect(&mut self) -> i64 {
        let Some(up) = self.db_upstream.clone() else {
            self.receipt.blocked_requests.push("TCP pataka-db:5432 (no database attached to this world)".into());
            return ERR_EACCES;
        };
        let addrs: Vec<SocketAddr> = match up.to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(_) => return ERR_EIO,
        };
        let Some(stream) = addrs
            .iter()
            .find_map(|a| TcpStream::connect_timeout(a, Duration::from_secs(5)).ok())
        else {
            return ERR_EIO;
        };
        let _ = stream.set_nonblocking(true);
        let _ = stream.set_nodelay(true);
        let mut g = self.db_conns.lock().unwrap();
        if g.len() >= MAX_NET_CONNS {
            // Connections a rewound guest forgot about: drop the oldest.
            if let Some(k) = g.keys().min().copied() {
                g.remove(&k);
            }
        }
        // Unique for the life of the process, so a rewound guest can never reach a newer session.
        static NEXT: AtomicU64 = AtomicU64::new(DB_FD_BASE);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        g.insert(id, stream);
        self.receipt.live_requests.push(format!("DB {up} (conn {})", id - DB_FD_BASE));
        id as i64
    }

    fn db_op(&mut self, op: u64, fd: u64, data: &[u8], max: usize) -> (i64, Vec<u8>) {
        let mut g = self.db_conns.lock().unwrap();
        if op == NET_OP_CLOSE {
            g.remove(&fd);
            return (0, Vec::new());
        }
        let Some(stream) = g.get_mut(&fd) else {
            return (ERR_EIO, Vec::new());
        };
        if op == NET_OP_SEND {
            let _ = stream.set_nonblocking(false);
            let r = match stream.write_all(data) {
                Ok(()) => (data.len() as i64, Vec::new()),
                Err(_) => (ERR_EIO, Vec::new()),
            };
            let _ = stream.set_nonblocking(true);
            return r;
        }
        let mut buf = vec![0u8; max];
        match stream.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                (n as i64, buf)
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (ERR_EAGAIN, Vec::new()),
            Err(_) => (ERR_EIO, Vec::new()),
        }
    }

    /// The mount behind an id the guest named: its workspace or a part of its image. Another
    /// world's workspace has an id too, which this guest may not use.
    fn mount(&self, id: u64) -> u64 {
        if id == crate::hostfs::WORKSPACE || id == self.workspace {
            self.workspace
        } else if self.image_mounts.is_none_or(|n| id <= n as u64) {
            id
        } else {
            0
        }
    }
}

impl Host for NetProxy {
    fn fs(&mut self, call: &FsCall) -> (i64, Vec<u8>) {
        self.mounts.serve(self.mount(call.mount), call)
    }

    fn net(&mut self, op: u64, fd: u64, arg0: u64, data: &[u8]) -> (i64, Vec<u8>) {
        match op {
            NET_OP_SEND | NET_OP_RECV | NET_OP_CLOSE if fd >= DB_FD_BASE => {
                let len = (arg0 as usize).min(NET_RPC_DATA_MAX);
                self.db_op(op, fd, data, len)
            }
            NET_OP_CONNECT if data == DB_HOST.as_bytes() => (self.db_connect(), Vec::new()),
            NET_OP_CONNECT => {
                let port = (arg0 & 0xffff) as u16;
                let host = String::from_utf8_lossy(data).trim().to_string();
                if !self.policy.allows_host(&host) {
                    self.receipt
                        .blocked_requests
                        .push(format!("TCP {host}:{port} (policy denied)"));
                    (ERR_EACCES, Vec::new())
                } else if self.shadow_writes {
                    // Block raw opaque TCP tunnels in Shadow-Internet mode so writes cannot hide inside guest TLS
                    self.receipt
                        .blocked_requests
                        .push(format!("TCP {host}:{port} (raw TLS tunnel blocked in shadow-net; use L7 HTTP/Python urllib/pcurl)"));
                    (ERR_EACCES, Vec::new())
                } else if self.conns.len() >= MAX_NET_CONNS {
                    (ERR_EIO, Vec::new())
                } else {
                    match Self::connect_public(&host, port) {
                        Ok(stream) => {
                            self.receipt
                                .live_requests
                                .push(format!("TCP {host}:{port}"));
                            let id = self.next_fd;
                            self.next_fd += 1;
                            self.conns.insert(id, stream);
                            (id as i64, Vec::new())
                        }
                        Err(code) => {
                            if code == ERR_EACCES {
                                self.receipt
                                    .blocked_requests
                                    .push(format!("TCP {host}:{port} (SSRF IP blocked)"));
                            }
                            (code, Vec::new())
                        }
                    }
                }
            }
            NET_OP_SEND => {
                if let Some(stream) = self.conns.get_mut(&fd) {
                    match stream.write(data) {
                        Ok(n) => (n as i64, Vec::new()),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (ERR_EAGAIN, Vec::new()),
                        Err(_) => (ERR_EIO, Vec::new()),
                    }
                } else {
                    (ERR_EIO, Vec::new())
                }
            }
            NET_OP_RECV => {
                let max_len = (arg0 as usize).min(NET_RPC_DATA_MAX);
                if let Some(stream) = self.conns.get_mut(&fd) {
                    let mut buf = vec![0u8; max_len];
                    match stream.read(&mut buf) {
                        Ok(n) => {
                            buf.truncate(n);
                            (n as i64, buf)
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (ERR_EAGAIN, Vec::new()),
                        Err(_) => (ERR_EIO, Vec::new()),
                    }
                } else {
                    (ERR_EIO, Vec::new())
                }
            }
            NET_OP_CLOSE => {
                self.conns.remove(&fd);
                (0, Vec::new())
            }
            NET_OP_HTTP => {
                let resp = self.handle_l7_http(data);
                (resp.len() as i64, resp)
            }
            NET_OP_HTTP_MORE => match self.l7_rest.get_mut(&fd) {
                Some((body, off)) => {
                    let end = (*off + (arg0 as usize).min(NET_RPC_DATA_MAX)).min(body.len());
                    let part = body[*off..end].to_vec();
                    *off = end;
                    if end == body.len() {
                        self.l7_rest.remove(&fd);
                    }
                    (part.len() as i64, part)
                }
                None => (ERR_EIO, Vec::new()),
            },
            _ => (ERR_EIO, Vec::new()),
        }
    }
}

impl NetProxy {
    fn handle_l7_http(&mut self, raw_req: &[u8]) -> Vec<u8> {
        let Some(req) = decode_l7_req(raw_req) else {
            return encode_l7_resp(400, &[], b"bad pataka L7 request");
        };
        let label_url = format!("{}://{}:{}{}", req.scheme, req.host, req.port, req.path);
        if !self.policy.allows_host(&req.host) {
            self.receipt
                .blocked_requests
                .push(format!("{} {} (policy denied)", req.method, label_url));
            return encode_l7_resp(
                403,
                &[("Content-Type".to_string(), "text/plain".to_string())],
                b"blocked by pataka net policy",
            );
        }
        if resolve_public_target(&req.host, req.port).is_err() {
            self.receipt
                .blocked_requests
                .push(format!("{} {} (SSRF IP or DNS blocked)", req.method, label_url));
            return encode_l7_resp(
                403,
                &[("Content-Type".to_string(), "text/plain".to_string())],
                b"blocked by pataka ssrf guard",
            );
        }

        let is_read_only = matches!(req.method.as_str(), "GET" | "HEAD" | "OPTIONS");
        if self.shadow_writes && !is_read_only {
            let brokered_secrets: Vec<String> = self
                .secrets
                .iter()
                .filter(|r| r.matches_host(&req.host))
                .map(|r| format!("{}->{}", r.label, r.header_name))
                .collect();
            let id = self.staged.fetch_add(1, Ordering::SeqCst) + 1;
            let staged = StagedHttpCall {
                id,
                scheme: req.scheme,
                method: req.method,
                host: req.host,
                port: req.port,
                path: req.path,
                headers: req.headers,
                body: req.body,
                brokered_secrets,
            };
            let url = staged.url();
            let method = staged.method.clone();
            self.receipt.staged_writes.push(staged);
            let body = format!(
                "{{\"pataka_shadow\":true,\"status\":\"held_in_outbox\",\"staged_id\":{id},\"method\":\"{method}\",\"url\":\"{url}\"}}"
            );
            return encode_l7_resp(
                202,
                &[
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("X-Pataka-Shadow".to_string(), "staged".to_string()),
                ],
                body.as_bytes(),
            );
        }

        match execute_host_http(
            &req.scheme,
            &req.method,
            &req.host,
            req.port,
            &req.path,
            &req.headers,
            &self.secrets,
            &req.body,
        ) {
            Ok((status, hdrs, body, injected)) => {
                let tag = if injected.is_empty() {
                    format!("{} {} -> {}", req.method, label_url, status)
                } else {
                    format!(
                        "{} {} -> {} [brokered: {}]",
                        req.method,
                        label_url,
                        status,
                        injected.join(",")
                    )
                };
                self.receipt.live_requests.push(tag);
                let mut out = encode_l7_resp(status, &hdrs, &body);
                // How much of the body fitted: whatever follows the headers.
                let head = encode_l7_resp(status, &hdrs, b"").len();
                let sent = out.len() - head;
                out.extend_from_slice(&(body.len() as u64).to_le_bytes());
                let mut id = 0u64;
                if sent < body.len() {
                    id = self.next_fd;
                    self.next_fd += 1;
                    self.l7_rest.insert(id, (body, sent));
                }
                out.extend_from_slice(&id.to_le_bytes());
                out
            }
            Err(e) => encode_l7_resp(
                502,
                &[("Content-Type".to_string(), "text/plain".to_string())],
                e.as_bytes(),
            ),
        }
    }

    fn connect_public(host: &str, port: u16) -> Result<TcpStream, i64> {
        let target = resolve_public_target(host, port)?;
        let stream = TcpStream::connect_timeout(&target, Duration::from_secs(4)).map_err(|_| ERR_EIO)?;
        stream.set_nonblocking(true).map_err(|_| ERR_EIO)?;
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_reaches_only_its_own_mounts() {
        let cfg = |image_mounts| NetConfig { workspace: 7, image_mounts, ..NetConfig::new(NetPolicy::from_arg("")) };
        let world = NetProxy::from_config(&cfg(Some(2)));
        assert_eq!([crate::hostfs::WORKSPACE, 7, 1, 2].map(|id| world.mount(id)), [7, 7, 1, 2]);
        // Other worlds' workspaces.
        assert_eq!([3, 6, 8, u64::MAX].map(|id| world.mount(id)), [0; 4]);
        // A build adds mounts as it goes and has no worlds.
        assert_eq!(NetProxy::from_config(&cfg(None)).mount(3), 3);
    }

    #[test]
    fn blocks_ipv4_mapped_and_nat64_ssrf_targets() {
        for blocked in [
            "127.0.0.1",
            "0.0.0.0",
            "0.1.2.3",
            "169.254.169.254",
            "10.0.0.1",
            "100.64.0.1",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::169.254.169.254",
            "64:ff9b::127.0.0.1",
            "fd00:ec2::254",
            "fe80::1",
            "ff02::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected {blocked} to be blocked");
        }

        for allowed in ["93.184.216.34", "1.1.1.1", "2606:2800:220:1:248:1893:25c8:1946"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected {allowed} to be allowed");
        }
    }

    #[test]
    fn secret_rule_parses_and_pins_exact_domain() {
        let r = SecretRule::parse("STRIPE_KEY=sk_test_999@api.stripe.com").unwrap();
        assert_eq!(r.header_name, "Authorization");
        assert_eq!(r.header_value, "Bearer sk_test_999");
        assert!(r.matches_host("api.stripe.com"));
        assert!(r.matches_host("API.STRIPE.COM."));
        assert!(!r.matches_host("evil-stripe.com"));
        assert!(!r.matches_host("stripe.com"));

        let w = SecretRule::parse("X-Api-Key:abc123@*.example.org").unwrap();
        assert_eq!(w.header_name, "X-Api-Key");
        assert_eq!(w.header_value, "abc123");
        assert!(w.matches_host("sub.example.org"));
        assert!(!w.matches_host("evil.com"));
    }
}
