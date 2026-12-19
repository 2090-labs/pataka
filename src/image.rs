//! Container images without a container runtime: `pataka build`.
//!
//! Layers are pulled from an OCI registry with curl and kept as plain tar files. Nothing is
//! unpacked: the layers' tar headers are merged into one index (whiteouts applied), and the
//! guest reads files straight out of the tars through the lazy filesystem. That keeps owners,
//! modes and names exact, which unpacking onto a case-insensitive Mac disk would not.
//!
//! The image is mounted inside a VM, the Dockerfile's steps run there, an optional prewarm
//! command starts servers, and the whole machine is saved as a snapshot. Opening it later
//! resumes with those servers already running.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::arena::FLAG_KEEP_ALIVE;
use crate::json::{self, obj, Json};
use crate::net_proxy::{NetConfig, NetPolicy, NetProxy};
use crate::vm::{Run, Vm};

// ---------------------------------------------------------------- merged layer index

#[derive(Clone, Debug, PartialEq)]
pub struct Node {
    /// File type and permission bits, as in `st_mode`.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
    pub layer: u32,
    pub offset: u64,
    /// Symlink target.
    pub link: String,
}

const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFMT: u32 = 0o170000;

impl Node {
    fn dir() -> Node {
        Node { mode: S_IFDIR | 0o755, uid: 0, gid: 0, size: 0, mtime: 0, layer: 0, offset: 0, link: String::new() }
    }
    pub fn is_dir(&self) -> bool {
        self.mode & S_IFMT == S_IFDIR
    }
    pub fn is_file(&self) -> bool {
        self.mode & S_IFMT == S_IFREG
    }
    pub fn is_link(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }
}

/// A root filesystem: the index plus the open layer files it points into.
#[derive(Debug)]
pub struct Pack {
    pub nodes: BTreeMap<String, Node>,
    children: HashMap<String, Vec<String>>,
    layers: Vec<File>,
}

const IDX_MAGIC: &[u8; 8] = b"PTKIDX01";

impl Pack {
    fn build_children(nodes: &BTreeMap<String, Node>) -> HashMap<String, Vec<String>> {
        let mut c: HashMap<String, Vec<String>> = HashMap::new();
        for p in nodes.keys().filter(|p| !p.is_empty()) {
            let (dir, name) = p.rsplit_once('/').unwrap_or(("", p));
            c.entry(dir.to_string()).or_default().push(name.to_string());
        }
        c
    }

    /// Open `rootfs.idx`; its layers are `layers/<n>.tar` beside it.
    pub fn open(idx: &Path) -> Result<Pack, String> {
        let b = fs::read(idx).map_err(|e| format!("read {}: {e}", idx.display()))?;
        if b.get(..8) != Some(IDX_MAGIC) {
            return Err(format!("{} is not a pataka image index", idx.display()));
        }
        let mut r = Cursor { b: &b, o: 8 };
        let n_layers = r.u32()?;
        let count = r.u32()?;
        let mut nodes = BTreeMap::new();
        for _ in 0..count {
            let path = r.text()?;
            let node = Node {
                mode: r.u32()?,
                uid: r.u32()?,
                gid: r.u32()?,
                layer: r.u32()?,
                size: r.u64()?,
                mtime: r.u64()? as i64,
                offset: r.u64()?,
                link: r.text()?,
            };
            if node.is_file() && node.layer >= n_layers {
                return Err("image index names a layer it does not have".into());
            }
            nodes.insert(path, node);
        }
        let dir = idx.parent().unwrap_or(Path::new(".")).join("layers");
        let layers = (0..n_layers)
            .map(|i| {
                let p = dir.join(format!("{i}.tar"));
                File::open(&p).map_err(|e| format!("open {}: {e}", p.display()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let children = Self::build_children(&nodes);
        Ok(Pack { nodes, children, layers })
    }

    fn save(nodes: &BTreeMap<String, Node>, n_layers: u32, idx: &Path) -> Result<(), String> {
        let mut b = IDX_MAGIC.to_vec();
        let text = |b: &mut Vec<u8>, s: &str| {
            b.extend_from_slice(&(s.len() as u32).to_le_bytes());
            b.extend_from_slice(s.as_bytes());
        };
        b.extend_from_slice(&n_layers.to_le_bytes());
        b.extend_from_slice(&(nodes.len() as u32).to_le_bytes());
        for (p, n) in nodes {
            text(&mut b, p);
            for v in [n.mode, n.uid, n.gid, n.layer] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            for v in [n.size, n.mtime as u64, n.offset] {
                b.extend_from_slice(&v.to_le_bytes());
            }
            text(&mut b, &n.link);
        }
        fs::write(idx, &b).map_err(|e| format!("write {}: {e}", idx.display()))
    }

    pub fn get(&self, path: &str) -> Option<&Node> {
        self.nodes.get(path)
    }

    pub fn names(&self, dir: &str) -> &[String] {
        self.children.get(dir).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn read(&self, n: &Node, off: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        let want = n.size.saturating_sub(off).min(buf.len() as u64) as usize;
        self.layers[n.layer as usize].read_exact_at(&mut buf[..want], n.offset + off)?;
        Ok(want)
    }
}

struct Cursor<'a> {
    b: &'a [u8],
    o: usize,
}

impl Cursor<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], String> {
        let s = self.o.checked_add(n).and_then(|e| self.b.get(self.o..e)).ok_or("image index is cut short")?;
        self.o += n;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn text(&mut self) -> Result<String, String> {
        let n = self.u32()? as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

// ---------------------------------------------------------------- tar

enum Entry {
    Node(Node),
    /// Another name for a file already in the image.
    Hard(String),
}

/// "./usr//bin/" -> "usr/bin". None for names that leave the root.
fn clean(p: &str) -> Option<String> {
    let mut out: Vec<&str> = Vec::new();
    for s in p.split('/') {
        match s {
            "" | "." => {}
            ".." => return None,
            s => out.push(s),
        }
    }
    Some(out.join("/"))
}

fn tar_num(f: &[u8]) -> u64 {
    if f[0] & 0x80 != 0 {
        // GNU base-256
        return f[1..].iter().fold((f[0] & 0x7f) as u64, |a, b| (a << 8) | *b as u64);
    }
    f.iter()
        .skip_while(|b| **b == b' ')
        .take_while(|b| (b'0'..=b'7').contains(*b))
        .fold(0, |a, b| a * 8 + (b - b'0') as u64)
}

fn tar_str(f: &[u8]) -> String {
    String::from_utf8_lossy(f.split(|b| *b == 0).next().unwrap_or(&[])).into_owned()
}

/// `len key=value\n` records.
fn pax(b: &[u8]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let mut o = 0;
    while let Some(sp) = b[o..].iter().position(|c| *c == b' ') {
        let Some(len) = std::str::from_utf8(&b[o..o + sp]).ok().and_then(|s| s.parse::<usize>().ok()) else { break };
        if len <= sp + 1 || o + len > b.len() {
            break;
        }
        let rec = String::from_utf8_lossy(&b[o + sp + 1..o + len - 1]).into_owned();
        if let Some((k, v)) = rec.split_once('=') {
            m.insert(k.to_string(), v.to_string());
        }
        o += len;
        if o >= b.len() {
            break;
        }
    }
    m
}

/// Read one layer's headers: (path, entry) in tar order.
fn read_tar(f: &File, layer: u32) -> Result<Vec<(String, Entry)>, String> {
    let total = f.metadata().map_err(|e| e.to_string())?.len();
    let mut out = Vec::new();
    let mut o = 0u64;
    let mut h = [0u8; 512];
    let (mut long_name, mut long_link, mut ext) = (None::<String>, None::<String>, HashMap::new());
    while o + 512 <= total {
        f.read_exact_at(&mut h, o).map_err(|e| format!("layer {layer}: {e}"))?;
        o += 512;
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let sum: u64 = h.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { *b as u64 }).sum();
        if sum != tar_num(&h[148..156]) {
            return Err(format!("layer {layer}: bad tar header at {}", o - 512));
        }
        let mut size = tar_num(&h[124..136]);
        let kind = h[156];
        if matches!(kind, b'L' | b'K' | b'x' | b'g') {
            if size > 16 << 20 {
                return Err(format!("layer {layer}: oversized tar extension header"));
            }
            let mut d = vec![0u8; size as usize];
            f.read_exact_at(&mut d, o).map_err(|e| format!("layer {layer}: {e}"))?;
            match kind {
                b'L' => long_name = Some(tar_str(&d)),
                b'K' => long_link = Some(tar_str(&d)),
                b'x' => ext = pax(&d),
                _ => {}
            }
            o += size.div_ceil(512) * 512;
            continue;
        }
        if let Some(s) = ext.get("size").and_then(|s| s.parse().ok()) {
            size = s;
        }
        let data = o;
        let has_data = matches!(kind, b'0' | 0 | b'7');
        if has_data {
            if data.checked_add(size).is_none_or(|e| e > total) {
                return Err(format!("layer {layer} is cut short"));
            }
            o += size.div_ceil(512) * 512;
        }
        let mut name = tar_str(&h[..100]);
        if &h[257..263] == b"ustar\0" {
            let prefix = tar_str(&h[345..500]);
            if !prefix.is_empty() {
                name = format!("{prefix}/{name}");
            }
        }
        let name = ext.remove("path").or(long_name.take()).unwrap_or(name);
        let link = ext.remove("linkpath").or(long_link.take()).unwrap_or_else(|| tar_str(&h[157..257]));
        let x = std::mem::take(&mut ext);
        let num = |k: &str, f: &[u8]| x.get(k).and_then(|v| v.parse::<f64>().ok()).map_or(tar_num(f), |v| v as u64);
        let Some(path) = clean(&name) else { continue };
        let perm = tar_num(&h[100..108]) as u32 & 0o7777;
        let mut node = Node {
            mode: perm,
            uid: num("uid", &h[108..116]) as u32,
            gid: num("gid", &h[116..124]) as u32,
            size: 0,
            mtime: num("mtime", &h[136..148]) as i64,
            layer,
            offset: 0,
            link: String::new(),
        };
        let entry = match kind {
            b'0' | 0 | b'7' if !name.ends_with('/') => {
                node.mode |= S_IFREG;
                node.size = size;
                node.offset = data;
                Entry::Node(node)
            }
            b'5' | b'0' | 0 => {
                node.mode |= S_IFDIR;
                Entry::Node(node)
            }
            b'2' => {
                node.mode |= S_IFLNK;
                node.size = link.len() as u64;
                node.link = link;
                Entry::Node(node)
            }
            b'1' => match clean(&link) {
                Some(l) => Entry::Hard(l),
                None => continue,
            },
            _ => continue, // devices and fifos: the guest has its own /dev
        };
        out.push((path, entry));
    }
    Ok(out)
}

fn remove_under(nodes: &mut BTreeMap<String, Node>, dir: &str) {
    let pre = format!("{dir}/");
    let gone: Vec<String> = nodes.range(pre.clone()..).take_while(|(k, _)| k.starts_with(&pre)).map(|(k, _)| k.clone()).collect();
    for k in gone {
        nodes.remove(&k);
    }
}

/// Lay one layer over the filesystem so far.
fn apply_layer(nodes: &mut BTreeMap<String, Node>, entries: Vec<(String, Entry)>) -> Result<(), String> {
    // Whiteouts speak about the layers below, wherever they come in the tar.
    for (p, _) in &entries {
        let (dir, name) = p.rsplit_once('/').unwrap_or(("", p));
        if name == ".wh..wh..opq" {
            if dir.is_empty() {
                nodes.clear();
            } else {
                remove_under(nodes, dir);
            }
        } else if let Some(gone) = name.strip_prefix(".wh.") {
            let full = if dir.is_empty() { gone.to_string() } else { format!("{dir}/{gone}") };
            nodes.remove(&full);
            remove_under(nodes, &full);
        }
    }
    for (p, e) in entries {
        let name = p.rsplit('/').next().unwrap_or("");
        if name.starts_with(".wh.") {
            continue;
        }
        let node = match e {
            Entry::Node(n) => n,
            Entry::Hard(t) => match nodes.get(&t) {
                Some(n) => n.clone(),
                None => return Err(format!("hard link {p} points at {t}, which is not in the image")),
            },
        };
        if !node.is_dir() && nodes.get(&p).is_some_and(Node::is_dir) {
            remove_under(nodes, &p);
        }
        let mut up = p.as_str();
        while let Some((d, _)) = up.rsplit_once('/') {
            if nodes.get(d).is_some_and(Node::is_dir) {
                break;
            }
            nodes.insert(d.to_string(), Node::dir());
            up = d;
        }
        nodes.insert(p, node);
    }
    nodes.entry(String::new()).or_insert_with(Node::dir);
    Ok(())
}

// ---------------------------------------------------------------- registry

#[derive(Debug, PartialEq)]
struct ImageRef {
    host: String,
    repo: String,
    /// Tag, or `sha256:...`.
    reference: String,
}

/// `alpine`, `python:3.12-slim`, `ghcr.io/org/app@sha256:...`
fn parse_ref(s: &str) -> Result<ImageRef, String> {
    let s = s.trim().trim_start_matches("docker://");
    let (name, digest) = match s.split_once('@') {
        Some((n, d)) => (n, Some(d.to_string())),
        None => (s, None),
    };
    let (path, tag) = match name.rsplit_once(':') {
        Some((p, t)) if !t.contains('/') => (p, t.to_string()),
        _ => (name, "latest".to_string()),
    };
    let (host, repo) = match path.split_once('/') {
        Some((h, r)) if h.contains('.') || h.contains(':') || h == "localhost" => (h, r.to_string()),
        Some(_) => ("docker.io", path.to_string()),
        None => ("docker.io", format!("library/{path}")),
    };
    let ok = |s: &str, extra: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-/".contains(c) || extra.contains(c));
    let reference = digest.unwrap_or(tag);
    if !ok(&repo, "") || !ok(host, ":") || !ok(&reference, ":") {
        return Err(format!("not an image name: {s}"));
    }
    Ok(ImageRef {
        host: if host == "docker.io" || host == "index.docker.io" { "registry-1.docker.io".into() } else { host.into() },
        repo,
        reference,
    })
}

struct Registry {
    base: String,
    repo: String,
    token: Option<String>,
}

const ACCEPT: &str = "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json";

impl Registry {
    fn curl(&self, url: &str, args: &[&str]) -> Result<Vec<u8>, String> {
        // The token goes in on stdin, not on the command line where other users can read it.
        let mut c = Command::new("curl")
            .args(["-sSL", "--retry", "3", "--connect-timeout", "20", "-K", "-"])
            .args(args)
            .arg(url)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("curl: {e}"))?;
        if let Some(mut i) = c.stdin.take() {
            if let Some(t) = &self.token {
                let _ = writeln!(i, "header = \"Authorization: Bearer {t}\"");
            }
        }
        let o = c.wait_with_output().map_err(|e| format!("curl: {e}"))?;
        if !o.status.success() {
            return Err(format!("{url}: {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        Ok(o.stdout)
    }

    fn connect(r: &ImageRef) -> Result<Registry, String> {
        let plain = r.host.starts_with("localhost") || r.host.starts_with("127.0.0.1");
        let mut reg = Registry {
            base: format!("{}://{}/v2", if plain { "http" } else { "https" }, r.host),
            repo: r.repo.clone(),
            token: None,
        };
        let url = format!("{}/{}/manifests/{}", reg.base, r.repo, r.reference);
        let head = reg.curl(&url, &["-I", "-H", ACCEPT])?;
        let head = String::from_utf8_lossy(&head).into_owned();
        let Some(ch) = head.lines().filter_map(|l| l.split_once(':')).find(|(k, _)| k.eq_ignore_ascii_case("www-authenticate")) else {
            return Ok(reg);
        };
        let field = |k: &str| {
            let pat = format!("{k}=\"");
            let i = ch.1.find(&pat)? + pat.len();
            Some(ch.1[i..].split('"').next()?.to_string())
        };
        let realm = field("realm").ok_or("registry asks for a login this tool does not know")?;
        if !realm.starts_with("https://") && !plain {
            return Err(format!("registry sent a token address that is not https: {realm}"));
        }
        let url = format!("{realm}?service={}&scope=repository:{}:pull", field("service").unwrap_or_default().replace(' ', "%20"), r.repo);
        let j = reg.curl(&url, &["-f"]).map_err(|e| format!("no access to {} ({e})", r.repo))?;
        let j = json::parse(&String::from_utf8_lossy(&j))?;
        reg.token = j
            .get("token")
            .or_else(|| j.get("access_token"))
            .and_then(Json::as_str)
            .filter(|t| !t.contains(['"', '\n', '\\']))
            .map(str::to_string);
        Ok(reg)
    }

    fn manifest(&self, reference: &str) -> Result<Json, String> {
        let b = self.curl(&format!("{}/{}/manifests/{reference}", self.base, self.repo), &["-H", ACCEPT])?;
        let j = json::parse(&String::from_utf8_lossy(&b))?;
        if let Some(Json::Arr(e)) = j.get("errors") {
            let m = e.first().and_then(|e| e.get("message")).and_then(Json::as_str).unwrap_or("refused");
            return Err(format!("{}:{reference}: {m}", self.repo));
        }
        Ok(j)
    }

    /// Download a blob into `cache` (checked against its digest) and return its path.
    fn blob(&self, digest: &str, cache: &Path) -> Result<PathBuf, String> {
        let hex = digest.strip_prefix("sha256:").filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()));
        let hex = hex.ok_or_else(|| format!("unsupported digest {digest}"))?;
        let path = cache.join(hex);
        if path.exists() {
            return Ok(path);
        }
        let part = cache.join(format!("{hex}.part{}", std::process::id()));
        self.curl(&format!("{}/{}/blobs/{digest}", self.base, self.repo), &["-f", "-o", &part.to_string_lossy()])?;
        let got = sha256(&part)?;
        if got != hex {
            let _ = fs::remove_file(&part);
            return Err(format!("blob {digest} arrived with digest {got}"));
        }
        fs::rename(&part, &path).map_err(|e| e.to_string())?;
        Ok(path)
    }
}

fn sha256(p: &Path) -> Result<String, String> {
    for (bin, args) in [("shasum", &["-a", "256"][..]), ("sha256sum", &[][..])] {
        if let Ok(o) = Command::new(bin).args(args).arg(p).output() {
            if o.status.success() {
                return Ok(String::from_utf8_lossy(&o.stdout).split_whitespace().next().unwrap_or("").to_string());
            }
        }
    }
    Err("need shasum or sha256sum to check downloads".into())
}

/// Decompress a layer blob to `<blob>.tar` in the cache.
fn layer_tar(blob: &Path) -> Result<PathBuf, String> {
    let tar = blob.with_extension("tar");
    if tar.exists() {
        return Ok(tar);
    }
    let mut magic = [0u8; 4];
    let n = File::open(blob).and_then(|mut f| f.read(&mut magic)).map_err(|e| e.to_string())?;
    let tool = match &magic[..n] {
        [0x1f, 0x8b, ..] => "gzip",
        [0x28, 0xb5, 0x2f, 0xfd] => "zstd",
        _ => return Ok(blob.to_path_buf()),
    };
    let part = blob.with_extension(format!("tar.part{}", std::process::id()));
    let out = File::create(&part).map_err(|e| e.to_string())?;
    let st = Command::new(tool)
        .arg("-dc")
        .stdin(File::open(blob).map_err(|e| e.to_string())?)
        .stdout(out)
        .status()
        .map_err(|e| format!("{tool} is needed to unpack this layer: {e}"))?;
    if !st.success() {
        let _ = fs::remove_file(&part);
        return Err(format!("{tool} could not unpack {}", blob.display()));
    }
    fs::rename(&part, &tar).map_err(|e| e.to_string())?;
    Ok(tar)
}

#[derive(Default, Clone)]
struct Config {
    env: Vec<(String, String)>,
    workdir: String,
    entrypoint: Vec<String>,
    cmd: Vec<String>,
}

fn strings(j: Option<&Json>) -> Vec<String> {
    match j {
        Some(Json::Arr(a)) => a.iter().filter_map(Json::as_str).map(str::to_string).collect(),
        _ => Vec::new(),
    }
}

/// Pull `name` and write `rootfs.idx` and `layers/` into `out`.
fn pull(name: &str, out: &Path, log: &dyn Fn(&str)) -> Result<Config, String> {
    let r = parse_ref(name)?;
    let cache = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(std::env::temp_dir).join(".cache/pataka/oci");
    fs::create_dir_all(&cache).map_err(|e| format!("mkdir {}: {e}", cache.display()))?;
    let reg = Registry::connect(&r)?;
    let mut m = reg.manifest(&r.reference)?;
    if let Some(Json::Arr(list)) = m.get("manifests") {
        let arch = if cfg!(target_arch = "aarch64") { "arm64" } else { "amd64" };
        let pick = list.iter().find(|e| {
            let p = |k| e.get("platform").and_then(|p| p.get(k)).and_then(Json::as_str);
            p("os") == Some("linux") && p("architecture") == Some(arch)
        });
        let d = pick.and_then(|e| e.get("digest")).and_then(Json::as_str);
        m = reg.manifest(&d.ok_or_else(|| format!("{name} has no linux/{arch} image"))?.to_string())?;
    }
    let digest = |j: &Json| j.get("digest").and_then(Json::as_str).map(str::to_string);
    let cfg_blob = reg.blob(&m.get("config").and_then(digest).ok_or("manifest has no config")?, &cache)?;
    let cj = json::parse(&fs::read_to_string(&cfg_blob).map_err(|e| e.to_string())?)?;
    let layers = match m.get("layers") {
        Some(Json::Arr(l)) => l.clone(),
        _ => return Err("manifest has no layers".into()),
    };
    fs::create_dir_all(out.join("layers")).map_err(|e| e.to_string())?;
    let mut nodes = BTreeMap::new();
    for (i, l) in layers.iter().enumerate() {
        let size = l.get("size").and_then(Json::as_i64).unwrap_or(0) as f64 / 1e6;
        log(&format!("layer {}/{} ({size:.1} MB)", i + 1, layers.len()));
        let tar = layer_tar(&reg.blob(&digest(l).ok_or("layer has no digest")?, &cache)?)?;
        let dst = out.join(format!("layers/{i}.tar"));
        let _ = fs::remove_file(&dst);
        // Same bytes as the cache (a clone on APFS, else a copy), so the snapshot stands alone.
        fs::copy(&tar, &dst).map_err(|e| format!("copy layer: {e}"))?;
        apply_layer(&mut nodes, read_tar(&File::open(&dst).map_err(|e| e.to_string())?, i as u32)?)?;
    }
    Pack::save(&nodes, layers.len() as u32, &out.join("rootfs.idx"))?;
    let c = cj.get("config");
    let get = |k: &str| c.and_then(|c| c.get(k));
    Ok(Config {
        env: strings(get("Env")).iter().filter_map(|e| e.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect(),
        workdir: get("WorkingDir").and_then(Json::as_str).filter(|s| !s.is_empty()).unwrap_or("/").to_string(),
        entrypoint: strings(get("Entrypoint")),
        cmd: strings(get("Cmd")),
    })
}

// ---------------------------------------------------------------- Dockerfile

#[derive(Debug, PartialEq, Default)]
struct Step {
    line: usize,
    op: String,
    rest: String,
    /// Here-documents: (delimiter, body, quoted delimiter so nothing is expanded).
    docs: Vec<(String, String, bool)>,
}

/// Here-document markers in an instruction: (delimiter, strip tabs, quoted).
fn heredocs(s: &str) -> Vec<(String, bool, bool)> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(i) = rest.find("<<") {
        rest = &rest[i + 2..];
        if let Some(r) = rest.strip_prefix('<') {
            rest = r; // a here-string
            continue;
        }
        let (strip, t) = match rest.strip_prefix('-') {
            Some(t) => (true, t),
            None => (false, rest),
        };
        let quoted = t.starts_with(['"', '\'']);
        let t = t.trim_start_matches(['"', '\'']);
        let w: String = t.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
        if w.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') {
            out.push((w, strip, quoted));
        }
    }
    out
}

/// Instructions with continuations joined and comments dropped.
fn parse_dockerfile(txt: &str) -> Vec<Step> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut start = 0;
    let mut lines = txt.lines().enumerate();
    while let Some((i, raw)) = lines.next() {
        let t = raw.trim();
        if t.starts_with('#') || (t.is_empty() && cur.is_empty()) {
            continue;
        }
        if cur.is_empty() {
            start = i + 1;
        }
        if let Some(p) = raw.trim_end().strip_suffix('\\') {
            cur.push_str(p);
            cur.push(' ');
            continue;
        }
        cur.push_str(raw.trim_end());
        let c = std::mem::take(&mut cur);
        let c = c.trim();
        let (op, rest) = c.split_once(char::is_whitespace).unwrap_or((c, ""));
        let mut step = Step { line: start, op: op.to_ascii_uppercase(), rest: rest.trim().to_string(), docs: Vec::new() };
        if matches!(step.op.as_str(), "RUN" | "COPY" | "ADD") {
            for (word, strip, quoted) in heredocs(&step.rest) {
                let mut body = String::new();
                for (_, l) in lines.by_ref() {
                    let l = if strip { l.trim_start_matches('\t') } else { l };
                    if l == word {
                        break;
                    }
                    body.push_str(l);
                    body.push('\n');
                }
                step.docs.push((word, body, quoted));
            }
        }
        out.push(step);
    }
    out
}

type Chars<'a> = std::iter::Peekable<std::str::Chars<'a>>;

/// The value of the variable named right after a `$`: `X`, `{X}`, `{X:-default}`, `{X:+other}`.
fn variable(it: &mut Chars, vars: &[(String, String)]) -> String {
    let get = |k: &str| vars.iter().rev().find(|(n, _)| n == k).map(|(_, v)| v.clone()).unwrap_or_default();
    if it.peek() == Some(&'{') {
        it.next();
        let body: String = it.by_ref().take_while(|c| *c != '}').collect();
        if let Some((k, d)) = body.split_once(":-") {
            return Some(get(k)).filter(|v| !v.is_empty()).unwrap_or_else(|| expand(d, vars));
        }
        if let Some((k, d)) = body.split_once(":+") {
            return if get(k).is_empty() { String::new() } else { expand(d, vars) };
        }
        return get(&body);
    }
    let mut k = String::new();
    while let Some(c) = it.peek().filter(|c| c.is_ascii_alphanumeric() || **c == '_') {
        k.push(*c);
        it.next();
    }
    if k.is_empty() { "$".into() } else { get(&k) }
}

/// Replace variables; `\$` stays a dollar.
fn expand(s: &str, vars: &[(String, String)]) -> String {
    let mut out = String::new();
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if it.peek() == Some(&'$') => out.push(it.next().unwrap()),
            '$' => out.push_str(&variable(&mut it, vars)),
            c => out.push(c),
        }
    }
    out
}

/// Split into words: quotes removed, variables replaced except in single quotes. A value
/// with spaces stays one word.
fn words(s: &str, vars: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let (mut cur, mut any, mut q) = (String::new(), false, None);
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match (q, c) {
            (Some(x), c) if c == x => q = None,
            (None, '"' | '\'') => {
                q = Some(c);
                any = true;
            }
            (None | Some('"'), '\\') => cur.extend(it.next()),
            (None | Some('"'), '$') => cur.push_str(&variable(&mut it, vars)),
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            (_, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

pub fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn exec_form(s: &str) -> Option<Vec<String>> {
    if !s.starts_with('[') {
        return None;
    }
    json::parse(s).ok().map(|j| strings(Some(&j)))
}

fn join_path(base: &str, p: &str) -> String {
    let full = if p.starts_with('/') { p.to_string() } else { format!("{base}/{p}") };
    let mut out: Vec<&str> = Vec::new();
    for s in full.split('/') {
        match s {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s),
        }
    }
    format!("/{}", out.join("/"))
}

// ---------------------------------------------------------------- .dockerignore

/// Rules of a .dockerignore. Later rules win; `!` brings files back.
#[derive(Default, Debug)]
pub struct Ignore(Vec<(bool, String)>);

impl Ignore {
    pub fn parse(txt: &str) -> Ignore {
        Ignore(
            txt.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .filter_map(|l| {
                    let (keep, p) = l.strip_prefix('!').map_or((false, l), |p| (true, p.trim()));
                    clean(p).filter(|p| !p.is_empty()).map(|p| (keep, p))
                })
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn hides(&self, rel: &str) -> bool {
        if rel.is_empty() || self.0.is_empty() {
            return false;
        }
        let parts: Vec<&str> = rel.split('/').collect();
        let mut hidden = false;
        for (keep, pat) in &self.0 {
            let pat: Vec<&str> = pat.split('/').collect();
            // A rule for a directory covers everything below it.
            if (1..=parts.len()).any(|n| glob_path(&pat, &parts[..n])) {
                hidden = !keep;
            }
        }
        // Keep a hidden directory reachable when a later `!` rule may name something in it.
        hidden
            && !self.0.iter().any(|(keep, pat)| {
                *keep && {
                    let pat: Vec<&str> = pat.split('/').collect();
                    pat[0] == "**" || (pat.len() > parts.len() && glob_path(&pat[..parts.len()], &parts))
                }
            })
    }
}

fn glob_path(pat: &[&str], path: &[&str]) -> bool {
    match (pat.first(), path.first()) {
        (None, None) => true,
        (Some(&"**"), _) => glob_path(&pat[1..], path) || (!path.is_empty() && glob_path(pat, &path[1..])),
        (Some(p), Some(s)) => glob(p.as_bytes(), s.as_bytes()) && glob_path(&pat[1..], &path[1..]),
        _ => false,
    }
}

fn glob(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => glob(&p[1..], s) || (!s.is_empty() && glob(p, &s[1..])),
        (Some(b'?'), Some(_)) => glob(&p[1..], &s[1..]),
        (Some(a), Some(b)) if a == b => glob(&p[1..], &s[1..]),
        _ => false,
    }
}

// ---------------------------------------------------------------- build

pub struct BuildOpts {
    /// An image name, or a Dockerfile with its build context.
    pub image: Option<String>,
    pub dockerfile: Option<PathBuf>,
    pub context: PathBuf,
    pub target: Option<String>,
    pub base_snap: PathBuf,
    pub out: PathBuf,
    pub allow_net: String,
    pub prewarm: Vec<String>,
    pub ready_ports: Vec<u16>,
    pub build_args: Vec<(String, String)>,
    /// Seconds one step may take.
    pub step_timeout: u64,
}

/// Where COPY sources appear inside the image being built.
const CTX: &str = "/.pataka-context";

struct Stage {
    name: String,
    from: String,
    steps: Vec<Step>,
}

/// What later stages and the finished image need to know about a built stage.
#[derive(Clone, Default)]
struct Built {
    root: String,
    cfg: Config,
    /// Mount id of the image at the bottom.
    image: u64,
    /// Stages whose layers this one sits on.
    below: Vec<usize>,
}

struct Builder<'a> {
    o: &'a BuildOpts,
    vm: Vm,
    net: NetConfig,
    /// Image name -> (mount id, config), for images already pulled.
    pulled: HashMap<String, (u64, Config)>,
    context: Option<u64>,
    built: HashMap<usize, Built>,
    log: &'a dyn Fn(&str),
}

impl Builder<'_> {
    /// Run a command in the build's VM, which keeps its state from step to step. Returns the
    /// exit code and everything it printed.
    fn turn(&mut self, mode: u64, cmd: &str) -> Result<(i32, String), String> {
        let run = Run { at: 0, restore: None, mode, flags: FLAG_KEEP_ALIVE, cmd: cmd.as_bytes(), bundle: &[], env: "", pin_as: None, soft: true };
        let mut host = NetProxy::from_config(&self.net);
        let out = self.vm.run(&run, &mut host)?.output.decode();
        let mut text = out.stdout + &out.stderr;
        for b in &host.receipt.blocked_requests {
            text.push_str(&format!("[network blocked, see --allow-net] {b}\n"));
        }
        Ok((out.exit_code as i32, text))
    }

    fn roots(&mut self, cmd: &str) -> Result<(), String> {
        match self.turn(crate::arena::MODE_ROOTS, cmd)? {
            (0, _) => Ok(()),
            (_, e) => Err(format!("{cmd}: {}", e.trim())),
        }
    }

    fn sh(&mut self, what: &str, cmd: &str, env: &[(String, String)]) -> Result<(), String> {
        let mut script = String::new();
        for (k, v) in env {
            script.push_str(&format!("export {k}={}\n", sh_quote(v)));
        }
        script.push_str(cmd);
        match self.turn(crate::arena::MODE_SHELL, &script)? {
            (0, _) => Ok(()),
            (127, t) if t.contains("chroot: can't execute") => Err(format!("{what}: the image has no /bin/sh, so commands cannot run in it")),
            (rc, t) => Err(format!("{what} failed with exit code {rc}\n{}", t.trim_end())),
        }
    }

    fn pull(&mut self, name: &str) -> Result<(u64, Config), String> {
        let r = parse_ref(name)?;
        let key = format!("{}/{}:{}", r.host, r.repo, r.reference);
        if let Some(p) = self.pulled.get(&key) {
            return Ok(p.clone());
        }
        (self.log)(&format!("pull {name}"));
        let dir = self.o.out.join(format!("image{}", self.pulled.len()));
        let cfg = pull(name, &dir, self.log)?;
        let id = self.net.mounts.add(&dir.join("rootfs.idx"))?;
        self.pulled.insert(key, (id, cfg.clone()));
        Ok((id, cfg))
    }

    fn stage(&mut self, n: usize, st: &Stage, names: &HashMap<String, usize>, globals: &[(String, String)]) -> Result<(), String> {
        let root = format!("/mnt/pataka/s{n}");
        let mut b = match names.get(&st.from.to_lowercase()).filter(|i| **i < n) {
            Some(i) => {
                let p = self.built[i].clone();
                self.roots(&format!("stage {} {root}", p.root))?;
                let mut below = p.below.clone();
                below.push(*i);
                Built { below, ..p }
            }
            None => {
                let (image, cfg) = self.pull(&st.from)?;
                self.roots(&format!("image {image} {root}"))?;
                Built { image, cfg, ..Default::default() }
            }
        };
        b.root = root;
        let mut args: Vec<(String, String)> = Vec::new();
        let mut shell: Option<Vec<String>> = None;
        for s in &st.steps {
            self.step(s, &mut b, &mut args, globals, &mut shell, names, n)
                .map_err(|e| if self.o.dockerfile.is_some() { format!("Dockerfile line {}: {e}", s.line) } else { e })?;
        }
        self.built.insert(n, b);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        s: &Step,
        b: &mut Built,
        args: &mut Vec<(String, String)>,
        globals: &[(String, String)],
        shell: &mut Option<Vec<String>>,
        names: &HashMap<String, usize>,
        n: usize,
    ) -> Result<(), String> {
        let mut scope = args.clone();
        scope.extend(b.cfg.env.iter().cloned()); // ENV wins over ARG
        let cd = format!("mkdir -p {0} && cd {0} || exit 1\n", sh_quote(&b.cfg.workdir));
        match s.op.as_str() {
            "RUN" => {
                let mut rest = s.rest.as_str();
                while rest.starts_with("--") {
                    let (flag, r) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
                    if flag.starts_with("--mount=") && !flag.contains("type=cache") && !flag.contains("type=tmpfs") {
                        return Err(format!("RUN {flag} is not supported"));
                    }
                    rest = r.trim_start();
                }
                (self.log)(&format!("RUN {}", rest.chars().take(100).collect::<String>()));
                let cmd = match (exec_form(rest), s.docs.as_slice()) {
                    (Some(a), _) => a.iter().map(|w| sh_quote(w)).collect::<Vec<_>>().join(" "),
                    // `RUN <<EOF`: the document is the script.
                    (None, [(_, body, _)]) if rest.starts_with("<<") && rest.split_whitespace().count() == 1 => format!("set -e\n{body}"),
                    (None, docs) => {
                        let mut c = rest.to_string();
                        for (w, body, _) in docs {
                            c.push_str(&format!("\n{body}{w}"));
                        }
                        c
                    }
                };
                let cmd = match shell {
                    Some(sh) if exec_form(rest).is_none() => sh.iter().chain([&cmd]).map(|w| sh_quote(w)).collect::<Vec<_>>().join(" "),
                    _ => cmd,
                };
                self.sh("RUN", &format!("{cd}{cmd}"), &scope)
            }
            "COPY" | "ADD" => self.copy(s, b, &scope, names, n),
            "WORKDIR" => {
                b.cfg.workdir = join_path(&b.cfg.workdir, &words(&s.rest, &scope).join(" "));
                self.sh("WORKDIR", &format!("mkdir -p {}", sh_quote(&b.cfg.workdir)), &[])
            }
            "ENV" => {
                let w = words(&s.rest, &scope);
                let pairs: Vec<(String, String)> = if w.first().is_some_and(|f| f.contains('=')) {
                    w.iter().filter_map(|p| p.split_once('=')).map(|(k, v)| (k.into(), v.into())).collect()
                } else {
                    s.rest.split_once(char::is_whitespace).map(|(k, v)| (k.into(), expand(v.trim(), &scope))).into_iter().collect()
                };
                for (k, v) in pairs {
                    b.cfg.env.retain(|(n, _)| *n != k);
                    b.cfg.env.push((k, v));
                }
                Ok(())
            }
            "ARG" => {
                args.extend(build_arg(&s.rest, &scope, &self.o.build_args, globals));
                Ok(())
            }
            "SHELL" => {
                *shell = Some(exec_form(&s.rest).filter(|w| !w.is_empty()).ok_or("SHELL needs a JSON list")?);
                Ok(())
            }
            "CMD" | "ENTRYPOINT" => {
                let w = exec_form(&s.rest).unwrap_or_else(|| vec!["/bin/sh".into(), "-c".into(), s.rest.clone()]);
                if s.op == "CMD" {
                    b.cfg.cmd = w;
                } else {
                    b.cfg.entrypoint = w;
                    b.cfg.cmd.clear();
                }
                Ok(())
            }
            "USER" => {
                (self.log)(&format!("USER {}: ignored, commands run as root inside the VM", s.rest));
                Ok(())
            }
            "EXPOSE" | "LABEL" | "MAINTAINER" | "VOLUME" | "STOPSIGNAL" | "HEALTHCHECK" | "ONBUILD" => Ok(()),
            other => Err(format!("unknown instruction {other}")),
        }
    }

    fn copy(&mut self, s: &Step, b: &Built, scope: &[(String, String)], names: &HashMap<String, usize>, n: usize) -> Result<(), String> {
        let mut line = s.rest.as_str();
        let (mut chown, mut chmod, mut from) = (None, None, None);
        while line.starts_with("--") {
            let (f, r) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            line = r.trim_start();
            let f = expand(f, scope);
            match f.split_once('=') {
                Some(("--chown", v)) => chown = Some(v.to_string()),
                Some(("--chmod", v)) => chmod = Some(v.to_string()),
                Some(("--from", v)) => from = Some(v.to_string()),
                Some(("--link", _)) => {}
                _ if f == "--link" => {}
                _ => return Err(format!("{} {f} is not supported", s.op)),
            }
        }
        let mut w = match exec_form(line) {
            Some(w) => w.iter().map(|p| expand(p, scope)).collect(),
            None => words(line, scope),
        };
        if w.len() < 2 {
            return Err(format!("{} needs a source and a destination", s.op));
        }
        let dst_raw = w.pop().unwrap();
        if let Some(u) = w.iter().find(|u| u.contains("://")) {
            return Err(format!("ADD from an address is not supported ({u}); download it in a RUN step"));
        }
        let dst = join_path(&b.cfg.workdir, &dst_raw);
        (self.log)(&format!("{} {} {dst_raw}", s.op, w.join(" ")));
        let wild = |p: &str| p.contains(['*', '?', '[']);
        let into_dir = dst_raw.ends_with('/') || dst_raw == "." || w.len() > 1 || w.iter().any(|x| wild(x));
        let d = sh_quote(&dst);
        let mut c = String::from("set -e\n");
        c.push_str(&if into_dir { format!("mkdir -p {d}\n") } else { format!("mkdir -p \"$(dirname {d})\"\n") });

        let mut docs = s.docs.iter();
        let mut files = Vec::new();
        for src in &w {
            if src.starts_with("<<") {
                let (word, body, quoted) = docs.next().ok_or("here-document without a body")?;
                let body = if *quoted { body.clone() } else { expand(body, scope) };
                let to = if into_dir { format!("{d}/{word}") } else { d.clone() };
                c.push_str(&format!("printf %s {} > {to}\n", sh_quote(&body)));
            } else {
                files.push(src.clone());
            }
        }
        for src in &files {
            // Sources are patterns below the context; they cannot leave it.
            let rel = join_path("/", src);
            let pat: Vec<String> = rel.split('/').skip(1).map(|p| if wild(p) { p.replace(' ', "\\ ") } else { sh_quote(p) }).collect();
            let untar = s.op == "ADD" && [".tar", ".tar.gz", ".tgz", ".tar.xz", ".tar.bz2"].iter().any(|e| src.ends_with(e));
            c.push_str(&format!(
                "n=0\nfor f in {CTX}/{pat}; do\n  [ -e \"$f\" ] || [ -L \"$f\" ] || continue\n  n=1\n  if [ -d \"$f\" ]; then mkdir -p {d}; cp -a \"$f\"/. {d}/\n  elif {untar}; then mkdir -p {d}; tar -xf \"$f\" -C {d}\n  elif {into_dir} || [ -d {d} ]; then cp -a \"$f\" {d}/\n  else cp -a \"$f\" {d}; fi\ndone\n[ $n = 1 ] || {{ echo {msg} >&2; exit 1; }}\n",
                pat = pat.join("/"),
                msg = sh_quote(&format!("{src}: not found")),
            ));
        }
        for (tool, v) in [("chown", chown), ("chmod", chmod)] {
            if let Some(v) = v {
                // Only what was copied, not everything already in the destination.
                for src in &files {
                    let base = join_path("/", src);
                    let base = base.rsplit('/').next().unwrap_or("").to_string();
                    let t = if into_dir && !wild(&base) && !base.is_empty() { format!("{d}/{}", sh_quote(&base)) } else { d.clone() };
                    c.push_str(&format!("if [ -e {t} ]; then {tool} -R {v} {t}; else {tool} -R {v} {d}; fi\n", v = sh_quote(&v)));
                }
            }
        }
        if files.is_empty() {
            return self.sh(&s.op, &c, &[]);
        }
        let source = match from {
            None => match self.context {
                Some(id) => id.to_string(),
                None => {
                    let txt = fs::read_to_string(self.o.context.join(".dockerignore")).unwrap_or_default();
                    let id = self.net.mounts.add_filtered(&self.o.context, Ignore::parse(&txt))?;
                    self.context = Some(id);
                    id.to_string()
                }
            },
            Some(f) => match names.get(&f.to_lowercase()).copied().or_else(|| f.parse().ok()).filter(|i| *i < n) {
                Some(i) => self.built[&i].root.clone(),
                None => self.pull(&f)?.0.to_string(),
            },
        };
        self.roots(&format!("bind {source} {CTX}"))?;
        let r = self.sh(&s.op, &c, &[]);
        self.roots(&format!("unbind {CTX}"))?;
        r
    }
}

/// `ARG name[=default]`: a --build-arg wins, then the default, then an ARG before FROM.
fn build_arg(rest: &str, scope: &[(String, String)], given: &[(String, String)], globals: &[(String, String)]) -> Option<(String, String)> {
    let w = words(rest, scope);
    let (k, v) = match w.first()?.split_once('=') {
        Some((k, v)) => (k.to_string(), Some(v.to_string())),
        None => (w[0].clone(), None),
    };
    let find = |l: &[(String, String)]| l.iter().rev().find(|(n, _)| *n == k).map(|(_, v)| v.clone());
    find(given).or(v).or_else(|| find(globals)).map(|v| (k, v))
}

/// Split into stages; also the ARGs that come before the first FROM.
fn stages(steps: Vec<Step>, given: &[(String, String)]) -> Result<(Vec<Stage>, Vec<(String, String)>), String> {
    let mut out: Vec<Stage> = Vec::new();
    let mut globals = Vec::new();
    for s in steps {
        match (s.op.as_str(), out.last_mut()) {
            ("FROM", _) => {
                let r = expand(&s.rest, &globals);
                let w: Vec<&str> = r.split_whitespace().filter(|w| !w.starts_with("--")).collect();
                let name = match w.as_slice() {
                    [_] => String::new(),
                    [_, a, n] if a.eq_ignore_ascii_case("as") => n.to_lowercase(),
                    _ => return Err(format!("Dockerfile line {}: cannot read FROM {r}", s.line)),
                };
                out.push(Stage { name, from: w[0].to_string(), steps: Vec::new() });
            }
            ("ARG", None) => {
                let a = build_arg(&s.rest, &globals, given, &[]);
                globals.extend(a);
            }
            (_, Some(st)) => st.steps.push(s),
            (op, None) => return Err(format!("Dockerfile line {}: {op} before FROM", s.line)),
        }
    }
    if out.is_empty() {
        return Err("the Dockerfile has no FROM".into());
    }
    Ok((out, globals))
}

/// The stages `last` is built from, in order.
fn needed(st: &[Stage], names: &HashMap<String, usize>, last: usize) -> Vec<usize> {
    let mut want = std::collections::BTreeSet::from([last]);
    for i in (0..=last).rev() {
        if !want.contains(&i) {
            continue;
        }
        let mut refs = vec![st[i].from.to_lowercase()];
        for s in st[i].steps.iter().filter(|s| matches!(s.op.as_str(), "COPY" | "ADD")) {
            refs.extend(s.rest.split_whitespace().filter_map(|w| w.strip_prefix("--from=")).map(str::to_lowercase));
        }
        want.extend(refs.iter().enumerate().filter_map(|(k, r)| names.get(r).copied().or_else(|| r.parse().ok().filter(|_| k > 0))).filter(|j| *j < i));
    }
    want.into_iter().collect()
}

pub fn build(o: BuildOpts) -> Result<(), String> {
    let t0 = std::time::Instant::now();
    let log = |s: &str| eprintln!("[{:>6.1}s] {s}", t0.elapsed().as_secs_f64());
    if fs::read_dir(&o.out).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty; choose a new folder for the snapshot", o.out.display()));
    }
    let steps = match (&o.dockerfile, &o.image) {
        (Some(f), _) => parse_dockerfile(&fs::read_to_string(f).map_err(|e| format!("read {}: {e}", f.display()))?),
        (None, Some(i)) => vec![Step { line: 1, op: "FROM".into(), rest: i.clone(), ..Default::default() }],
        _ => return Err("give an image name or -f Dockerfile".into()),
    };
    let (st, globals) = stages(steps, &o.build_args)?;
    let names: HashMap<String, usize> = st.iter().enumerate().filter(|(_, s)| !s.name.is_empty()).map(|(i, s)| (s.name.clone(), i)).collect();
    let last = match &o.target {
        Some(t) => *names.get(&t.to_lowercase()).ok_or_else(|| format!("no stage is named {t}"))?,
        None => st.len() - 1,
    };
    fs::create_dir_all(&o.out).map_err(|e| format!("mkdir {}: {e}", o.out.display()))?;
    crate::arena::set_turn_timeout(o.step_timeout);
    let work = o.out.join("building");
    let res = (|| -> Result<(), String> {
        if !of_snapshot(&o.base_snap)?.mounts.all().is_empty() {
            return Err(format!("{} was itself built from an image; give the plain guest snapshot as --base", o.base_snap.display()));
        }
        fs::create_dir_all(&work).map_err(|e| format!("mkdir {}: {e}", work.display()))?;
        let vm = Vm::start(&o.base_snap, Some(&work))?;
        let net = NetConfig::new(NetPolicy::from_arg(&o.allow_net));
        let mut b = Builder { o: &o, vm, net, pulled: HashMap::new(), context: None, built: HashMap::new(), log: &log };
        for i in needed(&st, &names, last) {
            if st.len() > 1 {
                log(&format!("stage {i} {}", st[i].name));
            }
            b.stage(i, &st[i], &names, &globals)?;
        }
        let end = b.built[&last].clone();
        let others: Vec<(usize, String)> = b.built.iter().filter(|(i, _)| **i != last && !end.below.contains(i)).map(|(i, x)| (*i, x.root.clone())).collect();
        for (_, root) in others {
            b.roots(&format!("drop {root}"))?;
        }
        let used: std::collections::HashSet<u64> = b.built.values().map(|x| x.image).collect();
        for id in used.into_iter().filter(|i| *i != end.image) {
            b.roots(&format!("forget {id}"))?;
        }
        let mut env = end.cfg.env.clone();
        for p in &o.prewarm {
            log(&format!("prewarm: {p}"));
            b.sh("prewarm", &format!("cd {}\n{p}", sh_quote(&end.cfg.workdir)), &env)?;
        }
        for port in &o.ready_ports {
            log(&format!("wait for port {port}"));
            b.sh("prewarm", &format!("i=0; until grep -qiE ':{port:04X} [0-9A-F]+:0000 0A' /proc/net/tcp /proc/net/tcp6; do i=$((i+1)); [ $i -lt 600 ] || {{ echo 'nothing listens on port {port} after 60 s' >&2; exit 1; }}; sleep 0.1; done"), &[])?;
        }
        if !o.prewarm.is_empty() {
            // A port opens before its program is done starting. Work left over would run again
            // at every wake, so let it finish: two half seconds in a row at 2% of one CPU or less.
            log("wait until the guest is idle");
            let idle = "busy() { read -r _ u n s i w q f r </proc/stat; echo $((u+n+s+q+f)); }; a=$(busy); calm=0; i=0; while [ $calm -lt 2 ]; do [ $i -lt 60 ] || exit 3; sleep 0.5; b=$(busy); if [ $((b-a)) -le 1 ]; then calm=$((calm+1)); else calm=0; fi; a=$b; i=$((i+1)); done";
            if b.sh("prewarm", idle, &[]).is_err() {
                log("still busy after 30 s; saving it as it is");
            }
        }
        log("save snapshot");
        b.vm.save()?;
        // Ids are baked into the guest's mounts, so unused images keep an empty place.
        let mounts = b.net.mounts.all();
        let keep = mounts.get(end.image as usize - 1).cloned().unwrap_or_default();
        let canon = fs::canonicalize(&o.out).map_err(|e| e.to_string())?;
        let mut list = Vec::new();
        for m in &mounts {
            match m.strip_prefix(&canon) {
                Ok(r) if *m == keep => list.push(Json::Str(r.to_string_lossy().into_owned())),
                Ok(r) if r.ends_with("rootfs.idx") => {
                    let _ = fs::remove_dir_all(canon.join(r.parent().unwrap_or(r)));
                    list.push(Json::Null);
                }
                _ => list.push(Json::Null),
            }
        }
        env.retain(|(_, v)| !v.contains('\n'));
        let text = |v: &[String]| Json::Arr(v.iter().cloned().map(Json::Str).collect());
        let j = obj(vec![
            ("image", Json::Str(st[last].from.clone())),
            ("mounts", Json::Arr(list)),
            ("env", Json::Arr(env.iter().map(|(k, v)| Json::Str(format!("{k}={v}"))).collect())),
            ("workdir", Json::Str(end.cfg.workdir.clone())),
            ("entrypoint", text(&end.cfg.entrypoint)),
            ("cmd", text(&end.cfg.cmd)),
        ]);
        fs::write(o.out.join("image.json"), j.encode()).map_err(|e| e.to_string())?;
        for f in ["snap.mem", "snap.state"] {
            fs::rename(work.join(f), o.out.join(f)).map_err(|e| e.to_string())?;
        }
        fs::remove_dir(&work).map_err(|e| e.to_string())
    })();
    if res.is_err() {
        // The folder was empty or new when this build started.
        let _ = fs::remove_dir_all(&o.out);
        return res;
    }
    log(&format!("done: pataka mcp {}", o.out.display()));
    Ok(())
}

/// What a snapshot made by `pataka build` needs from the host.
#[derive(Clone, Default)]
pub struct Base {
    pub mounts: crate::hostfs::MountTable,
    /// `@K=V` lines: the image's environment, for commands run inside it.
    pub env: String,
}

pub fn of_snapshot(snap_dir: &Path) -> Result<Base, String> {
    let Ok(txt) = fs::read_to_string(snap_dir.join("image.json")) else { return Ok(Base::default()) };
    let j = json::parse(&txt)?;
    let Some(Json::Arr(mounts)) = j.get("mounts") else { return Err("image.json has no mounts".into()) };
    let list = mounts.iter().map(|m| m.as_str().map(|s| snap_dir.join(s)).unwrap_or_default()).collect();
    let env = strings(j.get("env")).iter().filter(|e| !e.contains('\n')).map(|e| format!("@{e}\n")).collect();
    Ok(Base { mounts: crate::hostfs::MountTable::from_list(list)?, env })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(mode: u32) -> Entry {
        Entry::Node(Node { mode, ..Node::dir() })
    }

    #[test]
    fn refs() {
        let r = |h: &str, p: &str, t: &str| ImageRef { host: h.into(), repo: p.into(), reference: t.into() };
        assert_eq!(parse_ref("alpine").unwrap(), r("registry-1.docker.io", "library/alpine", "latest"));
        assert_eq!(parse_ref("me/app:1.2").unwrap(), r("registry-1.docker.io", "me/app", "1.2"));
        assert_eq!(parse_ref("localhost:5000/x").unwrap(), r("localhost:5000", "x", "latest"));
        assert_eq!(parse_ref("ghcr.io/a/b@sha256:ab").unwrap(), r("ghcr.io", "a/b", "sha256:ab"));
        assert!(parse_ref("a b").is_err());
        assert!(parse_ref("x\"; rm").is_err());
    }

    #[test]
    fn layers_whiteouts_and_hardlinks() {
        let mut fsys = BTreeMap::new();
        apply_layer(&mut fsys, vec![("etc/a".into(), n(S_IFREG | 0o644)), ("etc/b".into(), n(S_IFREG)), ("opt/x/y".into(), n(S_IFREG)), ("Case".into(), n(S_IFREG)), ("case".into(), n(S_IFREG | 0o700))]).unwrap();
        assert!(fsys["etc"].is_dir() && fsys["opt/x"].is_dir());
        assert_ne!(fsys["Case"], fsys["case"]);
        // The opaque marker comes after the new file in the tar, and must not remove it.
        apply_layer(&mut fsys, vec![("etc/.wh.a".into(), n(S_IFREG)), ("opt/x/new".into(), n(S_IFREG)), ("opt/x/.wh..wh..opq".into(), n(S_IFREG)), ("etc/c".into(), Entry::Hard("etc/b".into()))]).unwrap();
        let names: Vec<&str> = fsys.keys().map(String::as_str).collect();
        assert_eq!(names, ["", "Case", "case", "etc", "etc/b", "etc/c", "opt", "opt/x", "opt/x/new"]);
        assert!(apply_layer(&mut fsys, vec![("z".into(), Entry::Hard("nope".into()))]).is_err());
        assert_eq!(clean("./usr//bin/"), Some("usr/bin".into()));
        assert_eq!(clean("a/../../b"), None);
    }

    #[test]
    fn dockerfile_lines() {
        let s = parse_dockerfile("# c\nFROM alpine\nRUN a \\\n  # note\n  && b\nENV X=1\n");
        assert_eq!(s.iter().map(|s| (s.line, s.op.as_str())).collect::<Vec<_>>(), [(2, "FROM"), (3, "RUN"), (6, "ENV")]);
        assert_eq!(s[1].rest.split_whitespace().collect::<Vec<_>>(), ["a", "&&", "b"]);
        let h = parse_dockerfile("FROM a AS b\nRUN <<EOF\necho 1\nEOF\nCOPY <<'X' /f\n$a\nX\nFROM scratch2\nCOPY --from=b / /\n");
        assert_eq!(h[1].docs, [("EOF".to_string(), "echo 1\n".to_string(), false)]);
        assert_eq!(h[2].docs, [("X".to_string(), "$a\n".to_string(), true)]);
        let (st, _) = stages(h, &[]).unwrap();
        let names = HashMap::from([("b".to_string(), 0)]);
        assert_eq!(needed(&st, &names, 1), [0, 1]);
        assert_eq!(needed(&st, &names, 0), [0]);
        let i = Ignore::parse("node_modules\n**/*.log\nout/*\n!out/keep.txt\n/.git/\n");
        for (p, hid) in [("node_modules/x/y", true), ("a/b.log", true), ("src/a.rs", false), ("out/x", true), ("out/keep.txt", false), ("out", false), (".git/HEAD", true), ("a/node_modules", false)] {
            assert_eq!(i.hides(p), hid, "{p}");
        }
        assert!(Ignore::parse("docs\n!docs/a.md").hides("docs/b.md") && !Ignore::parse("docs\n!docs/a.md").hides("docs"));
        let v = vec![("V".to_string(), "3".to_string())];
        assert_eq!(expand("x:$V-${V}-${W:-d}-\\$V$", &v), "x:3-3-d-$V$");
        assert_eq!(words("a \"b c\" '$V' \"\" x=$V\\$V", &v), ["a", "b c", "$V", "", "x=3$V"]);
        assert_eq!(words("k=$S", &[("S".into(), "p q".into())]), ["k=p q"]);
        assert_eq!(join_path("/app", "../x/./y/"), "/x/y");
        assert_eq!(sh_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn tar_headers() {
        let dir = std::env::temp_dir().join(format!("pataka_tar_{}", std::process::id()));
        fs::create_dir_all(dir.join("d")).unwrap();
        let long = "n".repeat(150);
        fs::write(dir.join("d").join(&long), b"hello").unwrap();
        std::os::unix::fs::symlink("d", dir.join("l")).unwrap();
        fs::create_dir_all(dir.join("layers")).unwrap();
        let ok = Command::new("tar").env("COPYFILE_DISABLE", "1").current_dir(&dir).args(["-cf", "layers/0.tar", "d", "l"]).status().unwrap();
        assert!(ok.success());
        let mut nodes = BTreeMap::new();
        apply_layer(&mut nodes, read_tar(&File::open(dir.join("layers/0.tar")).unwrap(), 0).unwrap()).unwrap();
        Pack::save(&nodes, 1, &dir.join("rootfs.idx")).unwrap();
        let p = Pack::open(&dir.join("rootfs.idx")).unwrap();
        assert_eq!(p.nodes, nodes);
        assert_eq!(p.names(""), ["d", "l"]);
        assert_eq!(p.get("l").unwrap().link, "d");
        let f = p.get(&format!("d/{long}")).unwrap();
        let mut b = [0u8; 10];
        assert_eq!(p.read(f, 1, &mut b).unwrap(), 4);
        assert_eq!(&b[..4], b"ello");
        fs::remove_dir_all(&dir).unwrap();
    }
}
