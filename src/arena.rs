use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

#[cfg(target_arch = "aarch64")]
pub const RAM_BASE_IPA: u64 = 0x4000_0000;
#[cfg(target_arch = "x86_64")]
pub const RAM_BASE_IPA: u64 = 0x0;

/// RAM and CPUs of a guest, fixed when it boots; every snapshot and world keeps them.
#[derive(Clone, Copy)]
pub struct VmSize {
    pub ram_mib: usize,
    pub cpus: u32,
}

impl Default for VmSize {
    fn default() -> Self {
        Self { ram_mib: 1024, cpus: 1 }
    }
}

impl VmSize {
    /// Bytes of RAM, or why this size cannot be used. Host memory is taken page by page as
    /// the guest touches it.
    pub fn check(&self, smp: bool) -> Result<usize, String> {
        // x86: everything must stay below the devices at 0xd000_0000.
        let max = if cfg!(target_arch = "aarch64") { 32768 } else { 3072 };
        if !(512..=max).contains(&self.ram_mib) || self.ram_mib % 2 != 0 {
            return Err(format!("--ram must be an even number of MiB from 512 to {max}"));
        }
        if self.cpus == 0 || self.cpus > 8 {
            return Err("--cpus must be 1 to 8".to_string());
        }
        if self.cpus > 1 && !smp {
            return Err("--cpus above 1 needs a Mac with Apple silicon".to_string());
        }
        Ok(self.ram_mib * 1024 * 1024)
    }
}

#[cfg(target_arch = "aarch64")]
pub const INITRD_IPA: u64 = 0x4800_0000; // +128 MiB
#[cfg(target_arch = "x86_64")]
pub const INITRD_IPA: u64 = 0x1000_0000; // +256 MiB

#[cfg(target_arch = "aarch64")]
pub const DTB_IPA: u64 = 0x47e0_0000; // +126 MiB: above the kernel, below the initramfs

#[cfg(target_arch = "aarch64")]
pub const DOORBELL_BASE: u64 = 0x0901_0000;
#[cfg(target_arch = "x86_64")]
pub const DOORBELL_BASE: u64 = 0xd000_0000;
pub const DOORBELL_SIZE: u64 = 0x1000;

static TURN_TIMEOUT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How long one turn may run before the VM is stopped and the turn fails: `set_turn_timeout`,
/// else PATAKA_TURN_TIMEOUT seconds, else two minutes.
pub fn turn_timeout() -> std::time::Duration {
    let secs = match TURN_TIMEOUT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => std::env::var("PATAKA_TURN_TIMEOUT").ok().and_then(|v| v.parse().ok()).filter(|s| *s > 0).unwrap_or(120),
        s => s,
    };
    std::time::Duration::from_secs(secs)
}

pub fn set_turn_timeout(secs: u64) {
    TURN_TIMEOUT.store(secs, std::sync::atomic::Ordering::Relaxed);
}

pub const ARENA_MAGIC: &[u8; 8] = b"NANOAREN";
pub const CMD_OFF: usize = 4096;
pub const CMD_MAX: usize = 1024 * 1024 - 4096;
pub const IN_BUNDLE_OFF: usize = 1024 * 1024;
pub const IN_BUNDLE_MAX: usize = 7 * 1024 * 1024;
pub const OUT_STDOUT_OFF: usize = 8 * 1024 * 1024;
pub const OUT_STDOUT_MAX: usize = 8 * 1024 * 1024;
pub const OUT_STDERR_OFF: usize = 16 * 1024 * 1024;
pub const OUT_STDERR_MAX: usize = 4 * 1024 * 1024;
pub const OUT_BUNDLE_OFF: usize = 20 * 1024 * 1024;
pub const OUT_BUNDLE_MAX: usize = 10 * 1024 * 1024;
pub const FS_RPC_OFF: usize = 30 * 1024 * 1024;
pub const FS_RPC_DATA_MAX: usize = 1024 * 1024 - 64;
pub const DOORBELL_FS_OFF: u64 = 32;
/// Per-turn environment in the header page: `[u32 len]` then `K=V` lines. A line starting
/// with `@` applies only to commands run inside an image root.
pub const ENV_OFF: usize = 256;
pub const ENV_MAX: usize = 4096 - ENV_OFF - 4;
pub const NET_RPC_OFF: usize = 31 * 1024 * 1024;
pub const NET_RPC_DATA_MAX: usize = 512 * 1024;

pub const MODE_SHELL: u64 = 0;
pub const MODE_PYTHON: u64 = 1;
/// Relay TCP bytes to guest-local servers (preview router).
pub const MODE_TUNNEL: u64 = 2;
/// Mount and switch image roots (`pataka build`; see `Roots` in the guest agent).
pub const MODE_ROOTS: u64 = 3;

pub const FLAG_KEEP_ALIVE: u64 = 1 << 0;
pub const FLAG_UNPACK_WS: u64 = 1 << 1;
/// Mount host mount id `(flags >> 16) & 0xffff` lazily at /workspace (FUSE + overlay).
pub const FLAG_LAZY_WS: u64 = 1 << 2;

pub fn lazy_ws_flags(mount_id: u64) -> u64 {
    FLAG_LAZY_WS | ((mount_id & 0xffff) << 16)
}

/// Changes in a lazily mounted workspace: the overlay upper layer since mount.
#[derive(Clone, Default, Debug)]
pub struct OvlChanges {
    /// Created or modified regular files: (mode, bytes).
    pub files: BTreeMap<String, (u32, Vec<u8>)>,
    pub symlinks: BTreeMap<String, String>,
    pub deleted: std::collections::BTreeSet<String>,
    /// Directories replaced wholesale (everything below them in the host copy is gone).
    pub opaque: std::collections::BTreeSet<String>,
}

pub const OVL_MAGIC: &str = "\0OVL1";

/// Decode the guest's change list (see `pack_upper` in the guest agent).
pub fn decode_ovl(buf: &[u8]) -> Option<OvlChanges> {
    let entries = decode_bundle_ordered(buf);
    let mut it = entries.into_iter();
    let (first, _) = it.next()?;
    if first != OVL_MAGIC {
        return None;
    }
    let mut c = OvlChanges::default();
    for (path, data) in it {
        match data.first() {
            Some(b'F') if data.len() >= 5 => {
                let mode = u32::from_le_bytes(data[1..5].try_into().unwrap());
                c.files.insert(path, (mode, data[5..].to_vec()));
            }
            Some(b'L') => {
                c.symlinks.insert(path, String::from_utf8_lossy(&data[1..]).into_owned());
            }
            Some(b'D') => {
                c.deleted.insert(path);
            }
            Some(b'O') => {
                c.opaque.insert(path);
            }
            _ => {}
        }
    }
    Some(c)
}

fn decode_bundle_ordered(buf: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 8 <= buf.len() {
        let plen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + plen + 4 > buf.len() {
            break;
        }
        let path = String::from_utf8_lossy(&buf[i..i + plen]).into_owned();
        i += plen;
        let dlen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + dlen > buf.len() {
            break;
        }
        out.push((path, buf[i..i + dlen].to_vec()));
        i += dlen;
    }
    out
}
pub const DOORBELL_YIELD_OFF: u64 = 28;

pub struct TaskOutput {
    pub stdout: String,
    /// Stdout bytes as written (tunnel turns carry binary data); empty for other turns.
    pub raw_stdout: Vec<u8>,
    pub stderr: String,
    pub files: BTreeMap<String, Vec<u8>>,
    pub exit_code: i32,
    pub raw_bundle_len: usize,
    pub bundle_truncated: bool,
    /// Set for lazily mounted workspaces; `files` is then empty.
    pub ovl: Option<OvlChanges>,
}

const MAX_ARENA_LEAF_PAGES: usize = 510;
const MAX_ARENA_BYTES: usize = 64 * 1024 * 1024;

fn validate_ram_page(ram_len: usize, pa: u64) -> Result<usize, String> {
    if (pa & 0xfff) != 0 {
        return Err(format!("unaligned arena page pa 0x{pa:x}"));
    }
    let off = usize::try_from(pa.checked_sub(RAM_BASE_IPA).ok_or("arena pa below RAM")?)
        .map_err(|_| "arena pa overflow")?;
    if off.checked_add(4096).is_none_or(|end| end > ram_len) {
        return Err(format!("arena page pa 0x{pa:x} out of guest RAM bounds"));
    }
    Ok(off)
}

fn read_phys_u64(ram: &[u8], pa: u64) -> Result<u64, String> {
    let off = usize::try_from(pa.checked_sub(RAM_BASE_IPA).ok_or("pa below RAM")?)
        .map_err(|_| "pa overflow")?;
    let end = off.checked_add(8).ok_or("pa end overflow")?;
    let b = ram.get(off..end).ok_or("pa out of bounds")?;
    Ok(u64::from_le_bytes(b.try_into().unwrap()))
}

pub fn build_arena_page_list(ram: &[u8], root_pa: u64) -> Result<Vec<u64>, String> {
    if root_pa == 0 {
        return Err("missing arena root_pa".to_string());
    }
    validate_ram_page(ram.len(), root_pa)?;
    let leaf_count = usize::try_from(read_phys_u64(ram, root_pa)?).map_err(|_| "bad leaf_count")?;
    if leaf_count == 0 || leaf_count > MAX_ARENA_LEAF_PAGES {
        return Err(format!("invalid arena leaf_count {leaf_count}"));
    }
    let arena_size = usize::try_from(read_phys_u64(ram, root_pa + 8)?).map_err(|_| "bad arena_size")?;
    if arena_size == 0 || (arena_size & 0xfff) != 0 || arena_size > MAX_ARENA_BYTES {
        return Err(format!("invalid arena_size {arena_size}"));
    }
    let expected_pages = arena_size / 4096;
    if expected_pages > leaf_count * 512 {
        return Err("arena_size exceeds leaf capacity".to_string());
    }
    let mut pages = Vec::with_capacity(expected_pages);
    for l in 0..leaf_count {
        let leaf_pa = read_phys_u64(ram, root_pa + 16 + (l as u64) * 8)?;
        validate_ram_page(ram.len(), leaf_pa)?;
        for idx in 0..512usize {
            if pages.len() >= expected_pages {
                break;
            }
            let page_pa = read_phys_u64(ram, leaf_pa + (idx as u64) * 8)?;
            validate_ram_page(ram.len(), page_pa)?;
            pages.push(page_pa);
        }
    }
    Ok(pages)
}

pub fn arena_read(ram: &[u8], pages: &[u64], mut off: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut rem = len;
    while rem > 0 {
        let p_idx = off / 4096;
        let p_off = off % 4096;
        let Some(&pa) = pages.get(p_idx) else { break };
        let take = rem.min(4096 - p_off);
        let Some(base_off) = pa.checked_sub(RAM_BASE_IPA).and_then(|v| usize::try_from(v).ok()) else {
            break;
        };
        let Some(ram_off) = base_off.checked_add(p_off) else { break };
        let Some(end_off) = ram_off.checked_add(take) else { break };
        let Some(slice) = ram.get(ram_off..end_off) else { break };
        out.extend_from_slice(slice);
        off += take;
        rem -= take;
    }
    out
}

/// Told the RAM, offset and length of an arena range right before the host writes it.
pub type PreWrite<'a> = &'a mut dyn FnMut(&[u8], usize, usize);

pub fn arena_write(ram: &mut [u8], pages: &[u64], mut off: usize, data: &[u8]) -> Result<(), String> {
    let mut src_off = 0;
    while src_off < data.len() {
        let p_idx = off / 4096;
        let p_off = off % 4096;
        let pa = *pages.get(p_idx).ok_or("arena write out of pages")?;
        let take = (data.len() - src_off).min(4096 - p_off);
        let base_off = pa
            .checked_sub(RAM_BASE_IPA)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or("arena write pa underflow")?;
        let ram_off = base_off.checked_add(p_off).ok_or("arena write offset overflow")?;
        let end_off = ram_off.checked_add(take).ok_or("arena write end overflow")?;
        let dst = ram.get_mut(ram_off..end_off).ok_or("arena write pa out of RAM bounds")?;
        dst.copy_from_slice(&data[src_off..src_off + take]);
        off += take;
        src_off += take;
    }
    Ok(())
}

pub fn write_task_to_arena(
    ram: &mut [u8],
    pages: &[u64],
    mode: u64,
    cmd: &[u8],
    workspace_bundle: &[u8],
    env: &str,
) -> Result<(), String> {
    let flags = if workspace_bundle.is_empty() {
        0
    } else {
        FLAG_UNPACK_WS
    };
    write_task_to_arena_with_flags(ram, pages, mode, flags, cmd, workspace_bundle, env)
}

pub fn write_task_to_arena_with_flags(
    ram: &mut [u8],
    pages: &[u64],
    mode: u64,
    flags: u64,
    cmd: &[u8],
    workspace_bundle: &[u8],
    env: &str,
) -> Result<(), String> {
    if env.len() > ENV_MAX {
        return Err(format!("turn environment exceeds {ENV_MAX} bytes"));
    }
    if cmd.len() > CMD_MAX {
        return Err("command exceeds 1 MiB limit".to_string());
    }
    if workspace_bundle.len() > IN_BUNDLE_MAX {
        return Err("workspace bundle exceeds 7 MiB limit".to_string());
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut hdr = [0u8; 80];
    hdr[0..8].copy_from_slice(ARENA_MAGIC);
    hdr[8..16].copy_from_slice(&1u64.to_le_bytes()); // seq = 1
    hdr[16..24].copy_from_slice(&mode.to_le_bytes());
    hdr[24..32].copy_from_slice(&(cmd.len() as u64).to_le_bytes());
    hdr[32..40].copy_from_slice(&(workspace_bundle.len() as u64).to_le_bytes());
    hdr[40..48].copy_from_slice(&now_secs.to_le_bytes());
    hdr[72..80].copy_from_slice(&flags.to_le_bytes());

    arena_write(ram, pages, 0, &hdr)?;
    let mut e = (env.len() as u32).to_le_bytes().to_vec();
    e.extend_from_slice(env.as_bytes());
    arena_write(ram, pages, ENV_OFF, &e)?;
    arena_write(ram, pages, CMD_OFF, cmd)?;
    if !workspace_bundle.is_empty() {
        arena_write(ram, pages, IN_BUNDLE_OFF, workspace_bundle)?;
    }
    Ok(())
}

/// What a turn left in the arena, not looked into yet.
#[derive(Default)]
pub struct RawOutput {
    pub mode: u64,
    pub exit_code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub bundle: Vec<u8>,
    /// Larger than `bundle` if the guest had more than fits.
    pub bundle_len: u64,
}

pub fn read_raw_output(ram: &[u8], pages: &[u64]) -> RawOutput {
    let hdr = arena_read(ram, pages, 0, 72);
    if hdr.len() < 72 || &hdr[0..8] != ARENA_MAGIC {
        return RawOutput::default();
    }
    let num = |off: usize| u64::from_le_bytes(hdr[off..off + 8].try_into().unwrap());
    let read = |off: usize, len: u64, max: usize| arena_read(ram, pages, off, (len as usize).min(max));
    RawOutput {
        mode: num(16),
        exit_code: num(64) as i32,
        stdout: read(OUT_STDOUT_OFF, num(40), OUT_STDOUT_MAX),
        stderr: read(OUT_STDERR_OFF, num(48), OUT_STDERR_MAX),
        bundle: read(OUT_BUNDLE_OFF, num(56), OUT_BUNDLE_MAX),
        bundle_len: num(56),
    }
}

impl RawOutput {
    pub fn decode(self) -> TaskOutput {
        let ovl = decode_ovl(&self.bundle);
        TaskOutput {
            stdout: String::from_utf8_lossy(&self.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&self.stderr).into_owned(),
            files: if ovl.is_some() { BTreeMap::new() } else { decode_bundle(&self.bundle) },
            exit_code: self.exit_code,
            raw_bundle_len: self.bundle_len as usize,
            bundle_truncated: self.bundle_len > OUT_BUNDLE_MAX as u64,
            ovl,
            raw_stdout: if self.mode == MODE_TUNNEL { self.stdout } else { Vec::new() },
        }
    }
}

pub fn read_task_output(ram: &[u8], pages: &[u64]) -> TaskOutput {
    read_raw_output(ram, pages).decode()
}

pub fn pack_workspace(dir: &Path, max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    pack_dir_rec(dir, dir, &mut out, max_bytes)?;
    Ok(out)
}

fn pack_dir_rec(root: &Path, cur: &Path, out: &mut Vec<u8>, max_bytes: usize) -> Result<(), String> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| format!("read_dir {}: {e}", cur.display()))?
        .filter_map(|r| r.ok())
        .collect();
    entries.sort_by_key(|e| e.file_name());

    for ent in entries {
        let name = ent.file_name();
        let name_str = name.to_string_lossy();
        if matches!(
            name_str.as_ref(),
            ".git"
                | "target"
                | "node_modules"
                | ".next"
                | "dist"
                | "build"
                | ".turbo"
                | ".cache"
                | "__pycache__"
                | ".venv"
                | "venv"
                | "initrd_root"
                | "linux_snap"
                | "linux_snap_tools"
                | "snap"
                | "Image"
                | "vmlinuz-virt"
        ) || [".cpio", ".apk", ".tar.gz", ".mem", ".img", ".iso", ".rlib", ".rmeta", ".o", ".a"]
            .iter()
            .any(|ext| name_str.ends_with(ext))
        {
            continue;
        }
        let path = ent.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("stat {}: {e}", path.display()))?;
        if meta.is_dir() {
            pack_dir_rec(root, &path, out, max_bytes)?;
        } else if meta.is_file() && meta.len() <= 2 * 1024 * 1024 {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let data = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
            let needed = 4 + rel.len() + 4 + data.len();
            if out.len() + needed > max_bytes {
                continue;
            }
            out.extend_from_slice(&(rel.len() as u32).to_le_bytes());
            out.extend_from_slice(rel.as_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&data);
        }
    }
    Ok(())
}

pub fn decode_bundle(buf: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let mut i = 0;
    while i + 8 <= buf.len() {
        let plen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + plen + 4 > buf.len() {
            break;
        }
        let path = String::from_utf8_lossy(&buf[i..i + plen]).into_owned();
        i += plen;
        let dlen = u32::from_le_bytes(buf[i..i + 4].try_into().unwrap()) as usize;
        i += 4;
        if i + dlen > buf.len() {
            break;
        }
        let data = buf[i..i + dlen].to_vec();
        i += dlen;
        map.insert(path, data);
    }
    map
}

pub fn compute_workspace_diff(
    before_bundle: &[u8],
    after_files: &BTreeMap<String, Vec<u8>>,
) -> Vec<(String, &'static str)> {
    let before = decode_bundle(before_bundle);
    let mut changes = Vec::new();
    for (path, data) in after_files {
        match before.get(path) {
            None => changes.push((path.clone(), "created")),
            Some(old) if old != data => changes.push((path.clone(), "modified")),
            _ => {}
        }
    }
    for path in before.keys() {
        if !after_files.contains_key(path) {
            changes.push((path.clone(), "deleted"));
        }
    }
    changes
}

fn validate_safe_rel_path(dir: &Path, rel: &str) -> Result<PathBuf, String> {
    validate_rel_path(dir, rel, false)
}

/// `link_ok`: the last component may be a symlink, for callers that replace or remove the
/// link itself and never write through it.
fn validate_rel_path(dir: &Path, rel: &str, link_ok: bool) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') {
        return Err(format!("invalid empty or NUL workspace path: {rel:?}"));
    }
    let mut comps = Vec::new();
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(seg) => comps.push(seg),
            _ => return Err(format!("refusing unsafe relative path in workspace diff: {rel}")),
        }
    }
    if comps.is_empty() {
        return Err(format!("invalid workspace path: {rel}"));
    }
    if let Ok(root_meta) = fs::symlink_metadata(dir) {
        if root_meta.file_type().is_symlink() {
            return Err(format!("workspace root is a symlink: {}", dir.display()));
        }
    }
    let mut cur = dir.to_path_buf();
    for (idx, seg) in comps.iter().enumerate() {
        cur.push(seg);
        let is_last = idx + 1 == comps.len();
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() && !(is_last && link_ok) {
                    return Err(format!(
                        "refusing to follow host symlink during apply_diff: {}",
                        cur.display()
                    ));
                }
                if !is_last && !meta.is_dir() {
                    return Err(format!(
                        "parent component is not a directory: {}",
                        cur.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("stat {}: {e}", cur.display())),
        }
    }
    Ok(cur)
}

pub fn apply_workspace_changes(
    dir: &Path,
    before_bundle: &[u8],
    out: &TaskOutput,
) -> Result<Vec<(String, &'static str)>, String> {
    apply_workspace_changes_checked(dir, before_bundle, None, out)
}

pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

pub fn bundle_fingerprints(bundle: &[u8]) -> BTreeMap<String, u64> {
    decode_bundle(bundle)
        .into_iter()
        .map(|(k, v)| (k, fnv1a_64(&v)))
        .collect()
}

pub fn compute_unified_diff(
    before_bundle: &[u8],
    after_files: &BTreeMap<String, Vec<u8>>,
    max_lines: usize,
) -> String {
    let before = decode_bundle(before_bundle);
    let changes = compute_workspace_diff(before_bundle, after_files);
    let mut lines = Vec::new();
    for (path, kind) in &changes {
        lines.push(format!("--- a/{path} ({kind})"));
        lines.push(format!("+++ b/{path}"));
        let old_s = before
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let new_s = after_files
            .get(path)
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let old_lines: Vec<&str> = old_s.lines().collect();
        let new_lines: Vec<&str> = new_s.lines().collect();
        let max_idx = old_lines.len().max(new_lines.len());
        for idx in 0..max_idx {
            match (old_lines.get(idx), new_lines.get(idx)) {
                (Some(a), Some(b)) if a == b => {}
                (Some(a), Some(b)) => {
                    lines.push(format!("@@ line {} @@", idx + 1));
                    lines.push(format!("-{a}"));
                    lines.push(format!("+{b}"));
                }
                (Some(a), None) => lines.push(format!("-{a}")),
                (None, Some(b)) => lines.push(format!("+{b}")),
                (None, None) => {}
            }
            if lines.len() >= max_lines {
                lines.push("... (diff truncated)".to_string());
                return lines.join("\n");
            }
        }
    }
    lines.join("\n")
}

pub fn apply_workspace_changes_checked(
    dir: &Path,
    before_bundle: &[u8],
    expected_host_hashes: Option<&BTreeMap<String, u64>>,
    out: &TaskOutput,
) -> Result<Vec<(String, &'static str)>, String> {
    if out.bundle_truncated {
        return Err(
            "guest workspace output exceeded bundle limit (10 MiB total or >2 MiB file); refusing apply_diff to prevent data loss".to_string(),
        );
    }
    let before = decode_bundle(before_bundle);
    let changes = compute_workspace_diff(before_bundle, &out.files);

    // Guard against legacy guest snapshots that truncate at OUT_BUNDLE_MAX without setting bundle_truncated:
    // if any missing ("deleted") file could not have fit in the remaining OUT_BUNDLE_MAX space, abort before mutating host.
    let used = out.raw_bundle_len.min(OUT_BUNDLE_MAX);
    let mut validated: Vec<(PathBuf, &str, &'static str)> = Vec::with_capacity(changes.len());
    for (rel, kind) in &changes {
        if *kind == "deleted" {
            if let Some(old_data) = before.get(rel) {
                let entry_bytes = 8usize.saturating_add(rel.len()).saturating_add(old_data.len());
                if used.saturating_add(entry_bytes) > OUT_BUNDLE_MAX {
                    return Err(format!(
                        "guest output bundle reached 10 MiB limit ({} bytes); refusing apply_diff so '{}' is not deleted from truncated output",
                        used, rel
                    ));
                }
            }
        }
        let dst = validate_safe_rel_path(dir, rel)?;
        if let Some(hashes) = expected_host_hashes {
            match *kind {
                "modified" | "deleted" => {
                    if let Some(&exp_hash) = hashes.get(rel) {
                        let cur_bytes = fs::read(&dst).map_err(|_| {
                            format!("409 Conflict: host file '{rel}' was deleted outside the world")
                        })?;
                        if fnv1a_64(&cur_bytes) != exp_hash {
                            return Err(format!(
                                "409 Conflict: host file '{rel}' was modified on host since world branched"
                            ));
                        }
                    }
                }
                "created" => {
                    if dst.exists() {
                        if let Some(new_bytes) = out.files.get(rel) {
                            let cur_bytes = fs::read(&dst).unwrap_or_default();
                            if &cur_bytes != new_bytes {
                                return Err(format!(
                                    "409 Conflict: newly created file '{rel}' already exists on host with different content"
                                ));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        validated.push((dst, rel.as_str(), *kind));
    }

    for (dst, rel, kind) in validated {
        if kind == "deleted" {
            let _ = fs::remove_file(&dst);
        } else if let Some(data) = out.files.get(rel) {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            fs::write(&dst, data).map_err(|e| format!("write {}: {e}", dst.display()))?;
        }
    }
    Ok(changes)
}

// ---------------------------------------------------------------------------
// Lazily mounted workspaces: the guest reports its overlay upper layer (OvlChanges).
// The host compares it with the live host directory, file by file, only where it changed.
// ---------------------------------------------------------------------------

const OVL_HOST_SKIP: &[&str] = &[".git", "node_modules", "target", "__pycache__", ".venv", ".pataka"];

/// Regular files and symlinks under `rel` in the host directory (or `rel` itself).
fn host_entries_under(dir: &Path, rel: &str) -> Vec<String> {
    let mut out = Vec::new();
    let root = dir.join(rel);
    let Ok(meta) = fs::symlink_metadata(&root) else { return out };
    if !meta.is_dir() {
        out.push(rel.to_string());
        return out;
    }
    let mut stack = vec![rel.to_string()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = fs::read_dir(dir.join(&cur)) else { continue };
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if OVL_HOST_SKIP.contains(&name.as_str()) {
                continue;
            }
            let child = if cur.is_empty() { name } else { format!("{cur}/{name}") };
            match e.file_type() {
                Ok(t) if t.is_dir() => stack.push(child),
                Ok(_) => out.push(child),
                Err(_) => {}
            }
        }
    }
    out.sort();
    out
}

fn host_mode(p: &Path) -> Option<u32> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(p).ok().map(|m| m.mode())
}

/// What a lazy world changed against the host directory: (path, created|modified|deleted).
pub fn ovl_changes(dir: &Path, c: &OvlChanges) -> Vec<(String, &'static str)> {
    let mut out: BTreeMap<String, &'static str> = BTreeMap::new();
    let present = |p: &str| c.files.contains_key(p) || c.symlinks.contains_key(p);
    for gone in c.deleted.iter().chain(c.opaque.iter()) {
        for p in host_entries_under(dir, gone) {
            if !present(&p) {
                out.insert(p, "deleted");
            }
        }
    }
    for (p, (mode, data)) in &c.files {
        let hp = dir.join(p);
        match fs::symlink_metadata(&hp) {
            Ok(m) if m.is_file() => {
                let same = fs::read(&hp).map(|h| h == *data).unwrap_or(false);
                let mode_same = host_mode(&hp).map(|h| h & 0o7777 == mode & 0o7777).unwrap_or(true);
                if !same || !mode_same {
                    out.insert(p.clone(), "modified");
                }
            }
            Ok(_) => {
                out.insert(p.clone(), "modified");
            }
            Err(_) => {
                out.insert(p.clone(), "created");
            }
        }
    }
    for (p, t) in &c.symlinks {
        match fs::read_link(dir.join(p)) {
            Ok(h) if h.to_string_lossy() == t.as_str() => {}
            Ok(_) => {
                out.insert(p.clone(), "modified");
            }
            Err(_) => {
                out.insert(p.clone(), if dir.join(p).exists() { "modified" } else { "created" });
            }
        }
    }
    out.into_iter().collect()
}

/// Unified diff of a lazy world against the host directory.
pub fn ovl_unified_diff(dir: &Path, c: &OvlChanges, max_lines: usize) -> String {
    let changes = ovl_changes(dir, c);
    let mut before = Vec::new();
    let mut after = BTreeMap::new();
    for (p, kind) in &changes {
        if *kind != "created" {
            let old = fs::read(dir.join(p)).unwrap_or_default();
            before.extend_from_slice(&(p.len() as u32).to_le_bytes());
            before.extend_from_slice(p.as_bytes());
            before.extend_from_slice(&(old.len() as u32).to_le_bytes());
            before.extend_from_slice(&old);
        }
        if *kind != "deleted" {
            let new = match (c.files.get(p), c.symlinks.get(p)) {
                (Some((_, d)), _) => d.clone(),
                (None, Some(t)) => format!("-> {t}").into_bytes(),
                _ => Vec::new(),
            };
            after.insert(p.clone(), new);
        }
    }
    compute_unified_diff(&before, &after, max_lines)
}

/// Write a lazy world's changes into the host directory. `seen(path)` gives the host file's
/// (size, mtime_s, mtime_ns) when the world first read it; a host file changed since then is
/// a conflict and nothing is written.
pub fn apply_ovl_changes(
    dir: &Path,
    c: &OvlChanges,
    truncated: bool,
    seen: &dyn Fn(&str) -> Option<(u64, i64, u32)>,
) -> Result<Vec<(String, &'static str)>, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    if truncated {
        return Err("world changes exceeded the output limit (10 MiB, or a file over 8 MiB); refusing to apply".into());
    }
    let changes = ovl_changes(dir, c);
    let mut plan = Vec::with_capacity(changes.len());
    for (rel, kind) in &changes {
        let dst = validate_rel_path(dir, rel, true)?;
        if *kind != "created" {
            if let (Some((size, s, ns)), Ok(m)) = (seen(rel), fs::symlink_metadata(&dst)) {
                if m.len() != size || m.mtime() != s || m.mtime_nsec() as u32 != ns {
                    return Err(format!("409 Conflict: host file '{rel}' changed after the world read it"));
                }
            }
        }
        plan.push((dst, rel.clone(), *kind));
    }
    for (dst, rel, kind) in plan {
        if kind == "deleted" {
            let _ = fs::remove_file(&dst);
            continue;
        }
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
        }
        if let Some((mode, data)) = c.files.get(&rel) {
            if fs::symlink_metadata(&dst).map(|m| !m.is_file()).unwrap_or(false) {
                let _ = fs::remove_file(&dst);
            }
            fs::write(&dst, data).map_err(|e| format!("write {}: {e}", dst.display()))?;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(mode & 0o7777));
        } else if let Some(t) = c.symlinks.get(&rel) {
            let _ = fs::remove_file(&dst);
            std::os::unix::fs::symlink(t, &dst).map_err(|e| format!("symlink {}: {e}", dst.display()))?;
        }
    }
    // Empty directories the world removed.
    for gone in c.deleted.iter() {
        if let Ok(dst) = validate_safe_rel_path(dir, gone) {
            if dst.is_dir() {
                let _ = remove_empty_dirs(&dst);
            }
        }
    }
    Ok(changes)
}

fn remove_empty_dirs(p: &Path) -> std::io::Result<()> {
    for e in fs::read_dir(p)?.flatten() {
        if e.file_type()?.is_dir() {
            let _ = remove_empty_dirs(&e.path());
        }
    }
    fs::remove_dir(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn rejects_symlink_escape_and_truncation_deletion() {
        let tmp = std::env::temp_dir().join(format!("pataka_test_{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("pataka_outside_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_file(&outside);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(&outside, b"ORIGINAL").unwrap();
        symlink(&outside, tmp.join("escape.txt")).unwrap();
        fs::write(tmp.join("keep.txt"), vec![b'k'; 1024]).unwrap();

        let before = pack_workspace(&tmp, IN_BUNDLE_MAX).unwrap();

        // 1. Writing through a host symlink must be rejected and leave outside untouched
        let mut files = BTreeMap::new();
        files.insert("escape.txt".to_string(), b"PWNED".to_vec());
        files.insert("keep.txt".to_string(), vec![b'k'; 1024]);
        let out_sym = TaskOutput {
            stdout: String::new(),
            stderr: String::new(),
            files,
            exit_code: 0,
            raw_bundle_len: 1050,
            bundle_truncated: false,
            ovl: None,
            raw_stdout: Vec::new(),
        };
        assert!(apply_workspace_changes(&tmp, &before, &out_sym).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"ORIGINAL");
        let _ = fs::remove_file(tmp.join("escape.txt"));

        // 2. Output bundle truncation (explicit flag or legacy 11 MiB ceiling) must refuse deleting keep.txt
        let out_trunc = TaskOutput {
            stdout: String::new(),
            stderr: String::new(),
            files: BTreeMap::new(),
            exit_code: 0,
            raw_bundle_len: OUT_BUNDLE_MAX - 100,
            bundle_truncated: false,
            ovl: None,
            raw_stdout: Vec::new(),
        };
        assert!(apply_workspace_changes(&tmp, &before, &out_trunc).is_err());
        assert!(tmp.join("keep.txt").exists());

        // 3. Valid filename containing ".." inside segment ("foo..bar.txt") must succeed
        let before_clean = pack_workspace(&tmp, IN_BUNDLE_MAX).unwrap();
        let mut ok_files = decode_bundle(&before_clean);
        ok_files.insert("foo..bar.txt".to_string(), b"ok".to_vec());
        let out_ok = TaskOutput {
            stdout: String::new(),
            stderr: String::new(),
            files: ok_files,
            exit_code: 0,
            raw_bundle_len: 1100,
            bundle_truncated: false,
            ovl: None,
            raw_stdout: Vec::new(),
        };
        apply_workspace_changes(&tmp, &before_clean, &out_ok).unwrap();
        assert_eq!(fs::read(tmp.join("foo..bar.txt")).unwrap(), b"ok");

        // 4. Corrupt / out-of-bounds arena root_pa must error cleanly instead of panicking
        let fake_ram = vec![0u8; 65536];
        assert!(build_arena_page_list(&fake_ram, RAM_BASE_IPA + 123).is_err()); // unaligned
        assert!(build_arena_page_list(&fake_ram, RAM_BASE_IPA + 1_000_000).is_err()); // OOB

        let _ = fs::remove_dir_all(&tmp);
        let _ = fs::remove_file(&outside);
    }
}
