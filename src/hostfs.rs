//! Host side of the guest's lazy filesystem. The guest FUSE daemon rings DOORBELL_FS (+32)
//! with a request in the arena's FS RPC region (see `host.rs`); every request names a mount id and a path
//! relative to that mount's root, so nothing here holds per-file state. Mounts are read-only.
//!
//! Paths are checked so a request cannot leave the mount root: no `..`, no absolute paths,
//! and symlinks are never followed on the host (the guest kernel resolves them itself).

use std::fs::{self, File};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, RwLock};

use crate::image::{Ignore, Node, Pack};
use crate::arena::FS_RPC_DATA_MAX;
use crate::host::FsCall;

pub const FS_OP_STAT: u64 = 1;
pub const FS_OP_READ: u64 = 2;
pub const FS_OP_READDIR: u64 = 3;
pub const FS_OP_READLINK: u64 = 4;

const ENOENT: i64 = -2;
const EIO: i64 = -5;
const EACCES: i64 = -13;
const ENOTDIR: i64 = -20;
const EINVAL: i64 = -22;

#[derive(Clone, Debug)]
enum Mount {
    /// Keeps the ids after it in place: an image layer set only a build stage used.
    Empty,
    /// A directory, less what a .dockerignore leaves out.
    Dir(PathBuf, Arc<Ignore>),
    /// An image filesystem index (`rootfs.idx`).
    Pack(PathBuf, Arc<Pack>),
}

impl Mount {
    fn path(&self) -> &Path {
        match self {
            Mount::Empty => Path::new(""),
            Mount::Dir(p, _) | Mount::Pack(p, _) => p,
        }
    }

    fn open(p: &Path) -> Result<Mount, String> {
        if p.as_os_str().is_empty() {
            return Ok(Mount::Empty);
        }
        let canon = fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if canon.is_dir() {
            Ok(Mount::Dir(canon, Arc::default()))
        } else if canon.extension().is_some_and(|e| e == "idx") {
            let pack = Arc::new(Pack::open(&canon)?);
            Ok(Mount::Pack(canon, pack))
        } else {
            Err(format!("{} is not a directory", canon.display()))
        }
    }
}

/// The mount id of the workspace every guest has mounted since before its snapshot.
pub const WORKSPACE: u64 = 0xffff;

/// (size, mtime_s, mtime_ns) of a host file.
pub type Stat = (u64, i64, u32);
/// Mount, path, and the file there when a guest first saw it.
pub type Seen = (u64, String, Stat);

/// Mount id -> what the host serves there. Ids start at 1 (0 means "none" in the task flags).
#[derive(Clone, Default, Debug)]
pub struct MountTable {
    inner: Arc<RwLock<Vec<Mount>>>,
    /// (mount, path) -> (size, mtime_s, mtime_ns) the first time a guest saw it, so applying
    /// a world's changes can tell whether the host file changed underneath it.
    seen: Arc<std::sync::Mutex<std::collections::HashMap<(u64, String), Stat>>>,
    /// What was added to `seen` and is not on disk yet (None: worlds are not saved).
    unsaved: Arc<std::sync::Mutex<Option<Vec<Seen>>>>,
}

impl MountTable {
    /// Id for `path` (a directory or an image index), adding it if new. An empty path
    /// always takes a new id that serves nothing.
    pub fn add(&self, path: &Path) -> Result<u64, String> {
        let m = Mount::open(path)?;
        if !matches!(m, Mount::Empty) {
            if let Some(i) = self.inner.read().unwrap().iter().position(|o| o.path() == m.path()) {
                return Ok(i as u64 + 1);
            }
        }
        self.push(m)
    }

    /// A directory seen without the files `ignore` leaves out. Always a new id.
    pub fn add_filtered(&self, dir: &Path, ignore: Ignore) -> Result<u64, String> {
        match Mount::open(dir)? {
            Mount::Dir(p, _) => self.push(Mount::Dir(p, Arc::new(ignore))),
            _ => Err(format!("{} is not a directory", dir.display())),
        }
    }

    fn push(&self, m: Mount) -> Result<u64, String> {
        let mut v = self.inner.write().unwrap();
        if v.len() >= 0xfffe {
            return Err("too many mounts".into());
        }
        v.push(m);
        Ok(v.len() as u64)
    }

    fn get(&self, id: u64) -> Option<Mount> {
        self.inner.read().unwrap().get((id as usize).checked_sub(1)?).cloned()
    }

    pub fn all(&self) -> Vec<PathBuf> {
        self.inner.read().unwrap().iter().map(|m| m.path().to_path_buf()).collect()
    }

    /// Restore a saved table (ids keep their positions). A folder that is gone by now serves
    /// nothing; it may belong to another world than the one that will run.
    pub fn from_list(list: Vec<PathBuf>) -> Result<Self, String> {
        let open = |p: &PathBuf| match Mount::open(p) {
            Err(_) if p.extension().is_none_or(|e| e != "idx") && !p.exists() => Ok(Mount::Empty),
            m => m,
        };
        Ok(Self {
            inner: Arc::new(RwLock::new(list.iter().map(open).collect::<Result<_, _>>()?)),
            ..Default::default()
        })
    }

    /// Add the mounts and first sights of saved worlds and collect new sights from now on.
    /// A folder that is gone serves nothing until it is back.
    pub fn restore(&self, dirs: Vec<PathBuf>, seen: Vec<Seen>) -> Result<(), String> {
        for d in dirs {
            let empty = d.as_os_str().is_empty();
            self.push(if empty { Mount::Empty } else { Mount::Dir(d, Arc::default()) })?;
        }
        self.seen.lock().unwrap().extend(seen.into_iter().map(|(id, p, s)| ((id, p), s)));
        *self.unsaved.lock().unwrap() = Some(Vec::new());
        Ok(())
    }

    /// First sights since the last call.
    pub fn take_unsaved(&self) -> Vec<Seen> {
        self.unsaved.lock().unwrap().as_mut().map(std::mem::take).unwrap_or_default()
    }

    pub fn seen(&self, id: u64, rel: &str) -> Option<Stat> {
        self.seen.lock().unwrap().get(&(id, rel.to_string())).copied()
    }

    fn note(&self, id: u64, rel: &str, m: &fs::Metadata) {
        let mut g = self.seen.lock().unwrap();
        if g.len() < 1_000_000 {
            if let std::collections::hash_map::Entry::Vacant(e) = g.entry((id, rel.to_string())) {
                let s = *e.insert((m.len(), m.mtime(), m.mtime_nsec() as u32));
                if let Some(u) = self.unsaved.lock().unwrap().as_mut() {
                    u.push((id, rel.to_string(), s));
                }
            }
        }
    }
}

fn resolve(root: &Path, rel: &str) -> Result<PathBuf, i64> {
    let mut out = root.to_path_buf();
    if rel.is_empty() {
        return Ok(out);
    }
    for c in Path::new(rel).components() {
        match c {
            Component::Normal(n) => {
                // Every component but the last must be a real directory, never a symlink.
                if out != root {
                    let m = fs::symlink_metadata(&out).map_err(|_| ENOENT)?;
                    if m.file_type().is_symlink() {
                        return Err(EACCES);
                    }
                    if !m.is_dir() {
                        return Err(ENOTDIR);
                    }
                }
                out.push(n);
            }
            _ => return Err(EINVAL),
        }
    }
    Ok(out)
}

/// mode u32, nlink u32, size u64, mtime i64, mtime_ns u32, pad u32 = 32 bytes.
fn attr_bytes(m: &fs::Metadata) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&(m.mode()).to_le_bytes());
    b[4..8].copy_from_slice(&(m.nlink() as u32).to_le_bytes());
    b[8..16].copy_from_slice(&m.len().to_le_bytes());
    b[16..24].copy_from_slice(&m.mtime().to_le_bytes());
    b[24..28].copy_from_slice(&(m.mtime_nsec() as u32).to_le_bytes());
    b // files from the host belong to root in the guest
}

/// The same, with the owner in the last four bytes (ids above 65534 become "nobody").
fn pack_attr(n: &Node) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&n.mode.to_le_bytes());
    b[4..8].copy_from_slice(&1u32.to_le_bytes());
    b[8..16].copy_from_slice(&n.size.to_le_bytes());
    b[16..24].copy_from_slice(&n.mtime.to_le_bytes());
    b[28..30].copy_from_slice(&(n.uid.min(65534) as u16).to_le_bytes());
    b[30..32].copy_from_slice(&(n.gid.min(65534) as u16).to_le_bytes());
    b
}

/// Directory reply from entry `start` on: count u32, more u32, then attr, name length, name.
fn dir_reply<'a>(entries: impl Iterator<Item = ([u8; 32], &'a str)>) -> Vec<u8> {
    let (mut count, mut more) = (0u32, 0u32);
    let mut out = vec![0u8; 8];
    for (attr, name) in entries {
        if out.len() + 34 + name.len() > FS_RPC_DATA_MAX {
            more = 1;
            break;
        }
        out.extend_from_slice(&attr);
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        count += 1;
    }
    out[0..4].copy_from_slice(&count.to_le_bytes());
    out[4..8].copy_from_slice(&more.to_le_bytes());
    out
}

fn serve_pack(op: u64, pack: &Pack, rel: &str, off: u64, size: u64) -> (i64, Vec<u8>) {
    let Some(n) = pack.get(rel) else { return (ENOENT, Vec::new()) };
    match op {
        FS_OP_STAT => (0, pack_attr(n).to_vec()),
        FS_OP_READ if n.is_file() => {
            let want = n.size.saturating_sub(off).min(size).min(FS_RPC_DATA_MAX as u64) as usize;
            let mut buf = vec![0u8; want];
            match pack.read(n, off, &mut buf) {
                Ok(_) => (0, buf),
                Err(e) => (io_err(&e), Vec::new()),
            }
        }
        FS_OP_READDIR if n.is_dir() => {
            let join = |name: &str| if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
            let it = pack.names(rel).iter().skip(off as usize);
            (0, dir_reply(it.filter_map(|c| pack.get(&join(c)).map(|n| (pack_attr(n), c.as_str())))))
        }
        FS_OP_READDIR => (ENOTDIR, Vec::new()),
        FS_OP_READLINK if n.is_link() => (0, n.link.as_bytes().to_vec()),
        _ => (EINVAL, Vec::new()),
    }
}

fn io_err(e: &std::io::Error) -> i64 {
    -(e.raw_os_error().unwrap_or(5) as i64)
}

impl MountTable {
    /// Answer one file request. The guest has named a mount; the caller has checked that this
    /// guest may see it.
    pub fn serve(&self, mount: u64, call: &FsCall) -> (i64, Vec<u8>) {
        let FsCall { op, off, size, .. } = *call;
        let rel = call.path.as_str();
        match self.get(mount) {
            None | Some(Mount::Empty) => (ENOENT, Vec::new()),
            Some(Mount::Pack(_, pack)) => serve_pack(op, &pack, rel, off, size),
            Some(Mount::Dir(_, ignore)) if ignore.hides(rel) => (ENOENT, Vec::new()),
            Some(Mount::Dir(root, ignore)) => match resolve(&root, rel) {
                Err(e) => (e, Vec::new()),
                Ok(p) => {
                    if let Ok(m) = fs::symlink_metadata(&p) {
                        if !m.is_dir() {
                            self.note(mount, rel, &m);
                        }
                    }
                    let under = |name: &str| if rel.is_empty() { name.to_string() } else { format!("{rel}/{name}") };
                    let note = |name: &str, m: &fs::Metadata| {
                        if !m.is_dir() {
                            self.note(mount, &under(name), m);
                        }
                    };
                    let hides = |name: &str| !ignore.is_empty() && ignore.hides(&under(name));
                    serve(op, &p, off, size, &note, &hides)
                }
            },
        }
    }
}

fn serve(op: u64, p: &Path, off: u64, size: u64, note: &dyn Fn(&str, &fs::Metadata), hides: &dyn Fn(&str) -> bool) -> (i64, Vec<u8>) {
    match op {
        FS_OP_STAT => match fs::symlink_metadata(p) {
            Ok(m) => (0, attr_bytes(&m).to_vec()),
            Err(e) => (io_err(&e), Vec::new()),
        },
        FS_OP_READ => {
            let size = (size as usize).min(FS_RPC_DATA_MAX);
            match fs::symlink_metadata(p) {
                Ok(m) if m.is_file() => {}
                Ok(_) => return (EINVAL, Vec::new()),
                Err(e) => return (io_err(&e), Vec::new()),
            }
            let f = match File::open(p) {
                Ok(f) => f,
                Err(e) => return (io_err(&e), Vec::new()),
            };
            let mut buf = vec![0u8; size];
            let mut got = 0;
            while got < size {
                match f.read_at(&mut buf[got..], off + got as u64) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(e) => return (io_err(&e), Vec::new()),
                }
            }
            buf.truncate(got);
            // A zero-length read is EOF: ret 0 with no data.
            (0, buf)
        }
        FS_OP_READDIR => {
            let rd = match fs::read_dir(p) {
                Ok(r) => r,
                Err(e) => return (io_err(&e), Vec::new()),
            };
            let mut names: Vec<(String, fs::Metadata)> = rd
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let m = fs::symlink_metadata(e.path()).ok()?;
                    Some((e.file_name().to_string_lossy().into_owned(), m))
                })
                .filter(|(n, _)| !hides(n))
                .collect();
            names.sort_by(|a, b| a.0.cmp(&b.0));
            let start = (off as usize).min(names.len());
            (0, dir_reply(names[start..].iter().map(|(name, m)| {
                note(name, m);
                (attr_bytes(m), name.as_str())
            })))
        }
        FS_OP_READLINK => match fs::read_link(p) {
            Ok(t) => (0, t.to_string_lossy().as_bytes().to_vec()),
            Err(e) => (io_err(&e), Vec::new()),
        },
        _ => (EIO, Vec::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_refuses_escapes() {
        let dir = std::env::temp_dir().join(format!("pataka_hostfs_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("a")).unwrap();
        fs::write(dir.join("a/f.txt"), b"hi").unwrap();
        std::os::unix::fs::symlink("/etc", dir.join("link")).unwrap();
        let root = fs::canonicalize(&dir).unwrap();
        assert!(resolve(&root, "a/f.txt").is_ok());
        assert_eq!(resolve(&root, "../x"), Err(EINVAL));
        assert_eq!(resolve(&root, "/etc/passwd"), Err(EINVAL));
        assert_eq!(resolve(&root, "link/passwd"), Err(EACCES));
        assert!(resolve(&root, "link").is_ok()); // the link itself (READLINK), never followed
        let (r, d) = serve(FS_OP_READ, &root.join("a/f.txt"), 0, 100, &|_, _| {}, &|_| false);
        assert_eq!((r, d.as_slice()), (0, &b"hi"[..]));
        let (r, _) = serve(FS_OP_READ, &root.join("link"), 0, 100, &|_, _| {}, &|_| false);
        assert_eq!(r, EINVAL);
        let _ = fs::remove_dir_all(&dir);
    }
}
