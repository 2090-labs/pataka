//! Worlds on disk (`--state=DIR`), so they outlive the process.
//!
//!   DIR/worlds.json         every world, the checkpoint tree and the mounts; replaced whole
//!   DIR/checkpoints/N.ck    one checkpoint, never changed once written
//!   DIR/seen                host files as guests first saw them (see `MountTable::seen`), appended
//!   DIR/lock                held while a process uses DIR
//!
//! A save writes the new checkpoints, then swaps in `worlds.json`, then deletes checkpoints it
//! no longer names. Each step reaches the disk before the next, so a crash or power cut at any
//! point leaves the previous save or the new one. A thread does the writing: a turn's reply does
//! not wait for the disk, and turns that pile up meanwhile are saved together.
//!
//! Checkpoints are differences against the guest snapshot they started from, so a folder works
//! only with that snapshot. They hold guest memory, secrets included: files are owner-only.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::arena::OvlChanges;
use crate::hostfs::Seen;
use crate::json::{self, Json};
use crate::mem::PackedDelta;
use crate::wire::{In, Out};
use crate::world::Checkpoint;

const FORMAT: i64 = 1;
const CK_MAGIC: &[u8; 8] = b"PATAKAC1";
const RETRY: Duration = Duration::from_secs(5);

extern "C" {
    fn fsync(fd: i32) -> i32;
}

/// One save. Saves that wait together become one: the newest index, every new checkpoint.
#[derive(Default)]
pub struct Save {
    pub index: Option<String>,
    pub checkpoints: BTreeMap<u64, Vec<u8>>,
    pub gone: Vec<u64>,
    pub seen: Vec<Seen>,
    pub done: Vec<Sender<Result<(), String>>>,
}

pub type SaveError = Arc<Mutex<Option<String>>>;

pub struct Store {
    dir: PathBuf,
    tx: Option<SyncSender<Save>>,
    thread: Option<JoinHandle<()>>,
    error: SaveError,
    /// Checkpoints handed to the writer and still wanted.
    pub saved: BTreeSet<u64>,
    _lock: File,
}

/// What a folder held when it was opened.
pub struct Loaded {
    pub index: Json,
    pub seen: Vec<Seen>,
}

impl Store {
    /// Use `dir`, creating it if needed. `snapshot` names the guest snapshot (`checksum` of its
    /// snap.state).
    pub fn open(dir: &Path, snapshot: &str) -> Result<(Self, Option<Loaded>), String> {
        let at = |e: std::io::Error| format!("{}: {e}", dir.display());
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(at)?;
        let index_path = dir.join("worlds.json");
        let ours = ["lock", "checkpoints", "seen", "worlds.json", "worlds.json.new"];
        if !index_path.exists() {
            for e in fs::read_dir(dir).map_err(at)? {
                let name = e.map_err(at)?.file_name();
                if !ours.iter().any(|o| name == *o) {
                    return Err(format!("{} is not empty and holds no saved worlds; choose another folder", dir.display()));
                }
            }
        }
        let lock = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("lock")).map_err(at)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(format!("{} is in use by another pataka", dir.display())),
            Err(fs::TryLockError::Error(e)) => return Err(at(e)),
        }
        let ck_dir = dir.join("checkpoints");
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&ck_dir).map_err(at)?;

        let mut saved = BTreeSet::new();
        let mut loaded = None;
        let mut seen_len = 0;
        if index_path.exists() {
            let index = read_index(&index_path)?;
            if index.get("format").and_then(Json::as_i64) != Some(FORMAT) {
                return Err(format!("{} was written by another version of pataka", dir.display()));
            }
            if index.get("snapshot").and_then(Json::as_str) != Some(snapshot) {
                return Err(format!(
                    "the worlds in {} belong to another guest snapshot; start pataka with that one, or choose another folder",
                    dir.display()
                ));
            }
            for c in index.get("checkpoints").and_then(Json::as_arr).unwrap_or_default() {
                saved.extend(c.as_arr().and_then(|c| c.first()).and_then(Json::as_i64).map(|id| id as u64));
            }
            // Left by a save that a crash cut short.
            for e in fs::read_dir(&ck_dir).map_err(at)? {
                let p = e.map_err(at)?.path();
                let id = p.extension().filter(|x| *x == "ck").and(p.file_stem()).and_then(|s| s.to_str()).and_then(|s| s.parse().ok());
                if id.is_some_and(|id: u64| !saved.contains(&id)) {
                    fs::remove_file(&p).map_err(at)?;
                }
            }
            let mounts = index.get("image_mounts").and_then(Json::as_i64).unwrap_or(0)
                + index.get("mounts").and_then(Json::as_arr).map_or(0, |m| m.len() as i64);
            let (mut seen, good) = read_seen(&fs::read(dir.join("seen")).unwrap_or_default());
            seen_len = good;
            let all = seen.len();
            seen.retain(|s| s.0 <= mounts as u64);
            if seen.len() != all {
                // Seen by a turn that was never saved: its mount's number will name another folder.
                let b = seen_record(&seen);
                write_synced(&dir.join("seen.new"), &b).and_then(|()| fs::rename(dir.join("seen.new"), dir.join("seen"))).map_err(at)?;
                seen_len = b.len() as u64;
            }
            loaded = Some(Loaded { index, seen });
        }

        let (tx, rx) = mpsc::sync_channel(64);
        let error = Arc::new(Mutex::new(None));
        let (d, e) = (dir.to_path_buf(), error.clone());
        let thread = std::thread::Builder::new()
            .name("pataka-save".into())
            .spawn(move || write_saves(&d, seen_len, &rx, &e))
            .map_err(|e| format!("spawn save thread: {e}"))?;
        let store = Self { dir: dir.to_path_buf(), tx: Some(tx), thread: Some(thread), error, saved, _lock: lock };
        Ok((store, loaded))
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn read_checkpoint(&self, id: u64) -> Result<Vec<u8>, String> {
        let p = self.ck_path(id);
        fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// Keep an unreadable checkpoint's file out of the way instead of deleting it.
    pub fn set_aside(&mut self, id: u64) {
        let p = self.ck_path(id);
        let _ = fs::rename(&p, p.with_extension("damaged"));
        self.saved.remove(&id);
    }

    fn ck_path(&self, id: u64) -> PathBuf {
        self.dir.join("checkpoints").join(format!("{id}.ck"))
    }

    /// Hand a save to the writer. Waits only when the disk is 64 saves behind.
    pub fn save(&mut self, s: Save) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(s);
        }
    }

    /// Hears once everything handed over so far is on disk.
    pub fn written(&self) -> Receiver<Result<(), String>> {
        let (tx, rx) = mpsc::channel();
        if let Some(t) = &self.tx {
            let _ = t.send(Save { done: vec![tx], ..Default::default() });
        }
        rx
    }

    /// Why the last save failed, while it still does.
    pub fn error(&self) -> SaveError {
        Arc::clone(&self.error)
    }
}

impl Drop for Store {
    /// Finishes the saves handed over.
    fn drop(&mut self) {
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn write_saves(dir: &Path, mut seen_len: u64, rx: &Receiver<Save>, error: &Mutex<Option<String>>) {
    let mut todo = Save::default();
    let mut open = true;
    while open {
        // A save that failed is tried again with the next one, or after a while.
        let next = if error.lock().unwrap().is_some() {
            rx.recv_timeout(RETRY)
        } else {
            rx.recv().map_err(|_| RecvTimeoutError::Disconnected)
        };
        match next {
            Ok(s) => todo.add(s),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => open = false,
        }
        while let Ok(s) = rx.try_recv() {
            todo.add(s);
        }
        let done = std::mem::take(&mut todo.done);
        let r = todo.write(dir, &mut seen_len).map_err(|e| format!("{}: {e}", dir.display()));
        let mut last = error.lock().unwrap();
        match &r {
            Ok(()) => {
                if last.take().is_some() {
                    eprintln!("pataka: worlds are being saved again");
                }
                todo = Save::default();
            }
            Err(e) => {
                if last.as_ref() != Some(e) {
                    eprintln!("pataka: worlds are NOT being saved: {e}");
                }
                *last = Some(e.clone());
            }
        }
        drop(last);
        for d in done {
            let _ = d.send(r.clone());
        }
    }
}

impl Save {
    fn add(&mut self, s: Save) {
        self.index = s.index.or(self.index.take());
        self.checkpoints.extend(s.checkpoints);
        for id in &s.gone {
            self.checkpoints.remove(id);
        }
        self.gone.extend(s.gone);
        self.seen.extend(s.seen);
        self.done.extend(s.done);
    }

    fn write(&self, dir: &Path, seen_len: &mut u64) -> std::io::Result<()> {
        let Some(index) = &self.index else { return Ok(()) };
        let ck_dir = dir.join("checkpoints");
        for (id, b) in &self.checkpoints {
            write_synced(&ck_dir.join(format!("{id}.ck")), b)?;
        }
        if !self.checkpoints.is_empty() {
            sync(&File::open(&ck_dir)?)?;
        }
        let mut new_len = *seen_len;
        if !self.seen.is_empty() {
            let f = fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("seen"))?;
            f.set_len(*seen_len)?; // drop what an earlier attempt left
            let b = seen_record(&self.seen);
            f.write_all_at(&b, *seen_len)?;
            sync(&f)?;
            new_len += b.len() as u64;
        }
        let tmp = dir.join("worlds.json.new");
        write_synced(&tmp, format!("{index}\n{:016x}\n", checksum(index.as_bytes())).as_bytes())?;
        // On macOS this also empties the drive's own cache, so everything above is safe before
        // the rename makes it current.
        File::open(&tmp)?.sync_all()?;
        fs::rename(&tmp, dir.join("worlds.json"))?;
        File::open(dir)?.sync_all()?;
        *seen_len = new_len;
        for id in &self.gone {
            match fs::remove_file(ck_dir.join(format!("{id}.ck"))) {
                Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }
}

/// Hand the data to the drive (on macOS it may sit in the drive's cache until `sync_all`).
fn sync(f: &File) -> std::io::Result<()> {
    match unsafe { fsync(f.as_raw_fd()) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn write_synced(p: &Path, b: &[u8]) -> std::io::Result<()> {
    let f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(p)?;
    f.write_all_at(b, 0)?;
    sync(&f)
}

fn read_index(p: &Path) -> Result<Json, String> {
    let txt = fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let (index, sum) = txt.trim_end().rsplit_once('\n').unwrap_or((&txt, ""));
    if sum != format!("{:016x}", checksum(index.as_bytes())) {
        return Err(format!("{} is damaged; nothing was changed", p.display()));
    }
    json::parse(index)
}

/// Detects damage; not a defence against someone who can write the files.
pub fn checksum(b: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64 ^ b.len() as u64;
    let mut words = b.chunks_exact(8);
    let mix = |h: u64, w: u64| (h ^ w).wrapping_mul(0x9e37_79b9_7f4a_7c15).rotate_left(29);
    for w in &mut words {
        h = mix(h, u64::from_le_bytes(w.try_into().unwrap()));
    }
    for b in words.remainder() {
        h = mix(h, *b as u64);
    }
    h ^ h >> 32
}

/// `[length][checksum][entries]`, so a record a crash cut short is recognised.
fn seen_record(seen: &[Seen]) -> Vec<u8> {
    let mut o = Out(Vec::new());
    for (mount, path, (size, s, ns)) in seen {
        o.num(*mount);
        o.bytes(path.as_bytes());
        o.num(*size);
        o.num(*s as u64);
        o.num(*ns as u64);
    }
    let mut rec = Out(Vec::new());
    rec.num(o.0.len() as u64);
    rec.num(checksum(&o.0));
    rec.0.extend(o.0);
    rec.0
}

/// Every whole record, and where the last one ends.
fn read_seen(b: &[u8]) -> (Vec<Seen>, u64) {
    let mut r = In(b);
    let (mut out, mut good) = (Vec::new(), 0);
    let mut record = |out: &mut Vec<Seen>| -> Result<usize, String> {
        let (n, sum) = (r.num()?, r.num()?);
        let body = r.take(n as usize)?;
        if sum != checksum(body) {
            return Err("damaged".into());
        }
        let mut e = In(body);
        while !e.0.is_empty() {
            out.push((e.num()?, e.str()?, (e.num()?, e.num()? as i64, e.num()? as u32)));
        }
        Ok(b.len() - r.0.len())
    };
    while let Ok(end) = record(&mut out) {
        good = end as u64;
    }
    (out, good)
}

/// Files of a checkpoint by kind and path: `O`paque, `D`eleted, `L`ink, `F`ile, `B`undled file.
fn entries(c: Option<&Checkpoint>) -> BTreeMap<(u8, &str), (u32, &[u8])> {
    let mut m: BTreeMap<(u8, &str), (u32, &[u8])> = BTreeMap::new();
    let Some(c) = c else { return m };
    if let Some(o) = &c.ovl {
        m.extend(o.opaque.iter().map(|p| ((b'O', p.as_str()), (0, &[][..]))));
        m.extend(o.deleted.iter().map(|p| ((b'D', p.as_str()), (0, &[][..]))));
        m.extend(o.symlinks.iter().map(|(p, t)| ((b'L', p.as_str()), (0, t.as_bytes()))));
        m.extend(o.files.iter().map(|(p, (mode, d))| ((b'F', p.as_str()), (*mode, d.as_slice()))));
    }
    m.extend(c.files.iter().map(|(p, d)| ((b'B', p.as_str()), (0, d.as_slice()))));
    m
}

/// A checkpoint as file bytes. A checkpoint holds every file the world has changed so far;
/// only those that differ from its parent's are written. The parent outlives it on disk as in
/// memory.
pub fn encode_checkpoint(c: &Checkpoint, parent: Option<&Checkpoint>) -> Vec<u8> {
    let mut o = Out(CK_MAGIC.to_vec());
    o.num(c.id);
    o.num(c.parent.map_or(0, |p| p + 1));
    o.num(u64::from(c.ovl.is_some()) | u64::from(c.ovl_truncated) << 1);
    o.bytes(c.label.as_deref().unwrap_or("").as_bytes());

    let cpu = c.cpu.as_deref().map_or(&[0][..], Vec::as_slice);
    o.num(cpu[0] as u64);
    o.bytes(&cpu[1..]);
    match &c.delta {
        Some(d) => o.bytes(d.as_bytes()),
        None => o.num(0),
    };

    let (was, is) = (entries(parent), entries(Some(c)));
    let gone: Vec<_> = was.keys().filter(|k| !is.contains_key(*k)).collect();
    o.num(gone.len() as u64);
    for (kind, path) in gone {
        o.num(*kind as u64);
        o.bytes(path.as_bytes());
    }
    let new: Vec<_> = is.iter().filter(|(k, v)| was.get(*k) != Some(*v)).collect();
    o.num(new.len() as u64);
    for ((kind, path), (mode, data)) in new {
        o.num(*kind as u64);
        o.bytes(path.as_bytes());
        o.num(*mode as u64);
        o.bytes(data);
    }
    let sum = checksum(&o.0);
    o.num(sum);
    o.0
}

pub fn decode_checkpoint(b: &[u8], parent: &Checkpoint) -> Result<Checkpoint, String> {
    let (body, sum) = b.split_at(b.len().saturating_sub(8));
    if !body.starts_with(CK_MAGIC) || sum != checksum(body).to_le_bytes() {
        return Err("damaged".into());
    }
    let mut r = In(&body[8..]);
    let (id, up, flags) = (r.num()?, r.num()?.checked_sub(1), r.num()?);
    if up != Some(parent.id) {
        return Err("has another parent than the index says".into());
    }
    let label = Some(r.str()?).filter(|l| !l.is_empty());
    let cpu = [&[r.num()? as u8], r.bytes()?].concat();
    let delta = match r.bytes()? {
        [] => None,
        d => Some(Arc::new(PackedDelta::new(d.to_vec())?)),
    };

    let mut ovl = parent.ovl.clone().unwrap_or_default();
    let mut files = parent.files.clone();
    for _ in 0..r.num()? {
        let (kind, path) = (r.num()? as u8, r.str()?);
        match kind {
            b'O' => drop(ovl.opaque.remove(&path)),
            b'D' => drop(ovl.deleted.remove(&path)),
            b'L' => drop(ovl.symlinks.remove(&path)),
            b'F' => drop(ovl.files.remove(&path)),
            _ => drop(files.remove(&path)),
        }
    }
    for _ in 0..r.num()? {
        let (kind, path, mode, data) = (r.num()? as u8, r.str()?, r.num()? as u32, r.bytes()?);
        match kind {
            b'O' => drop(ovl.opaque.insert(path)),
            b'D' => drop(ovl.deleted.insert(path)),
            b'L' => drop(ovl.symlinks.insert(path, String::from_utf8_lossy(data).into_owned())),
            b'F' => drop(ovl.files.insert(path, (mode, data.to_vec()))),
            b'B' => drop(files.insert(path, data.to_vec())),
            _ => return Err("unknown kind of file".into()),
        }
    }
    let ovl: Option<OvlChanges> = (flags & 1 != 0).then_some(ovl);
    Ok(Checkpoint { id, parent: up, label, cpu: Some(Arc::new(cpu)), delta, files, ovl, ovl_truncated: flags & 2 != 0 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pataka_store_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn index(n: i64, checkpoints: &[u64]) -> String {
        let list: Vec<String> = checkpoints.iter().map(|c| format!("[{c},0]")).collect();
        format!(r#"{{"format":1,"snapshot":"s","n":{n},"mounts":["/a"],"checkpoints":[{}]}}"#, list.join(","))
    }

    fn file(id: u64) -> Vec<u8> {
        vec![id as u8; 100]
    }

    #[test]
    fn saves_survive_reopening_and_drop_what_is_gone() {
        let d = temp("reopen");
        let (mut s, loaded) = Store::open(&d, "s").unwrap();
        assert!(loaded.is_none());
        assert!(Store::open(&d, "s").err().unwrap().contains("in use"));
        let seen: Seen = (1, "src/a".into(), (5, -6, 7));
        s.save(Save { index: Some(index(1, &[1, 2])), checkpoints: [(1, file(1)), (2, file(2))].into(), seen: vec![seen.clone()], ..Default::default() });
        s.written().recv().unwrap().unwrap();
        s.save(Save { index: Some(index(2, &[2, 3])), checkpoints: [(3, file(3))].into(), gone: vec![1], seen: vec![(2, "other".into(), (0, 0, 0))], ..Default::default() });
        drop(s); // finishes the save
        fs::write(d.join("checkpoints/9.ck"), "left by a crash").unwrap();

        let (s, loaded) = Store::open(&d, "s").unwrap();
        let l = loaded.unwrap();
        assert_eq!(l.index.get("n").and_then(Json::as_i64), Some(2));
        assert_eq!(l.seen, [seen.clone()], "mount 2 was never saved");
        assert_eq!((s.read_checkpoint(2).unwrap(), s.read_checkpoint(3).unwrap()), (file(2), file(3)));
        assert_eq!(fs::read_dir(d.join("checkpoints")).unwrap().count(), 2);
        drop(s);
        assert_eq!(Store::open(&d, "s").unwrap().1.unwrap().seen, [seen]);

        assert!(Store::open(&d, "t").err().unwrap().contains("another guest snapshot"));
        let mut b = fs::read(d.join("worlds.json")).unwrap();
        b[20] ^= 1;
        fs::write(d.join("worlds.json"), b).unwrap();
        assert!(Store::open(&d, "s").err().unwrap().contains("damaged"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_failed_save_is_reported_and_tried_again() {
        let d = temp("retry");
        let (mut s, _) = Store::open(&d, "s").unwrap();
        fs::remove_dir(d.join("checkpoints")).unwrap();
        s.save(Save { index: Some(index(1, &[1])), checkpoints: [(1, file(1))].into(), seen: vec![(1, "x".into(), (1, 1, 1))], ..Default::default() });
        assert!(s.written().recv().unwrap().is_err() && s.error().lock().unwrap().is_some());
        assert!(!d.join("worlds.json").exists());
        fs::create_dir(d.join("checkpoints")).unwrap();
        s.written().recv().unwrap().unwrap();
        assert_eq!((s.error().lock().unwrap().clone(), s.read_checkpoint(1).unwrap()), (None, file(1)));
        drop(s);
        assert_eq!(Store::open(&d, "s").unwrap().1.unwrap().seen.len(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuses_a_folder_with_other_files() {
        let d = temp("other");
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("thesis.txt"), "x").unwrap();
        assert!(Store::open(&d, "s").err().unwrap().contains("not empty"));
        assert_eq!(fs::read_dir(&d).unwrap().count(), 1);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_cut_seen_record_is_left_out() {
        let (a, b): (Seen, Seen) = ((1, "a".into(), (1, 2, 3)), (1, "b".into(), (4, 5, 6)));
        let mut f = seen_record(&[a.clone()]);
        let one = f.len();
        f.extend(seen_record(&[b]));
        f.pop();
        assert_eq!(read_seen(&f), (vec![a], one as u64));
    }
}
