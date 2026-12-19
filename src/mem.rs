use std::ffi::c_void;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::ptr;
use std::slice;

pub const PROT_READ: i32 = 0x1;
pub const PROT_WRITE: i32 = 0x2;
pub const MAP_SHARED: i32 = 0x0001;
pub const MAP_PRIVATE: i32 = 0x0002;

#[cfg(target_os = "macos")]
pub const MAP_ANON: i32 = 0x1000;
#[cfg(target_os = "linux")]
pub const MAP_ANON: i32 = 0x20;

const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

#[cfg(target_os = "macos")]
pub fn host_page_size() -> usize {
    16384
}

#[cfg(target_os = "linux")]
pub fn host_page_size() -> usize {
    unsafe { getpagesize().max(4096) as usize }
}

pub fn host_page_kib() -> usize {
    host_page_size() / 1024
}

extern "C" {
    fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut c_void;
    fn munmap(addr: *mut c_void, len: usize) -> i32;
    fn mincore(addr: *const c_void, len: usize, vec: *mut u8) -> i32;
    #[cfg(target_os = "linux")]
    fn getpagesize() -> i32;
}

pub struct GuestMemory {
    ptr: *mut u8,
    len: usize,
}

impl GuestMemory {
    pub fn alloc_anon(len: usize) -> Result<Self, String> {
        let len = len.next_multiple_of(host_page_size());
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANON,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(format!("mmap anon({len}) failed"));
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    pub fn map_cow_file(file: &File, len: usize) -> Result<Self, String> {
        let len = len.next_multiple_of(host_page_size());
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(format!("mmap MAP_PRIVATE file({len}) failed"));
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    pub fn map_readonly_file(file: &File, len: usize) -> Result<Self, String> {
        let len = len.next_multiple_of(host_page_size());
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                len,
                PROT_READ,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(format!("mmap PROT_READ file({len}) failed"));
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    #[inline]
    pub fn as_ptr(&self) -> *mut c_void {
        self.ptr.cast()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Take private copies of these copy-on-write pages on several threads while `meanwhile`
    /// runs here. The guest would otherwise stop for each one at its first write.
    /// `meanwhile` may map the memory into a VM, but nothing may write to it.
    pub fn make_private<R>(&mut self, pages: &[u32], meanwhile: impl FnOnce() -> R) -> R {
        let (base, ps, last) = (self.ptr as usize, host_page_size(), self.len / host_page_size());
        let copy = |pages: &[u32]| {
            for &p in pages.iter().filter(|&&p| (p as usize) < last) {
                let at = (base + p as usize * ps) as *mut u8;
                // Safety: inside the mapping, which nothing else writes to now (`&mut self`),
                // and each thread has pages of its own.
                unsafe { at.write_volatile(at.read_volatile()) };
            }
        };
        if pages.len() < 256 {
            copy(pages);
            return meanwhile();
        }
        std::thread::scope(|s| {
            for part in pages.chunks(pages.len().div_ceil(4)) {
                s.spawn(move || copy(part));
            }
            meanwhile()
        })
    }

    pub fn resident_and_modified_pages(&self) -> (usize, usize) {
        let ps = host_page_size();
        let pages = self.len / ps;
        let mut vec = vec![0u8; pages];
        let rc = unsafe { mincore(self.ptr.cast(), self.len, vec.as_mut_ptr()) };
        if rc != 0 {
            return (0, 0);
        }
        let resident = vec.iter().filter(|&&b| (b & 0x01) != 0).count();
        let modified = written_pages(self.ptr, pages).map_or(resident, |w| w.iter().filter(|&&w| w).count());
        (resident, modified)
    }
}

impl Drop for GuestMemory {
    fn drop(&mut self) {
        unsafe {
            let _ = munmap(self.ptr.cast(), self.len);
        }
    }
}

const DELTA_MAGIC: &[u8; 8] = b"PATAKADL";

/// Granularity of checkpoint deltas. Host pages are 16 KiB on Apple silicon, but a guest
/// write usually touches far less than that, so a delta stores only the changed 1 KiB blocks.
pub const DELTA_BLOCK: usize = 1024;

/// Records which host pages of a live guest RAM mapping were written since the last
/// checkpoint, with each page's content from just before its first write (its "pre-image").
///
/// Guest writes are caught by write-protecting stage-2 mappings (`hv_vm_protect` /
/// read-only KVM slots): the first write to a protected page exits to the host, which
/// copies the page here and lifts the protection. Host-side writes into guest RAM (the
/// task arena, network RPC replies) are recorded by calling `note_host_range` first.
/// `checkpoint` compares each tracked page with its pre-image block by block,
/// so the delta holds exactly what changed since the parent checkpoint.
pub struct DirtyTracker {
    page_size: usize,
    bits: Vec<u64>,
    pages: Vec<u32>,
    /// Turns each page has gone without a change.
    idle: Vec<u8>,
    /// Content of each page at the last checkpoint.
    pre: Vec<u8>,
    /// Guest RAM is still the base snapshot plus this turn's writes, so the base file holds
    /// every pre-image: pages go to `unread` and nothing is copied.
    at_base: bool,
    unread: Vec<u32>,
}

const KEEP_TURNS: u8 = 16;

impl DirtyTracker {
    /// `at_base`: the RAM is an untouched copy of the base snapshot.
    pub fn new(ram_len: usize, at_base: bool) -> Self {
        let ps = host_page_size();
        Self {
            page_size: ps,
            bits: vec![0u64; (ram_len / ps).div_ceil(64)],
            pages: Vec::new(),
            idle: Vec::new(),
            pre: Vec::new(),
            at_base,
            unread: Vec::new(),
        }
    }

    #[inline]
    pub fn page_size(&self) -> usize {
        self.page_size
    }

    #[inline]
    pub fn is_tracked(&self, page: u32) -> bool {
        let p = page as usize;
        p / 64 < self.bits.len() && (self.bits[p / 64] >> (p % 64)) & 1 == 1
    }

    /// Pages that may have been written since the last checkpoint.
    pub fn pages(&self) -> Vec<u32> {
        [&self.pages[..], &self.unread].concat()
    }

    /// Track `page`; copies its current content as the pre-image if it was not tracked yet.
    /// Returns true in that case (the caller must then lift its write protection).
    pub fn note_write(&mut self, page: u32, ram: &[u8]) -> bool {
        let p = page as usize;
        let off = p * self.page_size;
        if p / 64 >= self.bits.len() || self.is_tracked(page) || off + self.page_size > ram.len() {
            return false;
        }
        self.bits[p / 64] |= 1 << (p % 64);
        if self.at_base {
            self.unread.push(page);
        } else {
            self.push(page, &ram[off..off + self.page_size]);
        }
        true
    }

    fn push(&mut self, page: u32, pre: &[u8]) {
        self.pre.extend_from_slice(pre);
        self.pages.push(page);
        self.idle.push(0);
    }

    /// Track a page on a guess. It is let go after two turns without a change.
    pub fn expect_write(&mut self, page: u32, ram: &[u8]) -> bool {
        let new = self.note_write(page, ram);
        if new && !self.at_base {
            *self.idle.last_mut().unwrap() = KEEP_TURNS - 1;
        }
        new
    }

    /// Record pre-images for every host page that the guest-physical arena range
    /// `[arena_off, arena_off+len)` lands on, before the host writes into it.
    pub fn note_host_range(&mut self, ram: &[u8], arena_pages: &[u64], ram_base: u64, arena_off: usize, len: usize) {
        if len == 0 {
            return;
        }
        let first = arena_off / 4096;
        let last = (arena_off + len - 1) / 4096;
        for idx in first..=last {
            let Some(&pa) = arena_pages.get(idx) else { break };
            let Some(off) = pa.checked_sub(ram_base) else { continue };
            let page = (off as usize / self.page_size) as u32;
            self.note_write(page, ram);
        }
    }

    /// End a turn: the blocks changed since the last call, and the pages to write-protect
    /// again. A page stays tracked and writable until it has gone `KEEP_TURNS` turns without
    /// a change: comparing it costs about a microsecond, trapping its next write far more.
    pub fn checkpoint(&mut self, ram: &[u8], base: &[u8]) -> (SparseDelta, Vec<u32>) {
        let ps = self.page_size;
        let per_page = ps / DELTA_BLOCK;
        let mut blocks = Vec::new();
        let mut dropped = Vec::new();
        for slot in (0..self.pages.len()).rev() {
            let page = self.pages[slot];
            let cur = &ram[page as usize * ps..(page as usize + 1) * ps];
            let old = &mut self.pre[slot * ps..(slot + 1) * ps];
            if cur != old {
                self.idle[slot] = 0;
                for b in 0..per_page {
                    let r = b * DELTA_BLOCK..(b + 1) * DELTA_BLOCK;
                    if cur[r.clone()] != old[r.clone()] {
                        old[r.clone()].copy_from_slice(&cur[r.clone()]);
                        blocks.push((page * per_page as u32 + b as u32, cur[r].to_vec()));
                    }
                }
            } else if self.idle[slot] < KEEP_TURNS {
                self.idle[slot] += 1;
            } else {
                dropped.push(page);
                self.bits[page as usize / 64] &= !(1 << (page % 64));
                let last = self.pages.len() - 1;
                if slot != last {
                    self.pre.copy_within(last * ps..(last + 1) * ps, slot * ps);
                }
                self.pre.truncate(last * ps);
                self.pages.swap_remove(slot);
                self.idle.swap_remove(slot);
            }
        }
        self.at_base = false;
        for page in std::mem::take(&mut self.unread) {
            let r = page as usize * ps..(page as usize + 1) * ps;
            let (cur, old) = (&ram[r.clone()], &base[r]);
            if cur == old {
                dropped.push(page);
                self.bits[page as usize / 64] &= !(1 << (page % 64));
                continue;
            }
            for b in 0..per_page {
                let r = b * DELTA_BLOCK..(b + 1) * DELTA_BLOCK;
                if cur[r.clone()] != old[r.clone()] {
                    blocks.push((page * per_page as u32 + b as u32, cur[r].to_vec()));
                }
            }
            self.push(page, cur);
            *self.idle.last_mut().unwrap() = KEEP_TURNS - 1;
        }
        blocks.sort_unstable_by_key(|b| b.0);
        (SparseDelta { page_size: DELTA_BLOCK, pages: blocks }, dropped)
    }
}

/// A set of changed memory blocks. `page_size` is the block size (1 KiB for deltas made
/// by `DirtyTracker`, the host page size for older deltas); `pages` holds (block index, bytes)
/// sorted by index. A checkpoint's delta is relative to its parent checkpoint, so restoring
/// one applies the chain from the base snapshot (or the nearest keyframe) in order.
#[derive(Clone, Default)]
pub struct SparseDelta {
    pub page_size: usize,
    pub pages: Vec<(u32, Vec<u8>)>,
}

/// Which of the `n` pages at `at`, a private mapping of a file, were written since it was
/// mapped. None if the system cannot say; then every page has to be compared.
#[cfg(target_os = "macos")]
fn written_pages(at: *const u8, n: usize) -> Option<Vec<bool>> {
    const MINCORE_MODIFIED: u8 = 0x20;
    let mut mc = vec![0u8; n];
    let ok = unsafe { mincore(at as *mut _, n * host_page_size(), mc.as_mut_ptr()) } == 0;
    ok.then(|| mc.iter().map(|m| m & MINCORE_MODIFIED != 0).collect())
}

/// Linux `mincore` tells what is in the page cache, not what was written. A written page is
/// anonymous memory: in RAM or swapped out, and no longer a page of the file.
#[cfg(not(target_os = "macos"))]
fn written_pages(at: *const u8, n: usize) -> Option<Vec<bool>> {
    use std::os::unix::fs::FileExt;
    let mut map = vec![0u8; n * 8];
    let f = pagemap()?;
    f.read_exact_at(&mut map, (at as usize / host_page_size() * 8) as u64).ok()?;
    Some(map.chunks_exact(8).map(|e| pagemap_written(u64::from_le_bytes(e.try_into().unwrap()))).collect())
}

/// Opened once: a locked-down process (`lockdown.rs`) cannot open it any more.
#[cfg(not(target_os = "macos"))]
pub fn pagemap() -> Option<&'static File> {
    static MAP: std::sync::OnceLock<Option<File>> = std::sync::OnceLock::new();
    MAP.get_or_init(|| File::open("/proc/self/pagemap").ok()).as_ref()
}

#[cfg(any(test, not(target_os = "macos")))]
fn pagemap_written(entry: u64) -> bool {
    const PRESENT: u64 = 1 << 63;
    const SWAPPED: u64 = 1 << 62;
    const FILE: u64 = 1 << 61;
    entry & (PRESENT | SWAPPED) != 0 && entry & FILE == 0
}

impl SparseDelta {
    /// What changed in `ram`, which was not write-tracked, since the last call: scans pages the
    /// host kernel reports as privately modified. `known` holds every block that differed from
    /// `base_ro` at the last call, and is brought up to date.
    pub fn extract_incremental(ram: &GuestMemory, base_ro: &GuestMemory, known: &mut KnownBlocks) -> Self {
        let ps = host_page_size();
        let per_page = ps / DELTA_BLOCK;
        let total_pages = ram.len().min(base_ro.len()) / ps;
        let written = written_pages(ram.ptr, total_pages);
        let ram_s = ram.as_slice();
        let base_s = base_ro.as_slice();
        let mut blocks = Vec::new();
        for i in 0..total_pages {
            if written.as_ref().is_some_and(|w| !w[i]) {
                continue;
            }
            for b in 0..per_page {
                let off = i * ps + b * DELTA_BLOCK;
                let blk = (off / DELTA_BLOCK) as u32;
                let cur = &ram_s[off..off + DELTA_BLOCK];
                let parent = known.get(&blk).map_or(&base_s[off..off + DELTA_BLOCK], Vec::as_slice);
                if cur != parent {
                    blocks.push((blk, cur.to_vec()));
                    known.insert(blk, cur.to_vec());
                }
            }
        }
        Self { page_size: DELTA_BLOCK, pages: blocks }
    }

    pub fn apply(&self, ram: &mut GuestMemory) -> Result<(), String> {
        if self.pages.is_empty() {
            return Ok(());
        }
        if !self.page_size.is_power_of_two() || !(512..=65536).contains(&self.page_size) {
            return Err(format!("invalid delta block size {}", self.page_size));
        }
        let dst = ram.as_mut_slice();
        for (idx, data) in &self.pages {
            if data.len() != self.page_size {
                return Err("delta page buffer length mismatch".to_string());
            }
            let off = (*idx as usize)
                .checked_mul(self.page_size)
                .ok_or("delta page offset overflow")?;
            let end = off.checked_add(self.page_size).ok_or("delta end overflow")?;
            let target = dst.get_mut(off..end).ok_or("delta page out of RAM bounds")?;
            target.copy_from_slice(data);
        }
        Ok(())
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let ps = if self.page_size == 0 {
            host_page_size()
        } else {
            self.page_size
        };
        let mut out = Vec::with_capacity(16 + self.pages.len() * (4 + ps));
        out.extend_from_slice(DELTA_MAGIC);
        out.extend_from_slice(&(ps as u32).to_le_bytes());
        out.extend_from_slice(&(self.pages.len() as u32).to_le_bytes());
        for (idx, data) in &self.pages {
            out.extend_from_slice(&idx.to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, String> {
        let (ps, count) = delta_header(b)?;
        let mut off = 16usize;
        let mut pages = Vec::with_capacity(count);
        for _ in 0..count {
            let idx = u32::from_le_bytes(b[off..off + 4].try_into().unwrap());
            off += 4;
            pages.push((idx, b[off..off + ps].to_vec()));
            off += ps;
        }
        Ok(Self {
            page_size: ps,
            pages,
        })
    }
}

/// Block size and number of blocks of a delta in bytes, which is checked to be complete.
fn delta_header(b: &[u8]) -> Result<(usize, usize), String> {
    if b.len() < 16 || &b[0..8] != DELTA_MAGIC {
        return Err("invalid sparse delta magic".to_string());
    }
    let ps = u32::from_le_bytes(b[8..12].try_into().unwrap()) as usize;
    let count = u32::from_le_bytes(b[12..16].try_into().unwrap()) as usize;
    if !ps.is_power_of_two() || !(512..=65536).contains(&ps) {
        return Err(format!("unsupported delta block size {ps}"));
    }
    if count > (1 << 22) {
        return Err(format!("delta page count {count} exceeds limit"));
    }
    let expected = 16usize
        .checked_add(count.checked_mul(4 + ps).ok_or("delta size overflow")?)
        .ok_or("delta size overflow")?;
    if b.len() < expected {
        return Err("truncated sparse delta file".to_string());
    }
    Ok((ps, count))
}

/// Blocks (of `DELTA_BLOCK`) of guest RAM that differ from the base snapshot.
pub type KnownBlocks = std::collections::HashMap<u32, Vec<u8>>;

/// A delta as bytes, as it is sent between processes and saved (`SparseDelta::to_bytes`).
pub struct PackedDelta(Vec<u8>);

impl PackedDelta {
    pub fn new(b: Vec<u8>) -> Result<Self, String> {
        let (ps, _) = delta_header(&b)?;
        if ps < DELTA_BLOCK {
            return Err(format!("unsupported delta block size {ps}"));
        }
        Ok(Self(b))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    fn header(&self) -> (usize, usize) {
        delta_header(&self.0).expect("checked by new")
    }

    pub fn dirty_bytes(&self) -> usize {
        let (ps, count) = self.header();
        ps * count
    }

    /// Fold a chain of deltas (oldest first) into the bytes of one holding the latest content
    /// of every block, at `DELTA_BLOCK` granularity (older deltas with larger blocks are split).
    pub fn merge(chain: &[&PackedDelta]) -> Vec<u8> {
        if let [one] = chain {
            return one.0.clone();
        }
        let mut map: std::collections::BTreeMap<u64, &[u8]> = std::collections::BTreeMap::new();
        for d in chain {
            let (ps, count) = d.header();
            let sub = ps / DELTA_BLOCK;
            for rec in d.0[16..].chunks_exact(4 + ps).take(count) {
                let idx = u32::from_le_bytes(rec[..4].try_into().unwrap()) as u64;
                for (s, data) in rec[4..].chunks_exact(DELTA_BLOCK).enumerate() {
                    map.insert(idx * sub as u64 + s as u64, data);
                }
            }
        }
        let mut out = Vec::with_capacity(16 + map.len() * (4 + DELTA_BLOCK));
        out.extend_from_slice(DELTA_MAGIC);
        out.extend_from_slice(&(DELTA_BLOCK as u32).to_le_bytes());
        out.extend_from_slice(&(map.len() as u32).to_le_bytes());
        for (idx, data) in map {
            // (An index past u32 is past any guest's RAM; keep it out of bounds.)
            out.extend_from_slice(&u32::try_from(idx).unwrap_or(u32::MAX).to_le_bytes());
            out.extend_from_slice(data);
        }
        out
    }
}

/// Write guest RAM to a new file, leaving holes where it is zero.
pub fn write_sparse(path: &Path, ram: &[u8]) -> Result<(), String> {
    let f = create_sparse(path, ram.len())?;
    write_sparse_to(&f, ram).map_err(|e| format!("write {}: {e}", path.display()))
}

/// A new file of `len` zeros that takes no space yet.
pub fn create_sparse(path: &Path, len: usize) -> Result<File, String> {
    let f = File::create(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    f.set_len(len as u64).map_err(|e| format!("create {}: {e}", path.display()))?;
    Ok(f)
}

pub fn write_sparse_to(f: &File, ram: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;
    const CHUNK: usize = 64 * 1024;
    for (i, c) in ram.chunks(CHUNK).enumerate() {
        if c.iter().any(|b| *b != 0) {
            f.write_all_at(c, (i * CHUNK) as u64)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn written_pages_are_those_changed_since_mapping() {
        let ps = host_page_size();
        let path = std::env::temp_dir().join(format!("pataka_written_{}", std::process::id()));
        std::fs::write(&path, vec![7u8; ps * 4]).unwrap();
        let file = File::open(&path).unwrap();
        let mut ram = GuestMemory::map_cow_file(&file, ps * 4).unwrap();
        assert_eq!(ram.as_slice().iter().map(|b| *b as usize).sum::<usize>(), 7 * ps * 4); // read, not written
        ram.as_mut_slice()[ps * 2] = 1;
        // (macOS does not flag a page just written by this process; there `DirtyTracker`
        // finds what changed and this only feeds statistics.)
        #[cfg(not(target_os = "macos"))]
        assert_eq!(written_pages(ram.ptr, 4).unwrap(), [false, false, true, false]);
        std::fs::remove_file(&path).unwrap();
        // A swapped-out private page counts, a page of the file or no page does not.
        let bit = |b: u32| 1u64 << b;
        assert_eq!([bit(63), bit(62), bit(63) | bit(61), 0].map(pagemap_written), [true, true, false, false]);
    }

    #[test]
    fn sparse_delta_restores_only_dirty_pages() {
        let ps = host_page_size();
        let mut modified = GuestMemory::alloc_anon(ps * 4).unwrap();
        modified.as_mut_slice()[ps..ps + 8].copy_from_slice(b"DIRTY_P1");
        modified.as_mut_slice()[ps * 3..ps * 3 + 8].copy_from_slice(b"DIRTY_P3");

        // Deltas saved by older versions have blocks as large as a page.
        let page = |i: usize| (i as u32, modified.as_slice()[i * ps..(i + 1) * ps].to_vec());
        let delta = SparseDelta { page_size: ps, pages: vec![page(1), page(3)] };
        let bytes = delta.to_bytes();
        let loaded = SparseDelta::from_bytes(&bytes).unwrap();
        // Split into smaller blocks, and refused when cut short.
        let one = PackedDelta::new(bytes.clone()).unwrap();
        assert_eq!(one.dirty_bytes(), 2 * ps);
        assert_eq!(SparseDelta::from_bytes(&PackedDelta::merge(&[&one, &one])).unwrap().pages.len(), 2 * ps / DELTA_BLOCK);
        for n in [0, 7, 15, 16, bytes.len() - 1] {
            assert!(PackedDelta::new(bytes[..n].to_vec()).is_err());
        }

        let mut target = GuestMemory::alloc_anon(ps * 4).unwrap();
        loaded.apply(&mut target).unwrap();
        assert_eq!(&target.as_slice()[ps..ps + 8], b"DIRTY_P1");
        assert_eq!(&target.as_slice()[ps * 3..ps * 3 + 8], b"DIRTY_P3");
        assert_eq!(&target.as_slice()[0..8], &[0u8; 8]);
    }

    #[test]
    fn dirty_tracker_stores_only_changed_blocks_and_chain_replays() {
        let ps = host_page_size();
        let base = GuestMemory::alloc_anon(ps * 8).unwrap();
        let mut ram = GuestMemory::alloc_anon(ps * 8).unwrap();

        // Turn 1: write 8 bytes in page 2 and 2 KiB spanning two blocks in page 5.
        let mut t = DirtyTracker::new(ram.len(), false);
        assert!(t.note_write(2, ram.as_slice()));
        assert!(!t.note_write(2, ram.as_slice()));
        ram.as_mut_slice()[2 * ps + 10..2 * ps + 18].copy_from_slice(b"turn-one");
        t.note_write(5, ram.as_slice());
        for b in &mut ram.as_mut_slice()[5 * ps + 512..5 * ps + 2560] {
            *b = 0xAB;
        }
        let (d1, _) = t.checkpoint(ram.as_slice(), &[]);
        assert_eq!(d1.page_size, DELTA_BLOCK);
        assert_eq!(d1.pages.len(), 1 + 3, "one block in page 2, three in page 5");

        // Turn 2: page 2 written back to the same bytes (no change) plus a new block.
        assert!(!t.note_write(2, ram.as_slice()), "still tracked");
        ram.as_mut_slice()[2 * ps + 10..2 * ps + 18].copy_from_slice(b"turn-one");
        ram.as_mut_slice()[2 * ps + 3072..2 * ps + 3076].copy_from_slice(b"two!");
        let (d2, _) = t.checkpoint(ram.as_slice(), &[]);
        assert_eq!(d2.pages.len(), 1);
        assert_eq!(d2.pages.len(), 1);

        // Page 2 changes in the last of many turns; page 5 stays idle and is let go once.
        let mut dropped = Vec::new();
        for i in 0..=KEEP_TURNS {
            ram.as_mut_slice()[2 * ps] = i;
            dropped.extend(t.checkpoint(ram.as_slice(), &[]).1);
        }
        assert_eq!((dropped.as_slice(), &t.pages()[..]), (&[5u32][..], &[2u32][..]));
        ram.as_mut_slice()[2 * ps] = 0;
        assert_eq!(t.checkpoint(ram.as_slice(), &[]).0.pages.len(), 1);

        // A VM fresh from the base snapshot gives the same delta without any pre-image.
        let mut f = DirtyTracker::new(ram.len(), true);
        for p in [5, 7, 2] {
            assert!(f.note_write(p, ram.as_slice()));
        }
        let (whole, dropped) = f.checkpoint(ram.as_slice(), base.as_slice());
        assert_eq!((dropped, f.pages()), (vec![7], vec![5, 2]));
        let packed = [&d1, &d2].map(|d| PackedDelta::new(d.to_bytes()).unwrap());
        let merged = SparseDelta::from_bytes(&PackedDelta::merge(&[&packed[0], &packed[1]])).unwrap();
        assert_eq!(whole.pages, merged.pages);
        ram.as_mut_slice()[5 * ps] ^= 1;
        assert_eq!(f.checkpoint(ram.as_slice(), base.as_slice()).0.pages.len(), 1);
        ram.as_mut_slice()[5 * ps] ^= 1;

        // Replaying base + d1 + d2 reproduces the RAM; so does the merged chain.
        let mut replay = GuestMemory::alloc_anon(ps * 8).unwrap();
        replay.as_mut_slice().copy_from_slice(base.as_slice());
        d1.apply(&mut replay).unwrap();
        d2.apply(&mut replay).unwrap();
        assert_eq!(replay.as_slice(), ram.as_slice());
        let mut replay2 = GuestMemory::alloc_anon(ps * 8).unwrap();
        merged.apply(&mut replay2).unwrap();
        assert_eq!(replay2.as_slice(), ram.as_slice());

        // The untracked path finds the same difference against base + d1. (macOS mincore
        // flags only file-backed copy-on-write pages as modified, so check it on Linux.)
        #[cfg(not(target_os = "macos"))]
        {
        let mut known: KnownBlocks = d1.pages.iter().cloned().collect();
        let inc = SparseDelta::extract_incremental(&ram, &base, &mut known);
        assert!(SparseDelta::extract_incremental(&ram, &base, &mut known).pages.is_empty());
        let inc_blocks: Vec<u32> = inc.pages.iter().map(|(i, _)| *i).collect();
        let d2_blocks: Vec<u32> = d2.pages.iter().map(|(i, _)| *i).collect();
        assert_eq!(inc_blocks, d2_blocks);
        }
    }
}
