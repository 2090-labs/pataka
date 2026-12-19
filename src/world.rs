use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use crate::arena::{
    apply_workspace_changes_checked, bundle_fingerprints, compute_unified_diff,
    compute_workspace_diff, pack_workspace, OvlChanges, TaskOutput, FLAG_KEEP_ALIVE,
    FLAG_UNPACK_WS, IN_BUNDLE_MAX, MODE_PYTHON, MODE_SHELL, MODE_TUNNEL,
};
use crate::hostfs::MountTable;
use crate::json::{self, obj, Json};
use crate::mem::PackedDelta;
use crate::net_proxy::{replay_staged_call, DbConns, NetConfig, NetPolicy, NetProxy, NetReceipt, SecretRule, StagedHttpCall};
use crate::queue::{Permit, Permits, Place, Queue};
use crate::store::{decode_checkpoint, encode_checkpoint, Save, SaveError, Store};
use crate::vm::{Done, Run, Spares, Stopper, Vm};

#[derive(Clone)]
pub struct Checkpoint {
    pub id: u64,
    pub parent: Option<u64>,
    pub label: Option<String>,
    /// CPU state, as the VM process gave it: never looked into here. None for the base
    /// snapshot, and for a turn's checkpoint until `settle` has taken it.
    pub cpu: Option<Arc<Vec<u8>>>,
    /// Memory blocks that changed since `parent` (None for the base snapshot).
    /// Restoring a checkpoint replays the deltas from the root down to it.
    pub delta: Option<Arc<PackedDelta>>,
    pub files: BTreeMap<String, Vec<u8>>,
    /// Lazily mounted workspace: every change since mount (the overlay upper layer).
    pub ovl: Option<OvlChanges>,
    pub ovl_truncated: bool,
}

#[derive(Clone, Default)]
pub struct World {
    pub name: String,
    pub ws_dir: Option<PathBuf>,
    pub head_ckpt: u64,
    pub prev_ckpt: u64,
    pub last_good_ckpt: u64,
    pub last_crash_ckpt: Option<u64>,
    pub tags: BTreeMap<String, u64>,
    pub initialized_ws: bool,
    pub base_bundle: Arc<Vec<u8>>,
    pub base_hashes: Arc<BTreeMap<String, u64>>,
    pub outbox: Vec<StagedHttpCall>,
    pub turns: u64,
    /// Host mount id of the workspace, when it is mounted lazily (FUSE + overlay).
    pub lazy_mount: Option<u64>,
    /// `host:port` the world's guest 127.0.0.1:5432 reaches (its database branch).
    pub db: Option<String>,
    /// The database was made for this world by Forkbase (a run): forks get their own run.
    pub db_forkbase: bool,
    /// The URL code in the world should use (host is the guest's 127.0.0.1:5432).
    pub db_url: Option<String>,
    db_conns: DbConns,
    /// The world as it was before its last turn, while that turn's checkpoint is not taken
    /// yet. Saved in its place, and what is left if the checkpoint cannot be taken.
    before: Option<Box<World>>,
    /// Why the last turn was undone after its reply, until the next call hears of it.
    lost: Option<String>,
}

impl World {
    fn new(name: &str) -> Self {
        Self { name: name.to_string(), tags: BTreeMap::from([("base".to_string(), 0)]), ..Default::default() }
    }
}

/// Forkbase server that hands out a database branch (an agent run) per world.
#[derive(Clone)]
pub struct ForkbaseCfg {
    pub url: String,
    /// An agent token (`fba_`), or the service key together with `agent`.
    pub key: String,
    pub agent: Option<String>,
}

/// The worlds, their checkpoints and their VMs. Every call may come from any thread.
///
/// Whoever works on a world holds a `Ticket` for it, so nobody else changes that world
/// meanwhile. `state` is locked only to look things up and write them down, never while a
/// guest runs. Each world has a VM process of its own (`vm.rs`), kept between turns.
pub struct WorldManager {
    ws_dir: Option<PathBuf>,
    snap_dir: PathBuf,
    /// The image's environment (see `image::Base`).
    image_env: String,
    /// How many mounts came with the snapshot; those of workspaces follow them.
    image_mounts: usize,
    mounts: MountTable,
    policy: NetPolicy,
    shadow_writes: bool,
    secrets: Vec<SecretRule>,
    /// How many outward writes were held back so far.
    staged: Arc<AtomicU64>,
    /// Mount workspaces lazily (default) instead of copying them in as bundles.
    lazy_ws: bool,
    forkbase: Option<ForkbaseCfg>,
    queue: Queue,
    permits: Arc<Permits>,
    spares: Arc<Spares>,
    state: Mutex<State>,
    /// Where worlds are saved (`--state`). Locked before `state`, never after it.
    store: Mutex<Option<Store>>,
    /// The folder and the last error of `store`.
    saving: OnceLock<(PathBuf, SaveError)>,
    /// The snapshot's checksum, which saved worlds name.
    snapshot: OnceLock<String>,
}

#[derive(Default)]
struct State {
    next_ckpt_id: u64,
    checkpoints: BTreeMap<u64, Arc<Checkpoint>>,
    worlds: BTreeMap<String, World>,
    /// VMs of worlds that run nothing right now.
    vms: BTreeMap<String, Parked>,
    running: BTreeMap<String, Stopper>,
    /// Worlds about to be deleted by force.
    doomed: BTreeSet<String>,
    /// Something changed since the last save.
    unsaved: bool,
}

/// A world's VM between turns.
struct Parked {
    vm: Vm,
    /// Checkpoint whose state it holds.
    at: u64,
    /// That checkpoint has still to be taken from it (see `settle`).
    unfinished: bool,
    /// Preview traffic has run in it since `at`.
    soft: bool,
    /// When that first changed something.
    soft_since: Option<Instant>,
    used: Instant,
    permit: Permit,
}

/// Leave to work on some worlds. Dropping it takes the checkpoints of turns they ran, saves
/// them, and lets the next call in. So answer first and drop it afterwards.
pub struct Ticket<'a> {
    mgr: &'a WorldManager,
    place: Place<'a>,
}

impl Ticket<'_> {
    /// Wait for earlier calls on the same worlds to end.
    pub fn wait(&self) -> Result<(), String> {
        self.place.wait()
    }
}

impl Drop for Ticket<'_> {
    fn drop(&mut self) {
        for w in &self.place.names {
            self.mgr.settle(w);
        }
    }
}

/// Preview traffic is checkpointed, and so saved, at most this long after it arrived.
const SOFT_SAVE: Duration = Duration::from_secs(5);
/// The no-op command that checkpoints it.
const SOFT_CMD: &[u8] = b":";

/// One turn, before it is known which VM runs it.
struct Turn<'a> {
    at: u64,
    mode: u64,
    cmd: &'a [u8],
    bundle: &'a [u8],
    pin_as: Option<u64>,
    soft: bool,
    /// The guest stays up for another turn.
    keep_alive: bool,
}

impl State {
    fn world(&self, name: &str) -> Result<&World, String> {
        self.worlds.get(name).ok_or_else(|| format!("unknown world '{name}'"))
    }

    fn world_mut(&mut self, name: &str) -> Result<&mut World, String> {
        self.worlds.get_mut(name).ok_or_else(|| format!("unknown world '{name}'"))
    }

    fn checkpoint(&self, id: u64) -> Result<&Arc<Checkpoint>, String> {
        self.checkpoints.get(&id).ok_or_else(|| format!("missing checkpoint #{id}"))
    }

    /// Deltas from the root to `id`, oldest first.
    fn chain(&self, id: u64) -> Result<Vec<Arc<PackedDelta>>, String> {
        let mut out = Vec::new();
        let mut cur = Some(id);
        while let Some(c) = cur {
            let ck = self.checkpoint(c)?;
            out.extend(ck.delta.clone());
            cur = ck.parent.filter(|p| *p < c); // parents are older
        }
        out.reverse();
        Ok(out)
    }

    /// Bytes held by every stored checkpoint delta.
    fn stored_delta_bytes(&self) -> usize {
        self.checkpoints
            .values()
            .filter_map(|c| c.delta.as_ref())
            .map(|d| d.dirty_bytes())
            .sum()
    }

    /// Drop checkpoints no world can reach any more (not a head, tag, prev, last good,
    /// last crash, nor an ancestor of one). Returns how many were dropped.
    fn gc(&mut self) -> usize {
        let mut roots: Vec<u64> = vec![0];
        for w in self.worlds.values().flat_map(|w| [Some(w), w.before.as_deref()]).flatten() {
            roots.extend([w.head_ckpt, w.prev_ckpt, w.last_good_ckpt]);
            roots.extend(w.last_crash_ckpt);
            roots.extend(w.tags.values().copied());
        }
        let mut live = BTreeSet::new();
        for r in roots {
            let mut cur = Some(r);
            while let Some(c) = cur {
                if !live.insert(c) {
                    break;
                }
                cur = self.checkpoints.get(&c).and_then(|ck| ck.parent);
            }
        }
        let before = self.checkpoints.len();
        self.checkpoints.retain(|id, _| live.contains(id));
        before - self.checkpoints.len()
    }
}

impl Drop for WorldManager {
    fn drop(&mut self) {
        self.close(None);
    }
}

impl WorldManager {
    /// `vms`: how many VMs worlds may keep or run at once.
    pub fn open(
        snap_dir: &Path,
        ws_dir: Option<&Path>,
        allow_net_raw: &str,
        shadow_writes: bool,
        secrets: Vec<SecretRule>,
        vms: usize,
    ) -> Result<Self, String> {
        let image = crate::image::of_snapshot(snap_dir)?;
        let spares = Spares::new(snap_dir);
        spares.add()?;
        let base = Checkpoint {
            id: 0,
            parent: None,
            label: Some("base".to_string()),
            cpu: None,
            delta: None,
            files: BTreeMap::new(),
            ovl: None,
            ovl_truncated: false,
        };
        // 'main' is there from the start; its workspace is looked at on its first turn.
        let main = World { ws_dir: ws_dir.map(Path::to_path_buf), ..World::new("main") };
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Ok(Self {
            ws_dir: ws_dir.map(Path::to_path_buf),
            snap_dir: snap_dir.to_path_buf(),
            image_env: image.env,
            image_mounts: image.mounts.all().len(),
            mounts: image.mounts,
            policy: NetPolicy::from_arg(allow_net_raw),
            shadow_writes,
            secrets,
            staged: Arc::default(),
            lazy_ws: std::env::var("PATAKA_WS_MODE").map(|v| v != "bundle").unwrap_or(true),
            forkbase: match (var("PATAKA_FORKBASE_URL"), var("PATAKA_FORKBASE_KEY")) {
                (Some(url), Some(key)) => Some(ForkbaseCfg { url, key, agent: var("PATAKA_FORKBASE_AGENT") }),
                _ => None,
            },
            queue: Queue::default(),
            permits: Permits::new(vms),
            spares,
            state: Mutex::new(State {
                next_ckpt_id: 1,
                checkpoints: BTreeMap::from([(0, Arc::new(base))]),
                worlds: BTreeMap::from([("main".to_string(), main)]),
                ..Default::default()
            }),
            store: Mutex::new(None),
            saving: OnceLock::new(),
            snapshot: OnceLock::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Take a place in the queue for a call on these worlds, at once and in order of arrival.
    pub fn ticket(&self, worlds: Vec<String>) -> Ticket<'_> {
        Ticket { mgr: self, place: self.queue.enter(worlds) }
    }

    // --- VMs ---

    /// The VM of `world`, parked at checkpoint `at`, or else a new one at the snapshot.
    fn vm_at(&self, world: &str, at: u64) -> Result<Parked, String> {
        let old = self.lock().vms.remove(world);
        let permit = match old {
            Some(mut p) => match p.vm.alive() {
                true if p.at == at => return Ok(p),
                _ => p.permit,
            },
            None => self.permit(world)?,
        };
        Ok(Parked::new(self.spares.take()?, permit))
    }

    /// Leave for one more VM. If there are too many, the one idle for longest goes: its world
    /// is whole without it. Waits while all of them are busy.
    fn permit(&self, world: &str) -> Result<Permit, String> {
        let mut wait = Duration::ZERO;
        loop {
            if let Some(p) = self.permits.take(wait) {
                return Ok(p);
            }
            let mut g = self.lock();
            if g.doomed.contains(world) {
                return Err(format!("world '{world}' is being deleted"));
            }
            let mut idle: Vec<_> = g.vms.iter().filter(|(_, p)| !p.unfinished).map(|(w, p)| (p.soft_since.is_some(), p.used, w.clone())).collect();
            idle.sort();
            let Some((soft, _, w)) = idle.into_iter().next() else {
                wait = Duration::from_millis(50);
                continue;
            };
            if !soft {
                let old = g.vms.remove(&w);
                drop(g);
                drop(old);
                continue;
            }
            drop(g);
            // Preview traffic has changed it: record that first, unless someone is using it.
            wait = Duration::from_millis(50);
            if let Some(place) = self.queue.try_enter(&w) {
                let t = Ticket { mgr: self, place };
                if let Err(e) = self.flush_soft(&w) {
                    eprintln!("pataka: saving preview changes of '{w}': {e}");
                }
                drop(t);
            }
        }
    }

    /// Run one turn of `w` in `p`. After an error, `p` must be dropped.
    fn run(&self, w: &World, p: &mut Parked, t: Turn, net: NetConfig, env: &str) -> Result<(Done, NetReceipt), String> {
        let saved = if p.at == t.at {
            None
        } else {
            let (cpu, chain) = {
                let g = self.lock();
                (g.checkpoint(t.at)?.cpu.clone(), g.chain(t.at)?)
            };
            let chain: Vec<&PackedDelta> = chain.iter().map(Arc::as_ref).collect();
            Some((cpu.ok_or_else(|| format!("checkpoint #{} was never finished", t.at))?, PackedDelta::merge(&chain)))
        };
        let stopper = p.vm.stopper()?;
        {
            let mut g = self.lock();
            if g.doomed.contains(&w.name) {
                return Err(format!("world '{}' is being deleted", w.name));
            }
            g.running.insert(w.name.clone(), stopper);
        }
        let mut host = NetProxy::from_config(&net);
        let r = p.vm.run(
            &Run {
                at: t.at,
                restore: saved.as_ref().map(|(c, d)| (c.as_slice(), d.as_slice())),
                mode: t.mode,
                flags: turn_flags(w, &t),
                cmd: t.cmd,
                bundle: t.bundle,
                env,
                pin_as: t.pin_as,
                soft: t.soft,
            },
            &mut host,
        );
        let mut g = self.lock();
        g.running.remove(&w.name);
        if r.is_err() && g.doomed.contains(&w.name) {
            return Err(format!("world '{}' was deleted while this ran", w.name));
        }
        p.at = t.pin_as.unwrap_or(t.at);
        p.used = Instant::now();
        Ok((r?, host.receipt))
    }

    /// What the guest of `w` may reach: its own workspace, the image's files, its database.
    fn net(&self, w: &World) -> NetConfig {
        NetConfig {
            policy: Some(self.policy.clone()),
            shadow_writes: self.shadow_writes,
            secrets: self.secrets.clone(),
            staged: Arc::clone(&self.staged),
            db_upstream: w.db.clone(),
            db_conns: Arc::clone(&w.db_conns),
            ..self.files_of(w)
        }
    }

    /// The files of `w` and no network.
    fn files_of(&self, w: &World) -> NetConfig {
        NetConfig {
            mounts: self.mounts.clone(),
            image_mounts: Some(self.image_mounts),
            workspace: w.lazy_mount.unwrap_or(0),
            ..NetConfig::new(NetPolicy::DenyAll)
        }
    }

    fn env_of(&self, w: &World) -> String {
        match &w.db_url {
            Some(u) => format!("{}DATABASE_URL={u}\n", self.image_env),
            None => self.image_env.clone(),
        }
    }

    /// Take the checkpoint of the turn `world` ran last, if that is still to do, and save.
    fn settle(&self, world: &str) {
        let todo = {
            let mut g = self.lock();
            match g.vms.get(world) {
                Some(p) if p.unfinished => g.vms.remove(world),
                _ => None,
            }
        };
        if let Some(mut p) = todo {
            let r = p.vm.finish(p.at);
            let mut g = self.lock();
            let g = &mut *g;
            g.unsaved = true; // another call may have saved since the turn, without this checkpoint
            let w = g.worlds.get_mut(world);
            match (r, g.checkpoints.get_mut(&p.at)) {
                (Ok((cpu, delta)), Some(ck)) => {
                    let ck = Arc::make_mut(ck);
                    (ck.cpu, ck.delta) = (Some(Arc::new(cpu)), Some(Arc::new(delta)));
                    if let Some(w) = w {
                        w.before = None;
                    }
                    p.unfinished = false;
                    g.vms.insert(world.to_string(), p);
                }
                (r, _) => {
                    let why = r.err().unwrap_or_else(|| "its checkpoint is gone".to_string());
                    if let Some(w) = w {
                        if let Some(b) = w.before.take() {
                            let turn = w.turns;
                            *w = *b;
                            w.lost = Some(format!(
                                "turn {turn} of world '{world}' was undone after its reply ({why}); the world is back at ckpt #{}",
                                w.head_ckpt
                            ));
                            eprintln!("pataka: {}", w.lost.as_ref().unwrap());
                        }
                    }
                    g.gc();
                }
            }
        }
        self.save();
    }

    /// Get `worlds` ready for a call that looks at them or moves them: what preview traffic
    /// changed becomes a checkpoint first.
    pub fn flush(&self, worlds: &[String]) -> Result<(), String> {
        worlds.iter().try_for_each(|w| self.flush_soft(w))
    }

    fn flush_soft(&self, world: &str) -> Result<(), String> {
        {
            let mut g = self.lock();
            let Some(p) = g.vms.get_mut(world).filter(|p| p.soft) else { return Ok(()) };
            p.soft_since = None; // if this fails, wait for more traffic before trying again
        }
        self.exec_in_world(world, None, MODE_SHELL, SOFT_CMD)?;
        self.settle(world);
        Ok(())
    }

    /// When preview traffic in `world` should next be checkpointed, if worlds are saved.
    pub fn soft_due(&self, world: &str) -> Option<Instant> {
        self.saving.get()?;
        self.lock().vms.get(world)?.soft_since.map(|t| t + SOFT_SAVE)
    }

    /// `world` has a VM, so a turn costs no restore.
    pub fn is_hot(&self, world: &str) -> bool {
        self.lock().vms.contains_key(world)
    }

    // --- Saving ---

    /// Keep the worlds in `dir`, starting with those already there.
    pub fn use_state(&self, dir: &Path) -> Result<(), String> {
        if !self.lazy_ws {
            return Err("--state does not work with PATAKA_WS_MODE=bundle".into());
        }
        let state = self.snap_dir.join("snap.state");
        let cpu = fs::read(&state).map_err(|e| format!("read {}: {e}", state.display()))?;
        let snapshot = self.snapshot.get_or_init(|| format!("{:016x}", crate::store::checksum(&cpu)));
        let mut at = self.store.lock().unwrap();
        let (mut store, loaded) = Store::open(dir, snapshot)?;
        match loaded {
            Some(l) => self.load_worlds(&mut store, l).map_err(|e| format!("{}: {e}", dir.display()))?,
            None => self.mounts.restore(Vec::new(), Vec::new())?,
        }
        let _ = self.saving.set((store.dir().to_path_buf(), store.error()));
        *at = Some(store);
        Ok(())
    }

    fn load_worlds(&self, store: &mut Store, l: crate::store::Loaded) -> Result<(), String> {
        let ix = &l.index;
        let num = |j: &Json, k: &str| j.get(k).and_then(Json::as_i64).map(|n| n as u64).ok_or_else(|| format!("worlds.json: no {k}"));
        let text = |j: &Json, k: &str| j.get(k).and_then(Json::as_str).map(str::to_string);
        let list = |j: &Json, k: &str| j.get(k).and_then(Json::as_arr).map(<[Json]>::to_vec).unwrap_or_default();

        // Mount ids are baked into guest memory: the image's own come first, as when saved.
        if num(ix, "image_mounts")? != self.image_mounts as u64 {
            return Err("saved with another version of this image".into());
        }
        let dirs = list(ix, "mounts").iter().map(|m| PathBuf::from(m.as_str().unwrap_or(""))).collect();
        self.mounts.restore(dirs, l.seen)?;
        let mut g = self.lock();
        let g = &mut *g;
        g.next_ckpt_id = num(ix, "next_checkpoint")?;
        self.staged.store(num(ix, "next_staged")?.saturating_sub(1), Ordering::Relaxed);

        // Parents have lower ids than their children.
        let mut tree = BTreeMap::new();
        for c in list(ix, "checkpoints") {
            let ids: Vec<u64> = c.as_arr().unwrap_or_default().iter().filter_map(Json::as_i64).map(|n| n as u64).collect();
            let [id, parent] = ids[..] else { return Err("worlds.json: bad checkpoint list".into()) };
            tree.insert(id, parent);
        }
        for (&id, parent) in &tree {
            let read = match g.checkpoints.get(parent) {
                Some(p) => store.read_checkpoint(id).and_then(|b| decode_checkpoint(&b, p)),
                None => Err(format!("needs checkpoint #{parent}")),
            };
            match read {
                Ok(ck) => drop(g.checkpoints.insert(id, Arc::new(ck))),
                Err(e) => {
                    eprintln!("pataka: checkpoint #{id} is lost: {e}");
                    store.set_aside(id);
                    g.unsaved = true;
                }
            }
        }

        let have = |id: u64| g.checkpoints.contains_key(&id);
        // The nearest checkpoint before `id` that is still there.
        let near = |mut id: u64| {
            while !have(id) {
                id = tree.get(&id).copied().unwrap_or(0);
            }
            id
        };
        let main_ws = self.ws_dir.clone();
        for j in list(ix, "worlds") {
            let name = text(&j, "name").ok_or("worlds.json: a world has no name")?;
            let (was, ready) = (num(&j, "head")?, j.get("ready").and_then(Json::as_bool).unwrap_or(false));
            let head = near(was);
            if head != was {
                eprintln!("pataka: world '{name}' goes back from checkpoint #{was} to #{head}");
            }
            let tags = match j.get("tags") {
                Some(Json::Obj(t)) => t.iter().filter_map(|(k, v)| Some((k.clone(), v.as_i64()? as u64))).filter(|(_, id)| have(*id)).collect(),
                _ => BTreeMap::new(),
            };
            let mut ws_dir = text(&j, "workspace").map(PathBuf::from);
            let ready = ready && head != 0;
            if name == "main" {
                let given = main_ws.as_deref().and_then(|d| fs::canonicalize(d).ok());
                if !ready {
                    ws_dir = main_ws.clone().or(ws_dir);
                } else if given.is_some() && given != ws_dir.as_deref().and_then(|d| fs::canonicalize(d).ok()) {
                    eprintln!("pataka: world 'main' keeps the workspace it was saved with ({}); rewind it to 'base' to change that",
                        ws_dir.as_deref().unwrap_or(Path::new("none")).display());
                }
            }
            let w = World {
                ws_dir,
                head_ckpt: head,
                prev_ckpt: near(num(&j, "prev")?),
                last_good_ckpt: near(num(&j, "good")?),
                last_crash_ckpt: num(&j, "crash").ok().filter(|id| have(*id)),
                tags,
                initialized_ws: ready,
                outbox: list(&j, "outbox").iter().map(StagedHttpCall::from_json).collect::<Option<_>>().ok_or("worlds.json: bad outbox")?,
                turns: num(&j, "turns")?,
                lazy_mount: num(&j, "mount").ok(),
                db: text(&j, "db"),
                db_forkbase: j.get("db_forkbase").and_then(Json::as_bool).unwrap_or(false),
                db_url: text(&j, "db_url"),
                name: name.clone(),
                ..Default::default()
            };
            g.worlds.insert(name, w);
        }
        Ok(())
    }

    fn index_json(&self, g: &State) -> Json {
        let num = |n: u64| Json::Num(n as f64);
        let text = |s: &Option<String>| s.clone().map_or(Json::Null, Json::Str);
        let mounts = self.mounts.all().into_iter().skip(self.image_mounts);
        let worlds = g.worlds.values().map(|w| {
            let w = w.before.as_deref().unwrap_or(w);
            obj(vec![
                ("name", Json::Str(w.name.clone())),
                ("workspace", text(&w.ws_dir.as_ref().map(|d| std::path::absolute(d).unwrap_or_else(|_| d.clone()).to_string_lossy().into_owned()))),
                ("head", num(w.head_ckpt)),
                ("prev", num(w.prev_ckpt)),
                ("good", num(w.last_good_ckpt)),
                ("crash", w.last_crash_ckpt.map_or(Json::Null, num)),
                ("tags", Json::Obj(w.tags.iter().map(|(k, v)| (k.clone(), num(*v))).collect())),
                ("ready", Json::Bool(w.initialized_ws)),
                ("turns", num(w.turns)),
                ("mount", w.lazy_mount.map_or(Json::Null, num)),
                ("db", text(&w.db)),
                ("db_forkbase", Json::Bool(w.db_forkbase)),
                ("db_url", text(&w.db_url)),
                ("outbox", Json::Arr(w.outbox.iter().map(StagedHttpCall::to_json).collect())),
            ])
        });
        obj(vec![
            ("format", Json::Num(1.0)),
            ("snapshot", Json::Str(self.snapshot.get().cloned().unwrap_or_default())),
            ("next_checkpoint", num(g.next_ckpt_id)),
            ("next_staged", num(self.staged.load(Ordering::Relaxed) + 1)),
            ("image_mounts", num(self.image_mounts as u64)),
            ("mounts", Json::Arr(mounts.map(|p| Json::Str(p.to_string_lossy().into_owned())).collect())),
            (
                "checkpoints",
                Json::Arr(g.checkpoints.values().filter(|c| c.cpu.is_some()).filter_map(|c| Some(Json::Arr(vec![num(c.id), num(c.parent?)]))).collect()),
            ),
            ("worlds", Json::Arr(worlds.collect())),
        ])
    }

    /// Hand what changed to the save thread. A checkpoint that is not taken yet stays out, and
    /// its world is saved as it was before.
    fn save(&self) {
        let mut at = self.store.lock().unwrap();
        let Some(store) = at.as_mut() else { return };
        let (index, new, gone, seen) = {
            let mut g = self.lock();
            if !std::mem::take(&mut g.unsaved) {
                return;
            }
            let new: Vec<_> = g
                .checkpoints
                .values()
                .filter(|c| c.cpu.is_some() && !store.saved.contains(&c.id))
                .map(|c| (Arc::clone(c), c.parent.and_then(|p| g.checkpoints.get(&p)).cloned()))
                .collect();
            let gone: Vec<u64> = store.saved.iter().filter(|id| !g.checkpoints.contains_key(id)).copied().collect();
            // Files are first seen during turns: those of a turn still running come along early.
            (self.index_json(&g), new, gone, self.mounts.take_unsaved())
        };
        for id in &gone {
            store.saved.remove(id);
        }
        store.saved.extend(new.iter().map(|(c, _)| c.id));
        let checkpoints = new.iter().map(|(c, parent)| (c.id, encode_checkpoint(c, parent.as_deref()))).collect();
        store.save(Save { index: Some(index.encode()), checkpoints, gone, seen, ..Default::default() });
    }

    /// Take the last checkpoints of `worlds` and wait until every change so far is on disk.
    /// Without `--state` there is nothing to wait for.
    pub fn sync(&self, worlds: &[String]) -> Result<(), String> {
        for w in worlds {
            self.settle(w);
        }
        self.save();
        let written = self.store.lock().unwrap().as_ref().map(Store::written);
        written.map_or(Ok(()), |w| w.recv().unwrap_or_else(|_| Err("the save thread is gone".to_string())))
    }

    /// The folder worlds are saved in, and why saving fails if it does.
    pub fn state(&self) -> Option<(&Path, Option<String>)> {
        self.saving.get().map(|(d, e)| (d.as_path(), e.lock().unwrap().clone()))
    }

    /// Take no more calls, let those under way end (those not done by `until` are cut off and
    /// leave their worlds as they were), save, and end every VM.
    pub fn close(&self, until: Option<Instant>) {
        self.queue.close();
        if !self.queue.wait_empty(until) {
            self.lock().running.values().for_each(Stopper::stop);
            self.queue.wait_empty(Some(Instant::now() + Duration::from_secs(1)));
        }
        let saving = self.store.lock().unwrap().is_some();
        if saving {
            let soft: Vec<String> = self.lock().vms.iter().filter(|(_, p)| p.soft_since.is_some()).map(|(w, _)| w.clone()).collect();
            if let Err(e) = self.flush(&soft) {
                eprintln!("pataka: the last changes were not saved: {e}");
            }
            self.save();
            *self.store.lock().unwrap() = None;
        }
        let vms = std::mem::take(&mut self.lock().vms);
        drop(vms);
        self.spares.clear();
    }

    // --- Worlds ---

    /// Every world, for an agent that comes back to them.
    pub fn list_worlds(&self) -> String {
        let mut s = String::new();
        for w in self.lock().worlds.values() {
            let tags: Vec<String> = w.tags.iter().map(|(k, v)| format!("{k}=#{v}")).collect();
            s.push_str(&format!("{}: ckpt #{}, {} turns, tags {}", w.name, w.head_ckpt, w.turns, tags.join(" ")));
            if let Some(d) = &w.ws_dir {
                s.push_str(&format!(", workspace {}", d.display()));
            }
            s.push('\n');
        }
        match self.state() {
            Some((d, None)) => s.push_str(&format!("Saved in {}\n", d.display())),
            Some((_, Some(e))) => s.push_str(&format!("NOT being saved: {e}\n")),
            None => s.push_str("Kept in memory only: they end with this process\n"),
        }
        s
    }

    /// Forget a world. Its checkpoints go too, unless another world builds on them.
    pub fn delete_world(&self, name: &str) -> Result<String, String> {
        if name == "main" {
            return Err("world 'main' cannot be deleted; rewind it to 'base' to start over".into());
        }
        let mut g = self.lock();
        g.doomed.remove(name);
        let vm = g.vms.remove(name);
        g.worlds.remove(name).ok_or_else(|| format!("unknown world '{name}'"))?;
        g.unsaved = true;
        let n = g.gc();
        drop(g);
        drop(vm);
        Ok(format!("Deleted world '{name}' and {n} checkpoints only it used"))
    }

    /// Stop what `name` is running, and what waits for it, ahead of `delete_world`.
    pub fn doom(&self, name: &str) {
        if name == "main" || !self.lock().worlds.contains_key(name) {
            return;
        }
        let busy = self.queue.with(name);
        let mut g = self.lock();
        g.doomed.insert(name.to_string());
        g.running.iter().filter(|(w, _)| *w == name || busy.contains(w)).for_each(|(_, s)| s.stop());
    }

    /// Every world with its head checkpoint, turn count and tags.
    pub fn worlds_json(&self) -> Json {
        Json::Arr(
            self.lock()
                .worlds
                .values()
                .map(|w| {
                    obj(vec![
                        ("name", Json::Str(w.name.clone())),
                        ("head", Json::Num(w.head_ckpt as f64)),
                        ("last_good", Json::Num(w.last_good_ckpt as f64)),
                        ("turns", Json::Num(w.turns as f64)),
                        (
                            "tags",
                            Json::Obj(
                                w.tags
                                    .iter()
                                    .map(|(k, v)| (k.clone(), Json::Num(*v as f64)))
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect(),
        )
    }

    /// Stored checkpoint count and delta bytes.
    pub fn store_stats(&self) -> (usize, usize) {
        let g = self.lock();
        (g.checkpoints.len(), g.stored_delta_bytes())
    }

    /// How many VMs worlds have now.
    pub fn live_vms(&self) -> usize {
        let g = self.lock();
        g.vms.len() + g.running.len()
    }

    /// Make `name` if it is new. Until its first turn its workspace can still be chosen.
    fn ensure_world(&self, name: &str, ws_override: Option<&Path>) -> Result<(), String> {
        let dir = {
            let g = self.lock();
            let w = g.worlds.get(name);
            if w.is_some_and(|w| w.initialized_ws) {
                return Ok(());
            }
            ws_override.map(Path::to_path_buf).or_else(|| w.and_then(|w| w.ws_dir.clone())).or_else(|| self.ws_dir.clone())
        };
        let (mut mount, mut bundle) = (None, Vec::new());
        match &dir {
            Some(d) if self.lazy_ws => mount = Some(self.mounts.add(d)?),
            Some(d) => bundle = pack_workspace(d, IN_BUNDLE_MAX)?,
            None => {}
        }
        let mut g = self.lock();
        let w = g.worlds.entry(name.to_string()).or_insert_with(|| World::new(name));
        w.ws_dir = dir;
        w.lazy_mount = mount;
        w.base_hashes = Arc::new(bundle_fingerprints(&bundle));
        w.base_bundle = Arc::new(bundle);
        Ok(())
    }

    pub fn exec_in_world(&self, world: &str, ws_override: Option<&Path>, mode: u64, cmd: &[u8]) -> Result<String, String> {
        self.settle(world);
        if let Some(lost) = self.lock().worlds.get_mut(world).and_then(|w| w.lost.take()) {
            return Err(lost);
        }
        self.ensure_world(world, ws_override)?;
        self.ensure_db(world)?;
        let (w, cid) = {
            let mut g = self.lock();
            let cid = g.next_ckpt_id;
            g.next_ckpt_id += 1;
            (g.world(world)?.clone(), cid)
        };
        let head = w.head_ckpt;
        let bundle: &[u8] = if w.initialized_ws { &[] } else { &w.base_bundle };

        let t0 = Instant::now();
        // What preview traffic changed in this VM lands in this turn's checkpoint too.
        let mut p = self.vm_at(world, head)?;
        let turn = Turn { at: head, mode, cmd, bundle, pin_as: Some(cid), soft: false, keep_alive: true };
        let (mut done, receipt) = self.run(&w, &mut p, turn, self.net(&w), &self.env_of(&w))?;
        if !done.yielded {
            // What it left as output may be from an earlier turn.
            return Err(format!("the guest of world '{world}' shut down before the command ended; the world is as it was before"));
        }
        let total_ms = t0.elapsed().as_secs_f64() * 1e3;
        let out = std::mem::take(&mut done.output).decode();

        let mut report;
        let (w, ck) = {
            let mut g = self.lock();
            let g = &mut *g;
            g.unsaved = true;
            // This turn's own delta is taken after the reply (see `settle`).
            let prev_delta_kib = g.checkpoint(head)?.delta.as_ref().map_or(0, |d| d.dirty_bytes() / 1024);
            let w = g.world_mut(world)?;
            w.before = Some(Box::new(World { before: None, ..w.clone() }));
            w.turns += 1;
            w.outbox.extend(receipt.staged_writes.iter().cloned());
            w.prev_ckpt = w.head_ckpt;
            w.head_ckpt = cid;
            w.initialized_ws = true;
            if out.exit_code != 0 {
                w.last_crash_ckpt = Some(cid);
                w.tags.insert("last_crash".to_string(), cid);
            } else if cmd != SOFT_CMD || w.prev_ckpt == w.last_good_ckpt {
                // (Recording preview traffic does not make a crashed world good.)
                w.last_good_ckpt = cid;
            }
            let w = w.clone();
            let ck = Arc::new(Checkpoint {
                id: cid,
                parent: Some(head),
                label: None,
                cpu: None,
                delta: None,
                files: out.files,
                ovl: out.ovl,
                ovl_truncated: out.bundle_truncated,
            });
            g.checkpoints.insert(cid, Arc::clone(&ck));
            (p.unfinished, p.soft, p.soft_since) = (true, false, None);
            g.vms.insert(world.to_string(), p);
            let dropped = g.gc();
            report = format!(
                "world={} turn={} head_ckpt=#{} exit_code={}\ntime_ms={total_ms:.3} run_ms={:.3} capture_ms={:.3} hot={} exits={} prev_delta_kib={prev_delta_kib} stored_kib={} checkpoints={}{}\n",
                w.name,
                w.turns,
                w.head_ckpt,
                out.exit_code,
                done.run_ms,
                done.capture_ms,
                done.hot as u8,
                done.exits,
                g.stored_delta_bytes() / 1024,
                g.checkpoints.len(),
                if dropped > 0 { format!(" gc_dropped={dropped}") } else { String::new() },
            );
            (w, ck)
        };
        if let Some((_, Some(e))) = self.state() {
            report.push_str(&format!("[not saved] Worlds are only in memory until this is fixed: {e}\n"));
        }
        if out.exit_code != 0 {
            report.push_str(&format!(
                "[crash-freeze] Frozen failure state at ckpt #{cid} (last_good=#{}); call world_inspect_crash or world_rewind.\n",
                w.last_good_ckpt
            ));
        }
        add_section(&mut report, "--- stdout ---", &out.stdout);
        add_section(&mut report, "--- stderr ---", &out.stderr);
        if !receipt.live_requests.is_empty() || !receipt.staged_writes.is_empty() || !receipt.blocked_requests.is_empty() {
            report.push_str("--- causal network receipt ---\n");
            for r in &receipt.live_requests {
                report.push_str(&format!("  [live] {r}\n"));
            }
            for s in &receipt.staged_writes {
                report.push_str(&format!(
                    "  [staged #{}] {} {} ({}B body, brokered={:?})\n",
                    s.id,
                    s.method,
                    s.url(),
                    s.body.len(),
                    s.brokered_secrets
                ));
            }
            for b in &receipt.blocked_requests {
                report.push_str(&format!("  [blocked] {b}\n"));
            }
        }
        let changes = match (&ck.ovl, w.ws_dir.as_deref()) {
            (Some(c), Some(dir)) => crate::arena::ovl_changes(dir, c),
            _ if !w.base_bundle.is_empty() || !ck.files.is_empty() => compute_workspace_diff(&w.base_bundle, &ck.files),
            _ => Vec::new(),
        };
        if !changes.is_empty() {
            report.push_str(&format!("--- world workspace delta ({} files vs host) ---\n", changes.len()));
            for (p, k) in changes.iter().take(32) {
                report.push_str(&format!("  [{k}] {p}\n"));
            }
        }
        Ok(report)
    }

    /// One command in a VM of its own that is thrown away afterwards: at the snapshot, outside
    /// every world, with no secrets. Returns its output, how long it took, and what the VM says
    /// about it.
    pub fn run_once(&self, mode: u64, cmd: &[u8], bundle: &[u8]) -> Result<(TaskOutput, f64, Done), String> {
        static N: AtomicU64 = AtomicU64::new(0);
        let w = World::new(&format!("(sandbox {})", N.fetch_add(1, Ordering::Relaxed)));
        let net = NetConfig { policy: Some(self.policy.clone()), ..self.files_of(&w) };
        self.run_aside(&w, Turn { at: 0, mode, cmd, bundle, pin_as: None, soft: false, keep_alive: false }, net, &self.image_env)
    }

    fn run_aside(&self, w: &World, t: Turn, net: NetConfig, env: &str) -> Result<(TaskOutput, f64, Done), String> {
        let permit = self.permit(&w.name)?;
        let t0 = Instant::now();
        let mut p = Parked::new(self.spares.take()?, permit);
        let (mut done, _) = self.run(w, &mut p, t, net, env)?;
        Ok((std::mem::take(&mut done.output).decode(), t0.elapsed().as_secs_f64() * 1e3, done))
    }

    pub fn checkpoint(&self, world_name: &str, label: &str) -> Result<String, String> {
        let mut g = self.lock();
        let w = g.world_mut(world_name)?;
        let cid = w.head_ckpt;
        w.tags.insert(label.to_string(), cid);
        g.unsaved = true;
        let ck = Arc::make_mut(g.checkpoints.get_mut(&cid).ok_or("missing checkpoint")?);
        ck.label = Some(label.to_string());
        Ok(format!(
            "Saved checkpoint '{label}' -> ckpt #{cid} (parent={:?}) in world '{world_name}' (sparse_delta={} KiB)",
            ck.parent,
            ck.delta.as_ref().map_or(0, |d| d.dirty_bytes() / 1024)
        ))
    }

    pub fn fork_world(&self, src_world: &str, new_world: &str, from_tag: Option<&str>) -> Result<String, String> {
        {
            let g = self.lock();
            if g.worlds.contains_key(new_world) {
                return Err(format!("world '{new_world}' already exists"));
            }
            if !g.worlds.contains_key(src_world) {
                return Err(format!("unknown source world '{src_world}'"));
            }
        }
        self.ensure_world(src_world, None)?;
        let mut g = self.lock();
        let src = g.world(src_world)?.clone();
        let at = match from_tag {
            Some(t) => Self::resolve_target_ckpt(&src, t)?,
            None => src.head_ckpt,
        };
        let forked = World {
            name: new_world.to_string(),
            head_ckpt: at,
            prev_ckpt: at,
            last_good_ckpt: at,
            last_crash_ckpt: src.last_crash_ckpt.filter(|_| at != 0),
            initialized_ws: at != 0,
            outbox: if at == 0 { Vec::new() } else { src.outbox },
            turns: 0,
            // A Forkbase branch is per world: the fork gets a run of its own on first use.
            db: src.db.filter(|_| !src.db_forkbase),
            db_url: src.db_url.filter(|_| !src.db_forkbase),
            db_conns: DbConns::default(),
            before: None,
            lost: None,
            ..src
        };
        g.worlds.insert(new_world.to_string(), forked);
        g.unsaved = true;
        Ok(format!("Forked world '{new_world}' from '{src_world}' at ckpt #{at} (O(1) CoW clone)"))
    }

    fn resolve_target_ckpt(w: &World, target: &str) -> Result<u64, String> {
        match target {
            "" | "last_good" | "good" => Ok(w.last_good_ckpt),
            "prev" | "previous" => Ok(w.prev_ckpt),
            "base" | "root" | "0" => Ok(0),
            "crash" | "last_crash" => w
                .last_crash_ckpt
                .ok_or_else(|| format!("world '{}' has no frozen crash checkpoint", w.name)),
            other => {
                if let Some(&cid) = w.tags.get(other) {
                    return Ok(cid);
                }
                if let Some(num) = other.strip_prefix('#').unwrap_or(other).parse::<u64>().ok() {
                    return Ok(num);
                }
                Err(format!("unknown checkpoint tag or id '{other}'"))
            }
        }
    }

    pub fn rewind(&self, world_name: &str, target: &str) -> Result<String, String> {
        let mut g = self.lock();
        let cid = Self::resolve_target_ckpt(g.world(world_name)?, target)?;
        if !g.checkpoints.contains_key(&cid) {
            return Err(format!("checkpoint #{cid} not found"));
        }
        let w = g.world_mut(world_name)?;
        let old = w.head_ckpt;
        w.prev_ckpt = old;
        w.head_ckpt = cid;
        w.initialized_ws = cid != 0;
        w.lost = None;
        g.unsaved = true;
        // Its VM holds the state left behind.
        let vm = if cid == old { None } else { g.vms.remove(world_name) };
        drop(g);
        drop(vm);
        Ok(format!("Rewound world '{world_name}' from ckpt #{old} -> ckpt #{cid}"))
    }

    /// Evaluates a diagnostic Python expression or shell probe inside a disposable CoW fork
    /// of the frozen `last_crash` checkpoint without advancing or mutating the world!
    pub fn inspect_crash(&self, world_name: &str, expr: Option<&str>) -> Result<String, String> {
        let w = self.lock().world(world_name)?.clone();
        let crash_id = w
            .last_crash_ckpt
            .ok_or_else(|| format!("world '{world_name}' has no frozen crash checkpoint"))?;

        let probe_py = match expr.filter(|s| !s.trim().is_empty()) {
            Some(user_expr) => format!(
                r#"
import json
c = globals().get("__crash__")
if c is None:
    print("no Python exception recorded in __crash__; evaluating against live world globals:")
    print(repr(eval({expr_json}, globals())))
else:
    print(f"crash={{c['type']}}: {{c['message']}}")
    for idx, fr in enumerate(c["frames"]):
        print(f"  frame #{{idx}} {{fr['file']}}:{{fr['line']}} in {{fr['func']}} locals={{fr['locals']}}")
    ns = dict(globals())
    ns.update(c.get("locals", {{}}))
    val = eval({expr_json}, ns)
    print("eval =>", repr(val))
"#,
                expr_json = Json::Str(user_expr.to_string()).encode()
            ),
            None => r#"
import json
c = globals().get("__crash__")
if c is None:
    print("no Python exception in __crash__ (last failure was a shell exit)")
else:
    print(f"crash={c['type']}: {c['message']}")
    for idx, fr in enumerate(c["frames"]):
        print(f"  frame #{idx} {fr['file']}:{fr['line']} in {fr['func']} locals={fr['locals']}")
"#
            .to_string(),
        };

        let turn = Turn { at: crash_id, mode: MODE_PYTHON, cmd: probe_py.as_bytes(), bundle: &[], pin_as: None, soft: false, keep_alive: true };
        let (o, ms, _) = self.run_aside(&w, turn, self.files_of(&w), "")?;
        let mut out = format!("[crash-inspect world={world_name} frozen_ckpt=#{crash_id} time_ms={ms:.3}]\n{}", o.stdout);
        if !o.stderr.is_empty() {
            out.push_str("\n--- stderr ---\n");
            out.push_str(&o.stderr);
        }
        Ok(out)
    }

    pub fn diff_world(&self, world_name: &str) -> Result<String, String> {
        let w = self.lock().world(world_name)?.clone();
        let ck = Arc::clone(self.lock().checkpoint(w.head_ckpt)?);
        if w.head_ckpt == 0 {
            return Ok(format!("world '{world_name}' is at base ckpt #0 (no changes)"));
        }
        let udiff = match (&ck.ovl, w.ws_dir.as_deref()) {
            (Some(c), Some(dir)) => crate::arena::ovl_unified_diff(dir, c, 400),
            _ => compute_unified_diff(&w.base_bundle, &ck.files, 400),
        };
        if udiff.is_empty() {
            Ok(format!("world '{world_name}' (ckpt #{}) has no file diffs vs host", w.head_ckpt))
        } else {
            Ok(udiff)
        }
    }

    pub fn apply_world(&self, world_name: &str, ws_override: Option<&Path>) -> Result<String, String> {
        let w = self.lock().world(world_name)?.clone();
        let dir = ws_override
            .or(w.ws_dir.as_deref())
            .or(self.ws_dir.as_deref())
            .ok_or_else(|| "no host workspace_dir configured for world_apply".to_string())?;
        let ck = Arc::clone(self.lock().checkpoint(w.head_ckpt)?);
        if let Some(c) = &ck.ovl {
            let mounts = self.mounts.clone();
            let mid = w.lazy_mount.unwrap_or(0);
            let seen = |rel: &str| mounts.seen(mid, rel);
            let applied = crate::arena::apply_ovl_changes(dir, c, ck.ovl_truncated, &seen)?;
            let lines: Vec<String> = applied.iter().map(|(p, k)| format!("  [{k}] {p}")).collect();
            return Ok(format!(
                "Applied {} file changes from world '{}' (ckpt #{}) to {}:\n{}",
                applied.len(),
                world_name,
                w.head_ckpt,
                dir.display(),
                lines.join("\n")
            ));
        }
        let synth_out = TaskOutput {
            stdout: String::new(),
            stderr: String::new(),
            files: ck.files.clone(),
            exit_code: 0,
            raw_bundle_len: 0,
            bundle_truncated: false,
            ovl: None,
            raw_stdout: Vec::new(),
        };
        let applied = apply_workspace_changes_checked(
            dir,
            &w.base_bundle,
            Some(&w.base_hashes),
            &synth_out,
        )?;
        let lines: Vec<String> = applied
            .iter()
            .map(|(p, k)| format!("  [{k}] {p}"))
            .collect();
        Ok(format!(
            "Applied {} file changes from world '{}' (ckpt #{}) to {}:\n{}",
            applied.len(),
            world_name,
            w.head_ckpt,
            dir.display(),
            lines.join("\n")
        ))
    }

    pub fn list_outbox(&self, world_name: &str) -> Result<String, String> {
        let g = self.lock();
        let w = g.world(world_name)?;
        if w.outbox.is_empty() {
            return Ok(format!("world '{world_name}' outbox is empty (0 staged writes)"));
        }
        let mut s = format!(
            "=== Shadow-Internet Staged Outbox for '{}' ({} held calls) ===\n",
            world_name,
            w.outbox.len()
        );
        for c in &w.outbox {
            let preview = String::from_utf8_lossy(&c.body[..c.body.len().min(240)]);
            s.push_str(&format!(
                "  #{}: {} {} | brokered_secrets={:?} | body({}B)={:?}\n",
                c.id,
                c.method,
                c.url(),
                c.brokered_secrets,
                c.body.len(),
                preview
            ));
        }
        Ok(s)
    }

    pub fn commit_outbox(&self, world_name: &str, staged_id: u64) -> Result<String, String> {
        let call = {
            let g = self.lock();
            let w = g.world(world_name)?;
            let call = w.outbox.iter().find(|c| c.id == staged_id);
            call.ok_or_else(|| format!("staged_id #{staged_id} not found in '{world_name}' outbox"))?.clone()
        };
        let (status, preview) = replay_staged_call(&call, &self.secrets)?;
        let mut g = self.lock();
        g.world_mut(world_name)?.outbox.retain(|c| c.id != staged_id);
        g.unsaved = true;
        Ok(format!("Replayed staged #{} ({} {}) -> HTTP {}\n{}", call.id, call.method, call.url(), status, preview))
    }

    /// Run each branch (name, mode, command) and then `verify_cmd` in a world of its own,
    /// `<world>/<name>`, forked from `world` as it is now, all at the same time. The caller's
    /// ticket covers those worlds too (see `race_worlds`).
    pub fn race_branches(
        &self,
        world_name: &str,
        ws_override: Option<&Path>,
        branches: &[(String, u64, String)],
        verify_cmd: &str,
    ) -> Result<String, String> {
        if branches.is_empty() {
            return Err("branches list cannot be empty".to_string());
        }
        self.ensure_world(world_name, ws_override)?;
        let parent = self.lock().world(world_name)?.clone();
        if !parent.initialized_ws && !parent.base_bundle.is_empty() {
            // Copy the workspace in once, for all branches.
            self.exec_in_world(world_name, ws_override, MODE_SHELL, b"true")?;
            self.settle(world_name);
        }
        let parent = self.lock().world(world_name)?.clone();
        let head = parent.head_ckpt;

        let mut worlds = Vec::with_capacity(branches.len());
        for (bname, _, _) in branches {
            let name = format!("{world_name}/{bname}");
            let (mut db, mut db_url) = (parent.db.clone(), parent.db_url.clone());
            if parent.db_forkbase {
                // Each branch writes to a database branch of its own.
                let (up, url) = self.create_forkbase_run(&name)?;
                (db, db_url) = (Some(up), Some(url));
            }
            worlds.push(World {
                name,
                db,
                db_url,
                db_conns: DbConns::default(),
                tags: BTreeMap::from([("base".to_string(), 0)]),
                outbox: Vec::new(),
                turns: 2,
                before: None,
                lost: None,
                initialized_ws: true,
                ..parent.clone()
            });
        }
        let first = {
            let mut g = self.lock();
            g.next_ckpt_id += branches.len() as u64;
            g.next_ckpt_id - branches.len() as u64
        };
        let t_wall = Instant::now();
        let results: Vec<Result<String, String>> = std::thread::scope(|s| {
            let runs: Vec<_> = worlds
                .into_iter()
                .zip(branches)
                .zip(first..)
                .map(|((w, b), cid)| s.spawn(move || self.race_branch(world_name, w, b, verify_cmd, cid)))
                .collect();
            runs.into_iter().map(|r| r.join().unwrap_or_else(|_| Err("it panicked".into()))).collect()
        });
        self.lock().gc();
        let mut summary = format!(
            "=== Parallel World Race from '{world_name}' (ckpt #{head}, {} concurrent microVMs, wall={:.2}ms) ===\n",
            results.len(),
            t_wall.elapsed().as_secs_f64() * 1e3
        );
        for (r, (bname, _, _)) in results.into_iter().zip(branches) {
            match r {
                Ok(text) => summary.push_str(&text),
                Err(e) => summary.push_str(&format!("--- branch '{bname}': FAILED: {e} ---\n")),
            }
        }
        Ok(summary)
    }

    /// The worlds `race_branches` touches.
    pub fn race_worlds<'b>(world: &str, branches: impl Iterator<Item = &'b str>) -> Vec<String> {
        std::iter::once(world.to_string()).chain(branches.map(|b| format!("{world}/{b}"))).collect()
    }

    fn race_branch(&self, parent: &str, mut w: World, branch: &(String, u64, String), verify: &str, cid: u64) -> Result<String, String> {
        let (bname, mode, patch) = branch;
        let head = w.head_ckpt;
        let permit = self.permit(parent)?;
        let t0 = Instant::now();
        let mut p = Parked::new(self.spares.take()?, permit);
        let env = self.env_of(&w);
        // The patch leaves no checkpoint of its own: what it changed lands in the verify turn's.
        let turn = |mode, cmd, soft: bool| Turn { at: head, mode, cmd, bundle: &[], pin_as: (!soft).then_some(cid), soft, keep_alive: true };
        let (patched, r1) = self.run(&w, &mut p, turn(*mode, patch.as_bytes(), true), self.net(&w), &env)?;
        if !patched.yielded {
            return Err("the guest exited".into());
        }
        let (verified, r2) = self.run(&w, &mut p, turn(MODE_SHELL, verify.as_bytes(), false), self.net(&w), &env)?;
        let total_ms = t0.elapsed().as_secs_f64() * 1e3;
        if !verified.yielded {
            return Err("the guest exited".into());
        }
        let (patch_rc, out) = (patched.output.exit_code, verified.output.decode());
        let (cpu, delta) = p.vm.finish(cid)?;
        let delta_kib = delta.dirty_bytes() / 1024;
        let diff = match (&out.ovl, w.ws_dir.as_deref()) {
            (Some(c), Some(dir)) => crate::arena::ovl_unified_diff(dir, c, 40),
            _ => compute_unified_diff(&w.base_bundle, &out.files, 40),
        };
        let name = w.name.clone();
        let ck = Checkpoint {
            id: cid,
            parent: Some(head),
            label: Some(name.clone()),
            cpu: Some(Arc::new(cpu)),
            delta: Some(Arc::new(delta)),
            files: out.files,
            ovl: out.ovl,
            ovl_truncated: out.bundle_truncated,
        };
        w.tags.insert("race_result".to_string(), cid);
        (w.head_ckpt, w.prev_ckpt) = (cid, head);
        w.last_good_ckpt = if out.exit_code == 0 { cid } else { head };
        w.last_crash_ckpt = (out.exit_code != 0).then_some(cid);
        w.outbox = r1.staged_writes.into_iter().chain(r2.staged_writes).collect();
        {
            let mut g = self.lock();
            g.checkpoints.insert(cid, Arc::new(ck));
            g.worlds.insert(name.clone(), w);
            let old = g.vms.insert(name.clone(), p);
            g.unsaved = true;
            drop(g);
            drop(old);
        }
        let verdict = if patch_rc == 0 && out.exit_code == 0 { "PASS" } else { "FAIL" };
        let mut text = format!(
            "\n[{verdict}] branch '{bname}' -> world '{name}' (#{cid}) | patch_rc={patch_rc} verify_rc={} branch_ms={total_ms:.2} sparse_delta={delta_kib}KiB\n",
            out.exit_code
        );
        for (what, t) in [("stdout", out.stdout.trim()), ("stderr", out.stderr.trim())] {
            if !t.is_empty() {
                text.push_str(&format!("  {what}: {t}\n"));
            }
        }
        for l in diff.lines().take(16) {
            text.push_str(&format!("  {l}\n"));
        }
        Ok(text)
    }

    /// The world a preview host label names (see `label_of`).
    pub fn world_for_label(&self, label: &str) -> Option<String> {
        self.lock().worlds.keys().find(|w| label_of(w) == label).cloned()
    }

    pub fn world_labels(&self) -> Vec<String> {
        self.lock().worlds.keys().map(|w| label_of(w)).collect()
    }

    /// Relay TCP traffic to servers inside `world` (preview URLs). Runs as a soft turn:
    /// no checkpoint, the VM stays, and the next real turn records what changed.
    pub fn tunnel(&self, world: &str, ops: &[TunnelOp], wait_ms: u32) -> Result<Vec<TunnelEvent>, String> {
        self.settle(world);
        let w = self.lock().world(world)?.clone();
        let mut cmd = Vec::new();
        cmd.extend_from_slice(&wait_ms.to_le_bytes());
        cmd.extend_from_slice(&(ops.len() as u32).to_le_bytes());
        for op in ops {
            let (code, conn, port, data): (u8, u32, u16, &[u8]) = match op {
                TunnelOp::Open { conn, port } => (1, *conn, *port, &[]),
                TunnelOp::Send { conn, data } => (2, *conn, 0, data),
                TunnelOp::Close { conn } => (3, *conn, 0, &[]),
                TunnelOp::Check { conn } => (4, *conn, 0, &[]),
            };
            cmd.push(code);
            cmd.extend_from_slice(&conn.to_le_bytes());
            cmd.extend_from_slice(&port.to_le_bytes());
            cmd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cmd.extend_from_slice(data);
        }
        let mut p = self.vm_at(world, w.head_ckpt)?;
        let turn = Turn { at: w.head_ckpt, mode: MODE_TUNNEL, cmd: &cmd, bundle: &[], pin_as: None, soft: true, keep_alive: true };
        let (done, _) = self.run(&w, &mut p, turn, self.net(&w), &self.env_of(&w))?;
        if !done.yielded {
            return Err(format!("world '{world}' guest exited during a tunnel turn"));
        }
        p.soft = true;
        if ops.iter().any(|o| matches!(o, TunnelOp::Open { .. } | TunnelOp::Send { .. })) {
            p.soft_since.get_or_insert_with(Instant::now);
        }
        self.lock().vms.insert(world.to_string(), p);
        Ok(parse_tunnel_events(&done.output.decode().raw_stdout))
    }

    /// Route `world`'s guest 127.0.0.1:5432 to a database: `host:port`, a `postgres://` URL,
    /// or "forkbase" for a Forkbase run (a copy-on-write database branch) of its own. Forks
    /// of a Forkbase world get their own run, made from the database as it is then (Forkbase
    /// cannot branch a run from another run).
    pub fn set_world_db(&self, world: &str, upstream: &str) -> Result<String, String> {
        self.ensure_world(world, None)?;
        let forkbase = upstream == "forkbase";
        if forkbase && self.forkbase.is_none() {
            return Err("no Forkbase server configured (set PATAKA_FORKBASE_URL and PATAKA_FORKBASE_KEY)".into());
        }
        let (db, db_url) = if forkbase {
            (None, None)
        } else if upstream.contains("://") {
            let (u, g) = split_db_url(upstream)?;
            (Some(u), Some(g))
        } else {
            (Some(upstream.to_string()), None)
        };
        let mut out = if forkbase {
            format!("world '{world}': a Forkbase run of its own is made on its next turn; DATABASE_URL will be set")
        } else {
            format!("world '{world}': guest 127.0.0.1:5432 -> {}", db.as_deref().unwrap_or("(none)"))
        };
        if db_url.is_some() {
            out.push_str("\nDATABASE_URL is set for this world's commands and Python");
        }
        let mut g = self.lock();
        let w = g.world_mut(world)?;
        (w.db, w.db_url, w.db_forkbase) = (db, db_url, forkbase);
        g.unsaved = true;
        Ok(out)
    }

    /// The `--db` option. A saved main world keeps its Forkbase run, and the data in it.
    pub fn set_main_db(&self, upstream: &str) -> Result<(), String> {
        let keep = upstream == "forkbase" && self.lock().worlds.get("main").is_some_and(|w| w.db_forkbase);
        if keep { Ok(()) } else { self.set_world_db("main", upstream).map(drop) }
    }

    /// A world set to use Forkbase gets its own run the first time it needs one.
    fn ensure_db(&self, world: &str) -> Result<(), String> {
        if !matches!(self.lock().worlds.get(world), Some(w) if w.db_forkbase && w.db.is_none()) {
            return Ok(());
        }
        let (up, url) = self.create_forkbase_run(world)?;
        let mut g = self.lock();
        let w = g.world_mut(world)?;
        (w.db, w.db_url) = (Some(up), Some(url));
        Ok(())
    }

    /// `POST /agents/v1/runs`: (host:port, URL as seen from the guest).
    fn create_forkbase_run(&self, world: &str) -> Result<(String, String), String> {
        let fb = self.forkbase.as_ref().ok_or("no Forkbase server configured")?;
        let mut body = vec![("intent", Json::Str(format!("pataka world {world}")))];
        if let Some(a) = &fb.agent {
            body.push(("agent", Json::Str(a.clone())));
        }
        let url = format!("{}/agents/v1/runs", fb.url.trim_end_matches('/'));
        // The key goes to curl on stdin: command lines are visible to every local user.
        let mut child = Command::new("curl")
            .args(["-sS", "--max-time", "30", "-X", "POST", "-H", "content-type: application/json"])
            .args(["--data-binary", &obj(body).encode(), "-K", "-", &url])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| format!("curl: {e}"))?;
        if let Some(mut i) = child.stdin.take() {
            use std::io::Write;
            let _ = writeln!(i, "header = \"authorization: Bearer {}\"", fb.key);
        }
        let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
        if !out.status.success() {
            return Err(format!("Forkbase at {}: {}", fb.url, String::from_utf8_lossy(&out.stderr).trim()));
        }
        let j = json::parse(&String::from_utf8_lossy(&out.stdout))
            .map_err(|e| format!("Forkbase answered something that is not JSON: {e}"))?;
        match j.get("database_url").and_then(Json::as_str) {
            Some(u) => split_db_url(u),
            None => Err(format!(
                "Forkbase did not start a run: {}",
                j.get("message").and_then(Json::as_str).unwrap_or("no database_url in the answer")
            )),
        }
    }
}

impl Parked {
    /// A new VM, at the snapshot.
    fn new(vm: Vm, permit: Permit) -> Self {
        Self { vm, at: 0, unfinished: false, soft: false, soft_since: None, used: Instant::now(), permit }
    }
}

/// Task flags for a turn of `w`.
fn turn_flags(w: &World, t: &Turn) -> u64 {
    let mut flags = 0;
    if t.keep_alive {
        flags |= FLAG_KEEP_ALIVE;
    }
    if !t.bundle.is_empty() {
        flags |= FLAG_UNPACK_WS;
    }
    if let Some(id) = w.lazy_mount {
        flags |= crate::arena::lazy_ws_flags(id);
    }
    flags
}

fn add_section(report: &mut String, title: &str, text: &str) {
    if !text.is_empty() {
        report.push_str(&format!("{title}\n{text}"));
        if !text.ends_with('\n') {
            report.push('\n');
        }
    }
}

/// One relayed TCP operation for a tunnel turn (see the guest's `run_tunnel`).
pub enum TunnelOp {
    Open { conn: u32, port: u16 },
    Send { conn: u32, data: Vec<u8> },
    Close { conn: u32 },
    /// Report the connection closed if the guest does not have it (it was rewound away).
    Check { conn: u32 },
}

/// What came back from guest servers during a tunnel turn.
#[derive(Debug, PartialEq)]
pub enum TunnelEvent {
    Data { conn: u32, data: Vec<u8> },
    Closed { conn: u32 },
    Refused { conn: u32 },
}

/// A world name as a host label: lower case, `/` as `--`, anything else odd as `-`.
pub fn label_of(world: &str) -> String {
    world
        .to_lowercase()
        .replace('/', "--")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
        .collect()
}

/// `postgres://u:p@host:port/db?x` -> ("host:port", "postgres://u:p@127.0.0.1:5432/db?x").
fn split_db_url(url: &str) -> Result<(String, String), String> {
    let (scheme, rest) = url.split_once("://").ok_or("database URL has no scheme")?;
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (auth_host, tail) = rest.split_at(cut);
    let (auth, host) = match auth_host.rsplit_once('@') {
        Some((a, h)) => (format!("{a}@"), h),
        None => (String::new(), auth_host),
    };
    let has_port = host.rsplit_once(':').is_some_and(|(_, p)| !p.is_empty() && p.bytes().all(|c| c.is_ascii_digit()));
    let up = if has_port { host.to_string() } else { format!("{host}:5432") };
    Ok((up, format!("{scheme}://{auth}127.0.0.1:5432{tail}")))
}

fn parse_tunnel_events(b: &[u8]) -> Vec<TunnelEvent> {
    let mut out = Vec::new();
    let mut o = 0;
    while o + 9 <= b.len() {
        let conn = u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let kind = b[o + 4];
        let len = u32::from_le_bytes(b[o + 5..o + 9].try_into().unwrap()) as usize;
        o += 9;
        if o + len > b.len() {
            break;
        }
        out.push(match kind {
            1 => TunnelEvent::Data { conn, data: b[o..o + len].to_vec() },
            2 => TunnelEvent::Closed { conn },
            _ => TunnelEvent::Refused { conn },
        });
        o += len;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn db_url_rewrite() {
        let (u, g) = split_db_url("postgres://run_x:pw@10.0.0.5:54329/main?sslmode=require").unwrap();
        assert_eq!(u, "10.0.0.5:54329");
        assert_eq!(g, "postgres://run_x:pw@127.0.0.1:5432/main?sslmode=require");
        assert_eq!(split_db_url("postgres://db.example.com/app").unwrap().0, "db.example.com:5432");
    }

    #[test]
    fn tunnel_events_parse_and_stop_at_a_cut() {
        let mut b = 7u32.to_le_bytes().to_vec();
        b.push(1);
        b.extend_from_slice(&3u32.to_le_bytes());
        b.extend_from_slice(&[0xff, 0, 1]);
        let full = parse_tunnel_events(&b);
        assert_eq!(full, vec![TunnelEvent::Data { conn: 7, data: vec![0xff, 0, 1] }]);
        assert!(parse_tunnel_events(&b[..b.len() - 1]).is_empty());
    }
}
