//! Branch previews: `http://<world>.pataka.localhost:7777` reaches port 3000 inside that
//! world's VM, `http://<port>.<world>.pataka.localhost:7777` any other port.
//!
//! A connection is relayed as raw TCP once its `Host` header has named the world, so HTTP
//! keep-alive, streaming replies and WebSockets pass through untouched. Guests only run while
//! a turn runs, so bytes move in "tunnel" turns (`WorldManager::tunnel`): short turns that keep
//! the VM hot and store no checkpoint. Every world with traffic has a thread for that (its
//! `Lane`), which waits its turn among the other calls on that world.
//!
//! World names become host labels in lower case, with `/` written `--` (`main/fix-a` is
//! `main--fix-a.pataka.localhost`). Browsers resolve `*.localhost` themselves.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::world::{TunnelEvent, TunnelOp, WorldManager};

const DEFAULT_PORT: u16 = 3000;
const SUFFIX: &str = ".pataka.localhost";
const MAX_HEAD: usize = 64 * 1024;
/// Bytes sent into a guest per turn (the command region holds 1 MiB).
const MAX_TURN_BYTES: usize = 768 * 1024;
/// A client this far behind is cut off instead of growing the queue.
const MAX_QUEUED: usize = 64 << 20;
const IDLE_CLOSE: Duration = Duration::from_secs(60);

enum Msg {
    Open { conn: u32, port: u16, out: Client },
    Data { conn: u32, data: Vec<u8> },
    Close { conn: u32 },
}

struct Client {
    tx: Sender<Out>,
    queued: Arc<AtomicUsize>,
}

enum Out {
    Data(Vec<u8>),
    /// End of stream. The text is sent as an error page if nothing was relayed yet.
    End(Option<(&'static str, String)>),
}

struct Conn {
    out: Client,
    last: Instant,
    /// The connection switched protocols (WebSocket): it may stay silent for long.
    upgraded: bool,
    got_data: bool,
    /// The client spoke last, so the guest owes it an answer.
    owed: bool,
}

/// The worlds with preview traffic.
pub struct Previews {
    mgr: Arc<WorldManager>,
    lanes: Mutex<HashMap<String, Sender<Msg>>>,
}

/// One world's open connections and the traffic waiting to go into it.
struct Lane {
    world: String,
    conns: HashMap<u32, Conn>,
    ops: Vec<TunnelOp>,
    last_event: Option<Instant>,
    last_poll: Option<Instant>,
}

impl Previews {
    pub fn new(mgr: Arc<WorldManager>) -> Arc<Self> {
        Arc::new(Self { mgr, lanes: Mutex::default() })
    }

    /// Listen for browsers.
    pub fn listen(self: Arc<Self>, listener: TcpListener) {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        for s in listener.incoming().flatten() {
            let me = Arc::clone(&self);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let _ = thread::Builder::new().name("pataka-preview".into()).spawn(move || me.client(s, id));
        }
    }

    /// Send a connection's first message to `world`'s lane, starting one if there is none.
    fn open(self: &Arc<Self>, world: &str, msg: Msg) -> Sender<Msg> {
        // A lane ends only while holding this lock, with nothing in its channel.
        let mut lanes = self.lanes.lock().unwrap();
        let tx = lanes.entry(world.to_string()).or_insert_with(|| {
            let (tx, rx) = mpsc::channel();
            let me = Arc::clone(self);
            let lane = Lane { world: world.to_string(), conns: HashMap::new(), ops: Vec::new(), last_event: None, last_poll: None };
            thread::spawn(move || me.run(lane, rx));
            tx
        });
        let _ = tx.send(msg);
        tx.clone()
    }

    fn run(&self, mut l: Lane, rx: Receiver<Msg>) {
        loop {
            let soft = self.mgr.soft_due(&l.world);
            let Some(due) = l.due(&self.mgr, Instant::now()).into_iter().chain(soft).min() else {
                let mut lanes = self.lanes.lock().unwrap();
                match rx.try_recv() {
                    Ok(m) => l.accept(m),
                    Err(_) => {
                        lanes.remove(&l.world);
                        return;
                    }
                }
                continue;
            };
            if let Ok(m) = rx.recv_timeout(due.saturating_duration_since(Instant::now())) {
                l.accept(m);
            }
            while let Ok(m) = rx.try_recv() {
                l.accept(m); // what has arrived already goes in one turn
            }
            let now = Instant::now();
            l.drop_stale(now);
            if soft.is_some_and(|d| d <= now) {
                let t = self.mgr.ticket(vec![l.world.clone()]);
                if let Err(e) = t.wait().and_then(|()| self.mgr.flush(std::slice::from_ref(&l.world))) {
                    eprintln!("pataka: saving preview changes: {e}");
                }
            }
            if l.due(&self.mgr, now).is_some_and(|d| d <= now) {
                l.turn(&self.mgr);
            }
        }
    }
}

impl Lane {
    fn accept(&mut self, msg: Msg) {
        match msg {
            Msg::Open { conn, port, out } => {
                self.ops.push(TunnelOp::Open { conn, port });
                self.conns.insert(conn, Conn { out, last: Instant::now(), upgraded: false, got_data: false, owed: true });
            }
            Msg::Data { conn, data } => {
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.last = Instant::now();
                    c.owed = true;
                    self.ops.push(TunnelOp::Send { conn, data });
                }
            }
            Msg::Close { conn } => {
                if self.conns.remove(&conn).is_some() {
                    self.ops.push(TunnelOp::Close { conn });
                }
            }
        }
    }

    /// When the next tunnel turn is due, if any.
    fn due(&self, mgr: &WorldManager, now: Instant) -> Option<Instant> {
        if !self.ops.is_empty() {
            return Some(now);
        }
        let newest = self.conns.values().map(|c| c.last).max()?;
        let active = newest.max(self.last_event.unwrap_or(newest));
        // Poll hard right after traffic, then back off. A world whose VM is gone costs a
        // restore per poll, so it waits longer.
        let hot = mgr.is_hot(&self.world);
        let gap = match now.saturating_duration_since(active).as_millis() {
            0..=200 => 0,
            _ if hot && self.owes() => 0,
            0..=2000 => 10,
            2001..=10_000 if hot => 50,
            _ if hot => 250,
            _ => 2000,
        };
        Some(self.last_poll.map_or(now, |p| p + Duration::from_millis(gap)))
    }

    fn owes(&self) -> bool {
        self.conns.values().any(|c| c.owed)
    }

    /// Give up on connections that have been silent for long.
    fn drop_stale(&mut self, now: Instant) {
        let stale = |c: &Conn| !c.upgraded && now.saturating_duration_since(c.last) > IDLE_CLOSE;
        let ids: Vec<u32> = self.conns.iter().filter(|(_, c)| stale(c)).map(|(id, _)| *id).collect();
        for conn in ids {
            self.end(conn, Some(("504 Gateway Timeout", format!("World '{}' sent nothing for 60 s.\n", self.world))));
            self.ops.push(TunnelOp::Close { conn });
        }
    }

    fn end(&mut self, conn: u32, why: Option<(&'static str, String)>) {
        if let Some(c) = self.conns.remove(&conn) {
            let _ = c.out.tx.send(Out::End(why));
        }
    }

    fn turn(&mut self, mgr: &WorldManager) {
        // Take as much as one turn carries, in order.
        let mut take = 0;
        let mut bytes = 0;
        for op in &self.ops {
            let n = match op {
                TunnelOp::Send { data, .. } => data.len(),
                _ => 0,
            };
            if take > 0 && bytes + n > MAX_TURN_BYTES {
                break;
            }
            bytes += n;
            take += 1;
        }
        let mut ops: Vec<TunnelOp> = self.ops.drain(..take).collect();
        // The guest runs only during the turn: long while a reply is owed (it ends early when
        // one arrives), short otherwise, because a new request has to wait the turn out.
        let wait = match (self.ops.is_empty(), self.owes()) {
            (false, _) => 0,
            (true, true) => 25,
            (true, false) => 2,
        };
        // Ask about every open connection: after a rewind the guest no longer has them.
        ops.extend(self.conns.keys().map(|conn| TunnelOp::Check { conn: *conn }));
        let ticket = mgr.ticket(vec![self.world.clone()]);
        let res = ticket.wait().and_then(|()| mgr.tunnel(&self.world, &ops, wait));
        drop(ticket);
        let now = Instant::now();
        self.last_poll = Some(now);
        let events = match res {
            Ok(e) => e,
            Err(e) => {
                for id in self.conns.keys().copied().collect::<Vec<_>>() {
                    self.end(id, Some(("502 Bad Gateway", format!("World '{}': {e}\n", self.world))));
                }
                self.ops.clear();
                return;
            }
        };
        if !events.is_empty() {
            self.last_event = Some(now);
        }
        for ev in events {
            match ev {
                TunnelEvent::Data { conn, data } => {
                    let Some(c) = self.conns.get_mut(&conn) else {
                        // Left over from a parent world's connections.
                        self.ops.push(TunnelOp::Close { conn });
                        continue;
                    };
                    if !c.got_data && data.starts_with(b"HTTP/1.1 101") {
                        c.upgraded = true;
                    }
                    c.got_data = true;
                    c.owed = false;
                    c.last = now;
                    let n = data.len();
                    if c.out.queued.fetch_add(n, Ordering::Relaxed) + n > MAX_QUEUED || c.out.tx.send(Out::Data(data)).is_err() {
                        self.ops.push(TunnelOp::Close { conn });
                        self.end(conn, None);
                    }
                }
                TunnelEvent::Closed { conn } => self.end(conn, None),
                TunnelEvent::Refused { conn } => {
                    self.end(conn, Some(("502 Bad Gateway", format!("Nothing is listening on that port in world '{}'.\n", self.world))));
                }
            }
        }
    }
}

/// `3000.main--fix.pataka.localhost:7777` -> ("main--fix", 3000)
fn parse_host(host: &str) -> Option<(String, u16)> {
    let h = host.trim().to_ascii_lowercase();
    let h = match h.rsplit_once(':') {
        Some((n, p)) if p.bytes().all(|c| c.is_ascii_digit()) => n.to_string(),
        _ => h,
    };
    let label = h.strip_suffix(SUFFIX)?;
    match label.split_once('.') {
        None if !label.is_empty() => Some((label.to_string(), DEFAULT_PORT)),
        Some((p, w)) if !w.is_empty() && !w.contains('.') => Some((w.to_string(), p.parse().ok()?)),
        _ => None,
    }
}

fn host_header(head: &[u8]) -> Option<String> {
    String::from_utf8_lossy(head)
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.trim().eq_ignore_ascii_case("host"))
        .map(|(_, v)| v.trim().to_string())
}

fn page(w: &mut TcpStream, status: &str, body: &str) {
    let _ = write!(
        w,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
}

impl Previews {
    fn client(self: Arc<Self>, mut s: TcpStream, conn: u32) {
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
        let mut head = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut buf) {
                Ok(n) if n > 0 && head.len() + n <= MAX_HEAD => head.extend_from_slice(&buf[..n]),
                _ => return,
            }
        }
        let Some((label, port)) = host_header(&head).as_deref().and_then(parse_host) else {
            page(&mut s, "421 Misdirected Request", "Use http://<world>.pataka.localhost (port 3000) or http://<port>.<world>.pataka.localhost\n");
            return;
        };
        let Some(world) = self.mgr.world_for_label(&label) else {
            page(&mut s, "404 Not Found", &format!("No world is called '{label}'. Worlds: {}\n", self.mgr.world_labels().join(", ")));
            return;
        };
        let _ = s.set_read_timeout(None);
        let Ok(w) = s.try_clone() else { return };
        let (tx, rx) = mpsc::channel();
        let queued = Arc::new(AtomicUsize::new(0));
        let lane = self.open(&world, Msg::Open { conn, port, out: Client { tx, queued: Arc::clone(&queued) } });
        let writer = thread::spawn(move || write_client(w, &rx, &queued));
        let mut data = head;
        loop {
            if lane.send(Msg::Data { conn, data }).is_err() {
                // The lane is done with this connection and has ended. What it said last (that
                // nothing listens on the port, say) still has to go out.
                let _ = writer.join();
                return;
            }
            match s.read(&mut buf) {
                Ok(n) if n > 0 => data = buf[..n].to_vec(),
                _ => break,
            }
        }
        let _ = lane.send(Msg::Close { conn });
        let _ = s.shutdown(Shutdown::Both);
        let _ = writer.join();
    }
}

/// Relay what comes back from the guest.
fn write_client(mut w: TcpStream, rx: &Receiver<Out>, queued: &AtomicUsize) {
    let mut any = false;
    for o in rx {
        match o {
            Out::Data(d) => {
                any = true;
                queued.fetch_sub(d.len(), Ordering::Relaxed);
                if w.write_all(&d).is_err() {
                    break;
                }
            }
            Out::End(msg) => {
                if let (false, Some((status, body))) = (any, msg) {
                    page(&mut w, status, &body);
                }
                break;
            }
        }
    }
    let _ = w.shutdown(Shutdown::Both);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts() {
        assert_eq!(parse_host("main.pataka.localhost:7777"), Some(("main".into(), 3000)));
        assert_eq!(parse_host("8080.Main--Fix.pataka.localhost"), Some(("main--fix".into(), 8080)));
        assert_eq!(parse_host("evil.com"), None);
        assert_eq!(parse_host(".pataka.localhost"), None);
        assert_eq!(parse_host("x.main.pataka.localhost"), None);
        assert_eq!(host_header(b"GET / HTTP/1.1\r\nhost: a.b:1\r\n\r\n").as_deref(), Some("a.b:1"));
    }
}
