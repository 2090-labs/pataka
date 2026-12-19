//! Who may touch which world, and how many VMs may run.
//!
//! Calls on different worlds run side by side; calls on the same world run one at a time, in
//! the order they arrived. A call takes its place in the queue when it arrives, naming every
//! world it touches, and starts once no earlier call names any of them. All names at once, so
//! two calls can never wait for each other.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Queue {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    next: u64,
    /// Calls waiting or running, oldest first.
    calls: Vec<(u64, Vec<String>)>,
    closed: bool,
}

impl State {
    fn blocked(&self, id: u64, names: &[String]) -> bool {
        self.calls.iter().take_while(|c| c.0 != id).any(|c| c.1.iter().any(|n| names.contains(n)))
    }

    fn add(&mut self, names: &[String]) -> u64 {
        self.next += 1;
        self.calls.push((self.next, names.to_vec()));
        self.next
    }
}

/// A call's place in the queue. Dropping it lets the next call in.
pub struct Place<'a> {
    q: &'a Queue,
    /// None: the queue was closed.
    id: Option<u64>,
    pub names: Vec<String>,
}

impl Queue {
    pub fn enter(&self, names: Vec<String>) -> Place<'_> {
        let mut s = self.state.lock().unwrap();
        let id = (!s.closed).then(|| s.add(&names));
        Place { q: self, id, names }
    }

    /// A place only if it needs no waiting.
    pub fn try_enter(&self, name: &str) -> Option<Place<'_>> {
        let names = vec![name.to_string()];
        let mut s = self.state.lock().unwrap();
        if s.blocked(0, &names) {
            return None;
        }
        let id = Some(s.add(&names));
        Some(Place { q: self, id, names })
    }

    /// Every world of the call that has `name` now.
    pub fn with(&self, name: &str) -> Vec<String> {
        let s = self.state.lock().unwrap();
        s.calls.iter().find(|c| c.1.iter().any(|n| n == name)).map(|c| c.1.clone()).unwrap_or_default()
    }

    /// Let no new call in.
    pub fn close(&self) {
        self.state.lock().unwrap().closed = true;
    }

    /// Wait until every call has left. False if some are still there at `until`.
    pub fn wait_empty(&self, until: Option<Instant>) -> bool {
        let mut s = self.state.lock().unwrap();
        while !s.calls.is_empty() {
            let left = until.map_or(Duration::from_secs(60), |u| u.saturating_duration_since(Instant::now()));
            if left.is_zero() {
                return false;
            }
            s = self.changed.wait_timeout(s, left).unwrap().0;
        }
        true
    }
}

impl Place<'_> {
    /// Wait for the calls before this one that touch the same worlds.
    pub fn wait(&self) -> Result<(), String> {
        let id = self.id.ok_or("pataka is shutting down")?;
        let mut s = self.q.state.lock().unwrap();
        while s.blocked(id, &self.names) {
            s = self.q.changed.wait(s).unwrap();
        }
        Ok(())
    }
}

impl Drop for Place<'_> {
    fn drop(&mut self) {
        self.q.state.lock().unwrap().calls.retain(|c| Some(c.0) != self.id);
        self.q.changed.notify_all();
    }
}

/// How many VMs worlds may have at once.
pub struct Permits {
    free: Mutex<usize>,
    freed: Condvar,
}

pub struct Permit(Arc<Permits>);

impl Permits {
    pub fn new(n: usize) -> Arc<Self> {
        Arc::new(Self { free: Mutex::new(n.max(1)), freed: Condvar::new() })
    }

    /// A permit, if one is or becomes free within `wait`.
    pub fn take(self: &Arc<Self>, wait: Duration) -> Option<Permit> {
        let (mut n, _) = self.freed.wait_timeout_while(self.free.lock().unwrap(), wait, |n| *n == 0).unwrap();
        *n = n.checked_sub(1)?;
        Some(Permit(Arc::clone(self)))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        *self.0.free.lock().unwrap() += 1;
        self.0.freed.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    fn names(n: &str) -> Vec<String> {
        n.split_whitespace().map(str::to_string).collect()
    }

    #[test]
    fn same_world_in_order_others_at_once() {
        let q = Queue::default();
        let (a, ab, b, c) = (q.enter(names("a")), q.enter(names("a b")), q.enter(names("b")), q.enter(names("c")));
        a.wait().unwrap();
        c.wait().unwrap(); // past a, which is still there
        assert!(q.try_enter("b").is_none() && q.try_enter("d").is_some());
        assert_eq!((q.with("b"), q.with("a")), (names("a b"), names("a")));
        let order = AtomicUsize::new(0);
        std::thread::scope(|s| {
            s.spawn(|| {
                b.wait().unwrap();
                assert_eq!(order.fetch_add(1, SeqCst), 1);
                drop(b);
            });
            s.spawn(|| {
                ab.wait().unwrap();
                assert_eq!(order.fetch_add(1, SeqCst), 0);
                drop(ab);
            });
            std::thread::sleep(Duration::from_millis(20));
            assert_eq!(order.load(SeqCst), 0);
            drop(a);
        });
        assert!(!q.wait_empty(Some(Instant::now())));
        q.close();
        assert!(q.enter(names("a")).wait().is_err());
        drop(c);
        assert!(q.wait_empty(None));
    }

    #[test]
    fn permits_come_back() {
        let p = Permits::new(2);
        let a = p.take(Duration::ZERO).unwrap();
        let _b = p.take(Duration::ZERO).unwrap();
        assert!(p.take(Duration::ZERO).is_none());
        drop(a);
        assert!(p.take(Duration::ZERO).is_some());
    }
}
