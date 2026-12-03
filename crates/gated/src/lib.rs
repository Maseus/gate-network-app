//! gated's socket server (decision 11).
//!
//! - Callers are identified by `SO_PEERCRED`; each uid gets its own [`Service`]
//!   and never sees another user's state.
//! - Everything sent to a client goes through a small per-connection queue and
//!   a writer thread, so a client that stops reading stalls only itself. A
//!   subscriber that falls behind skips snapshots instead of growing the queue.
//! - Handshake deadline, frame size limit (see `protocol`) and connection caps
//!   (in all, and per user) keep one misbehaving local user from exhausting
//!   gated or holding every connection, which would lock the others out (8.4).
//! - Only login users (and root) are served, the uids the boot lock holds:
//!   a system account (a web server, a daemon) has no session to route, and
//!   no business starting tunnels as root (8.4).

pub mod apps;
pub mod bootlock;
pub mod conntrack;
pub mod attempts;
pub mod enforce;
pub mod fake;
pub mod genl;
pub mod health;
pub mod netlink;
pub mod ovpn;
pub mod routing;
pub mod spawn;
pub mod ruleset;
pub mod stats;
pub mod sysdns;
pub mod tor;
pub mod tunnel;
pub mod watch;

use gate_core::driver::Driver;
use gate_core::model::Snapshot;
use gate_core::protocol::{answer_hello, read_frame, write_frame, ClientMsg, Outcome, ServerMsg};
use gate_core::service::Service;
use gate_core::state::{Loaded, Store};
use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
use std::collections::HashMap;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const MAX_CONNECTIONS: usize = 64;
/// Connections one uid may hold at once: the app, its tray, a few `gatectl`
/// and `gate run` calls.
pub const MAX_CONNECTIONS_PER_USER: usize = 8;

/// Whether gated serves `uid`: root, and the login users the boot lock holds.
pub fn served_uid(uid: u32) -> bool {
    uid == 0 || (bootlock::FIRST_UID..=bootlock::LAST_UID).contains(&uid)
}

/// Who may hold a connection now (8.4): the caps, in all and per uid.
#[derive(Default)]
pub struct Admission {
    open: Mutex<HashMap<u32, usize>>,
}

/// A connection's place; gives it back when dropped.
pub struct Admitted {
    admission: Arc<Admission>,
    uid: u32,
}

impl Admission {
    pub fn admit(self: &Arc<Self>, uid: u32) -> Result<Admitted, &'static str> {
        if !served_uid(uid) {
            return Err("gated serves login users only");
        }
        let mut open = self.open.lock().unwrap_or_else(|e| e.into_inner());
        if open.values().sum::<usize>() >= MAX_CONNECTIONS {
            return Err("too many connections");
        }
        let mine = open.entry(uid).or_default();
        if *mine >= MAX_CONNECTIONS_PER_USER {
            return Err("too many connections from you: close some Gate windows or gatectl calls");
        }
        *mine += 1;
        Ok(Admitted { admission: Arc::clone(self), uid })
    }
}

impl Drop for Admitted {
    fn drop(&mut self) {
        let mut open = self.admission.open.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = open.get_mut(&self.uid) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.uid);
            }
        }
    }
}

/// Where gated keeps each user's settings in production (decision 11).
pub const STATE_DIR: &str = "/var/lib/gate";

/// The state directory: `$GATE_STATE_DIR` if set (dev), else [`STATE_DIR`].
pub fn state_dir() -> PathBuf {
    std::env::var_os("GATE_STATE_DIR").map(Into::into).unwrap_or_else(|| STATE_DIR.into())
}

/// Users with saved settings in `state_dir` (`<uid>/state.json`). gated
/// enforces their rules from the start, before any of them connects.
pub fn saved_users(state_dir: &Path) -> Vec<u32> {
    let Ok(entries) = std::fs::read_dir(state_dir) else { return vec![] };
    let mut uids: Vec<u32> = entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse().ok())
        .filter(|uid: &u32| Store::for_user(state_dir, *uid).path().is_file())
        .collect();
    uids.sort_unstable();
    uids
}

/// A user's service: their saved settings if any, else the sample (first run),
/// driving tunnels through `driver`. With `real_tunnels`, the sample starts
/// as after a restart (routes Idle, apps not running) instead of with the
/// mock's statuses, since no tunnel is up yet. With `real_apps` (the app
/// list comes from the cgroup tree), it starts without the sample's apps.
/// What a user gated has never seen (or whose state file is damaged)
/// starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NewUser {
    /// The prototype's sample routes and groups: the mock and fake tunnels,
    /// for development and tests.
    Sample,
    /// A real gated (decision 18): only a Direct route, groups on no route,
    /// nothing that can block ([`gate_core::sample::first_run_engine`]).
    FirstRun,
}

pub fn load_service(state_dir: &Path, uid: u32, driver: Arc<dyn Driver>, real_tunnels: bool, real_apps: bool, new_user: NewUser) -> Arc<Service> {
    let store = Store::for_user(state_dir, uid);
    let today = gate_core::now() / 86_400;
    let sample = || {
        let mut e = match new_user {
            NewUser::FirstRun => gate_core::sample::first_run_engine(),
            NewUser::Sample => {
                let mut e = gate_core::sample::sample_engine();
                if real_apps {
                    e.apps.clear();
                }
                e
            }
        };
        // On, but Allow direct (8.0a): nothing is blocked until the user
        // chooses Block. The sample's Block would block a new user's whole
        // session the moment their app first connects to an enforcing
        // gated, and a damaged state file would do the same to a user who
        // had chosen Allow direct.
        e.policy = gate_core::model::Policy::Direct;
        // Not seen the welcome card yet (decision 18).
        e.welcomed = false;
        if real_tunnels {
            gate_core::state::SavedState::capture(&e).restore(today)
        } else {
            e
        }
    };
    let engine = match store.load() {
        Loaded::Found(saved) => {
            eprintln!("gated: uid {uid}: loaded {}", store.path().display());
            saved.restore(today)
        }
        Loaded::Missing => {
            eprintln!("gated: uid {uid}: no saved state, starting from the sample");
            sample()
        }
        Loaded::MovedAside { reason, to } => {
            eprintln!("gated: uid {uid}: can't use {}: {reason}. Kept it as {}; starting from the sample", store.path().display(), to.display());
            sample()
        }
    };
    let service = Service::with_store(engine, driver, store);
    service.save();
    service.prune_configs();
    service
}
pub const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// Messages queued per client before a subscriber starts skipping snapshots.
const QUEUE: usize = 16;

type MakeService = Box<dyn Fn(u32) -> Arc<Service> + Send + Sync>;

pub struct Server {
    users: Mutex<HashMap<u32, Arc<Service>>>,
    make: MakeService,
    admission: Arc<Admission>,
}

impl Server {
    /// `make` builds a user's service the first time that uid connects.
    pub fn new(make: impl Fn(u32) -> Arc<Service> + Send + Sync + 'static) -> Arc<Self> {
        Arc::new(Server { users: Mutex::default(), make: Box::new(make), admission: Arc::default() })
    }

    pub fn service_for(&self, uid: u32) -> Arc<Service> {
        let mut users = self.users.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(users.entry(uid).or_insert_with(|| (self.make)(uid)))
    }

    fn services(&self) -> Vec<Arc<Service>> {
        self.users.lock().unwrap_or_else(|e| e.into_inner()).values().cloned().collect()
    }

    /// Every loaded user's service, by uid.
    pub fn users(&self) -> Vec<(u32, Arc<Service>)> {
        let mut v: Vec<_> = self.users.lock().unwrap_or_else(|e| e.into_inner()).iter().map(|(u, s)| (*u, Arc::clone(s))).collect();
        v.sort_by_key(|(u, _)| *u);
        v
    }

    /// Ticks every user's service (call once per second).
    pub fn tick_all(&self) {
        for s in self.services() {
            s.tick();
        }
    }

    /// Saves every user's settings (on shutdown).
    pub fn save_all(&self) {
        for s in self.services() {
            s.save();
        }
    }

    /// Accepts connections forever, one thread each.
    pub fn serve(self: Arc<Self>, listener: UnixListener) {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Ok(cred) = getsockopt(&stream, PeerCredentials) else { continue };
            let uid = cred.uid();
            let place = match self.admission.admit(uid) {
                Ok(place) => place,
                Err(reason) => {
                    // A fresh socket's buffer takes this small frame at once.
                    let _ = stream.set_nonblocking(true);
                    let _ = write_frame(&mut stream, &ServerMsg::Refused { reason: reason.into() });
                    continue;
                }
            };
            let me = Arc::clone(&self);
            thread::spawn(move || {
                me.handle(stream, uid);
                drop(place);
            });
        }
    }

    fn handle(&self, mut stream: UnixStream, uid: u32) {

        // Handshake, with a deadline so a silent client can't hold a slot.
        if stream.set_read_timeout(Some(HELLO_TIMEOUT)).is_err() {
            return;
        }
        let first = match read_frame::<ClientMsg>(&mut stream) {
            Ok(Some(m)) => m,
            _ => return,
        };
        let answer = answer_hello(&first);
        let refused = matches!(answer, ServerMsg::Refused { .. });
        if write_frame(&mut stream, &answer).is_err() || refused || stream.set_read_timeout(None).is_err() {
            return;
        }
        if let ClientMsg::Hello { client, .. } = &first {
            eprintln!("gated: uid {uid} connected ({client})");
        }
        let locale = match &first {
            ClientMsg::Hello { locale, .. } => locale.clone(),
            _ => None,
        };

        // Everything outgoing goes through the queue to the writer thread.
        let (tx, rx) = mpsc::sync_channel::<ServerMsg>(QUEUE);
        let Ok(mut out) = stream.try_clone() else { return };
        let writer = thread::spawn(move || {
            for msg in rx {
                if write_frame(&mut out, &msg).is_err() {
                    break;
                }
            }
            let _ = out.shutdown(std::net::Shutdown::Both);
        });

        let service = self.service_for(uid);
        service.set_locale(locale);
        let alive = Arc::new(AtomicBool::new(true));
        let mut subscribed = false;
        while let Ok(Some(msg)) = read_frame::<ClientMsg>(&mut stream) {
            match msg {
                ClientMsg::Request { id, command } => {
                    let outcome = Outcome::from_result(service.handle(command));
                    if tx.send(ServerMsg::Reply { id, outcome }).is_err() {
                        break;
                    }
                }
                ClientMsg::Subscribe if !subscribed => {
                    subscribed = true;
                    let _ = tx.send(snapshot_msg(service.snapshot()));
                    let (t, still) = (tx.clone(), Arc::clone(&alive));
                    service.subscribe(Box::new(move |s| {
                        if !still.load(Ordering::Relaxed) {
                            return false;
                        }
                        // A full queue means the client is behind: skip this one.
                        !matches!(t.try_send(snapshot_msg(s.clone())), Err(mpsc::TrySendError::Disconnected(_)))
                    }));
                }
                ClientMsg::Subscribe => {}
                ClientMsg::Hello { .. } => break, // only allowed once
            }
        }
        alive.store(false, Ordering::Relaxed);
        drop(tx);
        let _ = stream.shutdown(std::net::Shutdown::Both);
        let _ = writer.join();
        eprintln!("gated: uid {uid} disconnected");
    }
}

fn snapshot_msg(s: Snapshot) -> ServerMsg {
    ServerMsg::Snapshot { snapshot: Box::new(s) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn served_uids_are_root_and_login_users() {
        for uid in [0, 1000, 1001, 60000] {
            assert!(served_uid(uid), "{uid}");
        }
        // System accounts (http 33, a daemon), nobody, systemd's dynamic users.
        for uid in [1, 33, 999, 60001, 61184, 65534] {
            assert!(!served_uid(uid), "{uid}");
        }
    }

    #[test]
    fn admission_caps_each_user_and_all() {
        let a = Arc::new(Admission::default());
        assert!(a.admit(33).is_err(), "a system account");
        let mut mine: Vec<Admitted> = (0..MAX_CONNECTIONS_PER_USER).map(|_| a.admit(1000).unwrap()).collect();
        assert!(a.admit(1000).err().unwrap().contains("from you"));
        assert!(a.admit(1001).is_ok(), "another user still gets in");
        mine.pop();
        assert!(a.admit(1000).is_ok(), "a closed connection gives its place back");
        drop(mine);

        let all: Vec<Admitted> = (0..MAX_CONNECTIONS).map(|i| a.admit(1000 + (i / MAX_CONNECTIONS_PER_USER) as u32).unwrap()).collect();
        assert_eq!(a.admit(5000).err(), Some("too many connections"));
        drop(all);
        assert!(a.open.lock().unwrap().is_empty(), "every place given back");
    }
}
