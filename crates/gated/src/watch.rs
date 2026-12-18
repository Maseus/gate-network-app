//! Which apps are running, from the cgroup tree (roadmap 4.4, decision 12).
//!
//! A unit's cgroup directory is named after the unit, so listing each user's
//! `app.slice` says which apps run, and inotify on it says when that changes.
//! The desktop's own services in `session.slice` and `background.slice`
//! (plasmashell, kwin, pipewire, powerdevil, …) are listed too (6.1): under
//! Block the rest of the session is blocked, so they have to be routable.
//! [`Tree::scan`] lists; [`watch`] wakes gated on changes. gated also
//! rescans every second, so a missed or overflowed event costs at most that.
//!
//! Terminal scopes (`kitty-<pid>-<n>.scope`, decision 1's addendum) belong
//! to their terminal: the terminal's own unit is found through `/proc`, and
//! must be in the same user's `app.slice`.
//!
//! System services (`system.slice`) aren't listed yet: routing one affects
//! every user, so it needs root's say (decision 2, polkit).

use gate_core::model::AppKind;
use gate_core::units::{classify, Place, Unit};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// Running units listed per user (8.4). A desktop session has a few dozen;
/// a user making cgroups by the thousand would otherwise grow everyone's
/// ruleset and gated's work each second. Beyond it, units are left out.
pub const MAX_UNITS_PER_USER: usize = 1000;

/// A running unit that is (part of) an app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub uid: u32,
    pub unit: String,
    pub app_id: String,
    pub kind: AppKind,
}

/// The user's `app.slice`, relative to the cgroup root.
pub fn app_slice(uid: u32) -> String {
    format!("user.slice/user-{uid}.slice/user@{uid}.service/app.slice")
}

/// The user's slices whose units are listed: apps, and the desktop's own
/// services (6.1).
pub fn listed_slices(uid: u32) -> [String; 3] {
    let manager = format!("user.slice/user-{uid}.slice/user@{uid}.service");
    [format!("{manager}/app.slice"), format!("{manager}/session.slice"), format!("{manager}/background.slice")]
}

/// Finds the cgroup (relative path) of a terminal's own unit, given its
/// scope's directory and the pid in its name, if any.
pub type Resolver = Box<dyn Fn(&Path, Option<u32>) -> Option<String> + Send + Sync>;

/// The cgroup of `pid`, relative to the root (cgroup v2 only).
fn cgroup_of(pid: u32) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines().find_map(|l| l.strip_prefix("0::/")).map(String::from)
}

/// The parent pid from `/proc/<pid>/stat` (the field after the `(comm)`).
fn parent_of(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
}

/// The terminal's unit: for kitty, the pid named in the scope; otherwise the
/// parent of the scope's first process (the shell's parent is the terminal).
pub fn proc_resolver() -> Resolver {
    Box::new(|scope: &Path, pid: Option<u32>| {
        let pid = match pid {
            Some(p) => p,
            None => {
                let procs = fs::read_to_string(scope.join("cgroup.procs")).ok()?;
                parent_of(procs.lines().next()?.trim().parse().ok()?)?
            }
        };
        cgroup_of(pid)
    })
}

pub struct Tree {
    root: PathBuf,
    resolve: Resolver,
    /// Cgroup path (relative to the root) → what runs there.
    units: BTreeMap<String, Seen>,
    /// Cgroups left out because the ruleset can't hold their names (8.4),
    /// as of the last scan: each is logged once, when it first appears.
    refused: BTreeSet<String>,
}

/// What [`Tree::scan`] found since the previous scan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Changes {
    pub started: Vec<(String, Seen)>,
    pub stopped: Vec<(String, Seen)>,
}

fn subdirs(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else { return vec![] };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .collect()
}

impl Tree {
    pub fn new(root: impl Into<PathBuf>, resolve: Resolver) -> Tree {
        Tree { root: root.into(), resolve, units: BTreeMap::new(), refused: BTreeSet::new() }
    }

    pub fn kernel() -> Tree {
        Tree::new(CGROUP_ROOT, proc_resolver())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Users with a session tree (`user.slice/user-<uid>.slice`).
    pub fn uids(&self) -> Vec<u32> {
        let mut uids: Vec<u32> = subdirs(&self.root.join("user.slice"))
            .iter()
            .filter_map(|d| d.strip_prefix("user-")?.strip_suffix(".slice")?.parse().ok())
            .collect();
        uids.sort_unstable();
        uids
    }

    /// What `unit` in `uid`'s `slice` is, resolving terminal scopes (only
    /// app.slice has those).
    fn identify(&self, uid: u32, slice: &str, unit: &str) -> Option<(String, AppKind)> {
        if slice != app_slice(uid) {
            return match classify(unit, Place::UserApps) {
                Unit::App { app_id, kind } => Some((app_id, kind)),
                _ => None,
            };
        }
        match classify(unit, Place::UserApps) {
            Unit::App { app_id, kind } => Some((app_id, kind)),
            Unit::Terminal { pid, .. } => {
                let slice = app_slice(uid);
                let own = (self.resolve)(&self.root.join(&slice).join(unit), pid)?;
                // Only the same user's own app units count.
                let terminal_unit = own.strip_prefix(&slice)?.strip_prefix('/')?;
                if terminal_unit.contains('/') || terminal_unit == unit {
                    return None;
                }
                match classify(terminal_unit, Place::UserApps) {
                    Unit::App { app_id, kind } => Some((app_id, kind)),
                    _ => None,
                }
            }
            Unit::Ignore => None,
        }
    }

    /// Lists every user's apps again. A terminal scope whose terminal can't
    /// be found yet is left out, and tried again on the next scan.
    pub fn scan(&mut self) -> Changes {
        let mut now = BTreeMap::new();
        let mut refused = BTreeSet::new();
        for uid in self.uids() {
            let mut listed = 0;
            for slice in listed_slices(uid) {
                for unit in subdirs(&self.root.join(&slice)) {
                    if listed == MAX_UNITS_PER_USER {
                        let path = format!("{slice}/{unit}");
                        if !self.refused.contains(&path) {
                            eprintln!("gated: uid {uid}: more than {MAX_UNITS_PER_USER} units; leaving out {path:?}");
                        }
                        refused.insert(path);
                        continue;
                    }
                    let path = format!("{slice}/{unit}");
                    // A name systemd would never make (8.4): the user made
                    // it by hand, and the ruleset can't hold it. Listing it
                    // would fail every user's sync.
                    if crate::ruleset::cgroup_level(&path).is_none() {
                        if !self.refused.contains(&path) {
                            eprintln!("gated: uid {uid}: ignoring the cgroup {path:?}: not a name systemd gives a unit");
                        }
                        refused.insert(path);
                        continue;
                    }
                    // A unit doesn't change what it is while it runs.
                    if let Some(seen) = self.units.get(&path) {
                        now.insert(path, seen.clone());
                        listed += 1;
                    } else if let Some((app_id, kind)) = self.identify(uid, &slice, &unit) {
                        now.insert(path, Seen { uid, unit, app_id, kind });
                        listed += 1;
                    }
                }
            }
        }
        let mut changes = Changes::default();
        for (p, s) in &now {
            if !self.units.contains_key(p) {
                changes.started.push((p.clone(), s.clone()));
            }
        }
        for (p, s) in &self.units {
            if !now.contains_key(p) {
                changes.stopped.push((p.clone(), s.clone()));
            }
        }
        self.units = now;
        self.refused = refused;
        changes
    }

    /// The cgroups `uid`'s app `app_id` runs in.
    pub fn paths(&self, uid: u32, app_id: &str) -> Vec<String> {
        self.units.iter().filter(|(_, s)| s.uid == uid && s.app_id == app_id).map(|(p, _)| p.clone()).collect()
    }

    /// Everything running, by path.
    pub fn units(&self) -> &BTreeMap<String, Seen> {
        &self.units
    }
}

/// Watches the tree under `root` and calls `changed` on anything that may
/// be an app starting or stopping, or a user's tree appearing. Runs forever
/// on its own thread. Directories that don't exist yet are watched once
/// they do (their parents are watched for that).
pub fn watch(root: PathBuf, changed: impl Fn() + Send + 'static) -> io::Result<()> {
    use nix::sys::inotify::{AddWatchFlags as F, InitFlags, Inotify};
    let ino = Inotify::init(InitFlags::IN_CLOEXEC).map_err(io::Error::from)?;
    let flags = F::IN_CREATE | F::IN_DELETE | F::IN_MOVED_FROM | F::IN_MOVED_TO | F::IN_ONLYDIR;
    // The chain down to each listed slice: user.slice, user-N.slice, user@N.service, its slices.
    let dirs = move |root: &Path| -> Vec<PathBuf> {
        let users = root.join("user.slice");
        let mut v = vec![users.clone()];
        for d in subdirs(&users).into_iter().filter(|d| d.starts_with("user-") && d.ends_with(".slice")) {
            let uid = &d["user-".len()..d.len() - ".slice".len()];
            let user = users.join(&d);
            let manager = user.join(format!("user@{uid}.service"));
            v.extend([user, manager.clone(), manager.join("app.slice"), manager.join("session.slice"), manager.join("background.slice")]);
        }
        v
    };
    let mut watched = BTreeSet::new();
    // Watches what exists now; one that fails (not there yet) is retried
    // after the next event.
    let mut add = move |ino: &Inotify| {
        watched.retain(|d: &PathBuf| d.is_dir());
        for d in dirs(&root) {
            if !watched.contains(&d) && ino.add_watch(&d, flags).is_ok() {
                watched.insert(d);
            }
        }
    };
    add(&ino);
    std::thread::spawn(move || loop {
        match ino.read_events() {
            Ok(_) => {
                // Watch new directories before saying anything changed: what
                // appears in them from then on is seen, and what appeared
                // before is in the listing the next scan makes.
                add(&ino);
                changed();
            }
            Err(e) => {
                eprintln!("gated: watching cgroups: {e}");
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let p = std::env::temp_dir().join(format!("gate-watch-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }

    /// Terminals resolve to the unit `pid` names: pid 7 is kitty's, 8 another user's.
    fn fake_resolver() -> Resolver {
        Box::new(|_, pid| match pid {
            Some(7) => Some(format!("{}/app-kitty@aa.service", app_slice(1000))),
            Some(8) => Some(format!("{}/app-kitty@bb.service", app_slice(1001))),
            _ => None,
        })
    }

    fn unit(t: &Tmp, uid: u32, unit: &str) -> PathBuf {
        let p = t.0.join(app_slice(uid)).join(unit);
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// The desktop's own services (6.1), from the dev machine's tree.
    #[test]
    fn lists_the_desktops_own_services() {
        let t = tmp("session");
        let mut tree = Tree::new(&t.0, fake_resolver());
        let manager = "user.slice/user-1000.slice/user@1000.service";
        for (slice, u) in [("session.slice", "plasma-plasmashell.service"), ("session.slice", "pipewire.service"), ("background.slice", "plasma-powerdevil.service"), ("session.slice", "kitty-7-0.scope")] {
            fs::create_dir_all(t.0.join(manager).join(slice).join(u)).unwrap();
        }
        // Outside the listed slices: the login session and systemd --user.
        fs::create_dir_all(t.0.join("user.slice/user-1000.slice/session-2.scope")).unwrap();
        fs::create_dir_all(t.0.join(manager).join("init.scope")).unwrap();
        let c = tree.scan();
        let mut started: Vec<(&str, &str)> = c.started.iter().map(|(p, s)| (p.as_str(), s.app_id.as_str())).collect();
        started.sort();
        let at = |slice: &str, u: &str| format!("{manager}/{slice}/{u}");
        assert_eq!(
            started.iter().map(|(p, a)| (p.to_string(), a.to_string())).collect::<Vec<_>>(),
            vec![
                (at("background.slice", "plasma-powerdevil.service"), "plasma-powerdevil.service".to_string()),
                (at("session.slice", "pipewire.service"), "pipewire.service".to_string()),
                (at("session.slice", "plasma-plasmashell.service"), "plasma-plasmashell.service".to_string()),
            ],
            "services listed; a terminal scope only means something in app.slice"
        );
        assert!(c.started.iter().all(|(_, s)| s.kind == AppKind::Service));
    }

    /// 8.4: a user may create cgroups with any name in their own tree
    /// (decision 12; checked on the dev machine: `mkdir 'x"y;z.mount'` in
    /// app.slice works). systemd never names a unit that way, and the
    /// ruleset refuses such a path, which used to fail the sync of *every*
    /// user. So the watcher never lists one.
    #[test]
    fn skips_units_the_ruleset_would_refuse() {
        let t = tmp("oddnames");
        let mut tree = Tree::new(&t.0, fake_resolver());
        unit(&t, 1000, "app-firefox@1c2d.service");
        for odd in ["x\" : 0x47610001 } ; flush ruleset ; add element inet gate app_l5 { \"y.scope", "a b.service", "caf\u{e9}.scope"] {
            unit(&t, 1000, odd);
        }
        let c = tree.scan();
        let ids: Vec<&str> = c.started.iter().map(|(_, s)| s.app_id.as_str()).collect();
        assert_eq!(ids, ["firefox"]);
        assert!(tree.units().keys().all(|p| crate::ruleset::cgroup_level(p).is_some()));
    }

    /// Every instance's cgroup is the one app's, so all of them get its route.
    #[test]
    fn instances_of_a_service_are_one_app() {
        let t = tmp("instances");
        let mut tree = Tree::new(&t.0, fake_resolver());
        unit(&t, 1000, "crash@1-2.service");
        unit(&t, 1000, "crash@3-4.service");
        tree.scan();
        assert_eq!(tree.paths(1000, "crash@.service").len(), 2);
        std::fs::remove_dir_all(t.0.join(app_slice(1000)).join("crash@1-2.service")).unwrap();
        tree.scan();
        let left = tree.paths(1000, "crash@.service");
        assert!(left.len() == 1 && left[0].ends_with("/crash@3-4.service"), "{left:?}");
    }

    #[test]
    fn lists_at_most_so_many_units_per_user() {
        let t = tmp("many");
        let mut tree = Tree::new(&t.0, fake_resolver());
        for i in 0..MAX_UNITS_PER_USER + 5 {
            unit(&t, 1000, &format!("run-u{i}.scope"));
        }
        unit(&t, 1000, "dbus.socket"); // not a unit gated lists: doesn't count
        unit(&t, 1001, "app-firefox@1.service");
        for _ in 0..2 {
            tree.scan(); // the second: units seen before count too
            assert_eq!(tree.units().values().filter(|s| s.uid == 1000).count(), MAX_UNITS_PER_USER);
        }
        assert_eq!(tree.paths(1001, "firefox").len(), 1, "another user is unaffected");
    }

    #[test]
    fn scans_apps_and_resolves_terminals() {
        let t = tmp("scan");
        let mut tree = Tree::new(&t.0, fake_resolver());
        unit(&t, 1000, "app-firefox@1c2d.service");
        unit(&t, 1000, "app-kitty@aa.service");
        unit(&t, 1000, "kitty-7-0.scope"); // kitty's window: kitty's app
        unit(&t, 1000, "kitty-8-0.scope"); // names another user's kitty: not resolved
        unit(&t, 1000, "kitty-9-0.scope"); // nothing found for it (yet)
        unit(&t, 1000, "dbus.socket");
        unit(&t, 1001, "syncthing.service");
        fs::write(t.0.join(app_slice(1000)).join("cgroup.procs"), "").unwrap(); // a file, not a unit
        let c = tree.scan();
        let started: Vec<(&str, u32, &str)> = c.started.iter().map(|(p, s)| (p.rsplit('/').next().unwrap(), s.uid, s.app_id.as_str())).collect();
        assert_eq!(
            started,
            [
                ("app-firefox@1c2d.service", 1000, "firefox"),
                ("app-kitty@aa.service", 1000, "kitty"),
                ("kitty-7-0.scope", 1000, "kitty"),
                ("syncthing.service", 1001, "syncthing.service"),
            ]
        );
        assert_eq!(tree.paths(1000, "kitty").len(), 2, "the terminal and its window");
        assert!(tree.paths(1001, "firefox").is_empty(), "another user's apps are theirs");
        assert_eq!(tree.scan(), Changes::default(), "nothing new");

        fs::remove_dir(t.0.join(app_slice(1000)).join("app-firefox@1c2d.service")).unwrap();
        let c = tree.scan();
        assert_eq!(c.stopped.len(), 1);
        assert_eq!(c.stopped[0].1.app_id, "firefox");
        assert!(c.started.is_empty());
    }

    #[test]
    fn inotify_wakes_on_new_users_and_apps() {
        let t = tmp("inotify");
        fs::create_dir_all(t.0.join("user.slice")).unwrap();
        let (tx, rx) = mpsc::channel();
        watch(t.0.clone(), move || {
            let _ = tx.send(());
        })
        .unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let wait = || {
            let got = rx.recv_timeout(Duration::from_secs(2)).is_ok();
            while rx.try_recv().is_ok() {}
            got
        };
        // A user logs in: their tree appears level by level.
        let slice = t.0.join(app_slice(1000));
        let mut p = t.0.join("user.slice");
        for part in ["user-1000.slice", "user@1000.service", "app.slice"] {
            p = p.join(part);
            fs::create_dir(&p).unwrap();
            assert!(wait(), "no event for {part}");
        }
        assert_eq!(p, slice);
        fs::create_dir(slice.join("app-firefox@1.service")).unwrap();
        assert!(wait(), "no event for an app starting");
        fs::remove_dir(slice.join("app-firefox@1.service")).unwrap();
        assert!(wait(), "no event for an app stopping");
    }

    /// The real resolver on this machine's own process: if the test runs
    /// in a terminal scope, it finds the terminal.
    #[test]
    fn proc_resolver_finds_this_terminal() {
        let Some(own) = cgroup_of(std::process::id()) else { return };
        let Some((slice, unit)) = own.rsplit_once('/') else { return };
        let Unit::Terminal { pid, .. } = classify(unit, Place::UserApps) else { return };
        let found = proc_resolver()(&Path::new(CGROUP_ROOT).join(&own), pid).expect("the terminal's unit");
        assert!(found.starts_with(slice) && found != own, "{found}");
    }
}
