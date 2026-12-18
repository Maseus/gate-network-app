//! What gated remembers per user across restarts (roadmap 2.6), and where.
//!
//! Only settings are saved, never live state: on load every route starts
//! disconnected and the engine's rules reconnect it (Always at once, On demand
//! when its apps run). A deliberate disconnect stays sticky.
//!
//! The file is versioned. Fields added later get `#[serde(default)]`, so older
//! files keep loading; a file from a *newer* gated is moved aside, never
//! overwritten.

use crate::engine::{new_route, Engine};
use crate::model::*;
use crate::units::service_app_id;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Bumped when the format changes incompatibly; add a migration when it does.
pub const STATE_VERSION: u32 = 1;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SavedState {
    pub version: u32,
    #[serde(default = "yes")]
    pub on: bool,
    #[serde(default = "block")]
    pub policy: Policy,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    /// In precedence order.
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub apps: Vec<AppConfig>,
    #[serde(default)]
    pub today: Today,
    /// Whether the welcome card was skipped or finished (decision 18). A
    /// file from before it belongs to a user who isn't new: true.
    #[serde(default = "yes")]
    pub welcomed: bool,
}

fn yes() -> bool {
    true
}
fn block() -> Policy {
    Policy::Block
}

/// A route's settings, without anything that only describes the current session.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RouteConfig {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: RouteType,
    pub server: String,
    #[serde(default)]
    pub fallback: String,
    pub connect: ConnectMode,
    #[serde(default)]
    pub user_off: bool,
    pub dns: DnsMode,
    #[serde(default)]
    pub dns_server: Option<String>,
    #[serde(default)]
    pub tunnel_dns: Option<String>,
    pub lan: LanMode,
}

/// An app Gate knows about, with the user's choices for it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct AppConfig {
    pub id: String,
    pub app_id: String,
    pub name: String,
    pub kind: AppKind,
    #[serde(default)]
    pub categories: Vec<String>,
    #[serde(default)]
    pub route_id: Option<String>,
    #[serde(default)]
    pub locked: bool,
    #[serde(default)]
    pub background: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
}

/// Data counted today, so a restart doesn't reset "Data today".
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Default)]
pub struct Today {
    /// Unix days (UTC).
    pub day: u64,
    /// Route id → KB.
    pub kb: HashMap<String, f64>,
}

impl SavedState {
    pub fn capture(e: &Engine) -> Self {
        SavedState {
            version: STATE_VERSION,
            on: e.on,
            policy: e.policy,
            routes: e
                .routes
                .iter()
                .map(|r| RouteConfig {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    kind: r.kind,
                    server: r.server.clone(),
                    fallback: r.fallback.clone(),
                    connect: r.connect,
                    user_off: r.user_off,
                    dns: r.dns,
                    dns_server: r.dns_server.clone(),
                    tunnel_dns: r.tunnel_dns.clone(),
                    lan: r.lan,
                })
                .collect(),
            groups: e.groups.clone(),
            apps: e
                .apps
                .iter()
                .filter(|a| !a.transient)
                .map(|a| AppConfig {
                    id: a.id.clone(),
                    app_id: a.app_id.clone(),
                    name: a.name.clone(),
                    kind: a.kind,
                    categories: a.categories.clone(),
                    route_id: a.route_id.clone(),
                    locked: a.locked,
                    background: a.background,
                    icon: a.icon.clone(),
                })
                .collect(),
            today: Today { day: e.today_day, kb: e.today.clone() },
            welcomed: e.welcomed,
        }
    }

    /// Rebuilds an engine. Routes start disconnected; `today` is kept only if
    /// it's still the same day.
    pub fn restore(self, today_day: u64) -> Engine {
        let routes: Vec<Route> = self
            .routes
            .into_iter()
            .map(|c| {
                let mut r = new_route(c.id, c.name, c.kind, c.server);
                r.fallback = c.fallback;
                r.connect = c.connect;
                r.user_off = c.user_off;
                r.dns = c.dns;
                r.dns_server = c.dns_server;
                r.tunnel_dns = c.tunnel_dns;
                r.lan = c.lan;
                r
            })
            .collect();
        let apps = self
            .apps
            .into_iter()
            .map(|c| App {
                id: c.id,
                app_id: c.app_id,
                name: c.name,
                kind: c.kind,
                categories: c.categories,
                route_id: c.route_id,
                locked: c.locked,
                running: false,
                tried_at: None,
                background: c.background,
                transient: false,
                icon: c.icon,
            })
            .collect();
        let apps = merge_instances(apps, &routes);
        let mut groups = self.groups;
        for g in &mut groups {
            let mut ids: Vec<String> = Vec::with_capacity(g.app_ids.len());
            for id in g.app_ids.drain(..).map(|id| service_app_id(&id)) {
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            g.app_ids = ids;
        }
        let today = if self.today.day == today_day { self.today.kb } else { HashMap::new() };
        let mut e = Engine::new(routes, apps, groups, today);
        e.on = self.on;
        e.policy = self.policy;
        e.welcomed = self.welcomed;
        e.today_day = today_day;
        e
    }
}

/// Services saved per instance (before 2026-12-18) become their template's
/// one app ([`service_app_id`]). Where the instances' choices differ, the one
/// that can leak least wins: locked if any was, and a tunnel over Direct over
/// no choice (the first such, if several).
fn merge_instances(apps: Vec<App>, routes: &[Route]) -> Vec<App> {
    let rank = |id: &Option<String>| match id {
        None => 0,
        Some(id) if routes.iter().any(|r| &r.id == id && r.kind == RouteType::Direct) => 1,
        Some(_) => 2,
    };
    let mut out: Vec<App> = Vec::with_capacity(apps.len());
    let mut at: HashMap<String, usize> = HashMap::new();
    for mut a in apps {
        if a.kind == AppKind::Service {
            let id = service_app_id(&a.app_id);
            if let Some(&i) = at.get(&id) {
                let kept = &mut out[i];
                kept.locked |= a.locked;
                if rank(&a.route_id) > rank(&kept.route_id) {
                    kept.route_id = a.route_id;
                }
                continue;
            }
            if id != a.app_id {
                a.name = id.trim_end_matches("@.service").to_string();
            }
            at.insert(id.clone(), out.len());
            a.app_id = id;
        }
        out.push(a);
    }
    out
}

// ---- On disk ------------------------------------------------------------------

/// What [`Store::load`] found.
#[derive(Debug)]
pub enum Loaded {
    /// No saved state yet (first run).
    Missing,
    Found(SavedState),
    /// The file couldn't be used; it was renamed to `to` so nothing is lost.
    MovedAside { reason: String, to: PathBuf },
}

/// One user's state file: `<dir>/<uid>/state.json`.
pub struct Store {
    path: PathBuf,
}

impl Store {
    pub fn for_user(dir: &Path, uid: u32) -> Self {
        Store { path: dir.join(uid.to_string()).join("state.json") }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Loaded {
        let text = match fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Loaded::Missing,
            Err(e) => return self.move_aside(format!("can't read it: {e}")),
        };
        // Check the version first, so a newer format isn't misread as a broken one.
        let value = match serde_json::from_str::<serde_json::Value>(&text) {
            Ok(v) => v,
            Err(e) => return self.move_aside(format!("it's damaged: {e}")),
        };
        match value.get("version").and_then(|v| v.as_u64()) {
            Some(v) if v > u64::from(STATE_VERSION) => {
                return self.move_aside(format!("it was written by a newer Gate (format {v}, this one reads {STATE_VERSION})"))
            }
            None => return self.move_aside("it isn't a Gate state file".into()),
            _ => {}
        }
        match serde_json::from_str(&text) {
            Ok(s) => Loaded::Found(s),
            Err(e) => self.move_aside(format!("it's damaged: {e}")),
        }
    }

    fn move_aside(&self, reason: String) -> Loaded {
        let to = self.path.with_extension(format!("json.bad-{}", crate::now()));
        match fs::rename(&self.path, &to) {
            Ok(()) => Loaded::MovedAside { reason, to },
            // If it can't even be moved, saving over it would fail too; report it.
            Err(e) => Loaded::MovedAside { reason: format!("{reason}; also couldn't move it: {e}"), to: self.path.clone() },
        }
    }

    /// Writes atomically: temp file, fsync, rename, fsync the directory. A
    /// crash leaves either the old file or the new one, never a mix.
    pub fn save(&self, state: &SavedState) -> io::Result<()> {
        let json = serde_json::to_vec_pretty(state).map_err(io::Error::other)?;
        write_private(&self.path, &json)
    }

    /// This user's imported tunnel configs, next to the state file.
    pub fn configs(&self) -> ConfigStore {
        ConfigStore { dir: self.path.parent().expect("state path has a parent").join("wg") }
    }
}

/// Writes `bytes` to `path` atomically (temp file, fsync, rename, fsync the
/// directory), readable by its owner only. The directory is created 0700.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().expect("path has a parent");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

/// A username and password (OpenVPN, 7.2). `Debug` shows only the username.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Credentials {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Credentials({:?}, password hidden)", self.username)
    }
}

/// One user's imported tunnel configs (WireGuard 5.1, OpenVPN 7.2):
/// `<dir>/<uid>/wg/<route id>.conf`, as imported, readable by root only
/// (decision 11). They hold private keys, so nothing reads them back to
/// the UI; gated parses them when it brings a tunnel up.
pub struct ConfigStore {
    dir: PathBuf,
}

impl ConfigStore {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Route ids are Gate's own (`r1`, `r-new3`); anything else can't name a file.
    fn path(&self, route_id: &str) -> io::Result<PathBuf> {
        let ok = !route_id.is_empty() && route_id.len() <= 64 && route_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if !ok {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("\"{route_id}\" isn't a route id")));
        }
        Ok(self.dir.join(format!("{route_id}.conf")))
    }

    pub fn save(&self, route_id: &str, text: &str) -> io::Result<()> {
        let path = self.path(route_id)?;
        write_private(&path, text.as_bytes())?;
        // An older directory may have looser permissions; this one holds keys.
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
    }

    pub fn load(&self, route_id: &str) -> io::Result<Option<String>> {
        match fs::read_to_string(self.path(route_id)?) {
            Ok(t) => Ok(Some(t)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Removes a route's config and credentials; missing ones are fine.
    pub fn delete(&self, route_id: &str) -> io::Result<()> {
        for path in [self.path(route_id)?, self.auth_path(route_id)?] {
            match fs::remove_file(path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        Ok(())
    }

    fn auth_path(&self, route_id: &str) -> io::Result<PathBuf> {
        Ok(self.path(route_id)?.with_extension("auth"))
    }

    /// An OpenVPN route's username and password (7.2): `<route id>.auth`,
    /// two lines, root-only like the config. Neither may hold a line break.
    pub fn save_credentials(&self, route_id: &str, c: &Credentials) -> io::Result<()> {
        if c.username.contains(['\n', '\r']) || c.password.contains(['\n', '\r']) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "a username or password can't hold a line break"));
        }
        write_private(&self.auth_path(route_id)?, format!("{}\n{}\n", c.username, c.password).as_bytes())?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
    }

    pub fn load_credentials(&self, route_id: &str) -> io::Result<Option<Credentials>> {
        let text = match fs::read_to_string(self.auth_path(route_id)?) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut lines = text.split('\n');
        match (lines.next(), lines.next()) {
            (Some(u), Some(p)) if !u.is_empty() => Ok(Some(Credentials { username: u.into(), password: p.into() })),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "the stored credentials are damaged")),
        }
    }

    /// Removes configs of routes that no longer exist, and temp files left
    /// by a crash. Returns the file names removed.
    pub fn prune(&self, routes: &[&str]) -> io::Result<Vec<String>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let mut removed = vec![];
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(".conf").or_else(|| name.strip_suffix(".auth"));
            let keep = id.is_some_and(|id| routes.contains(&id));
            if !keep && entry.file_type()?.is_file() {
                fs::remove_file(entry.path())?;
                removed.push(name);
            }
        }
        removed.sort();
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_engine;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gate-state-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn capture_restore_round_trip() {
        let e = sample_engine();
        let saved = SavedState::capture(&e);
        let json = serde_json::to_string(&saved).unwrap();
        let back: SavedState = serde_json::from_str(&json).unwrap();
        assert_eq!(back, saved);
        let restored = back.clone().restore(e.today_day);
        assert_eq!(SavedState::capture(&restored), saved);
    }

    #[test]
    fn live_state_is_not_kept_but_choices_are() {
        let mut e = sample_engine();
        e.user_disconnect("r2").unwrap();
        e.move_app("a3", Some("r3"), 1).unwrap();
        e.on = false;
        e.welcomed = false;
        let r = SavedState::capture(&e).restore(e.today_day);
        assert!(!r.welcomed, "not welcomed yet survives a restart");
        assert!(r.routes.iter().all(|r| r.status == RouteStatus::Idle && r.latency.is_none() && r.error.is_none()));
        assert!(r.route("r2").unwrap().user_off, "a deliberate disconnect stays sticky");
        assert_eq!(r.apps.iter().find(|a| a.id == "a3").unwrap().route_id.as_deref(), Some("r3"));
        assert!(!r.on);
        assert!(r.apps.iter().all(|a| !a.running));
        assert_eq!(r.apps.iter().find(|a| a.id == "a1").unwrap().icon.as_deref(), Some("firefox"), "a stopped app keeps its icon");
    }

    #[test]
    fn saved_instances_of_a_service_become_one_app() {
        let mut e = sample_engine();
        let direct = e.routes.iter().find(|r| r.kind == RouteType::Direct).unwrap().id.clone();
        let tunnels: Vec<String> = e.routes.iter().filter(|r| r.kind != RouteType::Direct).map(|r| r.id.clone()).collect();
        let others = e.apps.len();
        let mut add = |id: &str, app_id: &str, route: Option<&String>, locked: bool| {
            let mut a = e.apps[0].clone();
            (a.id, a.app_id, a.name, a.kind) = (id.into(), app_id.into(), app_id.into(), AppKind::Service);
            (a.route_id, a.locked) = (route.cloned(), locked);
            e.apps.push(a);
        };
        add("i1", "crash@1.service", None, false);
        add("i2", "crash@2.service", Some(&direct), true);
        add("i3", "crash@3.service", Some(&tunnels[0]), false);
        add("i4", "crash@4.service", Some(&tunnels[1]), false);
        add("i5", "crash@5.service", Some(&direct), false);
        e.groups[0].app_ids = vec!["crash@1.service".into(), "syncthing.service".into(), "crash@2.service".into()];

        let r = SavedState::capture(&e).restore(e.today_day);
        assert_eq!(r.apps.len(), others + 1, "five instances are one app, the rest untouched");
        let a = r.apps.iter().find(|a| a.app_id == "crash@.service").unwrap();
        assert_eq!((a.id.as_str(), a.name.as_str()), ("i1", "crash"));
        assert!(a.locked, "protected if any instance was");
        assert_eq!(a.route_id.as_ref(), Some(&tunnels[0]), "a tunnel wins over Direct and no choice");
        assert_eq!(r.groups[0].app_ids, ["crash@.service", "syncthing.service"]);
        assert_eq!(SavedState::capture(&r).restore(r.today_day).apps, r.apps, "merged once, then stable");
    }

    #[test]
    fn data_today_resets_on_a_new_day() {
        let e = sample_engine();
        let saved = SavedState::capture(&e);
        assert!(!saved.clone().restore(e.today_day).today.is_empty());
        assert!(saved.restore(e.today_day + 1).today.is_empty());
    }

    #[test]
    fn older_files_with_missing_fields_still_load() {
        let minimal = r#"{"version":1,"routes":[{"id":"r1","name":"Home","type":"wg","server":"wg0.conf",
            "connect":"always","dns":"tunnel","lan":"allow","someFutureField":42}]}"#;
        let s: SavedState = serde_json::from_str(minimal).unwrap();
        assert!(s.on);
        assert_eq!(s.policy, Policy::Block);
        assert_eq!(s.routes[0].fallback, "");
        assert!(s.welcomed, "a file from before decision 18 isn't a new user's");
    }

    #[test]
    fn save_and_load_with_private_permissions() {
        let dir = temp_dir("save");
        let store = Store::for_user(&dir, 1000);
        assert!(matches!(store.load(), Loaded::Missing));
        let saved = SavedState::capture(&sample_engine());
        store.save(&saved).unwrap();
        match store.load() {
            Loaded::Found(s) => assert_eq!(s, saved),
            other => panic!("{other:?}"),
        }
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(store.path()), 0o600);
        assert_eq!(mode(store.path().parent().unwrap()), 0o700);
        assert!(!store.path().with_extension("json.tmp").exists(), "temp file renamed away");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn credentials_are_private_and_go_with_their_route() {
        let c = Store::for_user(&temp_dir("creds"), 1000).configs();
        assert_eq!(c.load_credentials("r1").unwrap(), None);
        let me = Credentials { username: "alice+pmp".into(), password: " p\"w\\ x ".into() };
        c.save("r1", "client\n").unwrap();
        c.save_credentials("r1", &me).unwrap();
        assert_eq!(c.load_credentials("r1").unwrap().as_ref(), Some(&me), "spaces and quotes kept");
        assert_eq!(fs::metadata(c.dir().join("r1.auth")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(!format!("{me:?}").contains("p\"w"), "Debug hides the password");
        let bad = Credentials { username: "a".into(), password: "x\nnew line".into() };
        assert!(c.save_credentials("r1", &bad).is_err());
        assert_eq!(c.load_credentials("r1").unwrap().as_ref(), Some(&me), "a refused save changes nothing");
        // Kept while the route lives, gone with it.
        assert!(c.prune(&["r1"]).unwrap().is_empty());
        c.save_credentials("r9", &me).unwrap();
        assert_eq!(c.prune(&["r1"]).unwrap(), ["r9.auth"]);
        c.delete("r1").unwrap();
        assert_eq!(c.load_credentials("r1").unwrap(), None);
        assert_eq!(c.load("r1").unwrap(), None);
        fs::write(c.dir().join("r2.auth"), "").unwrap();
        assert!(c.load_credentials("r2").is_err(), "damaged");
    }

    #[test]
    fn configs_are_private_and_go_with_their_route() {
        let dir = temp_dir("configs");
        let store = Store::for_user(&dir, 1000);
        let c = store.configs();
        assert_eq!(c.dir(), dir.join("1000/wg"));
        assert_eq!(c.load("r1").unwrap(), None);
        assert!(c.prune(&[]).unwrap().is_empty(), "nothing there yet");
        c.save("r1", "[Interface]\n").unwrap();
        c.save("r-new2", "two").unwrap();
        assert_eq!(c.load("r1").unwrap().as_deref(), Some("[Interface]\n"));
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&c.dir().join("r1.conf")), 0o600);
        assert_eq!(mode(c.dir()), 0o700);
        assert_eq!(mode(c.dir().parent().unwrap()), 0o700);
        // A looser directory is tightened on the next save.
        fs::set_permissions(c.dir(), fs::Permissions::from_mode(0o755)).unwrap();
        c.save("r1", "again").unwrap();
        assert_eq!(mode(c.dir()), 0o700);
        assert!(!c.dir().join("r1.conf.tmp").exists());
        c.delete("r1").unwrap();
        assert_eq!(c.load("r1").unwrap(), None);
        c.delete("r1").unwrap();
        // Leftovers from deleted routes and crashes go; live routes' stay.
        c.save("r9", "old").unwrap();
        fs::write(c.dir().join("r-new2.conf.tmp"), "half").unwrap();
        assert_eq!(c.prune(&["r-new2"]).unwrap(), ["r-new2.conf.tmp", "r9.conf"]);
        assert_eq!(c.load("r-new2").unwrap().as_deref(), Some("two"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_names_cant_leave_the_directory() {
        let c = Store::for_user(&temp_dir("names"), 1).configs();
        for bad in ["", "../state", "a/b", "r1.conf", "..", &"x".repeat(65)] {
            assert_eq!(c.save(bad, "x").unwrap_err().kind(), io::ErrorKind::InvalidInput, "{bad}");
            assert!(c.load(bad).is_err() && c.delete(bad).is_err());
        }
    }

    #[test]
    fn damaged_or_newer_files_are_moved_aside_not_overwritten() {
        for (name, content, why) in [
            ("damaged", r#"{"version":1,"routes":[{"#, "damaged"),
            ("newer", r#"{"version":99,"wholeNewFormat":true}"#, "newer Gate"),
            ("foreign", r#"[1,2,3]"#, "isn't a Gate state file"),
        ] {
            let dir = temp_dir(name);
            let store = Store::for_user(&dir, 1000);
            fs::create_dir_all(store.path().parent().unwrap()).unwrap();
            fs::write(store.path(), content).unwrap();
            match store.load() {
                Loaded::MovedAside { reason, to } => {
                    assert!(reason.contains(why), "{name}: {reason}");
                    assert_eq!(fs::read_to_string(&to).unwrap(), content, "original kept intact");
                    assert!(!store.path().exists());
                }
                other => panic!("{name}: {other:?}"),
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }
}
