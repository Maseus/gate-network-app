//! One user's running Gate: the engine, the driver that touches the OS, and
//! whoever is subscribed to snapshots. `gated` keeps one per user (decision 11);
//! the app can also run one in-process against the mock.

use crate::driver::Driver;
use crate::engine::{Engine, SeenApp};
use crate::model::*;
use crate::now;
use crate::protocol::{Command, ImportedConfig, ReplyData};
use crate::ovpnconf;
use crate::state::{ConfigStore, Credentials, SavedState, Store};
use crate::wgconf::{self, WgConfig};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;

/// Receives every snapshot; returns false to unsubscribe (e.g. the client left).
pub type Subscriber = Box<dyn Fn(&Snapshot) -> bool + Send>;

pub struct Service {
    engine: Mutex<Engine>,
    driver: Arc<dyn Driver>,
    subscribers: Mutex<Vec<Subscriber>>,
    /// Where this user's settings are saved; `None` for the in-process mock.
    store: Option<Store>,
    ticks: AtomicU64,
    /// Set once the OS reports running apps (4.5): the driver's (mock)
    /// app changes are ignored from then on.
    detected: AtomicBool,
    locale: Mutex<Option<String>>,
    configs: Configs,
}

/// Where imported tunnel configs are kept: next to the state file in gated,
/// in memory for the in-process mock.
enum Configs {
    Disk(ConfigStore),
    Memory(Mutex<HashMap<String, String>>),
}

/// Proton's resolver inside the tunnel (decision 14), for a Proton config
/// without `DNS=`.
const PROTON_DNS: &str = "10.2.0.1";

/// The file name as the route card shows it: no directories, no control
/// characters, at most 64 characters.
fn file_label(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    base.chars().filter(|c| !c.is_control()).take(64).collect::<String>().trim().to_string()
}

// ---- Limits (8.4) ---------------------------------------------------------------
//
// gated is shared: one user's routes take route slots, routing tables and
// tunnel processes from a pool every user draws on, and every user's state
// is held and rewritten by the same root process. These are far above what
// anyone sets up by hand, and keep one user from exhausting the rest.

/// Routes one user may have.
pub const MAX_ROUTES: usize = 32;
/// Groups one user may have, built-in ones included.
pub const MAX_GROUPS: usize = 64;
/// A route's or group's name, in characters.
pub const MAX_NAME: usize = 64;
/// Apps one group may list, and an app id's length in bytes.
pub const MAX_GROUP_APPS: usize = 512;
pub const MAX_APP_ID: usize = 256;

fn check_name(name: &str) -> Result<(), String> {
    if name.trim().chars().count() > MAX_NAME {
        return Err(format!("a name can be at most {MAX_NAME} characters"));
    }
    Ok(())
}

/// The locale a client says it uses, if it looks like one (`de_DE.UTF-8@euro`).
fn plausible_locale(l: &str) -> bool {
    !l.is_empty() && l.len() <= 64 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.@-".contains(&b))
}

/// The ticking counters ("data today") are saved this often, in ticks (seconds).
const SAVE_EVERY_TICKS: u64 = 60;

impl Service {
    pub fn new(engine: Engine, driver: Arc<dyn Driver>) -> Arc<Self> {
        Self::build(engine, driver, None)
    }

    /// A service that saves its settings to `store` after every change.
    pub fn with_store(engine: Engine, driver: Arc<dyn Driver>, store: Store) -> Arc<Self> {
        Self::build(engine, driver, Some(store))
    }

    fn build(engine: Engine, driver: Arc<dyn Driver>, store: Option<Store>) -> Arc<Self> {
        Arc::new(Service {
            engine: Mutex::new(engine),
            driver,
            subscribers: Mutex::new(Vec::new()),
            ticks: AtomicU64::new(0),
            detected: AtomicBool::new(false),
            locale: Mutex::new(None),
            configs: match &store {
                Some(s) => Configs::Disk(s.configs()),
                None => Configs::Memory(Mutex::new(HashMap::new())),
            },
            store,
        })
    }

    /// Saves the current settings, if this service has a store. A failure is
    /// logged, not fatal: the change still applies for this session.
    pub fn save(&self) {
        let Some(store) = &self.store else { return };
        let state = SavedState::capture(&self.engine());
        if let Err(e) = store.save(&state) {
            eprintln!("gate: couldn't save {}: {e}", store.path().display());
        }
    }

    fn engine(&self) -> MutexGuard<'_, Engine> {
        // A panic while holding the lock leaves plain data behind; keep serving it.
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn snapshot(&self) -> Snapshot {
        self.engine().snapshot(now())
    }

    /// The apps running now, as the OS sees them (decision 15). Saved at
    /// once when the list changes, so a new app keeps its id (and the
    /// user's choices for it) across restarts.
    pub fn apps_running(&self, running: &[SeenApp]) {
        self.detected.store(true, Ordering::Relaxed);
        if self.engine().apps_seen(running) {
            self.save();
            self.publish();
        }
    }

    /// The machine's DNS setup (decision 16), from gated; publishes when it changes.
    pub fn set_system_dns(&self, d: crate::sysdns::SystemDns) {
        let changed = {
            let mut e = self.engine();
            let changed = e.system_dns != d;
            e.system_dns = d;
            changed
        };
        if changed {
            self.publish();
        }
    }

    /// The locale the user's app reported when it connected.
    pub fn set_locale(&self, locale: Option<String>) {
        if let Some(l) = locale.as_deref().filter(|l| !plausible_locale(l)) {
            eprintln!("gate: ignoring the locale {:?}", l.chars().take(80).collect::<String>());
            return;
        }
        if locale.is_some() {
            *self.locale.lock().unwrap_or_else(|e| e.into_inner()) = locale;
        }
    }

    pub fn locale(&self) -> Option<String> {
        self.locale.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Reads the engine under its lock (gated's enforcer derives rules from it).
    pub fn with_engine<T>(&self, f: impl FnOnce(&Engine) -> T) -> T {
        f(&self.engine())
    }

    pub fn subscribe(&self, s: Subscriber) {
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).push(s);
    }

    /// Sends the current snapshot to every subscriber, dropping those that left.
    pub fn publish(&self) {
        let snap = self.snapshot();
        self.subscribers.lock().unwrap_or_else(|e| e.into_inner()).retain(|s| s(&snap));
    }

    /// Runs a mutation, then publishes.
    fn mutate<T>(&self, f: impl FnOnce(&mut Engine) -> Result<T, String>) -> Result<T, String> {
        let out = f(&mut self.engine())?;
        self.publish();
        Ok(out)
    }

    /// Hands a route the engine marked Connecting to the driver, off this thread.
    fn spawn_connect(self: &Arc<Self>, route: Route) {
        let me = Arc::clone(self);
        thread::spawn(move || {
            let result = me.driver.connect(&route);
            me.engine().finish_connect(&route.id, result, now());
            me.publish();
        });
    }

    /// Carries out one command from the UI.
    pub fn handle(self: &Arc<Self>, cmd: Command) -> Result<ReplyData, String> {
        let changes = !matches!(cmd, Command::GetSnapshot);
        let out = self.apply(cmd);
        if changes && out.is_ok() {
            self.save();
        }
        out
    }

    /// The limits above, checked before anything changes.
    fn check_limits(&self, cmd: &Command) -> Result<(), String> {
        use Command::*;
        match cmd {
            AddRoute { name, .. } => {
                check_name(name)?;
                if self.engine().routes.len() >= MAX_ROUTES {
                    return Err(format!("Gate holds at most {MAX_ROUTES} routes per user: delete one first"));
                }
            }
            AddGroup { name } => {
                check_name(name)?;
                if self.engine().groups.len() >= MAX_GROUPS {
                    return Err(format!("Gate holds at most {MAX_GROUPS} groups per user: delete one first"));
                }
            }
            RenameRoute { name, .. } | RenameGroup { name, .. } => check_name(name)?,
            SetGroupApps { app_ids, .. } if app_ids.len() > MAX_GROUP_APPS || app_ids.iter().any(|a| a.len() > MAX_APP_ID) => {
                return Err(format!("a group can list at most {MAX_GROUP_APPS} apps"));
            }
            _ => {}
        }
        Ok(())
    }

    fn apply(self: &Arc<Self>, cmd: Command) -> Result<ReplyData, String> {
        use Command::*;
        self.check_limits(&cmd)?;
        let none = |r: Result<(), String>| r.map(|()| ReplyData::None);
        match cmd {
            GetSnapshot => Ok(ReplyData::Snapshot(Box::new(self.snapshot()))),
            SetOn { on } => none(self.mutate(|e| {
                e.on = on;
                if !on {
                    e.rates.clear();
                    e.flash = false;
                }
                Ok(())
            })),
            SetPolicy { policy } => none(self.mutate(|e| {
                e.policy = policy;
                Ok(())
            })),
            SetWelcomed { welcomed } => none(self.mutate(|e| {
                e.welcomed = welcomed;
                Ok(())
            })),
            Connect { id } => {
                if let Some(route) = self.mutate(|e| e.user_connect(&id))? {
                    self.spawn_connect(route);
                }
                Ok(ReplyData::None)
            }
            Disconnect { id } => {
                let route = self.mutate(|e| e.user_disconnect(&id))?;
                self.driver.disconnect(&route);
                Ok(ReplyData::None)
            }
            SetConnectMode { id, mode } => none(self.mutate(|e| e.set_connect_mode(&id, mode))),
            SetDns { id, mode, server } => none(self.mutate(|e| e.set_dns(&id, mode, server.as_deref()))),
            SetLan { id, lan } => none(self.mutate(|e| e.set_lan(&id, lan))),
            AddRoute { kind, name, config } => self.add_route(kind, &name, config),
            SetCredentials { id, credentials } => self.set_credentials(&id, credentials),
            DeleteRoute { id } => {
                let route = self.engine().route(&id).cloned();
                if let Some(r) = &route {
                    self.driver.disconnect(r);
                }
                let out = none(self.mutate(|e| {
                    e.delete_route(&id, now());
                    Ok(())
                }));
                if route.is_some() {
                    self.delete_config(&id);
                }
                out
            }
            RenameRoute { id, name } => none(self.mutate(|e| {
                let name = name.trim();
                if name.is_empty() {
                    return Err("a route needs a name".into());
                }
                e.route_mut(&id).ok_or_else(|| format!("no route {id}"))?.name = name.into();
                Ok(())
            })),
            SetFallback { id, fallback } => none(self.mutate(|e| e.set_fallback(&id, &fallback))),
            MoveApp { app_id, route_id } => none(self.mutate(|e| e.move_app(&app_id, route_id.as_deref(), now()))),
            SetLocked { app_id, locked } => none(self.mutate(|e| e.set_locked(&app_id, locked))),
            AddGroup { name } => self.mutate(|e| Ok(ReplyData::Id(e.add_group(&name)))),
            DeleteGroup { id } => none(self.mutate(|e| e.delete_group(&id))),
            RenameGroup { id, name } => none(self.mutate(|e| e.rename_group(&id, &name))),
            SetGroupRoute { id, route_id } => none(self.mutate(|e| e.set_group_route(&id, &route_id))),
            SetGroupApps { id, app_ids } => none(self.mutate(|e| e.set_group_apps(&id, app_ids))),
            MoveGroup { id, index } => none(self.mutate(|e| e.move_group(&id, index))),
        }
    }

    /// Adds a route; WireGuard and Proton routes may bring an imported
    /// config (5.1). The config is checked first, so a bad file adds
    /// nothing, and stored before the route shows up.
    fn add_route(&self, kind: RouteType, name: &str, config: Option<ImportedConfig>) -> Result<ReplyData, String> {
        let Some(config) = config else {
            return self.mutate(|e| Ok(ReplyData::Id(e.add_route(kind, name))));
        };
        if kind == RouteType::Ovpn {
            return self.add_ovpn_route(name, config);
        }
        if !matches!(kind, RouteType::Wg | RouteType::Proton) {
            return Err(format!("a {} route doesn't take a WireGuard config", kind.label()));
        }
        let parsed = wgconf::parse(&config.text).map_err(|e| format!("can't use this config: {e}"))?;
        let file = file_label(&config.file_name);
        // A Proton route from one of Proton's configs is named after its
        // server (7.6): "Proton NL-FREE#79" on a card that says NL-FREE#79.
        let proton_server = (kind == RouteType::Proton).then(|| parsed.proton.as_ref()?.server.clone()).flatten();
        let name = match (name.trim(), &proton_server) {
            ("", Some(s)) => format!("Proton {s}"),
            ("", None) => file.strip_suffix(".conf").unwrap_or(&file).to_string(),
            (n, _) => n.to_string(),
        };
        let dns = parsed.interface.dns.first().map(|d| d.to_string()).or_else(|| (kind == RouteType::Proton).then(|| PROTON_DNS.into()));
        self.mutate(|e| {
            let id = e.add_route(kind, &name);
            if let Err(err) = self.save_config(&id, &config.text) {
                e.delete_route(&id, now());
                return Err(format!("couldn't store the config: {err}"));
            }
            let r = e.route_mut(&id).expect("just added");
            r.server = match proton_server {
                Some(s) => s,
                None if file.is_empty() => parsed.server().to_string(),
                None => file,
            };
            r.tunnel_dns = dns;
            Ok(ReplyData::Id(id))
        })
    }

    /// Adds an OpenVPN route from its `.ovpn` (7.2). Stored as imported;
    /// gated checks and rebuilds it again on every connect. Its DNS server
    /// is learned when it connects (until then its lookups are dropped).
    fn add_ovpn_route(&self, name: &str, config: ImportedConfig) -> Result<ReplyData, String> {
        let parsed = ovpnconf::parse(&config.text).map_err(|e| format!("can't use this profile: {e}"))?;
        let file = file_label(&config.file_name);
        let name = match name.trim() {
            "" => file.strip_suffix(".ovpn").unwrap_or(&file).to_string(),
            n => n.to_string(),
        };
        self.mutate(|e| {
            let id = e.add_route(RouteType::Ovpn, &name);
            if let Err(err) = self.save_config(&id, &config.text) {
                e.delete_route(&id, now());
                return Err(format!("couldn't store the profile: {err}"));
            }
            e.route_mut(&id).expect("just added").server = if file.is_empty() { parsed.server() } else { file };
            Ok(ReplyData::Id(id))
        })
    }

    /// Stores an OpenVPN route's username and password. A route that
    /// failed for want of them (or for wrong ones) connects again now.
    fn set_credentials(self: &Arc<Self>, id: &str, c: Credentials) -> Result<ReplyData, String> {
        let kind = self.engine().route(id).map(|r| r.kind).ok_or_else(|| format!("no route {id}"))?;
        if kind != RouteType::Ovpn {
            return Err(format!("a {} route doesn't take a username and password", kind.label()));
        }
        if c.username.trim().is_empty() {
            return Err("enter a username".into());
        }
        if c.username.contains(['\n', '\r', '\0']) || c.password.contains(['\n', '\r', '\0']) {
            return Err("a username or password can't hold a line break".into());
        }
        let saved = match &self.configs {
            Configs::Disk(store) => store.save_credentials(id, &c),
            Configs::Memory(m) => {
                m.lock().unwrap_or_else(|e| e.into_inner()).insert(format!("{id}.auth"), c.username.clone());
                Ok(())
            }
        };
        saved.map_err(|e| format!("couldn't store them: {e}"))?;
        let retry = self.engine().route(id).is_some_and(|r| r.status == RouteStatus::Failed && r.error_kind == Some(ErrorKind::Auth));
        if retry {
            if let Some(route) = self.mutate(|e| e.user_connect(id))? {
                self.spawn_connect(route);
            }
        }
        Ok(ReplyData::None)
    }

    fn save_config(&self, id: &str, text: &str) -> std::io::Result<()> {
        match &self.configs {
            Configs::Disk(c) => c.save(id, text),
            Configs::Memory(m) => {
                m.lock().unwrap_or_else(|e| e.into_inner()).insert(id.into(), text.into());
                Ok(())
            }
        }
    }

    fn delete_config(&self, id: &str) {
        match &self.configs {
            Configs::Disk(c) => {
                if let Err(e) = c.delete(id) {
                    eprintln!("gate: couldn't remove the config of route {id}: {e}");
                }
            }
            Configs::Memory(m) => {
                let mut m = m.lock().unwrap_or_else(|e| e.into_inner());
                m.remove(id);
                m.remove(&format!("{id}.auth"));
            }
        }
    }

    /// A route's imported WireGuard config, parsed; `Ok(None)` if it has
    /// none. For the driver (5.2): the keys stay in gated.
    pub fn route_config(&self, id: &str) -> Result<Option<WgConfig>, String> {
        let text = match &self.configs {
            Configs::Disk(c) => c.load(id).map_err(|e| format!("can't read the config: {e}"))?,
            Configs::Memory(m) => m.lock().unwrap_or_else(|e| e.into_inner()).get(id).cloned(),
        };
        text.map(|t| wgconf::parse(&t).map_err(|e| format!("the stored config is damaged: {e}"))).transpose()
    }

    /// Removes stored configs whose route is gone (deleted while gated was
    /// down, or a crash mid-import). Call once after loading.
    pub fn prune_configs(&self) {
        let Configs::Disk(c) = &self.configs else { return };
        let ids: Vec<String> = self.engine().routes.iter().map(|r| r.id.clone()).collect();
        match c.prune(&ids.iter().map(String::as_str).collect::<Vec<_>>()) {
            Ok(gone) if !gone.is_empty() => eprintln!("gate: removed configs of routes that no longer exist: {}", gone.join(", ")),
            Ok(_) => {}
            Err(e) => eprintln!("gate: couldn't tidy {}: {e}", c.dir().display()),
        }
    }

    /// Once per second: apps starting and stopping, dropped tunnels, throughput,
    /// blocked attempts, and the engine's connect plan. Publishes afterwards.
    pub fn tick(self: &Arc<Self>) {
        let plan = {
            let mut e = self.engine();
            let t = now();
            e.flash = false;
            if t / 86_400 != e.today_day {
                e.today.clear();
                e.today_day = t / 86_400;
            }

            let mock_apps = if self.detected.load(Ordering::Relaxed) { vec![] } else { self.driver.app_changes(&e.apps) };
            for (id, running) in mock_apps {
                if let Some(a) = e.apps.iter_mut().find(|a| a.id == id) {
                    a.running = running;
                }
            }
            for (id, kind, msg) in self.driver.dropped(&e.routes) {
                e.route_lost(&id, kind, &msg, t);
            }
            for (id, ms) in self.driver.latencies(&e.routes) {
                e.set_latency(&id, ms);
            }

            let load = e.load();
            let rates = if e.on { self.driver.rates(&e.routes, &load) } else { Default::default() };
            for (id, rate) in &rates {
                *e.today.entry(id.clone()).or_insert(0.0) += rate;
            }
            e.rates = rates;

            if e.on {
                let blocked: Vec<&App> =
                    e.apps.iter().filter(|a| a.running && e.destination(a) == Dest::Blocked).collect();
                let hits = self.driver.blocked_attempts(&blocked);
                if !hits.is_empty() {
                    for a in e.apps.iter_mut().filter(|a| hits.contains(&a.id)) {
                        a.tried_at = Some(t);
                    }
                    e.flash = true;
                }
            }
            e.plan(t)
        };
        for r in plan.disconnect {
            self.driver.disconnect(&r);
        }
        for r in plan.connect {
            self.spawn_connect(r);
        }
        self.publish();
        if self.ticks.fetch_add(1, Ordering::Relaxed) % SAVE_EVERY_TICKS == SAVE_EVERY_TICKS - 1 {
            self.save();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::driver::Connected;
    use std::collections::HashMap;
    use crate::protocol::ImportedConfig;
    use crate::state::Loaded;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// Connects instantly and never changes anything on its own.
    struct InstantDriver;
    impl Driver for InstantDriver {
        fn connect(&self, _: &Route) -> Result<Connected, (ErrorKind, String)> {
            Ok(Connected { latency: 5, dns: None, ..Default::default() })
        }
        fn disconnect(&self, _: &Route) {}
        fn rates(&self, _: &[Route], _: &HashMap<String, usize>) -> HashMap<String, f64> {
            HashMap::new()
        }
        fn blocked_attempts(&self, _: &[&App]) -> Vec<String> {
            vec![]
        }
        fn app_changes(&self, _: &[App]) -> Vec<(String, bool)> {
            vec![]
        }
        fn dropped(&self, _: &[Route]) -> Vec<(String, ErrorKind, String)> {
            vec![]
        }
    }

    fn service() -> Arc<Service> {
        Service::new(crate::sample::sample_engine(), Arc::new(InstantDriver))
    }

    /// 8.4: one user can't take every route slot, or grow their state without end.
    #[test]
    fn limits_per_user() {
        let s = service();
        let add = |name: &str| s.handle(Command::AddRoute { kind: RouteType::Direct, name: name.into(), config: None });
        assert!(add(&"x".repeat(MAX_NAME + 1)).unwrap_err().contains("at most 64 characters"));
        let have = s.engine().routes.len();
        for i in have..MAX_ROUTES {
            add(&format!("r{i}")).unwrap();
        }
        assert!(add("one more").unwrap_err().contains("at most 32 routes"));
        assert_eq!(s.engine().routes.len(), MAX_ROUTES);

        let long = "x".repeat(MAX_NAME + 1);
        let group = |name: &str| s.handle(Command::AddGroup { name: name.into() });
        assert!(group(&long).unwrap_err().contains("at most 64 characters"));
        assert!(group(&"é".repeat(MAX_NAME)).is_ok(), "characters, not bytes");
        let id = s.engine().routes[0].id.clone();
        assert!(s.handle(Command::RenameRoute { id, name: long.clone() }).is_err());
        let gid = s.engine().groups[0].id.clone();
        assert!(s.handle(Command::RenameGroup { id: gid, name: long }).is_err());
        while s.engine().groups.len() < MAX_GROUPS {
            group("g").unwrap();
        }
        assert!(group("one more").unwrap_err().contains("at most 64 groups"));

        let custom = s.engine().groups.iter().find(|g| g.name == "g").unwrap().id.clone();
        let apps = |n: usize, len: usize| Command::SetGroupApps { id: custom.clone(), app_ids: vec!["a".repeat(len); n] };
        assert!(s.handle(apps(MAX_GROUP_APPS + 1, 5)).is_err());
        assert!(s.handle(apps(1, MAX_APP_ID + 1)).is_err());
        assert!(s.handle(apps(2, 5)).is_ok());
    }

    #[test]
    fn only_plausible_locales_are_kept() {
        let s = service();
        s.set_locale(Some("de_DE.UTF-8@euro".into()));
        s.set_locale(Some("x".repeat(65)));
        s.set_locale(Some("de\n]".into()));
        assert_eq!(s.locale().as_deref(), Some("de_DE.UTF-8@euro"));
    }

    /// Reports a fresh latency for every Up route.
    struct Probing;
    impl Driver for Probing {
        fn connect(&self, r: &Route) -> Result<Connected, (ErrorKind, String)> {
            InstantDriver.connect(r)
        }
        fn disconnect(&self, _: &Route) {}
        fn rates(&self, _: &[Route], _: &HashMap<String, usize>) -> HashMap<String, f64> {
            HashMap::new()
        }
        fn blocked_attempts(&self, _: &[&App]) -> Vec<String> {
            vec![]
        }
        fn app_changes(&self, _: &[App]) -> Vec<(String, bool)> {
            vec![]
        }
        fn dropped(&self, _: &[Route]) -> Vec<(String, ErrorKind, String)> {
            vec![]
        }
        fn latencies(&self, routes: &[Route]) -> HashMap<String, u32> {
            routes.iter().filter(|r| r.status == RouteStatus::Up).map(|r| (r.id.clone(), 77)).collect()
        }
    }

    #[test]
    fn the_tick_takes_the_drivers_latencies() {
        let s = Service::new(crate::sample::sample_engine(), Arc::new(Probing));
        s.tick();
        let snap = s.snapshot();
        assert!(snap.routes.iter().filter(|r| r.status == RouteStatus::Up).all(|r| r.latency == Some(77)));
        assert!(snap.routes.iter().any(|r| r.status == RouteStatus::Up));
    }

    fn wait_for(cond: impl Fn() -> bool) {
        let start = Instant::now();
        while !cond() {
            assert!(start.elapsed() < Duration::from_secs(2), "timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn commands_change_state_and_publish() {
        let s = service();
        let seen = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&seen);
        s.subscribe(Box::new(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            true
        }));
        let ReplyData::Id(id) = s.handle(Command::AddRoute { kind: RouteType::Wg, name: "Test".into(), config: None }).unwrap() else {
            panic!("expected an id");
        };
        assert!(s.snapshot().routes.iter().any(|r| r.id == id && r.name == "Test"));
        assert_eq!(seen.load(Ordering::SeqCst), 1);
        s.handle(Command::SetPolicy { policy: Policy::Direct }).unwrap();
        assert_eq!(s.snapshot().policy, Policy::Direct);
        assert_eq!(seen.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn errors_come_back_and_do_not_publish() {
        let s = service();
        let seen = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&seen);
        s.subscribe(Box::new(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            true
        }));
        let err = s.handle(Command::MoveApp { app_id: "nope".into(), route_id: None }).unwrap_err();
        assert!(err.contains("no app"));
        assert!(s.handle(Command::RenameRoute { id: "r1".into(), name: "  ".into() }).is_err());
        assert_eq!(seen.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn connect_goes_through_the_driver() {
        let s = service();
        s.handle(Command::Disconnect { id: "r2".into() }).unwrap();
        assert_eq!(s.snapshot().routes[1].status, RouteStatus::Idle);
        s.handle(Command::Connect { id: "r2".into() }).unwrap();
        wait_for(|| s.snapshot().routes[1].status == RouteStatus::Up);
    }

    #[test]
    fn subscribers_that_leave_are_dropped() {
        let s = service();
        let seen = Arc::new(AtomicUsize::new(0));
        let n = Arc::clone(&seen);
        s.subscribe(Box::new(move |_| {
            n.fetch_add(1, Ordering::SeqCst);
            false
        }));
        s.publish();
        s.publish();
        assert_eq!(seen.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn changes_are_saved_and_survive_a_restart() {
        use crate::state::{Loaded, Store};
        let dir = std::env::temp_dir().join(format!("gate-service-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = Service::with_store(crate::sample::sample_engine(), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        s.handle(Command::RenameRoute { id: "r1".into(), name: "ISP".into() }).unwrap();
        assert!(s.handle(Command::DeleteGroup { id: "nope".into() }).is_err());

        let Loaded::Found(saved) = Store::for_user(&dir, 1).load() else { panic!("not saved") };
        let again = Service::new(saved.restore(crate::now() / 86_400), Arc::new(InstantDriver));
        assert_eq!(again.snapshot().routes[0].name, "ISP");
        std::fs::remove_dir_all(dir).unwrap();
    }

    // Example keys from the wg(8) man page, as in wgconf's tests.
    const CONF: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 185.159.157.1:51820\n";

    fn import(kind: RouteType, name: &str, file: &str, text: &str) -> Command {
        Command::AddRoute { kind, name: name.into(), config: Some(ImportedConfig { file_name: file.into(), text: text.into() }) }
    }

    fn added(s: &Arc<Service>, cmd: Command) -> Route {
        let ReplyData::Id(id) = s.handle(cmd).unwrap() else { panic!("expected an id") };
        s.snapshot().routes.into_iter().find(|r| r.id == id).unwrap()
    }

    #[test]
    fn importing_a_wireguard_config() {
        let dir = std::env::temp_dir().join(format!("gate-service-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::for_user(&dir, 1);
        let s = Service::with_store(crate::sample::sample_engine(), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        let r = added(&s, import(RouteType::Wg, "", "/home/u/Downloads/home-vpn.conf", CONF));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("home-vpn", "home-vpn.conf"), "named after the file; no directories");
        assert_eq!(r.tunnel_dns.as_deref(), Some("10.2.0.1"));
        assert_eq!(store.configs().load(&r.id).unwrap().as_deref(), Some(CONF), "stored as imported");
        let cfg = s.route_config(&r.id).unwrap().unwrap();
        assert_eq!(cfg.server().to_string(), "185.159.157.1:51820");
        // Saved: a restarted gated still has it, and the snapshot never carries a key.
        let Loaded::Found(saved) = store.load() else { panic!("not saved") };
        let again = Service::with_store(saved.restore(crate::now() / 86_400), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        assert!(again.route_config(&r.id).unwrap().is_some());
        let snap = serde_json::to_string(&again.snapshot()).unwrap();
        assert!(!snap.contains("yAnz5TF") && !snap.contains("xTIBA5"), "no keys in snapshots");
        // A route without a config has none; deleting a route removes its config.
        assert_eq!(s.route_config("r1").unwrap(), None);
        s.handle(Command::DeleteRoute { id: r.id.clone() }).unwrap();
        assert_eq!(store.configs().load(&r.id).unwrap(), None);
        assert_eq!(s.route_config(&r.id).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_bad_config_adds_nothing() {
        let s = service();
        let before = s.snapshot().routes.len();
        let e = s.handle(import(RouteType::Wg, "x", "a.conf", &CONF.replace("Endpoint", "Endpont"))).unwrap_err();
        assert_eq!(e, "can't use this config: line 8: unknown key Endpont in [Peer]");
        let e = s.handle(import(RouteType::Tor, "x", "a.conf", CONF)).unwrap_err();
        assert!(e.contains("doesn't take a WireGuard config"), "{e}");
        assert_eq!(s.snapshot().routes.len(), before);
    }

    #[test]
    fn a_config_that_cant_be_stored_adds_nothing() {
        let dir = std::env::temp_dir().join(format!("gate-service-nostore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // A file where the wg directory would go.
        std::fs::create_dir_all(dir.join("1")).unwrap();
        std::fs::write(dir.join("1/wg"), "in the way").unwrap();
        let s = Service::with_store(crate::sample::sample_engine(), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        let before = s.snapshot().routes.len();
        let e = s.handle(import(RouteType::Wg, "x", "a.conf", CONF)).unwrap_err();
        assert!(e.starts_with("couldn't store the config"), "{e}");
        assert_eq!(s.snapshot().routes.len(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proton_configs_and_odd_file_names() {
        let s = service();
        let r = added(&s, import(RouteType::Proton, "Proton CH", "wg-CH-12.conf", &CONF.replace("DNS = 10.2.0.1\n", "")));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("Proton CH", "wg-CH-12.conf"));
        assert_eq!(r.tunnel_dns.as_deref(), Some("10.2.0.1"), "Proton's resolver when the file has no DNS=");
        let r = added(&s, import(RouteType::Wg, "", "", &CONF.replace("DNS = 10.2.0.1\n", "")));
        assert_eq!(r.server, "185.159.157.1:51820", "no file name: the endpoint");
        assert_eq!(r.name, "WireGuard");
        assert_eq!(r.tunnel_dns, None, "a WireGuard config without DNS= has none");
        let r = added(&s, import(RouteType::Wg, "", "C:\\Users\\me\\bad\u{7}name.conf", CONF));
        assert_eq!(r.server, "badname.conf");
        assert!(s.route_config(&r.id).unwrap().is_some(), "the mock keeps configs in memory");
    }

    const OVPN: &str = "client\ndev tun\nremote vpn.example.com 1194\nauth-user-pass\nup /etc/openvpn/update-resolv-conf\n<ca>\nCERT\n</ca>\n";

    #[test]
    fn importing_an_openvpn_profile_and_its_credentials() {
        let dir = std::env::temp_dir().join(format!("gate-service-ovpn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = Store::for_user(&dir, 1);
        let s = Service::with_store(crate::sample::sample_engine(), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        let r = added(&s, import(RouteType::Ovpn, "", "/home/u/Downloads/ch-12.protonvpn.udp.ovpn", OVPN));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("ch-12.protonvpn.udp", "ch-12.protonvpn.udp.ovpn"));
        assert_eq!(r.tunnel_dns, None, "learned on connect; until then its lookups are dropped");
        assert_eq!(store.configs().load(&r.id).unwrap().as_deref(), Some(OVPN), "stored as imported");
        let e = s.handle(import(RouteType::Ovpn, "x", "a.ovpn", &OVPN.replace("client", "plugin /tmp/x.so\nclient"))).unwrap_err();
        assert_eq!(e, "can't use this profile: line 1: \"plugin\" runs a program");

        // Wrong credentials: the route stays Down (no auto-retry) until new ones come.
        let creds = |u: &str, p: &str| Command::SetCredentials { id: r.id.clone(), credentials: Credentials { username: u.into(), password: p.into() } };
        {
            let mut e = s.engine();
            e.begin_connect(&r.id, None).unwrap();
            e.finish_connect(&r.id, Err((ErrorKind::Auth, "Wrong username or password".into())), 100);
        }
        assert_eq!(s.handle(creds(" ", "pw")).unwrap_err(), "enter a username");
        assert!(s.handle(creds("me", "a\nb")).unwrap_err().contains("line break"));
        assert_eq!(store.configs().load_credentials(&r.id).unwrap(), None, "refused ones aren't stored");
        s.handle(creds("me+pmp", "pw \"1\"")).unwrap();
        assert_eq!(store.configs().load_credentials(&r.id).unwrap().unwrap().password, "pw \"1\"");
        wait_for(|| s.snapshot().routes.iter().any(|x| x.id == r.id && x.status == RouteStatus::Up));
        let snap = serde_json::to_string(&s.snapshot()).unwrap();
        assert!(!snap.contains("pw \\\"1"), "no password in snapshots");

        // Only OpenVPN routes take them; deleting the route removes them.
        let e = s.handle(Command::SetCredentials { id: "r1".into(), credentials: Credentials { username: "a".into(), password: "b".into() } }).unwrap_err();
        assert!(e.contains("doesn't take a username"), "{e}");
        s.handle(Command::DeleteRoute { id: r.id.clone() }).unwrap();
        assert_eq!(store.configs().load_credentials(&r.id).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn proton_routes_are_named_after_their_server() {
        let s = service();
        let proton = CONF.replace("DNS = 10.2.0.1\n", "DNS = 10.2.0.1\n# not a comment Proton writes\n").replace("[Peer]\n", "[Peer]\n# NL-FREE#79\n");
        let r = added(&s, import(RouteType::Proton, "", "test-gated-proton-NL-FREE-79.conf", &proton));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("Proton NL-FREE#79", "NL-FREE#79"));
        let r = added(&s, import(RouteType::Proton, "Work", "x.conf", &proton));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("Work", "NL-FREE#79"), "a typed name wins; the card still shows the server");
        // As a plain WireGuard route, a Proton file is just a file.
        let r = added(&s, import(RouteType::Wg, "", "nl-79.conf", &proton));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("nl-79", "nl-79.conf"));
        // A Proton route from a file without Proton's comments: as before.
        let r = added(&s, import(RouteType::Proton, "", "mine.conf", CONF));
        assert_eq!((r.name.as_str(), r.server.as_str()), ("mine", "mine.conf"));
    }

    #[test]
    fn stale_configs_are_pruned_on_load() {
        let dir = std::env::temp_dir().join(format!("gate-service-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let c = Store::for_user(&dir, 1).configs();
        c.save("r1", CONF).unwrap();
        c.save("r-gone", CONF).unwrap();
        let s = Service::with_store(crate::sample::sample_engine(), Arc::new(InstantDriver), Store::for_user(&dir, 1));
        s.prune_configs();
        assert!(c.load("r1").unwrap().is_some());
        assert_eq!(c.load("r-gone").unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn tick_publishes_and_runs_the_plan() {
        let s = service();
        // Tor is on demand with no running apps: starting Signal makes it connect.
        s.handle(Command::GetSnapshot).unwrap();
        s.engine().apps.iter_mut().find(|a| a.name == "Signal").unwrap().running = true;
        s.tick();
        wait_for(|| s.snapshot().routes.iter().any(|r| r.id == "r5" && r.status == RouteStatus::Up));
    }
}
