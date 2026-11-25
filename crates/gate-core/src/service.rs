//! One user's running Gate: the engine, the driver that touches the OS, and
//! whoever is subscribed to snapshots. `gated` keeps one per user (decision 11);
//! the app can also run one in-process against the mock.

use crate::driver::Driver;
use crate::engine::{Engine, SeenApp};
use crate::model::*;
use crate::now;
use crate::protocol::{Command, ReplyData};
use crate::state::{SavedState, Store};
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
            store,
            ticks: AtomicU64::new(0),
            detected: AtomicBool::new(false),
            locale: Mutex::new(None),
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

    /// The locale the user's app reported when it connected.
    pub fn set_locale(&self, locale: Option<String>) {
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

    fn apply(self: &Arc<Self>, cmd: Command) -> Result<ReplyData, String> {
        use Command::*;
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
            AddRoute { kind, name } => self.mutate(|e| Ok(ReplyData::Id(e.add_route(kind, &name)))),
            DeleteRoute { id } => {
                let route = self.engine().route(&id).cloned();
                if let Some(r) = &route {
                    self.driver.disconnect(r);
                }
                none(self.mutate(|e| {
                    e.delete_route(&id, now());
                    Ok(())
                }))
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
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    /// Connects instantly and never changes anything on its own.
    struct InstantDriver;
    impl Driver for InstantDriver {
        fn connect(&self, _: &Route) -> Result<Connected, (ErrorKind, String)> {
            Ok(Connected { latency: 5, dns: None })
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
        let ReplyData::Id(id) = s.handle(Command::AddRoute { kind: RouteType::Wg, name: "Test".into() }).unwrap() else {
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
