//! Gate's routing rules, independent of how tunnels are actually brought up.
//!
//! The one rule behind route health: a route that isn't usable hands its apps to
//! its fallback; with no working fallback, those apps are blocked. Nothing
//! silently leaks to the direct connection.
//!
//! Which route an app is on (decision 6), first match wins:
//! 1. the app's own assignment, 2. its groups in order, 3. the unrouted policy.

use crate::sysdns::SystemDns;
use crate::driver::Connected;
use crate::model::*;
use std::collections::{HashMap, HashSet};

/// A route that comes back must stay Up this long before it carries new connections (decision 3).
pub const SETTLE_SECS: u64 = 10;
/// An on-demand route disconnects after this long with none of its apps running (decision 4).
pub const DEMAND_IDLE_SECS: u64 = 300;
/// Backoff ceiling for automatic retries.
pub const MAX_BACKOFF_SECS: u64 = 300;

pub struct Engine {
    pub on: bool,
    pub policy: Policy,
    pub routes: Vec<Route>,
    pub apps: Vec<App>,
    pub groups: Vec<Group>,
    pub rates: HashMap<String, f64>,
    pub today: HashMap<String, f64>,
    pub flash: bool,
    /// The day (Unix days, UTC) that `today` counts.
    pub today_day: u64,
    /// Whether lookups can bypass Gate through systemd-resolved (decision
    /// 16). The machine's, not the user's: gated sets it, it isn't saved.
    pub system_dns: SystemDns,
    /// The user has seen the welcome card (decision 18); false only for a
    /// user starting fresh, until they skip or finish it.
    pub welcomed: bool,
    /// Routes that went Down since they were last Up: their next success settles first.
    recovering: HashSet<String>,
    next_id: u64,
}

/// An app the OS says is running now (roadmap 4.5), with what gated knows
/// about it from its unit and desktop file.
#[derive(Clone, Debug, PartialEq)]
pub struct SeenApp {
    pub app_id: String,
    pub name: String,
    pub kind: AppKind,
    pub categories: Vec<String>,
    pub background: bool,
    pub transient: bool,
    pub icon: Option<String>,
}

/// What the ticker should hand to the driver.
#[derive(Debug, Default)]
pub struct Plan {
    /// Routes now marked Connecting; call `Driver::connect` for each.
    pub connect: Vec<Route>,
    /// Routes now marked Idle; call `Driver::disconnect` for each.
    pub disconnect: Vec<Route>,
}

/// 2 s, 4 s, 8 s, … capped at 5 min.
pub fn backoff(attempts: u32) -> u64 {
    2u64.saturating_pow(attempts.max(1)).min(MAX_BACKOFF_SECS)
}


/// Accepts `10.2.0.1`, `2001:db8::1`, `127.0.0.1:9053` or `[2001:db8::1]:53`.
pub fn valid_dns_server(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok() || s.parse::<std::net::SocketAddr>().is_ok()
}

pub fn new_route(id: String, name: String, kind: RouteType, server: String) -> Route {
    // Proton's resolver is known up front. WireGuard reads `DNS=` from its
    // config when imported; OpenVPN and Tor learn it on connect (tor picks
    // its DNSPort when it starts, 7.4). Until then lookups are dropped.
    let tunnel_dns = match kind {
        RouteType::Proton => Some("10.2.0.1".to_string()),
        _ => None,
    };
    Route {
        id,
        name,
        kind,
        status: RouteStatus::Idle,
        server,
        latency: None,
        error: None,
        error_kind: None,
        fallback: String::new(),
        connect: ConnectMode::Demand,
        user_off: false,
        retry_at: None,
        up_since: None,
        settling: false,
        connecting_for: None,
        dns: if kind == RouteType::Direct { DnsMode::System } else { DnsMode::Tunnel },
        dns_server: None,
        tunnel_dns,
        // Tor apps shouldn't be able to probe the LAN.
        lan: if kind == RouteType::Tor { LanMode::Block } else { LanMode::Allow },
        attempts: 0,
        idle_since: None,
        trans_port: None,
    }
}

impl Engine {
    pub fn new(routes: Vec<Route>, apps: Vec<App>, groups: Vec<Group>, today: HashMap<String, f64>) -> Self {
        Engine {
            on: true,
            policy: Policy::Block,
            routes,
            apps,
            groups,
            rates: HashMap::new(),
            today,
            flash: false,
            today_day: crate::now() / 86_400,
            system_dns: SystemDns::default(),
            welcomed: true,
            recovering: HashSet::new(),
            next_id: 1,
        }
    }

    fn fresh_id(&mut self, prefix: &str) -> String {
        loop {
            let id = format!("{prefix}{}", self.next_id);
            self.next_id += 1;
            if self.route(&id).is_none() && self.group(&id).is_none() && !self.apps.iter().any(|a| a.id == id) {
                return id;
            }
        }
    }

    pub fn route(&self, id: &str) -> Option<&Route> {
        self.routes.iter().find(|r| r.id == id)
    }

    pub fn route_mut(&mut self, id: &str) -> Option<&mut Route> {
        self.routes.iter_mut().find(|r| r.id == id)
    }

    pub fn group(&self, id: &str) -> Option<&Group> {
        self.groups.iter().find(|g| g.id == id)
    }

    fn group_mut(&mut self, id: &str) -> Result<&mut Group, String> {
        self.groups.iter_mut().find(|g| g.id == id).ok_or_else(|| format!("no group {id}"))
    }

    fn app_mut(&mut self, id: &str) -> Result<&mut App, String> {
        self.apps.iter_mut().find(|a| a.id == id).ok_or_else(|| format!("no app {id}"))
    }

    /// Makes the app list match what's running (decision 15): apps in
    /// `running` are running, with name, categories and background from the
    /// OS; others aren't, and transient ones are dropped. An app seen for the
    /// first time is added unrouted, so its group or the policy decides.
    /// Returns whether anything changed.
    pub fn apps_seen(&mut self, running: &[SeenApp]) -> bool {
        let mut changed = false;
        for seen in running {
            match self.apps.iter_mut().find(|a| a.app_id == seen.app_id) {
                Some(a) => {
                    let new = (true, seen.name.as_str(), &seen.categories, seen.background, seen.transient, &seen.icon);
                    if (a.running, a.name.as_str(), &a.categories, a.background, a.transient, &a.icon) != new {
                        a.running = true;
                        a.name = seen.name.clone();
                        a.categories = seen.categories.clone();
                        a.background = seen.background;
                        a.transient = seen.transient;
                        a.icon = seen.icon.clone();
                        changed = true;
                    }
                }
                None => {
                    let id = self.fresh_id("app-");
                    self.apps.push(App {
                        id,
                        app_id: seen.app_id.clone(),
                        name: seen.name.clone(),
                        kind: seen.kind,
                        categories: seen.categories.clone(),
                        route_id: None,
                        locked: false,
                        running: true,
                        tried_at: None,
                        background: seen.background,
                        transient: seen.transient,
                        icon: seen.icon.clone(),
                    });
                    changed = true;
                }
            }
        }
        let before = self.apps.len();
        self.apps.retain(|a| !a.transient || running.iter().any(|s| s.app_id == a.app_id));
        changed |= self.apps.len() != before;
        for a in self.apps.iter_mut().filter(|a| a.running && !running.iter().any(|s| s.app_id == a.app_id)) {
            a.running = false;
            changed = true;
        }
        changed
    }

    // ---- Where traffic goes ----------------------------------------------

    /// Up, and past the stability window if it just came back.
    pub fn usable(r: &Route) -> bool {
        r.status == RouteStatus::Up && !r.settling
    }

    /// Follows the fallback chain from `id` until a usable route.
    /// `None` means the traffic is blocked (chain ran out or looped).
    pub fn resolve(&self, id: &str) -> Option<&Route> {
        let mut seen = HashSet::new();
        let mut cur = self.route(id);
        while let Some(r) = cur {
            if Self::usable(r) {
                return Some(r);
            }
            if !seen.insert(r.id.as_str()) || r.fallback.is_empty() {
                return None;
            }
            cur = self.route(&r.fallback);
        }
        None
    }

    /// The first group with a route that contains the app.
    pub fn group_for(&self, app: &App) -> Option<&Group> {
        self.groups.iter().find(|g| !g.route_id.is_empty() && g.contains(app))
    }

    /// The route an app is assigned to (`""` = unrouted) and the group that decided it.
    pub fn assignment(&self, app: &App) -> (String, Option<String>) {
        if let Some(own) = &app.route_id {
            return (own.clone(), None);
        }
        match self.group_for(app) {
            Some(g) => (g.route_id.clone(), Some(g.id.clone())),
            None => (String::new(), None),
        }
    }

    pub fn destination(&self, app: &App) -> Dest {
        if !self.on {
            // Paused: unmanaged, except apps marked Always protected.
            return if app.locked { Dest::Blocked } else { Dest::Direct };
        }
        let (route_id, _) = self.assignment(app);
        if route_id.is_empty() {
            return match self.policy {
                Policy::Direct => Dest::Direct,
                Policy::Block => Dest::Blocked,
            };
        }
        if let Some(r) = self.route(&route_id) {
            if r.status == RouteStatus::Connecting && r.connecting_for.is_some() {
                return Dest::Held;
            }
        }
        match self.resolve(&route_id) {
            Some(r) => Dest::Route(r.id.clone()),
            None => Dest::Blocked,
        }
    }

    pub fn effective(&self) -> HashMap<String, Effective> {
        self.apps
            .iter()
            .map(|a| {
                let (route_id, group) = self.assignment(a);
                (a.id.clone(), Effective { route_id, group, dest: self.destination(a) })
            })
            .collect()
    }

    /// Number of running apps each route is actually carrying (after fallbacks).
    pub fn load(&self) -> HashMap<String, usize> {
        let mut load = HashMap::new();
        for a in self.apps.iter().filter(|a| a.running) {
            if let Dest::Route(id) = self.destination(a) {
                *load.entry(id).or_insert(0) += 1;
            }
        }
        load
    }

    // ---- Fallbacks -------------------------------------------------------

    /// True if following `from`'s fallback chain reaches `to` (including `from == to`).
    pub fn reaches(&self, from: &str, to: &str) -> bool {
        let mut seen = HashSet::new();
        let mut cur = self.route(from);
        while let Some(r) = cur {
            if r.id == to {
                return true;
            }
            if !seen.insert(r.id.as_str()) || r.fallback.is_empty() {
                return false;
            }
            cur = self.route(&r.fallback);
        }
        false
    }

    /// Sets a route's fallback. Refuses anything that would create a loop.
    pub fn set_fallback(&mut self, id: &str, fallback: &str) -> Result<(), String> {
        if !fallback.is_empty() {
            if self.route(fallback).is_none() {
                return Err(format!("no route {fallback}"));
            }
            if self.reaches(fallback, id) {
                return Err("that fallback would create a loop".into());
            }
        }
        let r = self.route_mut(id).ok_or_else(|| format!("no route {id}"))?;
        r.fallback = fallback.to_string();
        Ok(())
    }

    // ---- Apps --------------------------------------------------------------

    /// Puts an app on a route (`""` = No route). `None` resets it to its group.
    /// Choosing what its group would give anyway clears the override instead of
    /// storing a duplicate, so later group moves still carry the app along.
    pub fn move_app(&mut self, app_id: &str, route_id: Option<&str>, now: u64) -> Result<(), String> {
        if let Some(r) = route_id.filter(|r| !r.is_empty()) {
            if self.route(r).is_none() {
                return Err(format!("no route {r}"));
            }
        }
        let app = self.apps.iter().find(|a| a.id == app_id).ok_or_else(|| format!("no app {app_id}"))?;
        let inherited = self.group_for(app).map(|g| g.route_id.clone()).unwrap_or_default();
        let own = route_id.filter(|r| *r != inherited).map(str::to_string);
        let app = self.app_mut(app_id)?;
        app.route_id = own;
        let unrouted = route_id.map_or(inherited.is_empty(), str::is_empty);
        app.tried_at = if unrouted { Some(now) } else { None };
        Ok(())
    }

    pub fn set_locked(&mut self, app_id: &str, locked: bool) -> Result<(), String> {
        self.app_mut(app_id)?.locked = locked;
        Ok(())
    }

    // ---- Groups ------------------------------------------------------------

    pub fn add_group(&mut self, name: &str) -> String {
        let id = self.fresh_id("g-new");
        let name = name.trim();
        self.groups.push(Group {
            id: id.clone(),
            name: if name.is_empty() { "New group".into() } else { name.into() },
            kind: GroupKind::Manual,
            categories: vec![],
            app_ids: vec![],
            route_id: String::new(),
        });
        id
    }

    pub fn delete_group(&mut self, id: &str) -> Result<(), String> {
        if self.group(id).ok_or_else(|| format!("no group {id}"))?.kind == GroupKind::Category {
            return Err("built-in groups can't be deleted".into());
        }
        self.groups.retain(|g| g.id != id);
        Ok(())
    }

    pub fn rename_group(&mut self, id: &str, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("a group needs a name".into());
        }
        self.group_mut(id)?.name = name.into();
        Ok(())
    }

    pub fn set_group_route(&mut self, id: &str, route_id: &str) -> Result<(), String> {
        if !route_id.is_empty() && self.route(route_id).is_none() {
            return Err(format!("no route {route_id}"));
        }
        self.group_mut(id)?.route_id = route_id.into();
        Ok(())
    }

    pub fn set_group_apps(&mut self, id: &str, app_ids: Vec<String>) -> Result<(), String> {
        let g = self.group_mut(id)?;
        if g.kind == GroupKind::Category {
            return Err("built-in groups follow app categories".into());
        }
        g.app_ids = app_ids;
        Ok(())
    }

    /// Moves a group to position `index` in the precedence order.
    pub fn move_group(&mut self, id: &str, index: usize) -> Result<(), String> {
        let from = self.groups.iter().position(|g| g.id == id).ok_or_else(|| format!("no group {id}"))?;
        let g = self.groups.remove(from);
        self.groups.insert(index.min(self.groups.len()), g);
        Ok(())
    }

    // ---- Routes ------------------------------------------------------------

    pub fn add_route(&mut self, kind: RouteType, name: &str) -> String {
        let id = self.fresh_id("r-new");
        let name = name.trim();
        let name = if name.is_empty() { kind.label().to_string() } else { name.to_string() };
        self.routes.push(new_route(id.clone(), name, kind, kind.default_server().into()));
        id
    }

    /// Deletes a route. Apps and groups on it lose that assignment (apps then
    /// follow their groups or the policy), and routes that fell back to it are
    /// reset to "block its traffic".
    pub fn delete_route(&mut self, id: &str, now: u64) {
        self.routes.retain(|r| r.id != id);
        self.recovering.remove(id);
        for r in &mut self.routes {
            if r.fallback == id {
                r.fallback.clear();
            }
        }
        for g in &mut self.groups {
            if g.route_id == id {
                g.route_id.clear();
            }
        }
        for a in &mut self.apps {
            if a.route_id.as_deref() == Some(id) {
                a.route_id = None;
            }
        }
        let orphans: Vec<String> =
            self.apps.iter().filter(|a| self.assignment(a).0.is_empty()).map(|a| a.id.clone()).collect();
        for a in &mut self.apps {
            if orphans.contains(&a.id) && a.tried_at.is_none() {
                a.tried_at = Some(now);
            }
        }
        self.rates.remove(id);
        self.today.remove(id);
    }

    pub fn dns_target(r: &Route) -> DnsTarget {
        let server = match r.dns {
            DnsMode::System => return DnsTarget::System,
            DnsMode::Tunnel => &r.tunnel_dns,
            DnsMode::Custom => &r.dns_server,
        };
        server.clone().map_or(DnsTarget::Blocked, DnsTarget::Server)
    }

    /// Sets where a route's lookups go. The Direct route always uses system DNS.
    pub fn set_dns(&mut self, id: &str, mode: DnsMode, server: Option<&str>) -> Result<(), String> {
        let r = self.route_mut(id).ok_or_else(|| format!("no route {id}"))?;
        if r.kind == RouteType::Direct {
            return Err("the Direct route always uses system DNS".into());
        }
        if mode == DnsMode::System {
            return Err("only the Direct route uses system DNS; a tunnel's lookups would leak".into());
        }
        // Tor carries TCP only: its own resolver (the DNSPort) is the only
        // one reachable through it, and gated sends every lookup there (7.4).
        if r.kind == RouteType::Tor && mode != DnsMode::Tunnel {
            return Err("Tor routes always use Tor's own resolver: other DNS servers can't be reached through Tor".into());
        }
        let server = server.map(str::trim).filter(|s| !s.is_empty());
        if let Some(s) = server {
            if !valid_dns_server(s) {
                return Err(format!("\"{s}\" isn't an IP address"));
            }
            r.dns_server = Some(s.to_string());
        } else if mode == DnsMode::Custom && r.dns_server.is_none() {
            return Err("enter a DNS server address".into());
        }
        r.dns = mode;
        Ok(())
    }

    pub fn set_lan(&mut self, id: &str, lan: LanMode) -> Result<(), String> {
        let r = self.route_mut(id).ok_or_else(|| format!("no route {id}"))?;
        if r.kind == RouteType::Direct {
            return Err("the Direct route always reaches the local network".into());
        }
        r.lan = lan;
        Ok(())
    }

    pub fn set_connect_mode(&mut self, id: &str, mode: ConnectMode) -> Result<(), String> {
        self.route_mut(id).ok_or_else(|| format!("no route {id}"))?.connect = mode;
        Ok(())
    }

    /// Connect / Retry pressed: clears a deliberate disconnect and the backoff.
    pub fn user_connect(&mut self, id: &str) -> Result<Option<Route>, String> {
        let r = self.route_mut(id).ok_or_else(|| format!("no route {id}"))?;
        r.user_off = false;
        r.attempts = 0;
        r.retry_at = None;
        Ok(self.begin_connect(id, None))
    }

    /// Disconnect pressed (also cancels a connect). Sticky until Connect.
    pub fn user_disconnect(&mut self, id: &str) -> Result<Route, String> {
        self.recovering.remove(id);
        let r = self.route_mut(id).ok_or_else(|| format!("no route {id}"))?;
        r.user_off = true;
        Self::go_idle(r);
        Ok(r.clone())
    }

    fn go_idle(r: &mut Route) {
        r.status = RouteStatus::Idle;
        r.latency = None;
        r.trans_port = None;
        r.error = None;
        r.error_kind = None;
        r.retry_at = None;
        r.up_since = None;
        r.settling = false;
        r.connecting_for = None;
        r.attempts = 0;
        r.idle_since = None;
    }

    /// Marks a route Connecting. `for_app` names the app an on-demand connect
    /// is for; its apps are held meanwhile. Returns the route to hand to the driver.
    pub fn begin_connect(&mut self, id: &str, for_app: Option<String>) -> Option<Route> {
        let r = self.route_mut(id)?;
        if matches!(r.status, RouteStatus::Connecting | RouteStatus::Up) {
            return None;
        }
        // A first on-demand connect holds apps; a retry after a failure doesn't,
        // because those apps are already on the fallback.
        let held = for_app.filter(|_| r.status == RouteStatus::Idle);
        r.status = RouteStatus::Connecting;
        r.connecting_for = held;
        r.retry_at = None;
        Some(r.clone())
    }

    /// Applies a driver's connect result. Ignored unless the route is still
    /// Connecting (the user may have disconnected or deleted it meanwhile).
    pub fn finish_connect(&mut self, id: &str, result: Result<Connected, (ErrorKind, String)>, now: u64) {
        let was_down = self.recovering.contains(id);
        let Some(r) = self.route_mut(id).filter(|r| r.status == RouteStatus::Connecting) else { return };
        r.connecting_for = None;
        match result {
            Ok(c) => {
                r.status = RouteStatus::Up;
                r.latency = Some(c.latency);
                if c.dns.is_some() {
                    r.tunnel_dns = c.dns;
                }
                r.trans_port = c.trans_port;
                r.error = None;
                r.error_kind = None;
                r.attempts = 0;
                r.retry_at = None;
                r.up_since = Some(now);
                r.settling = was_down;
                r.idle_since = None;
                self.recovering.remove(id);
            }
            Err((kind, msg)) => {
                r.status = RouteStatus::Failed;
                r.latency = None;
                r.trans_port = None;
                r.up_since = None;
                r.settling = false;
                r.error = Some(msg);
                r.error_kind = Some(kind);
                r.attempts += 1;
                r.retry_at = (kind == ErrorKind::Network).then(|| now + backoff(r.attempts));
                self.recovering.insert(id.to_string());
            }
        }
    }

    /// The route dropped on its own (as opposed to a failed connect).
    /// A newer latency for an Up route (the tunnel's health probe, 5.3).
    pub fn set_latency(&mut self, id: &str, ms: u32) {
        if let Some(r) = self.route_mut(id).filter(|r| r.status == RouteStatus::Up) {
            r.latency = Some(ms);
        }
    }

    pub fn route_lost(&mut self, id: &str, kind: ErrorKind, msg: &str, now: u64) {
        if let Some(r) = self.route_mut(id).filter(|r| r.status == RouteStatus::Up) {
            r.status = RouteStatus::Connecting;
            self.finish_connect(id, Err((kind, msg.into())), now);
        }
    }

    /// Once per second: ends stability windows, retries due routes, connects and
    /// disconnects according to each route's Connect setting.
    pub fn plan(&mut self, now: u64) -> Plan {
        let mut plan = Plan::default();
        if !self.on {
            return plan;
        }
        // Running apps assigned to each route, by assignment (not fallback).
        let mut running: HashMap<String, Vec<String>> = HashMap::new();
        for a in self.apps.iter().filter(|a| a.running) {
            let (rid, _) = self.assignment(a);
            if !rid.is_empty() {
                running.entry(rid).or_default().push(a.name.clone());
            }
        }
        let ids: Vec<String> = self.routes.iter().map(|r| r.id.clone()).collect();
        for id in ids {
            let users = running.get(&id).cloned().unwrap_or_default();
            let r = self.route_mut(&id).expect("id from routes");
            if r.settling && r.up_since.is_some_and(|t| now >= t + SETTLE_SECS) {
                r.settling = false;
            }
            if r.user_off {
                continue;
            }
            let wanted = match r.connect {
                ConnectMode::Always => true,
                ConnectMode::Demand => !users.is_empty(),
                ConnectMode::Manual => false,
            };
            let connect_for: Option<Option<String>> = match r.status {
                // A manual route was started by the user, so it keeps retrying too.
                RouteStatus::Failed if r.retry_at.is_some_and(|t| t <= now) => {
                    (wanted || r.connect == ConnectMode::Manual).then_some(None)
                }
                RouteStatus::Idle if wanted => {
                    Some((r.connect == ConnectMode::Demand).then(|| users[0].clone()))
                }
                RouteStatus::Up if r.connect == ConnectMode::Demand => {
                    if !users.is_empty() {
                        r.idle_since = None;
                    } else if now >= *r.idle_since.get_or_insert(now) + DEMAND_IDLE_SECS {
                        Self::go_idle(r);
                        plan.disconnect.push(r.clone());
                    }
                    None
                }
                _ => None,
            };
            if let Some(for_app) = connect_for {
                plan.connect.extend(self.begin_connect(&id, for_app));
            }
        }
        plan
    }

    pub fn snapshot(&self, now: u64) -> Snapshot {
        Snapshot {
            on: self.on,
            policy: self.policy,
            routes: self.routes.clone(),
            apps: self.apps.clone(),
            groups: self.groups.clone(),
            effective: self.effective(),
            dns: self.routes.iter().map(|r| (r.id.clone(), Self::dns_target(r))).collect(),
            rates: self.rates.clone(),
            today: self.today.clone(),
            flash: self.flash,
            system_dns: self.system_dns,
            welcomed: self.welcomed,
            now,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn up(latency: u32) -> Result<Connected, (ErrorKind, String)> {
        Ok(Connected { latency, dns: None, ..Default::default() })
    }

    fn route(id: &str, status: RouteStatus, fallback: &str) -> Route {
        let mut r = new_route(id.into(), id.into(), RouteType::Wg, "s".into());
        r.status = status;
        r.fallback = fallback.into();
        r.connect = ConnectMode::Manual;
        r
    }

    fn app(id: &str, route_id: Option<&str>) -> App {
        App {
            id: id.into(),
            app_id: format!("org.test.{id}"),
            name: id.into(),
            kind: AppKind::Desktop,
            categories: vec![],
            route_id: route_id.map(Into::into),
            locked: false,
            running: true,
            tried_at: None,
            background: false,
            transient: false,
            icon: None,
        }
    }

    fn browser(id: &str, route_id: Option<&str>) -> App {
        App { categories: vec!["WebBrowser".into()], ..app(id, route_id) }
    }

    fn category(id: &str, cat: &str, route_id: &str) -> Group {
        Group {
            id: id.into(),
            name: id.into(),
            kind: GroupKind::Category,
            categories: vec![cat.into()],
            app_ids: vec![],
            route_id: route_id.into(),
        }
    }

    fn manual(id: &str, members: &[&str], route_id: &str) -> Group {
        Group {
            kind: GroupKind::Manual,
            categories: vec![],
            app_ids: members.iter().map(|m| m.to_string()).collect(),
            ..category(id, "", route_id)
        }
    }

    fn engine(routes: Vec<Route>, apps: Vec<App>, groups: Vec<Group>) -> Engine {
        Engine::new(routes, apps, groups, HashMap::new())
    }

    #[test]
    fn latency_updates_only_for_up_routes() {
        let mut e = engine(vec![route("a", RouteStatus::Up, ""), route("b", RouteStatus::Failed, "")], vec![], vec![]);
        e.set_latency("a", 42);
        e.set_latency("b", 42);
        e.set_latency("nope", 42);
        assert_eq!(e.route("a").unwrap().latency, Some(42));
        assert_eq!(e.route("b").unwrap().latency, None, "a Down route has no latency");
    }

    fn dest(e: &Engine, i: usize) -> Dest {
        e.destination(&e.apps[i])
    }

    // ---- Fallbacks ----

    #[test]
    fn down_route_uses_working_fallback() {
        let e = engine(vec![route("a", RouteStatus::Failed, "b"), route("b", RouteStatus::Up, "")], vec![], vec![]);
        assert_eq!(e.resolve("a").map(|r| r.id.as_str()), Some("b"));
    }

    #[test]
    fn dead_chain_blocks_and_never_goes_direct() {
        let mut e = engine(
            vec![route("a", RouteStatus::Failed, "b"), route("b", RouteStatus::Idle, "")],
            vec![app("x", Some("a"))],
            vec![],
        );
        e.policy = Policy::Direct; // the direct policy only covers unrouted apps
        assert_eq!(dest(&e, 0), Dest::Blocked);
    }

    #[test]
    fn unrouted_apps_follow_policy() {
        let mut e = engine(vec![], vec![app("x", None)], vec![]);
        assert_eq!(dest(&e, 0), Dest::Blocked);
        e.policy = Policy::Direct;
        assert_eq!(dest(&e, 0), Dest::Direct);
    }

    #[test]
    fn fallback_loops_are_refused() {
        let mut e = engine(vec![route("a", RouteStatus::Failed, "b"), route("b", RouteStatus::Failed, "")], vec![], vec![]);
        assert!(e.set_fallback("b", "a").is_err());
        assert!(e.set_fallback("a", "a").is_err());
        assert!(e.set_fallback("b", "").is_ok());
    }

    #[test]
    fn resolve_terminates_on_existing_loop() {
        let e = engine(vec![route("a", RouteStatus::Failed, "b"), route("b", RouteStatus::Failed, "a")], vec![], vec![]);
        assert!(e.resolve("a").is_none());
    }

    #[test]
    fn delete_route_releases_apps_groups_and_fallbacks() {
        let mut e = engine(
            vec![route("a", RouteStatus::Up, "b"), route("b", RouteStatus::Up, "")],
            vec![app("x", Some("b")), browser("y", None)],
            vec![category("web", "WebBrowser", "b")],
        );
        e.delete_route("b", 100);
        assert_eq!(e.route("a").unwrap().fallback, "");
        assert_eq!(e.apps[0].route_id, None);
        assert_eq!(e.apps[0].tried_at, Some(100));
        assert_eq!(e.groups[0].route_id, "");
        assert_eq!(e.assignment(&e.apps[1]).0, "");
    }

    // ---- Decision 2: pause ----

    #[test]
    fn paused_apps_are_unmanaged_except_locked_ones() {
        let mut e = engine(vec![route("a", RouteStatus::Up, "")], vec![app("x", Some("a")), app("y", Some("a"))], vec![]);
        e.apps[1].locked = true;
        e.on = false;
        assert_eq!(dest(&e, 0), Dest::Direct);
        assert_eq!(dest(&e, 1), Dest::Blocked);
    }

    // ---- Decision 6: groups ----

    #[test]
    fn precedence_is_own_then_groups_in_order_then_policy() {
        let mut e = engine(
            vec![route("a", RouteStatus::Up, ""), route("b", RouteStatus::Up, ""), route("c", RouteStatus::Up, "")],
            vec![browser("own", Some("c")), browser("grp", None), app("none", None)],
            vec![manual("dl", &["org.test.grp"], "b"), category("web", "WebBrowser", "a")],
        );
        assert_eq!(e.assignment(&e.apps[0]), ("c".into(), None));
        assert_eq!(e.assignment(&e.apps[1]), ("b".into(), Some("dl".into())));
        assert_eq!(e.assignment(&e.apps[2]), ("".into(), None));
        e.move_group("web", 0).unwrap();
        assert_eq!(e.assignment(&e.apps[1]), ("a".into(), Some("web".into())));
    }

    #[test]
    fn unassigned_groups_have_no_effect() {
        let e = engine(
            vec![route("a", RouteStatus::Up, "")],
            vec![browser("x", None)],
            vec![category("web", "WebBrowser", ""), manual("m", &["org.test.x"], "a")],
        );
        assert_eq!(e.assignment(&e.apps[0]), ("a".into(), Some("m".into())));
    }

    #[test]
    fn moving_out_of_a_group_overrides_and_reset_clears() {
        let mut e = engine(
            vec![route("a", RouteStatus::Up, ""), route("b", RouteStatus::Up, "")],
            vec![browser("x", None)],
            vec![category("web", "WebBrowser", "a")],
        );
        e.move_app("x", Some(""), 1).unwrap();
        assert_eq!(e.apps[0].route_id.as_deref(), Some(""), "explicit No route beats the group");
        assert_eq!(dest(&e, 0), Dest::Blocked);
        e.move_app("x", Some("a"), 1).unwrap();
        assert_eq!(e.apps[0].route_id, None, "choosing the group's route clears the override");
        e.move_app("x", Some("b"), 1).unwrap();
        assert_eq!(e.apps[0].route_id.as_deref(), Some("b"));
        e.move_app("x", None, 1).unwrap();
        assert_eq!(e.assignment(&e.apps[0]), ("a".into(), Some("web".into())));
    }

    #[test]
    fn built_in_groups_cannot_be_deleted_or_edited() {
        let mut e = engine(vec![], vec![], vec![category("web", "WebBrowser", "")]);
        assert!(e.delete_group("web").is_err());
        assert!(e.set_group_apps("web", vec![]).is_err());
        let id = e.add_group(" Downloads ");
        assert_eq!(e.group(&id).unwrap().name, "Downloads");
        assert!(e.delete_group(&id).is_ok());
    }

    // ---- Decision 3: retry and switching back ----

    #[test]
    fn network_errors_back_off_auth_errors_wait_for_the_user() {
        let mut e = engine(vec![route("a", RouteStatus::Idle, "")], vec![], vec![]);
        e.user_connect("a").unwrap();
        e.finish_connect("a", Err((ErrorKind::Network, "timeout".into())), 100);
        assert_eq!(e.route("a").unwrap().retry_at, Some(102));
        assert_eq!(e.plan(101).connect.len(), 0);
        assert_eq!(e.plan(102).connect.len(), 1);
        e.finish_connect("a", Err((ErrorKind::Network, "timeout".into())), 102);
        assert_eq!(e.route("a").unwrap().retry_at, Some(106));

        e.user_connect("a").unwrap(); // Retry now resets the backoff
        e.finish_connect("a", Err((ErrorKind::Auth, "bad password".into())), 200);
        assert_eq!(e.route("a").unwrap().retry_at, None);
        assert_eq!(e.plan(10_000).connect.len(), 0);
    }

    #[test]
    fn backoff_is_capped() {
        assert_eq!(backoff(1), 2);
        assert_eq!(backoff(3), 8);
        assert_eq!(backoff(40), MAX_BACKOFF_SECS);
    }

    #[test]
    fn returning_route_settles_before_taking_traffic() {
        let mut e = engine(
            vec![route("a", RouteStatus::Up, "b"), route("b", RouteStatus::Up, "")],
            vec![app("x", Some("a"))],
            vec![],
        );
        e.route_lost("a", ErrorKind::Network, "lost", 100);
        assert_eq!(dest(&e, 0), Dest::Route("b".into()));
        e.plan(102);
        e.finish_connect("a", up(20), 103);
        assert!(e.route("a").unwrap().settling);
        assert_eq!(dest(&e, 0), Dest::Route("b".into()), "still on the fallback while settling");
        e.plan(112);
        assert_eq!(dest(&e, 0), Dest::Route("b".into()));
        e.plan(113);
        assert_eq!(dest(&e, 0), Dest::Route("a".into()));
    }

    #[test]
    fn first_connect_does_not_settle() {
        let mut e = engine(vec![route("a", RouteStatus::Idle, "")], vec![], vec![]);
        e.user_connect("a").unwrap();
        e.finish_connect("a", up(20), 100);
        assert!(!e.route("a").unwrap().settling);
    }

    #[test]
    fn late_connect_result_after_disconnect_is_ignored() {
        let mut e = engine(vec![route("a", RouteStatus::Idle, "")], vec![], vec![]);
        e.user_connect("a").unwrap();
        e.user_disconnect("a").unwrap();
        e.finish_connect("a", up(20), 100);
        assert_eq!(e.route("a").unwrap().status, RouteStatus::Idle);
    }

    // ---- Decision 4: connect on demand ----

    #[test]
    fn on_demand_connects_for_a_running_app_and_holds_it() {
        let mut r = route("a", RouteStatus::Idle, "b");
        r.connect = ConnectMode::Demand;
        let mut e = engine(vec![r, route("b", RouteStatus::Up, "")], vec![app("x", Some("a"))], vec![]);
        e.apps[0].running = false;
        assert!(e.plan(100).connect.is_empty());
        e.apps[0].running = true;
        let plan = e.plan(101);
        assert_eq!(plan.connect.len(), 1);
        assert_eq!(e.route("a").unwrap().connecting_for.as_deref(), Some("x"));
        assert_eq!(dest(&e, 0), Dest::Held, "held, not sent to the fallback");
        e.finish_connect("a", up(20), 102);
        assert_eq!(dest(&e, 0), Dest::Route("a".into()));
    }

    #[test]
    fn on_demand_disconnects_after_idle_period() {
        let mut r = route("a", RouteStatus::Up, "");
        r.connect = ConnectMode::Demand;
        let mut e = engine(vec![r], vec![app("x", Some("a"))], vec![]);
        e.apps[0].running = false;
        assert!(e.plan(1000).disconnect.is_empty());
        assert!(e.plan(1000 + DEMAND_IDLE_SECS - 1).disconnect.is_empty());
        assert_eq!(e.plan(1000 + DEMAND_IDLE_SECS).disconnect.len(), 1);
        let r = e.route("a").unwrap();
        assert_eq!(r.status, RouteStatus::Idle);
        assert!(!r.user_off, "idle on demand, not disconnected by the user");
    }

    #[test]
    fn disconnect_is_sticky() {
        let mut r = route("a", RouteStatus::Up, "");
        r.connect = ConnectMode::Always;
        let mut e = engine(vec![r], vec![app("x", Some("a"))], vec![]);
        e.user_disconnect("a").unwrap();
        assert!(e.plan(100).connect.is_empty());
        assert!(e.user_connect("a").unwrap().is_some());
    }

    #[test]
    fn always_routes_reconnect_and_manual_ones_do_not() {
        let mut always = route("a", RouteStatus::Idle, "");
        always.connect = ConnectMode::Always;
        let mut e = engine(vec![always, route("m", RouteStatus::Idle, "")], vec![app("x", Some("m"))], vec![]);
        let plan = e.plan(100);
        assert_eq!(plan.connect.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(), vec!["a"]);
        assert_eq!(e.route("a").unwrap().connecting_for, None, "Always routes don't hold apps");
    }

    #[test]
    fn nothing_connects_while_paused() {
        let mut r = route("a", RouteStatus::Idle, "");
        r.connect = ConnectMode::Always;
        let mut e = engine(vec![r], vec![], vec![]);
        e.on = false;
        assert!(e.plan(100).connect.is_empty());
    }

    // ---- Decisions 9 and 10: DNS and local network ----

    #[test]
    fn defaults_by_route_type() {
        let mut e = engine(vec![], vec![], vec![]);
        let d = e.add_route(RouteType::Direct, "");
        let t = e.add_route(RouteType::Tor, "");
        let w = e.add_route(RouteType::Wg, "");
        assert_eq!(Engine::dns_target(e.route(&d).unwrap()), DnsTarget::System);
        assert_eq!(Engine::dns_target(e.route(&t).unwrap()), DnsTarget::Blocked, "tor's DNSPort is learned on connect");
        assert_eq!(e.route(&t).unwrap().lan, LanMode::Block);
        assert_eq!(e.route(&w).unwrap().lan, LanMode::Allow);
        assert_eq!(Engine::dns_target(e.route(&w).unwrap()), DnsTarget::Blocked, "no server yet: fail closed");
    }

    #[test]
    fn custom_dns_is_validated_and_switchable() {
        let mut e = engine(vec![route("a", RouteStatus::Up, "")], vec![], vec![]);
        assert!(e.set_dns("a", DnsMode::Custom, None).is_err(), "custom needs a server");
        assert!(e.set_dns("a", DnsMode::Custom, Some("dns.example")).is_err());
        assert!(e.set_dns("a", DnsMode::System, None).is_err(), "a tunnel must not use system DNS");
        e.set_dns("a", DnsMode::Custom, Some(" 9.9.9.9 ")).unwrap();
        assert_eq!(Engine::dns_target(e.route("a").unwrap()), DnsTarget::Server("9.9.9.9".into()));
        // Back to the tunnel's own keeps the custom address for later.
        e.set_dns("a", DnsMode::Tunnel, None).unwrap();
        assert_eq!(e.route("a").unwrap().dns_server.as_deref(), Some("9.9.9.9"));
        e.set_dns("a", DnsMode::Custom, None).unwrap();
        assert!(valid_dns_server("[2001:db8::1]:53"));
    }

    #[test]
    fn pushed_dns_is_learned_on_connect() {
        let mut e = engine(vec![route("a", RouteStatus::Idle, "")], vec![], vec![]);
        e.user_connect("a").unwrap();
        e.finish_connect("a", Ok(Connected { latency: 30, dns: Some("10.8.0.1".into()), ..Default::default() }), 100);
        assert_eq!(Engine::dns_target(e.route("a").unwrap()), DnsTarget::Server("10.8.0.1".into()));
    }

    #[test]
    fn tor_ports_are_learned_on_connect_and_forgotten_when_down() {
        let mut e = engine(vec![], vec![], vec![]);
        let t = e.add_route(RouteType::Tor, "");
        let up = || Ok(Connected { latency: 1, dns: Some("127.0.0.1:46064".into()), trans_port: Some(43145) });
        e.user_connect(&t).unwrap();
        e.finish_connect(&t, up(), 100);
        let r = e.route(&t).unwrap();
        assert_eq!((Engine::dns_target(r), r.trans_port), (DnsTarget::Server("127.0.0.1:46064".into()), Some(43145)));
        // Down, or off: nothing is redirected any more (its blackhole applies).
        e.route_lost(&t, ErrorKind::Network, "tor stopped", 110);
        assert_eq!(e.route(&t).unwrap().trans_port, None);
        e.user_connect(&t).unwrap();
        e.finish_connect(&t, up(), 120);
        e.user_disconnect(&t).unwrap();
        assert_eq!(e.route(&t).unwrap().trans_port, None);
        // Never saved or sent.
        let json = serde_json::to_string(e.route(&t).unwrap()).unwrap();
        assert!(!json.contains("43145") && !json.to_lowercase().contains("transport"), "{json}");
        // Only Tor's own resolver: nothing else is reachable through it.
        let err = e.set_dns(&t, DnsMode::Custom, Some("9.9.9.9")).unwrap_err();
        assert!(err.contains("Tor's own resolver"), "{err}");
        e.set_dns(&t, DnsMode::Tunnel, None).unwrap();
    }

    #[test]
    fn direct_route_settings_are_fixed() {
        let mut e = engine(vec![], vec![], vec![]);
        let d = e.add_route(RouteType::Direct, "");
        assert!(e.set_dns(&d, DnsMode::Custom, Some("1.1.1.1")).is_err());
        assert!(e.set_lan(&d, LanMode::Block).is_err());
        let w = e.add_route(RouteType::Wg, "");
        assert!(e.set_lan(&w, LanMode::Block).is_ok());
    }

    fn seen(app_id: &str, cats: &[&str]) -> SeenApp {
        SeenApp {
            app_id: app_id.into(),
            name: app_id.into(),
            kind: AppKind::Desktop,
            categories: cats.iter().map(|c| c.to_string()).collect(),
            background: false,
            transient: false,
            icon: None,
        }
    }

    #[test]
    fn detected_apps_join_the_list() {
        let mut e = Engine::new(vec![route("r1", RouteStatus::Up, "")], vec![], vec![category("g-web", "WebBrowser", "r1")], HashMap::new());
        // A browser: its category group routes it. Something else: unrouted (Block).
        assert!(e.apps_seen(&[seen("firefox", &["Network", "WebBrowser"]), seen("org.example.Tool", &[])]));
        let id = |e: &Engine, app_id: &str| e.apps.iter().find(|a| a.app_id == app_id).map(|a| a.id.clone()).unwrap();
        let ff = id(&e, "firefox");
        assert_eq!(e.destination(e.apps.iter().find(|a| a.id == ff).unwrap()), Dest::Route("r1".into()));
        let tool = id(&e, "org.example.Tool");
        assert_eq!(e.destination(e.apps.iter().find(|a| a.id == tool).unwrap()), Dest::Blocked);
        assert_ne!(ff, tool);
        assert!(e.apps.iter().all(|a| a.running && a.route_id.is_none()));
        // Seen again: nothing changes, same ids.
        assert!(!e.apps_seen(&[seen("firefox", &["Network", "WebBrowser"]), seen("org.example.Tool", &[])]));
        assert_eq!(id(&e, "firefox"), ff);
        // Its desktop file gains an icon: the list follows.
        let with_icon = SeenApp { icon: Some("firefox".into()), ..seen("firefox", &["Network", "WebBrowser"]) };
        assert!(e.apps_seen(&[with_icon.clone(), seen("org.example.Tool", &[])]));
        assert_eq!(e.apps.iter().find(|a| a.id == ff).unwrap().icon.as_deref(), Some("firefox"));
        // Firefox quits: still listed, not running, icon kept.
        assert!(e.apps_seen(&[seen("org.example.Tool", &[])]));
        let a = e.apps.iter().find(|a| a.id == ff).unwrap();
        assert!(!a.running);
        assert_eq!(a.icon.as_deref(), Some("firefox"));
        // A new app comes with its icon.
        let kitty = SeenApp { icon: Some("kitty".into()), ..seen("kitty", &[]) };
        assert!(e.apps_seen(&[kitty]));
        assert_eq!(e.apps.iter().find(|a| a.app_id == "kitty").unwrap().icon.as_deref(), Some("kitty"));
    }

    #[test]
    fn transient_apps_go_when_they_stop() {
        let mut e = Engine::new(vec![], vec![], vec![], HashMap::new());
        let scope = SeenApp { transient: true, background: true, kind: AppKind::Cli, ..seen("run-r0b1c2.scope", &[]) };
        e.apps_seen(&[scope.clone(), seen("kitty", &[])]);
        assert_eq!(e.apps.len(), 2);
        assert!(crate::state::SavedState::capture(&e).apps.iter().all(|a| a.app_id != "run-r0b1c2.scope"), "never saved");
        e.apps_seen(&[seen("kitty", &[])]);
        assert_eq!(e.apps.iter().map(|a| a.app_id.as_str()).collect::<Vec<_>>(), ["kitty"]);
    }

    #[test]
    fn new_app_ids_never_collide() {
        let mut e = Engine::new(vec![], vec![app("app-1", None)], vec![], HashMap::new());
        e.apps_seen(&[seen("org.example.A", &[]), seen("org.example.B", &[])]);
        let mut ids: Vec<&str> = e.apps.iter().map(|a| a.id.as_str()).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 3);
    }
}
