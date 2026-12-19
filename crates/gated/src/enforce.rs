//! Keeps the kernel enforcing what every user's Gate says (roadmap 3.3):
//! the nftables table from [`crate::ruleset`] and the routing from
//! [`crate::routing`], for all users together.
//!
//! - **Order.** New routing (tables, rules) goes in before the nft table that
//!   marks traffic for it, and old routing comes out after. A mark is never
//!   live without its table, so nothing falls through to the main table.
//! - **Atomic nft.** One `nft -f` transaction replaces the whole table. If
//!   nft refuses it, the previous table keeps enforcing and the next sync
//!   retries.
//! - **Start-up adopts.** gated never flushes on start: what a previous gated
//!   left in the kernel keeps enforcing until the first sync replaces it.
//! - **Exit leaves the rules in place**, crash or SIGTERM alike (decision 2).
//!   Only [`remove_all`] (`gated --remove-rules`, for uninstall) takes them out.
//! - **Stable slots.** Each (user, route) keeps its slot across restarts, in
//!   `slots.json`. Conntrack keeps pinned connections' marks, so a slot that
//!   moved to another route would carry them along.

use crate::netlink::Netlink;
use crate::routing::{self, State, TableSpec};
use crate::ruleset::{self, Rules, Slot, BLOCK_SLOT, TABLE};
use crate::stats::Stats;
use crate::apps::Catalog;
use crate::watch::Tree;
use gate_core::engine::SeenApp;
use gate_core::model::AppKind;
use gate_core::service::Service;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Re-check the kernel's routing this often even when nothing changed, so
/// something else deleting Gate's routes is repaired.
const ROUTING_RECHECK: Duration = Duration::from_secs(30);
/// How often the enforcer makes sure Gate's nft table is still there even
/// without an nftables event (8.0b): the events are the quick path.
const TABLE_RECHECK: Duration = Duration::from_secs(5);

/// Whether the kernel has Gate's table. (`nft list tables` is small: it
/// doesn't print the table's contents.)
pub fn table_present() -> bool {
    Command::new("nft")
        .args(["list", "tables", "inet"])
        .stderr(Stdio::null())
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).lines().any(|l| l.trim() == format!("table inet {}", ruleset::TABLE)))
}

// ---- Slots -----------------------------------------------------------------

const SLOTS_VERSION: u32 = 1;

/// (uid, route id) → slot, handed out in increasing order so a freed slot
/// isn't reused until all others have been.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct Slots {
    version: u32,
    /// Where the search for a free slot starts.
    next: u16,
    /// Keys are `"<uid>/<route id>"`.
    slots: BTreeMap<String, u16>,
}

impl Slots {
    /// Starts numbering after `above` (the highest slot already in the kernel).
    pub fn fresh(above: u16) -> Slots {
        Slots { version: SLOTS_VERSION, next: above.saturating_add(1).clamp(1, BLOCK_SLOT - 1), slots: BTreeMap::new() }
    }

    fn key(uid: u32, route: &str) -> String {
        format!("{uid}/{route}")
    }

    pub fn get(&self, uid: u32, route: &str) -> Option<Slot> {
        self.slots.get(&Self::key(uid, route)).map(|s| Slot(*s))
    }

    /// Makes the table hold exactly `live`: frees the slots of routes that
    /// are gone, assigns new ones. Returns whether anything changed.
    /// A route gets no slot only if all 65534 are taken.
    pub fn update(&mut self, live: &BTreeSet<(u32, String)>) -> bool {
        let keys: BTreeSet<String> = live.iter().map(|(u, r)| Self::key(*u, r)).collect();
        let before = self.slots.len();
        self.slots.retain(|k, _| keys.contains(k));
        let mut changed = self.slots.len() != before;
        let mut used: BTreeSet<u16> = self.slots.values().copied().collect();
        for k in keys {
            if self.slots.contains_key(&k) {
                continue;
            }
            let Some(s) = self.take(&used) else { continue };
            used.insert(s);
            self.slots.insert(k, s);
            changed = true;
        }
        changed
    }

    /// The first free slot from `next` on, wrapping around.
    fn take(&mut self, used: &BTreeSet<u16>) -> Option<u16> {
        let max = BLOCK_SLOT - 1;
        let mut s = self.next.clamp(1, max);
        for _ in 0..max {
            if !used.contains(&s) {
                self.next = if s == max { 1 } else { s + 1 };
                return Some(s);
            }
            s = if s == max { 1 } else { s + 1 };
        }
        None
    }

    /// Loads `path`. If it's missing or unusable, starts after `above`.
    /// The saved slots, or fresh ones (the `bool` says which: fresh means
    /// any Gate mark still on a connection names a route of an earlier life).
    pub fn load(path: &Path, above: u16) -> (Slots, bool) {
        match fs::read_to_string(path) {
            Ok(text) => match serde_json::from_str::<Slots>(&text) {
                Ok(s) if s.version == SLOTS_VERSION => return (s, false),
                Ok(s) => eprintln!("gated: {}: unknown format {}; numbering routes afresh", path.display(), s.version),
                Err(e) => eprintln!("gated: {}: {e}; numbering routes afresh", path.display()),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("gated: can't read {}: {e}; numbering routes afresh", path.display()),
        }
        (Slots::fresh(above), true)
    }

    /// Writes atomically (temp file, fsync, rename).
    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("json.tmp");
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
        f.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        fs::File::open(path.parent().unwrap_or(Path::new(".")))?.sync_all()
    }
}

/// The slot table shared by the enforcer and the drivers (which name tunnel
/// interfaces after slots), saved on every change.
pub struct SlotTable {
    slots: Mutex<Slots>,
    path: PathBuf,
    /// Numbered afresh this start (no usable `slots.json`).
    pub fresh: bool,
}

impl SlotTable {
    /// Loads `<state_dir>/slots.json`. If it's lost, numbering starts above
    /// every slot still in the kernel, so no new route takes over a slot
    /// pinned connections may still use.
    pub fn open(state_dir: &Path, nl: &mut Netlink) -> io::Result<Arc<SlotTable>> {
        let in_kernel = routing::read(nl)?;
        let above = in_kernel.routes.iter().map(|r| (r.table & 0xffff) as u16).max().unwrap_or(0);
        let path = state_dir.join("slots.json");
        let (slots, fresh) = Slots::load(&path, above);
        Ok(Arc::new(SlotTable { slots: Mutex::new(slots), path, fresh }))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn get(&self, uid: u32, route: &str) -> Option<Slot> {
        self.lock().get(uid, route)
    }

    /// The route's slot, assigning (and saving) one if it has none yet.
    pub fn slot(&self, uid: u32, route: &str) -> io::Result<Slot> {
        let mut s = self.lock();
        if let Some(slot) = s.get(uid, route) {
            return Ok(slot);
        }
        let mut live: BTreeSet<(u32, String)> = s.slots.keys().filter_map(|k| {
            let (u, r) = k.split_once('/')?;
            Some((u.parse().ok()?, r.to_string()))
        }).collect();
        live.insert((uid, route.to_string()));
        s.update(&live);
        s.save(&self.path)?;
        s.get(uid, route).ok_or_else(|| io::Error::other("all route slots are taken"))
    }

    /// Keeps exactly `live`'s slots. Saved before the kernel uses them, so a
    /// crash can't lose a slot in use.
    fn update(&self, live: &BTreeSet<(u32, String)>) -> io::Result<()> {
        let mut s = self.lock();
        if s.update(live) {
            s.save(&self.path)?;
        }
        Ok(())
    }
}

/// Leaves out rules for cgroup paths the ruleset refuses. The watcher never
/// lists such a path (8.4); should one get here anyway, it costs that app
/// its rule, not every user their sync.
fn drop_unholdable(apps: &mut Vec<ruleset::AppRules>) {
    apps.retain(|a| {
        let ok = ruleset::cgroup_level(&a.cgroup).is_some();
        if !ok {
            eprintln!("gated: leaving out {:?}: not a cgroup path the ruleset can hold", a.cgroup);
        }
        ok
    });
}

// ---- nft -------------------------------------------------------------------

/// Runs one nft script as one transaction.
pub fn nft(script: &str) -> io::Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("can't run nft: {e}")))?;
    child.stdin.take().expect("piped").write_all(script.as_bytes())?;
    let out = child.wait_with_output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(explain_refusal(&String::from_utf8_lossy(&out.stderr), modules_state())))
    }
}

/// Expressions that are kernel modules of their own (`nft_fib`, `nft_ct`,
/// ...), not part of `nf_tables`: the ones that can be missing.
const MODULE_EXPRESSIONS: &[&str] = &[
    "fib", "ct", "socket", "limit", "log", "reject", "quota", "numgen", "hash", "redirect", "dnat", "snat", "masquerade", "tproxy", "synproxy", "osf", "xfrm",
];

/// Whether the running kernel's modules are on disk: `Some(false)` when
/// other kernels' are but not this one's (the kernel was updated and the
/// machine not rebooted), `None` when that can't be seen (gated.service's
/// `ProtectKernelModules=` hides the directory).
fn modules_state() -> Option<bool> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease").ok()?;
    let dir = std::path::Path::new("/usr/lib/modules");
    let others = std::fs::read_dir(dir).ok()?.count();
    if dir.join(release.trim()).is_dir() {
        Some(true)
    } else if others > 0 {
        Some(false)
    } else {
        None
    }
}

/// What to say when nft refused a ruleset. Usually nft's own words. But
/// when the kernel couldn't provide some of the expressions (nft says "No
/// such file or directory" at each, a few hundred lines for gated's
/// ruleset), one line naming them and the likely way out, plus nft's first
/// error (8.1's first real run: a kernel updated under the running one).
fn explain_refusal(stderr: &str, modules_on_disk: Option<bool>) -> String {
    let stderr = stderr.trim();
    let lines: Vec<&str> = stderr.lines().collect();
    let mut missing: Vec<&str> = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if !line.contains("Could not process rule: No such file or directory") {
            continue;
        }
        // Then the rule, then carets under the part refused.
        let (Some(rule), Some(carets)) = (lines.get(i + 1), lines.get(i + 2)) else { continue };
        let Some(start) = carets.find('^') else { continue };
        let word = rule.get(start..).unwrap_or("").split_whitespace().next().unwrap_or("");
        if MODULE_EXPRESSIONS.contains(&word) && !missing.contains(&word) {
            missing.push(word);
        }
    }
    if missing.is_empty() {
        let mut msg = format!("nft refused the ruleset: {stderr}");
        if modules_on_disk == Some(false) {
            msg.push_str(&format!(" ({})", REBOOT_NOTE));
        }
        return msg;
    }
    let why = match modules_on_disk {
        Some(false) => REBOOT_NOTE.to_string(),
        _ => "most often because the kernel was updated and the machine hasn't been rebooted since: reboot".to_string(),
    };
    let first = lines.iter().take_while(|l| !l.is_empty()).take(3).map(|l| l.trim()).collect::<Vec<_>>().join(" | ");
    format!(
        "the kernel can't load the nftables modules Gate's rules need ({}), {why}. nft's first error: {first}",
        missing.join(", ")
    )
}

const REBOOT_NOTE: &str = "the running kernel's modules are gone from /usr/lib/modules, so the kernel was updated since this boot: reboot";

// ---- Enforcer --------------------------------------------------------------

/// `new` plus whatever of `old` it doesn't replace: the routing to have while
/// both the old and the new nft table may be marking traffic.
///
/// Except old routes out of an interface that no longer exists (`exists`
/// says by index): the kernel removed them with the interface and can't
/// take them back, so asking would fail the whole sync, and keep failing,
/// since the remembered state only updates after a sync that worked. A
/// disconnected route did exactly that (5.5's test). Its table's blackhole
/// covers it.
///
/// And except an old last-resort IPv6 route (7.7) that `new` hasn't: no
/// mark depends on it, and `lo` may not take its address any more.
fn overlap(old: &State, new: &State, exists: impl Fn(u32) -> bool) -> State {
    let keys: BTreeSet<_> = new.routes.iter().map(|r| (r.table, r.dst, r.metric)).collect();
    let mut s = new.clone();
    let kept = |table| table != routing::LAST_RESORT_TABLE || new.last_resort_source;
    s.rules.extend(old.rules.iter().filter(|r| kept(r.table)).copied());
    s.routes.extend(
        old.routes
            .iter()
            .filter(|r| kept(r.table) && !keys.contains(&(r.table, r.dst, r.metric)))
            .filter(|r| !matches!(r.kind, crate::routing::Kind::Dev(i) if !exists(i)))
            .copied(),
    );
    s
}

/// Keeps one rule per cgroup, so one double claim can't make the ruleset
/// refuse every sync from then on (it rejects a cgroup listed twice).
/// Block wins (fail closed); the conflict is logged.
fn one_rule_per_cgroup(apps: &mut Vec<ruleset::AppRules>) {
    let mut keep: BTreeMap<String, ruleset::AppRules> = BTreeMap::new();
    for a in apps.drain(..) {
        match keep.get(&a.cgroup) {
            None => {
                keep.insert(a.cgroup.clone(), a);
            }
            Some(have) if have.target != a.target => {
                eprintln!("gated: two apps claim {}; keeping one rule ({})", a.cgroup, if matches!(a.target, ruleset::Target::Block) || matches!(have.target, ruleset::Target::Block) { "blocked" } else { "the first" });
                if matches!(a.target, ruleset::Target::Block) {
                    keep.insert(a.cgroup.clone(), a);
                }
            }
            Some(_) => {}
        }
    }
    apps.extend(keep.into_values());
}

/// The user's whole session slice, to block under the Block policy while
/// Gate is on (6.1); `None` otherwise.
pub fn session_catch_all(e: &gate_core::engine::Engine, uid: u32) -> Option<String> {
    (e.on && e.policy == gate_core::model::Policy::Block).then(|| format!("user.slice/user-{uid}.slice"))
}

/// Whether an interface with this index exists (in our network namespace).
/// A name that maps back to the same index: for a deleted interface,
/// `if_indextoname` can succeed with an empty name (seen in 5.5's test).
fn index_exists(index: u32) -> bool {
    routing::name_of(index).is_some()
}

/// App id → cgroups, given on the command line (`--app-cgroup`, dev and
/// tests): for any user, on top of what the tree shows.
pub type AppCgroups = HashMap<String, Vec<String>>;

fn exists(cgroup: &str) -> bool {
    Path::new(crate::watch::CGROUP_ROOT).join(cgroup).is_dir()
}

/// Where apps run: the watched cgroup tree (4.4), plus `--app-cgroup`.
pub struct AppSources {
    pub config: AppCgroups,
    pub tree: Option<Mutex<Tree>>,
    /// The session slice to block under Block, for every user, instead of
    /// their own (`--session-cgroup`, tests: in a sandbox the caller's uid
    /// isn't the one that owns the session tree).
    pub session: Option<String>,
}

impl AppSources {
    /// The cgroups `uid`'s app `app_id` runs in now. Only existing ones: a
    /// cgroup that's gone would make nft refuse the whole transaction.
    /// A cgroup given with `--app-cgroup` belongs to that app only: the
    /// tree's own name for it (an unnamed scope, say) doesn't claim it too.
    /// Two apps on one cgroup made the ruleset refuse every sync (6.2's check).
    pub fn paths(&self, uid: u32, app_id: &str) -> Vec<String> {
        let mut paths: Vec<String> = self.config.get(app_id).into_iter().flatten().filter(|p| exists(p)).cloned().collect();
        if let Some(tree) = &self.tree {
            let claimed = |p: &String| self.config.iter().any(|(other, ps)| other != app_id && ps.contains(p));
            paths.extend(tree.lock().unwrap_or_else(|e| e.into_inner()).paths(uid, app_id).into_iter().filter(|p| !claimed(p)));
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// `uid`'s running apps, by app id, with their kind.
    fn running(&self, uid: u32) -> BTreeMap<String, AppKind> {
        let mut out = BTreeMap::new();
        for (app_id, paths) in &self.config {
            if paths.iter().any(|p| exists(p)) {
                let kind = if app_id.starts_with("cli:") { AppKind::Cli } else { AppKind::Desktop };
                out.insert(app_id.clone(), kind);
            }
        }
        if let Some(tree) = &self.tree {
            for (path, s) in tree.lock().unwrap_or_else(|e| e.into_inner()).units().iter().filter(|(_, s)| s.uid == uid) {
                // A cgroup another app was given with --app-cgroup isn't this one's.
                if self.config.iter().any(|(other, ps)| other != &s.app_id && ps.contains(path)) {
                    continue;
                }
                out.entry(s.app_id.clone()).or_insert(s.kind);
            }
        }
        out
    }

    /// Rescans the tree and logs apps starting and stopping.
    fn scan(&self) {
        let Some(tree) = &self.tree else { return };
        let c = tree.lock().unwrap_or_else(|e| e.into_inner()).scan();
        for (verb, list) in [("started", &c.started), ("stopped", &c.stopped)] {
            for (_, s) in list {
                eprintln!("gated: uid {}: {} {verb} ({})", s.uid, s.app_id, s.unit);
            }
        }
    }
}

/// Runs `build(rules)` through nft; if nft refuses it while some of the
/// rules' cgroups have vanished meanwhile, drops those and tries again.
/// Returns the rules as applied.
fn apply_live(mut rules: Rules, build: impl Fn(&Rules) -> io::Result<String>, run: impl Fn(&str) -> io::Result<()>) -> io::Result<Rules> {
    for _ in 0..3 {
        match run(&build(&rules)?) {
            Ok(()) => return Ok(rules),
            Err(e) => {
                let before = rules.apps.len();
                rules.apps.retain(|a| exists(&a.cgroup));
                if rules.apps.len() == before {
                    return Err(e);
                }
            }
        }
    }
    Err(io::Error::other("apps kept vanishing while applying the rules"))
}

pub struct Enforcer {
    nl: Netlink,
    slots: Arc<SlotTable>,
    apps: Arc<AppSources>,
    catalog: Catalog,
    stats: Arc<Stats>,
    /// What's in the kernel as far as we know, `None` until first applied:
    /// the table without its app elements, and those elements.
    structure: Option<String>,
    elements: Option<String>,
    routing: Option<State>,
    checked: Instant,
    tor_uid: crate::tor::TorUid,
    /// Set when nftables changed (8.0b, `Netlink::watch_nftables`): look
    /// whether Gate's table is still there.
    nft_changed: Arc<std::sync::atomic::AtomicBool>,
    table_checked: Instant,
}

impl Enforcer {
    pub fn new(nl: Netlink, slots: Arc<SlotTable>, apps: Arc<AppSources>, stats: Arc<Stats>) -> Enforcer {
        Enforcer {
            nl,
            slots,
            apps,
            catalog: Catalog::default(),
            stats,
            structure: None,
            elements: None,
            routing: None,
            checked: Instant::now(),
            tor_uid: Default::default(),
            nft_changed: Arc::default(),
            table_checked: Instant::now(),
        }
    }

    /// Set it when nftables changes (8.0b): the next sync looks whether
    /// Gate's table is still there.
    pub fn nft_changed(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.nft_changed)
    }

    /// The user gated runs tor as (7.4), as of the latest connect: its
    /// connections are never marked.
    pub fn with_tor_uid(mut self, uid: crate::tor::TorUid) -> Self {
        self.tor_uid = uid;
        self
    }

    /// Everything to enforce for these users.
    fn wanted(&mut self, users: &[(u32, Arc<Service>)]) -> io::Result<(Rules, Vec<TableSpec>)> {
        let live: BTreeSet<(u32, String)> = users
            .iter()
            .flat_map(|(uid, s)| s.with_engine(|e| e.routes.iter().map(|r| (*uid, r.id.clone())).collect::<Vec<_>>()))
            .collect();
        self.slots.update(&live)?;
        let (mut rules, mut tables) = (Rules::default(), vec![]);
        for (uid, service) in users {
            let slots: HashMap<String, Slot> =
                live.iter().filter(|(u, _)| u == uid).filter_map(|(_, r)| Some((r.clone(), self.slots.get(*uid, r)?))).collect();
            service.with_engine(|e| {
                let cgroups: HashMap<String, Vec<String>> =
                    e.apps.iter().map(|a| (a.id.clone(), self.apps.paths(*uid, &a.app_id))).collect();
                rules.extend(ruleset::user_rules(e, &slots, &cgroups));
                // The unrouted policy (6.1): under Block, everything else in
                // the user's session is blocked too, through the level-2 map,
                // which only sees what no app's level-5 entry matched: units
                // gated doesn't list (the login scope, systemd --user), and an
                // app's first moments before its own entry exists (~25 ms,
                // 4.5). Local traffic still returns before marking; DNS, even
                // to the local stub, is marked first, so it's blocked too
                // (decision 9). Never system services: they're another slice.
                // Paused or Allow direct: no catch-all.
                let catch_all = session_catch_all(e, *uid).map(|own| self.apps.session.clone().unwrap_or(own));
                if let Some(cg) = catch_all.filter(|cg| exists(cg)) {
                    rules.apps.push(ruleset::AppRules { cgroup: cg, target: ruleset::Target::Block });
                }
                // A tunnel's interface is named after its slot; routing
                // only uses it while it exists and is up.
                tables.extend(routing::user_tables(e, &slots, |r| slots.get(&r.id).map(|s| routing::tunnel_iface(*s))));
            });
        }
        one_rule_per_cgroup(&mut rules.apps);
        drop_unholdable(&mut rules.apps);
        rules.tor_uid = *self.tor_uid.lock().unwrap_or_else(|e| e.into_inner());
        Ok((rules, tables))
    }

    /// Brings the kernel in line with `users`. Returns whether it changed anything.
    ///
    /// What's in the kernel is known from what gated last applied, so two
    /// things make it forget that and rebuild everything (8.0b): any failed
    /// sync (a half-applied state), and Gate's table being gone, which an
    /// nftables event or the periodic look notices. Without that, a table
    /// someone else flushed stayed gone: only a change to the table's
    /// structure would have reloaded it, and refilling its maps failed
    /// every second.
    pub fn sync(&mut self, users: &[(u32, Arc<Service>)]) -> io::Result<bool> {
        let event = self.nft_changed.swap(false, std::sync::atomic::Ordering::Relaxed);
        if self.structure.is_some() && (event || self.table_checked.elapsed() >= TABLE_RECHECK) {
            self.table_checked = Instant::now();
            if !table_present() {
                eprintln!("gated: Gate's nftables table is gone (flushed by something else?); putting it back");
                self.structure = None;
                self.elements = None;
            }
        }
        let result = self.sync_inner(users);
        if result.is_err() {
            self.structure = None;
            self.elements = None;
        }
        result
    }

    fn sync_inner(&mut self, users: &[(u32, Arc<Service>)]) -> io::Result<bool> {
        self.apps.scan();
        // Each user's app list follows what runs (decision 15).
        let system = crate::apps::system_locale();
        for (uid, service) in users {
            let locale = service.locale().or_else(|| system.clone());
            let seen: Vec<SeenApp> = self
                .apps
                .running(*uid)
                .into_iter()
                .map(|(app_id, kind)| self.catalog.describe(*uid, &app_id, kind, locale.as_deref()))
                .collect();
            service.apps_running(&seen);
        }
        let (rules, tables) = self.wanted(users)?;
        let routes_only = Rules { routes: rules.routes.clone(), apps: vec![], tor_uid: rules.tor_uid };
        let structure = ruleset::ruleset(&routes_only).map_err(io::Error::other)?;
        let elements = ruleset::elements(&rules).map_err(io::Error::other)?;
        // The networks the machine is on now (5.6, decision 10); the
        // watcher wakes this on every address and route change.
        let lan = routing::lan_nets(&routing::read_main(&mut self.nl)?, routing::name_of);
        let want = routing::desired(&tables, &lan, routing::iface_up, &routing::V6Links::read(&mut self.nl)?);
        let structure_changed = self.structure.as_deref() != Some(structure.as_str());
        let elements_changed = self.elements.as_deref() != Some(elements.as_str());
        let routing_changed = self.routing.as_ref() != Some(&want);
        if !structure_changed && !routing_changed && self.checked.elapsed() < ROUTING_RECHECK {
            if elements_changed {
                // Apps started or stopped: only the maps change.
                let applied = apply_live(rules, |r| ruleset::elements(r).map_err(io::Error::other), nft)?;
                self.elements = Some(ruleset::elements(&applied).map_err(io::Error::other)?);
            }
            return Ok(elements_changed);
        }
        let mut changed = false;
        // 1. Routing for both the old and the new marks.
        let old = match &self.routing {
            Some(s) => s.clone(),
            None => routing::read(&mut self.nl)?,
        };
        changed |= !routing::reconcile(&mut self.nl, &overlap(&old, &want, index_exists))?.is_empty();
        // 2. The new nft table, or just its maps.
        if structure_changed {
            // Replacing the table restarts its counters; keep the totals.
            let live = rules.routes.iter().map(|r| r.slot).collect();
            let applied = self.stats.replacing(&live, || apply_live(rules, |r| ruleset::ruleset(r).map_err(io::Error::other), nft))?;
            self.structure = Some(structure);
            self.elements = Some(ruleset::elements(&applied).map_err(io::Error::other)?);
            changed = true;
        } else if elements_changed {
            let applied = apply_live(rules, |r| ruleset::elements(r).map_err(io::Error::other), nft)?;
            self.elements = Some(ruleset::elements(&applied).map_err(io::Error::other)?);
            changed = true;
        }
        // 3. Routing for the new marks only.
        changed |= !routing::reconcile(&mut self.nl, &want)?.is_empty();
        self.routing = Some(want);
        self.checked = Instant::now();
        Ok(changed)
    }
}

/// Removes everything Gate put in the kernel (uninstall).
///
/// Returns notes on what was left but needn't fail the removal: connections
/// pinned by Gate when the kernel can't be asked to forget them. Nothing
/// routes by their marks once the rest is gone, and gated forgets them when
/// it next numbers routes afresh; a reboot ends them anyway.
pub fn remove_all() -> io::Result<Vec<String>> {
    let notes = std::cell::RefCell::new(Vec::new());
    let netlink = std::cell::RefCell::new(None::<Netlink>);
    let with_nl = |f: &dyn Fn(&mut Netlink) -> io::Result<()>| -> io::Result<()> {
        let mut nl = netlink.borrow_mut();
        if nl.is_none() {
            *nl = Some(Netlink::open()?);
        }
        f(nl.as_mut().expect("just opened"))
    };
    run_all(vec![
        ("the nftables table", &|| {
            if table_present() {
                nft(&format!("delete table inet {TABLE}\n"))?;
            }
            Ok(())
        }),
        ("the routing rules and tables", &|| with_nl(&|nl| routing::reconcile(nl, &State::default()).map(drop))),
        ("the tunnel interfaces", &|| with_nl(&|nl| crate::tunnel::remove_stale(nl).map(drop))),
        // Connections pinned with Gate's marks: nothing will read those marks
        // again, and a later install would reuse them for other routes (6.4).
        ("connections pinned by Gate", &|| match crate::conntrack::forget_gate_marks() {
            Err(e) if e.kind() == io::ErrorKind::Unsupported => {
                notes.borrow_mut().push(format!("connections pinned by Gate were left as they are: {e}; they end on their own, or at the next reboot"));
                Ok(())
            }
            other => other,
        }),
    ])?;
    Ok(notes.into_inner())
}

/// Runs every step even when one fails (8.0d): removing Gate is the way
/// out, so one part that can't go (a kernel without IPv6, a missing tool)
/// mustn't leave the others in place. Every failure is reported.
fn run_all(steps: Vec<(&str, &dyn Fn() -> io::Result<()>)>) -> io::Result<()> {
    let failed: Vec<String> = steps.into_iter().filter_map(|(what, step)| step().err().map(|e| format!("couldn't remove {what}: {e}"))).collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(failed.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 8.4: one bad path costs only its own rule, so the ruleset still loads.
    #[test]
    fn a_path_the_ruleset_refuses_costs_only_its_own_rule() {
        let rule = |cg: &str| ruleset::AppRules { cgroup: cg.into(), target: ruleset::Target::Block };
        let user = "user.slice/user-1000.slice/user@1000.service/app.slice";
        let good = rule(&format!("{user}/app-firefox@1.service"));
        let mut apps = vec![rule(&format!("{user}/x\" ; flush ruleset ; \"y.scope")), good.clone()];
        drop_unholdable(&mut apps);
        assert_eq!(apps, vec![good.clone()]);
        let rules = ruleset::Rules { routes: vec![], apps, tor_uid: None };
        assert!(ruleset::ruleset(&rules).is_ok() && ruleset::elements(&rules).is_ok());
    }

    fn live(items: &[(u32, &str)]) -> BTreeSet<(u32, String)> {
        items.iter().map(|(u, r)| (*u, r.to_string())).collect()
    }

    /// nft's words from the dev machine's 8.1 run (kernel 7.3.6-arch1-1
    /// running, only 7.3.6-arch1-2's modules on disk), shortened.
    const MISSING_MODULES: &str = "/dev/stdin:75:3-16: Error: Could not process rule: No such file or directory
\t\tfib daddr type local return
\t\t^^^^^^^^^^^^^^
/dev/stdin:76:3-11: Error: Could not process rule: No such file or directory
\t\tct status & confirmed == confirmed socket cgroupv2 level 5 @app_l5 counter name moved drop
\t\t^^^^^^^^^
/dev/stdin:72:55-77: Error: Could not process rule: No such file or directory
\t\tmeta l4proto { tcp, udp } th dport 53 meta mark set socket cgroupv2 level 5 map @app_l5 ct mark set meta mark return
\t\t                                                    ^^^^^^^^^^^^^^^^^^^^^^^
/dev/stdin:88:8-14: Error: Could not process rule: No such file or directory
\tchain dns_out {
\t      ^^^^^^^
/dev/stdin:134:3-9: Error: Could not process rule: No such file or directory
\t\tct mark 0x47610001 counter name rx_0001
\t\t^^^^^^^
";

    #[test]
    fn missing_modules_are_named_in_one_line() {
        let msg = explain_refusal(MISSING_MODULES, Some(false));
        assert!(msg.starts_with("the kernel can't load the nftables modules Gate's rules need (fib, ct, socket), "), "{msg}");
        assert!(msg.contains("updated since this boot: reboot"), "{msg}");
        assert!(msg.contains("nft's first error: /dev/stdin:75:3-16"), "{msg}");
        assert!(!msg.contains("rx_0001") && !msg.contains('\n'), "one line, not the whole list: {msg}");
        // Can't see /usr/lib/modules (the service's sandbox): still says what to try.
        let msg = explain_refusal(MISSING_MODULES, None);
        assert!(msg.contains("(fib, ct, socket), most often because the kernel was updated") && msg.contains("reboot"), "{msg}");
    }

    #[test]
    fn other_refusals_are_nfts_own_words() {
        let err = "/dev/stdin:3:1-5: Error: syntax error, unexpected junk\njunk\n^^^^\n";
        assert_eq!(explain_refusal(err, Some(true)), "nft refused the ruleset: /dev/stdin:3:1-5: Error: syntax error, unexpected junk\njunk\n^^^^");
        assert!(explain_refusal(err, Some(false)).ends_with("updated since this boot: reboot)"));
    }

    #[test]
    fn slots_are_stable_and_not_reused_soon() {
        let mut s = Slots::fresh(0);
        assert!(s.update(&live(&[(1000, "r1"), (1000, "r2"), (1001, "r1")])));
        let before: Vec<_> = [(1000, "r1"), (1000, "r2"), (1001, "r1")].iter().map(|(u, r)| s.get(*u, r).unwrap()).collect();
        assert_eq!(before.iter().collect::<BTreeSet<_>>().len(), 3, "distinct slots");
        // Same routes: nothing changes.
        assert!(!s.update(&live(&[(1000, "r1"), (1000, "r2"), (1001, "r1")])));
        // r2 goes, r3 comes: r3 doesn't get r2's slot.
        let r2 = s.get(1000, "r2").unwrap();
        assert!(s.update(&live(&[(1000, "r1"), (1001, "r1"), (1000, "r3")])));
        assert_eq!(s.get(1000, "r2"), None);
        assert_ne!(s.get(1000, "r3"), Some(r2));
        assert_eq!(s.get(1000, "r1"), Some(before[0]));
        // Same route id, other user: other slot.
        assert_ne!(s.get(1000, "r1"), s.get(1001, "r1"));
    }

    #[test]
    fn slots_wrap_around_and_skip_used() {
        let mut s = Slots::fresh(BLOCK_SLOT - 3); // next = 0xfffd
        s.update(&live(&[(1, "a"), (1, "b"), (1, "c")]));
        let got: BTreeSet<u16> = ["a", "b", "c"].iter().map(|r| s.get(1, r).unwrap().0).collect();
        assert_eq!(got, BTreeSet::from([0xfffd, 0xfffe, 1]));
        assert!(!got.contains(&BLOCK_SLOT) && !got.contains(&0));
    }

    #[test]
    fn overlap_keeps_old_marks_routed_while_the_new_table_loads() {
        use crate::routing::{desired, Kind, TableSpec, V6Links};
        use gate_core::model::LanMode;
        let spec = |slot, tunnel: Option<&str>| TableSpec { slot: Slot(slot), tunnel: tunnel.map(Into::into), lan: LanMode::Allow };
        let up = |n: &str| (n == "gate-a").then_some(7);
        let old = desired(&[spec(1, None), spec(2, None)], &[], up, &V6Links::default());
        let new = desired(&[spec(2, Some("gate-a")), spec(3, None)], &[], up, &V6Links::default());
        let both = overlap(&old, &new, |_| true);
        // Every old and new rule, so neither nft table's marks fall through to main.
        for r in old.rules.iter().chain(&new.rules) {
            assert!(both.rules.contains(r), "{r:?}");
        }
        assert!(new.routes.is_subset(&both.routes));
        assert!(old.routes.iter().filter(|r| r.table == Slot(1).mark()).all(|r| both.routes.contains(r)));
        // No two routes with one key: reconcile could never converge on that.
        let keys: BTreeSet<_> = both.routes.iter().map(|r| (r.table, r.dst, r.metric)).collect();
        assert_eq!(keys.len(), both.routes.len());
        assert!(both.routes.iter().any(|r| r.kind == Kind::Dev(7)));
    }

    #[test]
    fn one_rule_per_cgroup_block_wins() {
        use crate::ruleset::{AppRules, Slot, Target};
        let cg = |s: &str| format!("user.slice/user-1000.slice/user@1000.service/app.slice/{s}");
        let mut apps = vec![
            AppRules { cgroup: cg("x.scope"), target: Target::Route(Slot(3)) },
            AppRules { cgroup: cg("x.scope"), target: Target::Block },
            AppRules { cgroup: cg("y.scope"), target: Target::Route(Slot(2)) },
            AppRules { cgroup: cg("y.scope"), target: Target::Route(Slot(2)) },
            AppRules { cgroup: cg("z.scope"), target: Target::Block },
            AppRules { cgroup: cg("z.scope"), target: Target::Route(Slot(4)) },
        ];
        one_rule_per_cgroup(&mut apps);
        assert_eq!(apps.len(), 3, "one per cgroup");
        let t = |c: &str| apps.iter().find(|a| a.cgroup == cg(c)).unwrap().target;
        assert!(matches!(t("x.scope"), Target::Block), "Block wins, either way round");
        assert!(matches!(t("z.scope"), Target::Block));
        assert!(matches!(t("y.scope"), Target::Route(Slot(2))));
        assert!(crate::ruleset::ruleset(&crate::ruleset::Rules { routes: vec![crate::ruleset::RouteRules { slot: Slot(2), dns: crate::ruleset::Dns::System, lan: gate_core::model::LanMode::Allow, tor: None, direct: false }, crate::ruleset::RouteRules { slot: Slot(3), dns: crate::ruleset::Dns::System, lan: gate_core::model::LanMode::Allow, tor: None, direct: false }, crate::ruleset::RouteRules { slot: Slot(4), dns: crate::ruleset::Dns::System, lan: gate_core::model::LanMode::Allow, tor: None, direct: false }], apps, tor_uid: None }).is_ok(), "the ruleset accepts it");
    }

    #[test]
    fn a_given_cgroup_belongs_to_its_app_only() {
        // A real unnamed scope next to the test's own cgroup (the user owns
        // that subtree), so --app-cgroup's existence check passes, and the
        // same path in a temp tree, where the watcher lists it as its own app.
        let own = std::fs::read_to_string("/proc/self/cgroup").unwrap().trim().strip_prefix("0::/").unwrap().to_string();
        if crate::ruleset::cgroup_level(&own) != Some(5) {
            return eprintln!("SKIPPED: not running in an app cgroup");
        }
        let scope = format!("{}/gate-claims-{}.scope", own.rsplit_once('/').unwrap().0, std::process::id());
        let real = std::path::Path::new(crate::watch::CGROUP_ROOT).join(&scope);
        if std::fs::create_dir(&real).is_err() {
            return eprintln!("SKIPPED: can't create a cgroup here");
        }
        let root = std::env::temp_dir().join(format!("gate-claims-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(&scope)).unwrap();
        let uid: u32 = own.split('/').nth(1).unwrap().trim_start_matches("user-").trim_end_matches(".slice").parse().unwrap();
        let mut tree = Tree::new(&root, Box::new(|_, _| None));
        tree.scan();
        let twin = tree.units().get(&scope).map(|s| s.app_id.clone()).expect("the watcher lists the scope as an app");
        let sources = AppSources { config: [("cli:curl".to_string(), vec![scope.clone()])].into(), tree: Some(Mutex::new(tree)), session: None };
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(sources.paths(uid, "cli:curl"), std::slice::from_ref(&scope));
            assert!(sources.paths(uid, &twin).is_empty(), "the tree's name for it ({twin}) doesn't claim it too");
            assert!(!sources.running(uid).contains_key(&twin), "nor does it count as running");
            assert!(sources.running(uid).contains_key("cli:curl"));
        }));
        let _ = std::fs::remove_dir(&real);
        let _ = std::fs::remove_dir_all(&root);
        result.unwrap();
    }

    #[test]
    fn the_session_is_blocked_only_under_block_while_on() {
        use gate_core::model::Policy;
        let mut e = gate_core::engine::Engine::new(vec![], vec![], vec![], Default::default());
        e.policy = Policy::Block;
        assert_eq!(session_catch_all(&e, 1000).as_deref(), Some("user.slice/user-1000.slice"));
        assert_eq!(crate::ruleset::cgroup_level("user.slice/user-1000.slice"), Some(2), "it goes in the level-2 map");
        e.policy = Policy::Direct;
        assert_eq!(session_catch_all(&e, 1000), None, "Allow direct: unrouted traffic goes out");
        e.policy = Policy::Block;
        e.on = false;
        assert_eq!(session_catch_all(&e, 1000), None, "paused: unmanaged (decision 2)");
    }

    #[test]
    fn overlap_drops_old_routes_out_of_vanished_interfaces() {
        use crate::routing::{desired, Kind, TableSpec, V6Links};
        use gate_core::model::LanMode;
        let spec = |slot, tunnel: Option<&str>| TableSpec { slot: Slot(slot), tunnel: tunnel.map(Into::into), lan: LanMode::Allow };
        // Route 1's tunnel (index 5) was up; it was disconnected, its interface is gone.
        let old = desired(&[spec(1, Some("gate-0001")), spec(2, None)], &[], |n| (n == "gate-0001").then_some(5), &V6Links::default());
        let new = desired(&[spec(1, Some("gate-0001")), spec(2, Some("gate-0002"))], &[], |n| (n == "gate-0002").then_some(6), &V6Links::default());
        let both = overlap(&old, &new, |i| i != 5);
        assert!(!both.routes.iter().any(|r| r.kind == Kind::Dev(5)), "nothing out of the vanished interface");
        assert!(both.routes.iter().any(|r| r.kind == Kind::Dev(6)), "the new tunnel's route");
        assert!(both.routes.iter().any(|r| r.table == Slot(1).mark() && r.kind == Kind::Blackhole), "route 1's blackhole stays");
        // An old last-resort route goes at once when nothing needs it any more.
        let links = V6Links { with_address: [5].into(), lo: Some(1) };
        let v6 = desired(&[spec(1, Some("gate-0001"))], &[], |n| (n == "gate-0001").then_some(5), &links);
        assert!(v6.last_resort_source);
        let after = overlap(&v6, &new, |_| true);
        assert!(!after.last_resort_source && !after.rules.iter().any(|r| r.table == routing::LAST_RESORT_TABLE) && !after.routes.iter().any(|r| r.table == routing::LAST_RESORT_TABLE));
        assert!(overlap(&new, &v6, |_| true).last_resort_source);
        // The real check: lo exists, a made-up index doesn't.
        assert!(index_exists(nix::net::if_::if_nametoindex("lo").unwrap()));
        assert!(!index_exists(999_999));
        // While it still exists, the old route stays for the old marks.
        assert!(overlap(&old, &new, |_| true).routes.iter().any(|r| r.kind == Kind::Dev(5)));
    }

    #[test]
    fn removal_runs_every_step_and_reports_each_failure() {
        let ran = std::cell::RefCell::new(vec![]);
        let step = |name: &'static str, ok: bool| {
            let ran = &ran;
            move || -> io::Result<()> {
                ran.borrow_mut().push(name);
                if ok { Ok(()) } else { Err(io::Error::other("no")) }
            }
        };
        let (a, b, c, d) = (step("a", true), step("b", false), step("c", true), step("d", false));
        let e = run_all(vec![("A", &a), ("B", &b), ("C", &c), ("D", &d)]).unwrap_err();
        assert_eq!(*ran.borrow(), ["a", "b", "c", "d"], "a failure doesn't stop the rest");
        assert_eq!(e.to_string(), "couldn't remove B: no; couldn't remove D: no");
        assert!(run_all(vec![("A", &a)]).is_ok());
    }

    #[test]
    fn apply_live_drops_vanished_cgroups_and_retries() {
        use crate::ruleset::{AppRules, Target};
        let gone = "user.slice/user-1000.slice/user@1000.service/app.slice/gone.service";
        let rules = Rules { routes: vec![], apps: vec![AppRules { cgroup: gone.into(), target: Target::Block }], tor_uid: None };
        let build = |r: &Rules| Ok(format!("{} apps", r.apps.len()));
        // nft refuses while the vanished cgroup is in: retried without it.
        let applied = apply_live(rules.clone(), build, |s| if s == "1 apps" { Err(io::Error::other("refused")) } else { Ok(()) }).unwrap();
        assert!(applied.apps.is_empty());
        // Refused for another reason (nothing vanished): the error comes back.
        let none = Rules::default();
        assert!(apply_live(none, build, |_| Err(io::Error::other("refused"))).is_err());
    }

    #[test]
    fn slots_survive_a_save() {
        let dir = std::env::temp_dir().join(format!("gate-slots-{}", std::process::id()));
        let path = dir.join("slots.json");
        let mut s = Slots::fresh(0);
        s.update(&live(&[(1000, "r1"), (1000, "r2")]));
        s.save(&path).unwrap();
        assert_eq!(Slots::load(&path, 0), (s, false), "loaded: not fresh");
        // Damaged: start above what the kernel still has, and say it's fresh.
        fs::write(&path, "{").unwrap();
        let (fresh, is_fresh) = Slots::load(&path, 41);
        assert_eq!((fresh.next, is_fresh), (42, true));
        fs::remove_file(&path).unwrap();
        assert!(Slots::load(&path, 0).1, "missing: fresh");
        let _ = fs::remove_dir_all(dir);
    }
}
