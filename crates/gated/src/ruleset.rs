//! The nftables ruleset generator (roadmap 3.1): a pure function from what
//! gated wants enforced to one `nft -f` script.
//!
//! The script replaces the whole `inet gate` table in one transaction, so there
//! is never a moment with half a ruleset. Its shape is the one the spikes
//! verified (`spikes/netroute/FINDINGS.md`, `spikes/dnslan/FINDINGS.md`):
//!
//! - **`mark_out`** (route hook, output, mangle): Gate's tunnels' own packets
//!   ([`TUNNEL_MARK`]) are left alone first. Existing connections keep the
//!   mark they started with (decision 3). Port 53 is marked by cgroup *before*
//!   the local-destination return, so lookups to the resolved stub are caught
//!   (decision 9). Everything else is marked after it.
//! - **`dns_out`** (nat, output): each route's lookups are DNATed to its server.
//! - **`filter_out`** (filter, output): blocked apps (each attempt counted
//!   per cgroup in `tried_l5`, 6.2), marks of routes that no
//!   longer exist, DNS without a server, and multicast/broadcast for Local
//!   network Block (dnslan rule 2).
//! - **`guard`** (filter, prerouting, raw): drops packets from a tunnel addressed
//!   to 127.0.0.0/8, which `route_localnet=1` would otherwise let in (dnslan rule 1).
//! - **`nat_post`**: masquerade on tunnel interfaces (netroute rule 5).
//! - **`count_out`/`count_in`**: per-route byte counters, by mark in postrouting
//!   (netroute rule 3) and by conntrack mark on input.
//!
//! Not here: route tables and `ip rule`s (3.2, netlink), Tor's TCP redirect
//! (7.4), and dropping unmarked session traffic under the Block policy (6.1).
//!
//! **Map elements resolve cgroup paths when loaded.** A path that no longer
//! exists makes nft reject the whole transaction, so the caller passes only
//! cgroups that exist and retries without any that vanished meanwhile (4.4).
//!
//! **Nothing a user typed reaches the script.** Route names stay out of it, and
//! cgroup paths are checked against the characters systemd unit names use.

use gate_core::engine::Engine;
use gate_core::model::{Dest, DnsTarget, LanMode, RouteType};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Write};
use std::net::{IpAddr, SocketAddr};

pub const TABLE: &str = "gate";

/// Gate's marks are `MARK_BASE | slot`. The high half tells Gate's marks
/// (and conntrack marks) apart from other software's, such as wg-quick's
/// `0xca6c` or Tailscale's `0x40000`/`0x80000`.
pub const MARK_BASE: u32 = 0x4761_0000;
pub const MARK_MASK: u32 = 0xffff_0000;
/// The slot of the "blocked" mark: apps with nowhere to go (decision 2).
pub const BLOCK_SLOT: u16 = 0xffff;
/// The mark on Gate's tunnels' own encrypted packets (WireGuard's socket
/// `fwmark`, 5.2). `mark_out` leaves it alone and no `ip rule` matches it,
/// so they always leave through the main table. Without it they'd be
/// re-marked into the tunnel they came out of: WireGuard encrypts each
/// packet in place, so the encrypted packet still points at the *app's*
/// socket, and `socket cgroupv2` finds the app's cgroup (seen on the dev
/// machine with Firefox, 5.4). Outside `MARK_BASE`'s range, so the
/// stale-mark drop ignores it.
pub const TUNNEL_MARK: u32 = 0x4762_0000;

/// Every tunnel interface gated creates is named `gate-…` (roadmap 5.2).
pub const IFACE_PREFIX: &str = "gate-";

/// cgroup v2 levels app units sit at: `system.slice/<unit>` (system services)
/// and `user.slice/user-<uid>.slice/user@<uid>.service/app.slice/<unit>`
/// (desktop apps, Flatpaks, user services, `gate run`). One map per level,
/// because a `socket cgroupv2` lookup matches the ancestor at a fixed level.
pub const LEVELS: [usize; 2] = [5, 2];

/// A route's number in the mark (1..=0xfffe).
///
/// Slots must stay stable while connections pinned to them may exist, across
/// gated restarts too (3.3): a pinned connection whose slot moved to another
/// route would follow that route instead.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Slot(pub u16);

impl Slot {
    pub fn mark(self) -> u32 {
        MARK_BASE | self.0 as u32
    }
}

/// Where a route's lookups go, as the kernel needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dns {
    /// Left alone (the Direct route).
    System,
    /// DNATed here. Lookups of the other IP family are dropped.
    Server(SocketAddr),
    /// No server: dropped (decision 9, fail closed).
    Blocked,
}

impl Dns {
    /// From the engine's view. An unparseable server fails closed.
    pub fn from_target(t: &DnsTarget) -> Dns {
        match t {
            DnsTarget::System => Dns::System,
            DnsTarget::Blocked => Dns::Blocked,
            DnsTarget::Server(s) => s
                .parse::<SocketAddr>()
                .or_else(|_| s.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                .map_or(Dns::Blocked, Dns::Server),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RouteRules {
    pub slot: Slot,
    pub dns: Dns,
    pub lan: LanMode,
}

/// Where one cgroup's traffic goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Target {
    Route(Slot),
    Block,
}

impl Target {
    fn mark(self) -> u32 {
        match self {
            Target::Route(s) => s.mark(),
            Target::Block => MARK_BASE | BLOCK_SLOT as u32,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AppRules {
    /// Relative to the cgroup v2 root, e.g. `system.slice/docker.service`.
    pub cgroup: String,
    pub target: Target,
}

/// Everything the ruleset enforces, for all users together.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct Rules {
    pub routes: Vec<RouteRules>,
    pub apps: Vec<AppRules>,
}

impl Rules {
    pub fn extend(&mut self, other: Rules) {
        self.routes.extend(other.routes);
        self.apps.extend(other.apps);
    }
}

/// One user's share of the rules.
///
/// - `slots`: route id → slot. A route without one isn't enforced, and its
///   apps are blocked.
/// - `cgroups`: app id → the cgroups its running instances live in.
///
/// Apps whose destination is Direct (Allow direct, or paused) get no element:
/// their traffic isn't marked. Blocked and held apps get the block mark.
pub fn user_rules(e: &Engine, slots: &HashMap<String, Slot>, cgroups: &HashMap<String, Vec<String>>) -> Rules {
    let routes = e
        .routes
        .iter()
        .filter_map(|r| {
            let slot = *slots.get(&r.id)?;
            let (dns, lan) = if r.kind == RouteType::Direct {
                // Decision 10: the Direct route is always local.
                (Dns::System, LanMode::Allow)
            } else {
                (Dns::from_target(&Engine::dns_target(r)), r.lan)
            };
            Some(RouteRules { slot, dns, lan })
        })
        .collect();
    let apps = e
        .apps
        .iter()
        .filter_map(|a| {
            let target = match e.destination(a) {
                Dest::Direct => return None,
                Dest::Blocked | Dest::Held => Target::Block,
                Dest::Route(id) => slots.get(&id).map_or(Target::Block, |s| Target::Route(*s)),
            };
            let paths = cgroups.get(&a.id)?;
            Some(paths.iter().map(move |p| AppRules { cgroup: p.clone(), target }))
        })
        .flatten()
        .collect();
    Rules { routes, apps }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadSlot(u16),
    DuplicateSlot(u16),
    BadCgroup(String),
    DuplicateCgroup(String),
    /// An app points at a slot no route has.
    UnknownSlot(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::BadSlot(s) => write!(f, "route slot {s:#06x} is out of range"),
            Error::DuplicateSlot(s) => write!(f, "two routes share slot {s:#06x}"),
            Error::BadCgroup(p) => write!(f, "not a cgroup path gated accepts: {p:?}"),
            Error::DuplicateCgroup(p) => write!(f, "cgroup listed twice: {p:?}"),
            Error::UnknownSlot(s) => write!(f, "an app points at slot {s:#06x}, which no route has"),
        }
    }
}

impl std::error::Error for Error {}

/// The cgroup's level, if gated accepts the path.
///
/// Components are systemd unit names: ASCII letters, digits and `:_.@-`, plus
/// `\xNN` escapes. That leaves nothing that could end the quoted string in
/// the script, and no `.`/`..` components.
pub fn cgroup_level(path: &str) -> Option<usize> {
    fn unit_name(c: &str) -> bool {
        let b = c.as_bytes();
        if c.is_empty() || c == "." || c == ".." {
            return false;
        }
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b':' | b'_' | b'.' | b'@' | b'-' => i += 1,
                b'\\' if b.len() >= i + 4 && b[i + 1] == b'x' && b[i + 2].is_ascii_hexdigit() && b[i + 3].is_ascii_hexdigit() => {
                    i += 4
                }
                _ => return false,
            }
        }
        true
    }
    let parts: Vec<&str> = path.split('/').collect();
    if path.len() > 4096 || !parts.iter().all(|c| unit_name(c)) {
        return None;
    }
    LEVELS.contains(&parts.len()).then_some(parts.len())
}

fn check(rules: &Rules) -> Result<(), Error> {
    let mut slots = BTreeSet::new();
    for r in &rules.routes {
        if r.slot.0 == 0 || r.slot.0 == BLOCK_SLOT {
            return Err(Error::BadSlot(r.slot.0));
        }
        if !slots.insert(r.slot) {
            return Err(Error::DuplicateSlot(r.slot.0));
        }
    }
    let mut paths = BTreeSet::new();
    for a in &rules.apps {
        if cgroup_level(&a.cgroup).is_none() {
            return Err(Error::BadCgroup(a.cgroup.clone()));
        }
        if !paths.insert(&a.cgroup) {
            return Err(Error::DuplicateCgroup(a.cgroup.clone()));
        }
        if let Target::Route(s) = a.target {
            if !slots.contains(&s) {
                return Err(Error::UnknownSlot(s.0));
            }
        }
    }
    Ok(())
}

fn by_level(apps: &[AppRules]) -> BTreeMap<usize, Vec<&AppRules>> {
    let mut by_level: BTreeMap<usize, Vec<&AppRules>> = LEVELS.iter().map(|l| (*l, vec![])).collect();
    for a in apps {
        by_level.get_mut(&cgroup_level(&a.cgroup).expect("checked")).expect("a known level").push(a);
    }
    for apps in by_level.values_mut() {
        apps.sort_by(|a, b| a.cgroup.cmp(&b.cgroup));
    }
    by_level
}

/// Just the app → mark maps, refilled in one transaction: for apps starting
/// and stopping, which shouldn't replace the table (that would restart its
/// counters, 3.5). Flushing is also the only way to drop the element of a
/// cgroup that's gone: nft can't name it by path any more (netroute rule 2).
/// The table must already have `rules`' routes.
pub fn elements(rules: &Rules) -> Result<String, Error> {
    check(rules)?;
    let mut s = String::new();
    for (level, apps) in by_level(&rules.apps).iter().rev() {
        writeln!(s, "flush map inet {TABLE} app_l{level}").unwrap();
        if !apps.is_empty() {
            writeln!(s, "add element inet {TABLE} app_l{level} {{").unwrap();
            for a in apps {
                writeln!(s, "\t\"{}\" : {:#010x},", a.cgroup, a.target.mark()).unwrap();
            }
            writeln!(s, "}}").unwrap();
        }
    }
    Ok(s)
}

/// The `nft -f` script that replaces the `inet gate` table with `rules`.
/// Deterministic: routes sorted by slot, apps by path.
pub fn ruleset(rules: &Rules) -> Result<String, Error> {
    check(rules)?;
    let mut routes: Vec<&RouteRules> = rules.routes.iter().collect();
    routes.sort_by_key(|r| r.slot);
    let by_level = by_level(&rules.apps);

    let block = Target::Block.mark();
    let mut s = String::new();
    // `write!` to a String can't fail.
    macro_rules! w { ($($t:tt)*) => { writeln!(s, $($t)*).unwrap() } }

    w!("# Generated by gated. Don't edit: gated replaces this table on every change.");
    // Creating the table first makes the delete succeed on a first load.
    w!("table inet {TABLE}");
    w!("delete table inet {TABLE}");
    w!("table inet {TABLE} {{");

    w!("\t# Marks of the routes that exist now. Any other Gate mark is dropped.");
    if routes.is_empty() {
        w!("\tset live_marks {{ type mark; }}");
    } else {
        let marks: Vec<String> = routes.iter().map(|r| format!("{:#010x}", r.slot.mark())).collect();
        w!("\tset live_marks {{ type mark; elements = {{ {} }}; }}", marks.join(", "));
    }
    for (level, apps) in by_level.iter().rev() {
        w!("\tmap app_l{level} {{");
        w!("\t\ttypeof socket cgroupv2 level {level} : meta mark");
        if !apps.is_empty() {
            w!("\t\telements = {{");
            for a in apps {
                w!("\t\t\t\"{}\" : {:#010x},", a.cgroup, a.target.mark());
            }
            w!("\t\t}}");
        }
        w!("\t}}");
    }
    w!("\t# Blocked apps' attempts by cgroup (6.2): \"tried 2 min ago\". No destinations.");
    w!("\tset tried_l5 {{");
    w!("\t\ttypeof socket cgroupv2 level 5");
    w!("\t\tsize 65535");
    w!("\t\tflags dynamic,timeout");
    w!("\t\ttimeout 1h");
    w!("\t\tcounter");
    w!("\t}}");
    w!("\tcounter blocked {{}}");
    w!("\tcounter stale {{}}");
    w!("\tcounter guard {{}}");
    for r in &routes {
        w!("\tcounter tx_{:04x} {{}}", r.slot.0);
        w!("\tcounter rx_{:04x} {{}}", r.slot.0);
    }

    w!("");
    w!("\tchain mark_out {{");
    w!("\t\ttype route hook output priority mangle; policy accept;");
    w!("\t\t# Gate's tunnels' own packets: always out the normal way, never into a tunnel.");
    w!("\t\tmeta mark {TUNNEL_MARK:#010x} return");
    w!("\t\t# Existing connections keep the route they started on (decision 3).");
    w!("\t\tct mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} meta mark set ct mark return");
    w!("\t\t# DNS is marked before the local return, so lookups to the resolved stub are too (decision 9).");
    w!("\t\t# Blocked flows never get pinned: their packets are dropped before conntrack");
    w!("\t\t# confirms the connection, and the mark is discarded with it.");
    for level in LEVELS {
        w!("\t\tmeta l4proto {{ tcp, udp }} th dport 53 meta mark set socket cgroupv2 level {level} map @app_l{level} ct mark set meta mark return");
    }
    w!("\t\tfib daddr type local return");
    for level in LEVELS {
        w!("\t\tmeta mark set socket cgroupv2 level {level} map @app_l{level} ct mark set meta mark return");
    }
    w!("\t}}");

    w!("");
    w!("\tchain dns_out {{");
    w!("\t\ttype nat hook output priority dstnat; policy accept;");
    for r in &routes {
        if let Dns::Server(a) = r.dns {
            let m = r.slot.mark();
            match a {
                SocketAddr::V4(a) => w!("\t\tmeta mark {m:#010x} meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 dnat ip to {a}"),
                SocketAddr::V6(a) => w!("\t\tmeta mark {m:#010x} meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 dnat ip6 to {a}"),
            }
        }
    }
    w!("\t}}");

    w!("");
    w!("\tchain filter_out {{");
    w!("\t\ttype filter hook output priority filter; policy accept;");
    w!("\t\tmeta mark {block:#010x} update @tried_l5 {{ socket cgroupv2 level 5 }}");
    w!("\t\tmeta mark {block:#010x} counter name blocked drop");
    w!("\t\t# A route that was removed: its pinned connections end here, not in the main table.");
    w!("\t\tmeta mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} meta mark != @live_marks counter name stale drop");
    for r in &routes {
        let m = r.slot.mark();
        // Runs after dns_out, so it sees only lookups that weren't redirected.
        match r.dns {
            Dns::System => {}
            Dns::Blocked => w!("\t\tmeta mark {m:#010x} meta l4proto {{ tcp, udp }} th dport 53 drop"),
            Dns::Server(SocketAddr::V4(_)) => w!("\t\tmeta mark {m:#010x} meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 drop"),
            Dns::Server(SocketAddr::V6(_)) => w!("\t\tmeta mark {m:#010x} meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 drop"),
        }
        if r.lan == LanMode::Block {
            // Routes can't stop these: the kernel skips the table for them (dnslan rule 2).
            w!("\t\tmeta mark {m:#010x} ip daddr {{ 224.0.0.0/4, 255.255.255.255 }} drop");
            w!("\t\tmeta mark {m:#010x} ip6 daddr ff00::/8 drop");
        }
    }
    w!("\t}}");

    w!("");
    w!("\tchain guard {{");
    w!("\t\ttype filter hook prerouting priority raw; policy accept;");
    w!("\t\t# route_localnet=1 on tunnels would let a peer reach services on 127/8.");
    w!("\t\tiifname \"{IFACE_PREFIX}*\" ip daddr 127.0.0.0/8 counter name guard drop");
    w!("\t}}");
    w!("\tchain nat_post {{");
    w!("\t\ttype nat hook postrouting priority srcnat; policy accept;");
    w!("\t\toifname \"{IFACE_PREFIX}*\" masquerade");
    w!("\t}}");

    w!("");
    w!("\tchain count_out {{");
    w!("\t\ttype filter hook postrouting priority filter; policy accept;");
    for r in &routes {
        w!("\t\tmeta mark {:#010x} counter name tx_{:04x}", r.slot.mark(), r.slot.0);
    }
    w!("\t}}");
    w!("\tchain count_in {{");
    w!("\t\ttype filter hook input priority filter; policy accept;");
    for r in &routes {
        w!("\t\tct mark {:#010x} counter name rx_{:04x}", r.slot.mark(), r.slot.0);
    }
    w!("\t}}");
    w!("}}");
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cgroup_paths() {
        let user = "user.slice/user-1000.slice/user@1000.service/app.slice";
        assert_eq!(cgroup_level(&format!("{user}/app-org.mozilla.firefox@3f2a.service")), Some(5));
        assert_eq!(cgroup_level(&format!("{user}/app-google\\x2dchrome@1.service")), Some(5));
        assert_eq!(cgroup_level(&format!("{user}/app-flatpak-org.signal.Signal-4821.scope")), Some(5));
        assert_eq!(cgroup_level("system.slice/docker.service"), Some(2));
        for bad in [
            "",
            "/system.slice/docker.service",
            "system.slice/docker.service/",
            "system.slice//docker.service",
            "system.slice/../user.slice",
            "system.slice/.",
            "system.slice/a\"b.service",
            "system.slice/a b.service",
            "system.slice/a\nb.service",
            "system.slice/a\\",
            "system.slice/a\\x2",
            "system.slice/a\\y20",
            "system.slice/docker.service/sub/deeper",
            "user.slice",
        ] {
            assert_eq!(cgroup_level(bad), None, "{bad:?}");
        }
    }

    fn route(slot: u16) -> RouteRules {
        RouteRules { slot: Slot(slot), dns: Dns::System, lan: LanMode::Allow }
    }

    fn app(path: &str, target: Target) -> AppRules {
        AppRules { cgroup: path.into(), target }
    }

    #[test]
    fn rejects_bad_input() {
        let ok = "system.slice/a.service";
        let cases = [
            (Rules { routes: vec![route(0)], apps: vec![] }, Error::BadSlot(0)),
            (Rules { routes: vec![route(BLOCK_SLOT)], apps: vec![] }, Error::BadSlot(BLOCK_SLOT)),
            (Rules { routes: vec![route(1), route(1)], apps: vec![] }, Error::DuplicateSlot(1)),
            (Rules { routes: vec![], apps: vec![app("x/\"", Target::Block)] }, Error::BadCgroup("x/\"".into())),
            (
                Rules { routes: vec![], apps: vec![app(ok, Target::Block), app(ok, Target::Block)] },
                Error::DuplicateCgroup(ok.into()),
            ),
            (Rules { routes: vec![route(1)], apps: vec![app(ok, Target::Route(Slot(2)))] }, Error::UnknownSlot(2)),
        ];
        for (rules, err) in cases {
            assert_eq!(ruleset(&rules), Err(err));
        }
    }

    #[test]
    fn dns_targets() {
        let s = |x: &str| Dns::from_target(&DnsTarget::Server(x.into()));
        assert_eq!(s("10.2.0.1"), Dns::Server("10.2.0.1:53".parse().unwrap()));
        assert_eq!(s("127.0.0.1:9053"), Dns::Server("127.0.0.1:9053".parse().unwrap()));
        assert_eq!(s("2001:db8::1"), Dns::Server("[2001:db8::1]:53".parse().unwrap()));
        assert_eq!(s("[2001:db8::1]:5353"), Dns::Server("[2001:db8::1]:5353".parse().unwrap()));
        assert_eq!(s("not an address"), Dns::Blocked);
        assert_eq!(Dns::from_target(&DnsTarget::System), Dns::System);
        assert_eq!(Dns::from_target(&DnsTarget::Blocked), Dns::Blocked);
    }
}
