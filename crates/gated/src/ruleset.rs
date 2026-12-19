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
//!   network Block (dnslan rule 2). Refuses IPv6 connections that only have
//!   the last-resort route (7.7).
//! - **`guard`** (filter, prerouting, raw): drops packets from a tunnel addressed
//!   to 127.0.0.0/8, which `route_localnet=1` would otherwise let in (dnslan rule 1).
//! - **`mark_in`** (filter, prerouting, mangle): a tunnel's IPv6 answers get
//!   their route's mark back, for firewalls' reverse-path checks (7.7).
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

/// What a Tor route's apps send to tor (7.4, decision 13) is marked
/// `TOR_BASE | slot` instead of the route's own mark: the route's mark
/// would send it into the route's table, whose blackhole drops it before
/// NAT gets to redirect it (the kernel re-routes right after `mark_out`;
/// found in 7.4's spike). No `ip rule` matches this mark (they match exact
/// marks in `MARK_BASE`'s range), so the packet follows the main table to
/// `dns_out`, which redirects it to tor *by this mark*. Only `mark_out`
/// decides what goes to tor, in its usual order of precedence; NAT just
/// follows. The connection keeps it as its conntrack mark, for the byte
/// counters; its later packets stay unmarked and conntrack's NAT sends
/// them to tor too. One that wasn't redirected is dropped in `filter_out`.
pub const TOR_BASE: u32 = 0x4764_0000;

/// Where tor's automapped addresses for `.onion` names are (tor's
/// `VirtualAddrNetworkIPv4`). Private, so it's named in the redirect itself.
pub const TOR_VIRTUAL_NET: &str = "10.192.0.0/10";

/// IPv4 destinations a Tor route never sends to tor: tor won't connect to
/// them anyway (they aren't on the internet), so they stay in the route's
/// table: its local networks under Allow, its blackhole otherwise.
const NOT_FOR_TOR: &str = "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3";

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
    /// A Tor route whose tor is up (7.4): its apps' TCP and lookups are
    /// redirected to these ports on 127.0.0.1.
    pub tor: Option<TorPorts>,
    /// A Direct route (7.1): its traffic takes the main table.
    pub direct: bool,
}

/// A running tor's TransPort and DNSPort on 127.0.0.1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TorPorts {
    pub trans: u16,
    pub dns: u16,
}

impl Slot {
    pub fn tor_mark(self) -> u32 {
        TOR_BASE | self.0 as u32
    }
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
    /// The user gated runs tor as (7.4): its own connections are never
    /// marked, whichever cgroup it's in. None when tor runs as gated's user.
    pub tor_uid: Option<u32>,
}

impl Rules {
    pub fn extend(&mut self, other: Rules) {
        self.routes.extend(other.routes);
        self.apps.extend(other.apps);
        self.tor_uid = self.tor_uid.or(other.tor_uid);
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
            Some(RouteRules { slot, dns, lan, tor: tor_ports(r, dns), direct: r.kind == RouteType::Direct })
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
    Rules { routes, apps, tor_uid: None }
}

/// A Tor route's ports while its tor is up: the TransPort it reported and
/// its DNSPort on 127.0.0.1 (the route's DNS server). Anything else, and
/// nothing is redirected: its apps' traffic meets the route's blackhole.
fn tor_ports(r: &gate_core::model::Route, dns: Dns) -> Option<TorPorts> {
    if r.kind != RouteType::Tor {
        return None;
    }
    match (r.trans_port, dns) {
        (Some(trans), Dns::Server(SocketAddr::V4(a))) if a.ip().is_loopback() && trans != 0 && a.port() != 0 => Some(TorPorts { trans, dns: a.port() }),
        _ => None,
    }
}

fn tor_of(rules: &Rules) -> HashMap<Slot, TorPorts> {
    rules.routes.iter().filter_map(|r| Some((r.slot, r.tor?))).collect()
}

/// The Tor route an app's traffic goes to, if its tor is up.
fn tor_target(a: &AppRules, tor: &HashMap<Slot, TorPorts>) -> Option<Slot> {
    match a.target {
        Target::Route(s) if tor.contains_key(&s) => Some(s),
        _ => None,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    BadSlot(u16),
    DuplicateSlot(u16),
    BadCgroup(String),
    DuplicateCgroup(String),
    /// An app points at a slot no route has.
    UnknownSlot(u16),
    /// A Tor route's port is 0.
    BadTorPort(u16),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Error::BadSlot(s) => write!(f, "route slot {s:#06x} is out of range"),
            Error::DuplicateSlot(s) => write!(f, "two routes share slot {s:#06x}"),
            Error::BadCgroup(p) => write!(f, "not a cgroup path gated accepts: {p:?}"),
            Error::DuplicateCgroup(p) => write!(f, "cgroup listed twice: {p:?}"),
            Error::UnknownSlot(s) => write!(f, "an app points at slot {s:#06x}, which no route has"),
            Error::BadTorPort(s) => write!(f, "the Tor route in slot {s:#06x} has port 0"),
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
        if r.tor.is_some_and(|p| p.trans == 0 || p.dns == 0) {
            return Err(Error::BadTorPort(r.slot.0));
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
    let tor = tor_of(rules);
    for (level, apps) in by_level(&rules.apps).iter().rev() {
        writeln!(s, "flush map inet {TABLE} app_l{level}").unwrap();
        if !apps.is_empty() {
            writeln!(s, "add element inet {TABLE} app_l{level} {{").unwrap();
            for a in apps {
                writeln!(s, "\t\"{}\" : {:#010x},", a.cgroup, a.target.mark()).unwrap();
            }
            writeln!(s, "}}").unwrap();
        }
        // Which apps go to tor (7.4) changes with them.
        writeln!(s, "flush map inet {TABLE} tor_l{level}").unwrap();
        let tor_apps: Vec<_> = apps.iter().filter_map(|a| Some((a, tor_target(a, &tor)?))).collect();
        if !tor_apps.is_empty() {
            writeln!(s, "add element inet {TABLE} tor_l{level} {{").unwrap();
            for (a, slot) in tor_apps {
                writeln!(s, "\t\"{}\" : {:#010x},", a.cgroup, slot.tor_mark()).unwrap();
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
    let tor = tor_of(rules);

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
    w!("\t# Apps on Tor routes whose tor is up (7.4, decision 13), and each such route's tor.");
    for (level, apps) in by_level.iter().rev() {
        w!("\tmap tor_l{level} {{");
        w!("\t\ttypeof socket cgroupv2 level {level} : meta mark");
        let tor_apps: Vec<_> = apps.iter().filter_map(|a| Some((a, tor_target(a, &tor)?))).collect();
        if !tor_apps.is_empty() {
            w!("\t\telements = {{");
            for (a, slot) in tor_apps {
                w!("\t\t\t\"{}\" : {:#010x},", a.cgroup, slot.tor_mark());
            }
            w!("\t\t}}");
        }
        w!("\t}}");
    }
    let tor_routes: Vec<(Slot, TorPorts)> = routes.iter().filter_map(|r| Some((r.slot, r.tor?))).collect();
    for (name, port) in [("tor_trans", (|p: TorPorts| p.trans) as fn(TorPorts) -> u16), ("tor_dns", |p: TorPorts| p.dns)] {
        if tor_routes.is_empty() {
            w!("\tmap {name} {{ type mark : inet_service; }}");
        } else {
            let elems: Vec<String> = tor_routes.iter().map(|(s, p)| format!("{:#010x} : {}", s.tor_mark(), port(*p))).collect();
            w!("\tmap {name} {{ type mark : inet_service; elements = {{ {} }}; }}", elems.join(", "));
        }
    }
    w!("\tset not_for_tor {{ type ipv4_addr; flags interval; elements = {{ {NOT_FOR_TOR} }}; }}");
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
    w!("\tcounter moved {{}}");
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
    if let Some(uid) = rules.tor_uid {
        w!("\t\t# Gate's tor's own connections (7.4), wherever it runs.");
        w!("\t\tmeta skuid {uid} return");
    }
    w!("\t\t# Replies (8.0c): an incoming connection's answers go back the way it came, whatever the app's route.");
    w!("\t\tct direction reply return");
    w!("\t\t# Existing connections keep the route they started on (decision 3).");
    w!("\t\tct mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} meta mark set ct mark return");
    w!("\t\t# Connections redirected to tor (7.4): unmarked, conntrack's NAT sends them to tor.");
    w!("\t\tct mark & {MARK_MASK:#010x} == {TOR_BASE:#010x} return");
    w!("\t\t# DNS is marked before the local return, so lookups to the resolved stub are too (decision 9).");
    w!("\t\t# Blocked flows never get pinned: their packets are dropped before conntrack");
    w!("\t\t# confirms the connection, and the mark is discarded with it.");
    w!("\t\t# A Tor route's apps' lookups go to tor (7.4): the tor mark, for dns_out. Only a connection's");
    w!("\t\t# first packet: a later one of a flow NAT didn't redirect gets the route's own mark.");
    w!("\t\t# A connection that went out unmarked (its app was unrouted, or Gate paused) ends when its app");
    w!("\t\t# gets a route or is blocked (8.0c): never re-marked mid-flow, never on directly. New ones take the route.");
    for level in LEVELS {
        w!("\t\tct status & confirmed == confirmed meta l4proto {{ tcp, udp }} th dport 53 socket cgroupv2 level {level} @app_l{level} counter name moved drop");
    }
    for level in LEVELS {
        w!("\t\tct status & confirmed == 0 meta nfproto ipv4 meta l4proto {{ tcp, udp }} th dport 53 meta mark set socket cgroupv2 level {level} map @tor_l{level} ct mark set meta mark return");
        w!("\t\tmeta l4proto {{ tcp, udp }} th dport 53 meta mark set socket cgroupv2 level {level} map @app_l{level} ct mark set meta mark return");
    }
    w!("\t\tfib daddr type local return");
    for level in LEVELS {
        w!("\t\tct status & confirmed == confirmed socket cgroupv2 level {level} @app_l{level} counter name moved drop");
    }
    w!("\t\t# A Tor route's apps' TCP to the internet, and to tor's .onion addresses, goes to tor (7.4).");
    w!("\t\t# The rest (UDP, IPv6, private addresses) gets the route's mark: its local networks or its blackhole.");
    for level in LEVELS {
        let tor = "ct status & confirmed == 0 meta nfproto ipv4 meta l4proto tcp";
        let set = format!("meta mark set socket cgroupv2 level {level} map @tor_l{level} ct mark set meta mark return");
        w!("\t\t{tor} ip daddr {TOR_VIRTUAL_NET} {set}");
        w!("\t\t{tor} ip daddr != @not_for_tor {set}");
        w!("\t\tmeta mark set socket cgroupv2 level {level} map @app_l{level} ct mark set meta mark return");
    }
    w!("\t}}");

    w!("");
    w!("\tchain dns_out {{");
    w!("\t\ttype nat hook output priority dstnat; policy accept;");
    w!("\t\t# Tor routes (7.4): what mark_out gave the tor mark, to tor's DNSPort and TransPort.");
    w!("\t\tmeta mark & {MARK_MASK:#010x} == {TOR_BASE:#010x} meta l4proto {{ tcp, udp }} th dport 53 redirect to : meta mark map @tor_dns");
    w!("\t\tmeta mark & {MARK_MASK:#010x} == {TOR_BASE:#010x} meta l4proto tcp redirect to : meta mark map @tor_trans");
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
    w!("\t\t# Marked for tor but not redirected (its tor went away meanwhile): never out the main table.");
    w!("\t\tmeta mark & {MARK_MASK:#010x} == {TOR_BASE:#010x} ct status & dnat == 0 counter name stale drop");
    w!("\t\t# A route that was removed: its pinned connections end here, not in the main table.");
    w!("\t\tmeta mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} meta mark != @live_marks counter name stale drop");
    w!("\t\t# No IPv6 on this network, only the last-resort route that tunnels need (7.7): apps not in a tunnel");
    w!("\t\t# are refused at once. (The kernel discards their packets anyway, but TCP takes a second to notice.)");
    for m in std::iter::once(0).chain(routes.iter().filter(|r| r.direct).map(|r| r.slot.mark())) {
        w!("\t\tmeta mark {m:#010x} oifname \"lo\" meta nfproto ipv6 meta l4proto tcp fib daddr type != {{ local, multicast }} reject with tcp reset");
    }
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
    w!("\tchain mark_in {{");
    w!("\t\ttype filter hook prerouting priority mangle; policy accept;");
    w!("\t\t# A tunnel's IPv6 answers carry their route's mark (7.7), so a firewall's reverse-path check");
    w!("\t\t# (firewalld's is strict for IPv6) looks the sender up in the route's table and finds the tunnel.");
    w!("\t\tiifname \"{IFACE_PREFIX}*\" meta nfproto ipv6 ct direction reply ct mark & {MARK_MASK:#010x} == {MARK_BASE:#010x} meta mark set ct mark");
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
        if r.tor.is_some() {
            w!("\t\tct mark {:#010x} counter name tx_{:04x}", r.slot.tor_mark(), r.slot.0);
        }
    }
    w!("\t}}");
    w!("\tchain count_in {{");
    w!("\t\ttype filter hook input priority filter; policy accept;");
    for r in &routes {
        w!("\t\tct mark {:#010x} counter name rx_{:04x}", r.slot.mark(), r.slot.0);
        if r.tor.is_some() {
            w!("\t\tct mark {:#010x} counter name rx_{:04x}", r.slot.tor_mark(), r.slot.0);
        }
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
        RouteRules { slot: Slot(slot), dns: Dns::System, lan: LanMode::Allow, tor: None, direct: false }
    }

    fn app(path: &str, target: Target) -> AppRules {
        AppRules { cgroup: path.into(), target }
    }

    #[test]
    fn rejects_bad_input() {
        let ok = "system.slice/a.service";
        let cases = [
            (Rules { routes: vec![route(0)], apps: vec![], tor_uid: None }, Error::BadSlot(0)),
            (Rules { routes: vec![route(BLOCK_SLOT)], apps: vec![], tor_uid: None }, Error::BadSlot(BLOCK_SLOT)),
            (Rules { routes: vec![route(1), route(1)], apps: vec![], tor_uid: None }, Error::DuplicateSlot(1)),
            (Rules { routes: vec![], apps: vec![app("x/\"", Target::Block)], tor_uid: None }, Error::BadCgroup("x/\"".into())),
            (
                Rules { routes: vec![], apps: vec![app(ok, Target::Block), app(ok, Target::Block)], tor_uid: None },
                Error::DuplicateCgroup(ok.into()),
            ),
            (Rules { routes: vec![route(1)], apps: vec![app(ok, Target::Route(Slot(2)))], tor_uid: None }, Error::UnknownSlot(2)),
        ];
        for (rules, err) in cases {
            assert_eq!(ruleset(&rules), Err(err));
        }
    }

    #[test]
    fn tor_ports_come_from_the_engine() {
        use gate_core::engine::new_route;
        use gate_core::model::RouteStatus;
        let tor = |trans: Option<u16>, dns: Option<&str>| {
            let mut r = new_route("t".into(), "Tor".into(), RouteType::Tor, "3 hops".into());
            r.status = RouteStatus::Up;
            r.trans_port = trans;
            r.tunnel_dns = dns.map(String::from);
            let d = Dns::from_target(&Engine::dns_target(&r));
            tor_ports(&r, d)
        };
        assert_eq!(tor(Some(43145), Some("127.0.0.1:46064")), Some(TorPorts { trans: 43145, dns: 46064 }));
        assert_eq!(tor(None, Some("127.0.0.1:46064")), None, "tor not up: nothing redirected");
        assert_eq!(tor(Some(43145), None), None, "no DNSPort known");
        assert_eq!(tor(Some(43145), Some("10.2.0.1")), None, "only a DNSPort on loopback");
        let mut wg = new_route("w".into(), "W".into(), RouteType::Wg, "x".into());
        wg.trans_port = Some(1);
        wg.tunnel_dns = Some("127.0.0.1:53".into());
        assert_eq!(tor_ports(&wg, Dns::from_target(&Engine::dns_target(&wg))), None, "only Tor routes");
        let bad = Rules { routes: vec![RouteRules { slot: Slot(1), dns: Dns::Blocked, lan: LanMode::Block, tor: Some(TorPorts { trans: 0, dns: 5 }), direct: false }], apps: vec![], tor_uid: None };
        assert_eq!(ruleset(&bad), Err(Error::BadTorPort(1)));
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
