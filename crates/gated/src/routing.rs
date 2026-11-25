//! Per-route policy routing (roadmap 3.2): one routing table per route, and
//! one `ip rule` per route and IP family sending its mark to that table.
//!
//! A route's table holds (netroute and dnslan findings, decision 10):
//! - `blackhole default` for IPv4 and IPv6, at a high metric, so traffic is
//!   dropped whenever nothing better is there. When a tunnel interface goes
//!   away, the kernel deletes its routes and the blackhole is what's left.
//! - `default dev <tunnel>` while the tunnel's interface is up. IPv4 only for
//!   now: IPv6 stays blackholed until 7.7.
//! - One entry per local subnet: `<subnet> dev <uplink>` for Local network
//!   Allow, `blackhole <subnet>` for Block. Being more specific than
//!   `default`, they win.
//!
//! The Direct route has no table: its marked traffic falls through to the
//! main table (7.1). Tor has no tunnel interface, so its table only blackholes
//! (its traffic is redirected to tor in nftables, decision 13).
//!
//! [`reconcile`] makes the kernel match what's wanted. It only ever touches
//! Gate's tables (numbered like Gate's marks) and rules that point at them or
//! carry Gate's protocol tag, so other software's routing is left alone. The
//! order keeps things fail closed: a table gets its blackholes before
//! anything else, and before a rule sends traffic to it; rules go before
//! the tables they point at.

use crate::netlink::Netlink;
use crate::ruleset::{Slot, BLOCK_SLOT, MARK_BASE};
use gate_core::engine::Engine;
use gate_core::model::{LanMode, Route, RouteType};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteProtocol, RouteScope, RouteType as RtType,
};
use netlink_packet_route::rule::{RuleAction, RuleAttribute, RuleHeader, RuleMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where Gate's rules sit: after `local` (0), before `main` (32766), and
/// clear of the ranges Tailscale (5210–5270) and wg-quick (32764–32765) use.
pub const RULE_PRIORITY: u32 = 9000;
/// Gate's tag on its routes and rules (`ip route show proto 71`). Unassigned
/// in iproute2's `rt_protos`.
pub const PROTO: u8 = 71;
/// Explicit metrics everywhere: IPv6 turns metric 0 into 1024.
pub const TUNNEL_METRIC: u32 = 10;
pub const LAN_METRIC: u32 = 10;
pub const BLACKHOLE_METRIC: u32 = 4000;

/// The name of a route's tunnel interface (`gate-0002`), whichever driver
/// creates it. Fits the kernel's 15 characters.
pub fn tunnel_iface(slot: Slot) -> String {
    format!("gate-{:04x}", slot.0)
}

/// A route's table number is its mark.
pub fn table_of(slot: Slot) -> u32 {
    slot.mark()
}

fn is_gate_table(t: u32) -> bool {
    t & 0xffff_0000 == MARK_BASE && !matches!((t & 0xffff) as u16, 0 | BLOCK_SLOT)
}

/// An IP prefix, normalised (host bits cleared).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}

impl Net {
    pub fn new(addr: IpAddr, len: u8) -> Option<Net> {
        let addr = match addr {
            IpAddr::V4(a) if len <= 32 => {
                let m = if len == 0 { 0 } else { u32::MAX << (32 - len) };
                IpAddr::V4(Ipv4Addr::from(u32::from(a) & m))
            }
            IpAddr::V6(a) if len <= 128 => {
                let m = if len == 0 { 0 } else { u128::MAX << (128 - len) };
                IpAddr::V6(Ipv6Addr::from(u128::from(a) & m))
            }
            _ => return None,
        };
        Some(Net { addr, len })
    }

    pub fn default_v4() -> Net {
        Net { addr: Ipv4Addr::UNSPECIFIED.into(), len: 0 }
    }

    pub fn default_v6() -> Net {
        Net { addr: Ipv6Addr::UNSPECIFIED.into(), len: 0 }
    }

    pub fn is_v6(&self) -> bool {
        self.addr.is_ipv6()
    }
}

impl std::str::FromStr for Net {
    type Err = String;
    /// `192.168.1.0/24`, `fe80::/10`; a bare address is a host prefix.
    fn from_str(s: &str) -> Result<Net, String> {
        let (a, l) = s.split_once('/').unwrap_or((s, ""));
        let addr: IpAddr = a.parse().map_err(|_| format!("bad address in {s:?}"))?;
        let len = if l.is_empty() { if addr.is_ipv4() { 32 } else { 128 } } else { l.parse().map_err(|_| format!("bad length in {s:?}"))? };
        Net::new(addr, len).ok_or_else(|| format!("bad length in {s:?}"))
    }
}

/// A subnet the machine is directly on, and the uplink it's reached by.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LanNet {
    pub net: Net,
    pub dev: String,
}

/// What one route's table should contain.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TableSpec {
    pub slot: Slot,
    /// The tunnel interface's name, for routes that have one.
    pub tunnel: Option<String>,
    pub lan: LanMode,
}

/// One user's tables. `iface` names a route's tunnel interface (5.2).
pub fn user_tables(e: &Engine, slots: &std::collections::HashMap<String, Slot>, iface: impl Fn(&Route) -> Option<String>) -> Vec<TableSpec> {
    e.routes
        .iter()
        .filter(|r| r.kind != RouteType::Direct)
        .filter_map(|r| {
            let slot = *slots.get(&r.id)?;
            let tunnel = if r.kind == RouteType::Tor { None } else { iface(r) };
            Some(TableSpec { slot, tunnel, lan: r.lan })
        })
        .collect()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Kind {
    Blackhole,
    /// Out this interface (by index), no gateway.
    Dev(u32),
    /// Anything else found in a Gate table. Never wanted.
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RouteEntry {
    pub table: u32,
    pub dst: Net,
    pub metric: u32,
    pub kind: Kind,
}

impl RouteEntry {
    /// What the kernel treats as the same route (`NLM_F_REPLACE` replaces it).
    fn key(&self) -> (u32, Net, u32) {
        (self.table, self.dst, self.metric)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct RuleEntry {
    pub v6: bool,
    pub priority: u32,
    pub fwmark: Option<u32>,
    pub table: u32,
}

/// Kernel routing state, limited to what's Gate's.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct State {
    pub rules: BTreeSet<RuleEntry>,
    pub routes: BTreeSet<RouteEntry>,
}

/// What the kernel should hold. `ifindex` gives the index of an interface
/// that is up (see [`iface_up`]); routes via one that isn't are left out, so
/// the blackhole applies until it is.
pub fn desired(tables: &[TableSpec], lan: &[LanNet], ifindex: impl Fn(&str) -> Option<u32>) -> State {
    let mut s = State::default();
    for t in tables {
        let table = table_of(t.slot);
        for v6 in [false, true] {
            s.rules.insert(RuleEntry { v6, priority: RULE_PRIORITY, fwmark: Some(table), table });
        }
        for dst in [Net::default_v4(), Net::default_v6()] {
            s.routes.insert(RouteEntry { table, dst, metric: BLACKHOLE_METRIC, kind: Kind::Blackhole });
        }
        if let Some(i) = t.tunnel.as_deref().and_then(&ifindex) {
            s.routes.insert(RouteEntry { table, dst: Net::default_v4(), metric: TUNNEL_METRIC, kind: Kind::Dev(i) });
        }
        for l in lan {
            let kind = match t.lan {
                LanMode::Block => Kind::Blackhole,
                LanMode::Allow => match ifindex(&l.dev) {
                    Some(i) => Kind::Dev(i),
                    // Uplink down: its LAN is unreachable anyway. Without
                    // an entry, LAN traffic takes the table's default.
                    None => continue,
                },
            };
            s.routes.insert(RouteEntry { table, dst: l.net, metric: LAN_METRIC, kind });
        }
    }
    s
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Op {
    /// Create, or replace the route with the same table, prefix and metric.
    SetRoute(RouteEntry),
    DelRoute(RouteEntry),
    AddRule(RuleEntry),
    DelRule(RuleEntry),
}

/// The changes that turn `have` into `want`, in a fail-closed order:
/// blackholes, other routes, new rules, stale rules, then stale routes
/// (blackholes last).
pub fn diff(have: &State, want: &State) -> Vec<Op> {
    let mut ops = vec![];
    let new: Vec<&RouteEntry> = want.routes.difference(&have.routes).collect();
    ops.extend(new.iter().filter(|r| r.kind == Kind::Blackhole).map(|r| Op::SetRoute(**r)));
    ops.extend(new.iter().filter(|r| r.kind != Kind::Blackhole).map(|r| Op::SetRoute(**r)));
    ops.extend(want.rules.difference(&have.rules).map(|r| Op::AddRule(*r)));
    ops.extend(have.rules.difference(&want.rules).map(|r| Op::DelRule(*r)));
    // A route replaced above (same key, other kind) is already gone.
    let replaced: BTreeSet<_> = new.iter().map(|r| r.key()).collect();
    let stale: Vec<&RouteEntry> = have.routes.difference(&want.routes).filter(|r| !replaced.contains(&r.key())).collect();
    ops.extend(stale.iter().filter(|r| r.kind != Kind::Blackhole).map(|r| Op::DelRoute(**r)));
    ops.extend(stale.iter().filter(|r| r.kind == Kind::Blackhole).map(|r| Op::DelRoute(**r)));
    ops
}

// ---- Kernel side -----------------------------------------------------------

/// The index of interface `name` if it exists and is up, in the caller's
/// network namespace. (Not from `/sys/class/net`: sysfs shows the namespace
/// it was mounted in, which needn't be the caller's.)
pub fn iface_up(name: &str) -> Option<u32> {
    use nix::net::if_::InterfaceFlags;
    let up = nix::ifaddrs::getifaddrs()
        .ok()?
        .any(|a| a.interface_name == name && a.flags.contains(InterfaceFlags::IFF_UP));
    if !up {
        return None;
    }
    nix::net::if_::if_nametoindex(name).ok()
}

fn family(v6: bool) -> AddressFamily {
    if v6 {
        AddressFamily::Inet6
    } else {
        AddressFamily::Inet
    }
}

fn route_msg(r: &RouteEntry, delete: bool) -> RouteMessage {
    let mut m = RouteMessage::default();
    m.header = RouteHeader {
        address_family: family(r.dst.is_v6()),
        destination_prefix_length: r.dst.len,
        // Tables above 255 go in the attribute.
        table: 0,
        protocol: if delete { RouteProtocol::Unspec } else { RouteProtocol::Other(PROTO) },
        scope: match (delete, r.kind) {
            (true, _) => RouteScope::NoWhere,
            (false, Kind::Dev(_)) => RouteScope::Link,
            (false, _) => RouteScope::Universe,
        },
        kind: match r.kind {
            Kind::Blackhole => RtType::BlackHole,
            Kind::Dev(_) => RtType::Unicast,
            Kind::Other => RtType::Unspec,
        },
        ..Default::default()
    };
    m.attributes.push(RouteAttribute::Table(r.table));
    if r.dst.len > 0 {
        m.attributes.push(RouteAttribute::Destination(match r.dst.addr {
            IpAddr::V4(a) => RouteAddress::Inet(a),
            IpAddr::V6(a) => RouteAddress::Inet6(a),
        }));
    }
    m.attributes.push(RouteAttribute::Priority(r.metric));
    if let Kind::Dev(i) = r.kind {
        m.attributes.push(RouteAttribute::Oif(i));
    }
    m
}

fn rule_msg(r: &RuleEntry, add: bool) -> RuleMessage {
    let mut m = RuleMessage::default();
    m.header = RuleHeader { family: family(r.v6), table: 0, action: RuleAction::ToTable, ..Default::default() };
    m.attributes.push(RuleAttribute::Priority(r.priority));
    if let Some(mark) = r.fwmark {
        m.attributes.push(RuleAttribute::FwMark(mark));
        m.attributes.push(RuleAttribute::FwMask(u32::MAX));
    }
    m.attributes.push(RuleAttribute::Table(r.table));
    if add {
        m.attributes.push(RuleAttribute::Protocol(RouteProtocol::Other(PROTO)));
    }
    m
}

/// Parses a dumped route, if it's in one of Gate's tables.
fn parse_route(m: &RouteMessage) -> Option<RouteEntry> {
    let mut table = m.header.table as u32;
    let (mut dst, mut metric, mut oif, mut gateway) = (None, 0, None, false);
    for a in &m.attributes {
        match a {
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::Destination(RouteAddress::Inet(a)) => dst = Some(IpAddr::V4(*a)),
            RouteAttribute::Destination(RouteAddress::Inet6(a)) => dst = Some(IpAddr::V6(*a)),
            RouteAttribute::Priority(p) => metric = *p,
            RouteAttribute::Oif(i) => oif = Some(*i),
            RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::MultiPath(_) => gateway = true,
            _ => {}
        }
    }
    if !is_gate_table(table) {
        return None;
    }
    let v6 = m.header.address_family == AddressFamily::Inet6;
    let unspec = if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
    let dst = Net::new(dst.unwrap_or(unspec), m.header.destination_prefix_length)?;
    let kind = match (m.header.kind, oif, gateway) {
        // The kernel reports IPv6 blackholes on `lo`.
        (RtType::BlackHole, _, _) => Kind::Blackhole,
        (RtType::Unicast, Some(i), false) => Kind::Dev(i),
        _ => Kind::Other,
    };
    Some(RouteEntry { table, dst, metric, kind })
}

/// Parses a dumped rule, if it's Gate's: tagged with [`PROTO`], or pointing
/// at a Gate table or Gate mark.
fn parse_rule(m: &RuleMessage) -> Option<RuleEntry> {
    let (mut priority, mut fwmark, mut table, mut ours) = (0, None, m.header.table as u32, false);
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => priority = *p,
            RuleAttribute::FwMark(f) => fwmark = Some(*f),
            RuleAttribute::Table(t) => table = *t,
            RuleAttribute::Protocol(RouteProtocol::Other(PROTO)) => ours = true,
            _ => {}
        }
    }
    let gate_mark = fwmark.is_some_and(|f| f & 0xffff_0000 == MARK_BASE);
    (ours || is_gate_table(table) || gate_mark).then_some(RuleEntry {
        v6: m.header.family == AddressFamily::Inet6,
        priority,
        fwmark,
        table,
    })
}

/// Gate's current rules and routes, as the kernel has them.
pub fn read(nl: &mut Netlink) -> io::Result<State> {
    let mut s = State::default();
    for v6 in [false, true] {
        let mut q = RuleMessage::default();
        q.header.family = family(v6);
        for m in nl.dump(RouteNetlinkMessage::GetRule(q))? {
            if let RouteNetlinkMessage::NewRule(r) = m {
                s.rules.extend(parse_rule(&r));
            }
        }
        let mut q = RouteMessage::default();
        q.header.address_family = family(v6);
        for m in nl.dump(RouteNetlinkMessage::GetRoute(q))? {
            if let RouteNetlinkMessage::NewRoute(r) = m {
                if !r.header.flags.contains(netlink_packet_route::route::RouteFlags::Cloned) {
                    s.routes.extend(parse_route(&r));
                }
            }
        }
    }
    Ok(s)
}

pub fn apply(nl: &mut Netlink, op: &Op) -> io::Result<()> {
    let (msg, flags) = match op {
        Op::SetRoute(r) => (RouteNetlinkMessage::NewRoute(route_msg(r, false)), NLM_F_CREATE | NLM_F_REPLACE),
        Op::DelRoute(r) => (RouteNetlinkMessage::DelRoute(route_msg(r, true)), 0),
        Op::AddRule(r) => (RouteNetlinkMessage::NewRule(rule_msg(r, true)), NLM_F_CREATE | NLM_F_EXCL),
        Op::DelRule(r) => (RouteNetlinkMessage::DelRule(rule_msg(r, false)), 0),
    };
    nl.request(msg, flags).map_err(|e| io::Error::new(e.kind(), format!("{op:?}: {e}")))
}

/// Makes the kernel's Gate rules and routes equal `want`. Returns what it did.
///
/// Stops at the first refused change, leaving everything applied so far in
/// place (each step keeps things fail closed). Reads the result back, so a
/// change the kernel took differently from what was asked shows up as an error.
pub fn reconcile(nl: &mut Netlink, want: &State) -> io::Result<Vec<Op>> {
    let ops = diff(&read(nl)?, want);
    for op in &ops {
        apply(nl, op)?;
    }
    let got = read(nl)?;
    if &got != want {
        let left = diff(&got, want);
        return Err(io::Error::other(format!("routing didn't converge; still to do: {left:?}")));
    }
    Ok(ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Net {
        s.parse().unwrap()
    }

    #[test]
    fn nets_normalise() {
        assert_eq!(n("192.168.1.77/24"), n("192.168.1.0/24"));
        assert_eq!(n("fe80::1/10").addr, "fe80::".parse::<IpAddr>().unwrap());
        assert_eq!(n("10.0.0.1").len, 32);
        assert!("10.0.0.0/33".parse::<Net>().is_err());
        assert!("::/129".parse::<Net>().is_err());
        assert!("nope/8".parse::<Net>().is_err());
    }

    fn spec(slot: u16, tunnel: Option<&str>, lan: LanMode) -> TableSpec {
        TableSpec { slot: Slot(slot), tunnel: tunnel.map(Into::into), lan }
    }

    fn lan() -> Vec<LanNet> {
        vec![
            LanNet { net: n("192.168.50.0/24"), dev: "wlan0".into() },
            LanNet { net: n("169.254.0.0/16"), dev: "wlan0".into() },
            LanNet { net: n("fe80::/10"), dev: "wlan0".into() },
        ]
    }

    fn up(name: &str) -> Option<u32> {
        match name {
            "wlan0" => Some(2),
            "gate-a" => Some(7),
            _ => None,
        }
    }

    #[test]
    fn tables_hold_blackholes_tunnel_and_lan() {
        let s = desired(&[spec(1, Some("gate-a"), LanMode::Allow), spec(2, Some("gate-b"), LanMode::Block)], &lan(), up);
        let t1 = table_of(Slot(1));
        let t2 = table_of(Slot(2));
        let has = |table, dst: &str, metric, kind| s.routes.contains(&RouteEntry { table, dst: n(dst), metric, kind });
        for t in [t1, t2] {
            assert!(has(t, "0.0.0.0/0", BLACKHOLE_METRIC, Kind::Blackhole));
            assert!(has(t, "::/0", BLACKHOLE_METRIC, Kind::Blackhole));
        }
        assert!(has(t1, "0.0.0.0/0", TUNNEL_METRIC, Kind::Dev(7)));
        assert!(has(t1, "192.168.50.0/24", LAN_METRIC, Kind::Dev(2)));
        assert!(has(t1, "fe80::/10", LAN_METRIC, Kind::Dev(2)));
        // gate-b isn't up: only the blackholes, plus LAN Block.
        assert!(!s.routes.iter().any(|r| r.table == t2 && matches!(r.kind, Kind::Dev(_))));
        assert!(has(t2, "192.168.50.0/24", LAN_METRIC, Kind::Blackhole));
        assert!(has(t2, "169.254.0.0/16", LAN_METRIC, Kind::Blackhole));
        assert_eq!(s.routes.len(), 3 + 3 + 2 + 3);
        assert_eq!(s.rules.len(), 4);
        assert!(s.rules.iter().all(|r| r.fwmark == Some(r.table) && r.priority == RULE_PRIORITY));
    }

    #[test]
    fn allow_with_the_uplink_down_adds_no_lan_entry() {
        let s = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), |n| (n == "gate-a").then_some(7));
        assert_eq!(s.routes.len(), 3);
    }

    #[test]
    fn diff_is_fail_closed_in_order() {
        let want = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), up);
        let ops = diff(&State::default(), &want);
        let pos = |ops: &[Op], f: &dyn Fn(&Op) -> bool| ops.iter().position(f).unwrap();
        let last_blackhole = ops.iter().rposition(|o| matches!(o, Op::SetRoute(r) if r.kind == Kind::Blackhole)).unwrap();
        let first_dev = pos(&ops, &|o| matches!(o, Op::SetRoute(r) if matches!(r.kind, Kind::Dev(_))));
        let first_rule = pos(&ops, &|o| matches!(o, Op::AddRule(_)));
        assert!(last_blackhole < first_dev && first_dev < first_rule, "{ops:?}");
        assert!(diff(&want, &want).is_empty());

        // Tearing it down: rules first, blackholes last.
        let ops = diff(&want, &State::default());
        let last_rule = ops.iter().rposition(|o| matches!(o, Op::DelRule(_))).unwrap();
        let first_route = pos(&ops, &|o| matches!(o, Op::DelRoute(_)));
        let first_blackhole = pos(&ops, &|o| matches!(o, Op::DelRoute(r) if r.kind == Kind::Blackhole));
        let last_dev = ops.iter().rposition(|o| matches!(o, Op::DelRoute(r) if matches!(r.kind, Kind::Dev(_)))).unwrap();
        assert!(last_rule < first_route && last_dev < first_blackhole, "{ops:?}");
    }

    #[test]
    fn lan_mode_change_replaces_in_place() {
        let allow = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), up);
        let block = desired(&[spec(1, Some("gate-a"), LanMode::Block)], &lan(), up);
        let ops = diff(&allow, &block);
        // Three replacements, no deletes: never a moment without an entry.
        assert_eq!(ops.len(), 3, "{ops:?}");
        assert!(ops.iter().all(|o| matches!(o, Op::SetRoute(r) if r.kind == Kind::Blackhole)));
    }

    #[test]
    fn gate_tables_only() {
        assert!(is_gate_table(table_of(Slot(1))));
        assert!(is_gate_table(table_of(Slot(0xfffe))));
        assert!(!is_gate_table(MARK_BASE));
        assert!(!is_gate_table(MARK_BASE | BLOCK_SLOT as u32));
        assert!(!is_gate_table(254));
        assert!(!is_gate_table(0x4762_0001));
    }
}
