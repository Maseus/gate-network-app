//! Per-route policy routing (roadmap 3.2): one routing table per route, and
//! one `ip rule` per route and IP family sending its mark to that table.
//!
//! A route's table holds (netroute and dnslan findings, decision 10):
//! - `blackhole default` for IPv4 and IPv6, at a high metric, so traffic is
//!   dropped whenever nothing better is there. When a tunnel interface goes
//!   away, the kernel deletes its routes and the blackhole is what's left.
//! - `default dev <tunnel>` while the tunnel's interface is up: for IPv4, and
//!   for IPv6 if the interface has an IPv6 address (7.7). Without one, IPv6
//!   stays blackholed.
//! - One entry per local subnet: `<subnet> dev <uplink>` for Local network
//!   Allow, `blackhole <subnet>` for Block. Being more specific than
//!   `default`, they win.
//!
//! Each route also has a DNS table ([`dns_table_of`]): just its blackholes
//! and `default dev <tunnel>`, reached by rules for UDP and TCP to port 53
//! at [`DNS_RULE_PRIORITY`], so a lookup is routed into the tunnel even
//! when it's addressed to a blackholed local network, until the DNS
//! redirect rewrites it (5.6).
//!
//! The Direct route has no table: its marked traffic falls through to the
//! main table (7.1). Tor has no tunnel interface, so its table only blackholes
//! (its traffic is redirected to tor in nftables, decision 13).
//!
//! While some tunnel carries IPv6 there's also the last-resort IPv6 route
//! ([`LAST_RESORT_TABLE`], decision 23), so apps can use it on a network
//! that has no IPv6 of its own.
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
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage, AddressScope};
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteHeader, RouteMessage, RouteMetric, RouteProtocol, RouteScope, RouteType as RtType,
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

/// The high half of a route's DNS table number (see [`dns_table_of`]).
pub const DNS_TABLE_BASE: u32 = 0x4763_0000;
/// Ahead of the route's own rule.
pub const DNS_RULE_PRIORITY: u32 = RULE_PRIORITY - 1;

/// A route's DNS table: where its port-53 packets are routed (5.6). Only
/// the tunnel and the blackhole, no local-network entries: the mark
/// re-routes a lookup *before* the DNS redirect rewrites its address
/// (mangle runs before nat), so under Local network Block a lookup to a
/// DNS server on the LAN (most routers) hit the LAN blackhole and died
/// (found on the dev machine). Here it routes into the tunnel, and so does
/// the rewritten lookup. A port-53 packet that isn't rewritten (no server,
/// the other IP family) is dropped by the ruleset's filter before it can
/// leave.
pub fn dns_table_of(slot: Slot) -> u32 {
    DNS_TABLE_BASE | slot.0 as u32
}

/// The table of the last-resort IPv6 route (7.7, decision 23).
///
/// An app's first packet is routed *before* `mark_out` can mark it. With no
/// IPv6 default route in the main table that first lookup fails, and
/// `connect()` with it ("Network is unreachable"): nothing ever reaches
/// Gate's rules, so a tunnel's IPv6 would work only where the network has
/// IPv6 too. So while a tunnel carries IPv6, lookups that found nothing
/// anywhere else end here, at `default dev lo`. A routed app's packet is
/// then marked and re-routed into its tunnel as usual.
///
/// It leads nowhere by itself: the kernel discards what it's given (it makes
/// an IPv6 route through `lo` a reject route, but lets lookups succeed), so
/// nothing leaves and nothing reaches a server on this machine, with or
/// without Gate's rules. They only refuse TCP sooner (`filter_out`).
pub const LAST_RESORT_TABLE: u32 = 0x4765_0000;
/// After `main` (32766) and `default` (32767).
pub const LAST_RESORT_PRIORITY: u32 = 33000;
/// The last-resort route's source address, on `lo`. Private (a ULA) on
/// purpose: address sorting (RFC 6724) then ranks IPv6 destinations below
/// IPv4 ones, so apps that aren't in a tunnel keep preferring IPv4, which
/// works, over IPv6, which doesn't. The tunnel's masquerade replaces it.
pub const LAST_RESORT_SOURCE: Ipv6Addr = Ipv6Addr::new(0xfd47, 0x6174, 0x6500, 0, 0, 0, 0, 1);
/// Its MTU. Without one, connections would size their packets for `lo`'s
/// 64 KB; every IPv6 tunnel takes 1280.
const LAST_RESORT_MTU: u32 = 1280;

fn is_gate_table(t: u32) -> bool {
    t == LAST_RESORT_TABLE || matches!(t & 0xffff_0000, MARK_BASE | DNS_TABLE_BASE) && !matches!((t & 0xffff) as u16, 0 | BLOCK_SLOT)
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

/// Whether this kernel has IPv6 at all (8.0d). Booted with
/// `ipv6.disable=1` it doesn't: `/proc/sys/net/ipv6` is missing, and IPv6
/// rule and route requests fail (`EAFNOSUPPORT`), so routing leaves IPv6
/// out entirely. With IPv6 merely switched off (`disable_ipv6=1`) the
/// family is still there and works as usual. Looked at once.
pub fn ipv6() -> bool {
    static V6: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *V6.get_or_init(|| std::path::Path::new("/proc/sys/net/ipv6").exists())
}

/// The address families to manage: IPv4, and IPv6 if the kernel has it.
fn families(v6: bool) -> &'static [bool] {
    if v6 {
        &[false, true]
    } else {
        &[false]
    }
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
    /// The last-resort route: out `lo` (by index), from [`LAST_RESORT_SOURCE`].
    LastResort(u32),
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
    /// Only this protocol to port 53 (the DNS rules); `None` for all traffic.
    pub dns: Option<DnsProto>,
}

/// The protocols DNS uses, for a rule's `ipproto … dport 53`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum DnsProto {
    Udp,
    Tcp,
}

/// Kernel routing state, limited to what's Gate's.
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct State {
    pub rules: BTreeSet<RuleEntry>,
    pub routes: BTreeSet<RouteEntry>,
    /// [`LAST_RESORT_SOURCE`] is on `lo`.
    pub last_resort_source: bool,
}

/// Which interfaces can carry IPv6 (7.7).
#[derive(Clone, Default, PartialEq, Eq, Debug)]
pub struct V6Links {
    /// Interfaces with an IPv6 address other than link-local ones, by index.
    pub with_address: BTreeSet<u32>,
    /// `lo`'s index, if it's up and takes IPv6 addresses.
    pub lo: Option<u32>,
}

impl V6Links {
    pub fn read(nl: &mut Netlink) -> io::Result<V6Links> {
        if !ipv6() {
            return Ok(V6Links::default());
        }
        let with_address = v6_addresses(nl)?.into_iter().filter(|(_, a)| !a.is_unicast_link_local()).map(|(i, _)| i).collect();
        // Switched off on `lo` alone, adding an address there would fail.
        let off = std::fs::read_to_string("/proc/sys/net/ipv6/conf/lo/disable_ipv6").is_ok_and(|v| v.trim() == "1");
        Ok(V6Links { with_address, lo: iface_up("lo").filter(|_| !off) })
    }
}

/// Every IPv6 address, with its interface's index.
fn v6_addresses(nl: &mut Netlink) -> io::Result<Vec<(u32, Ipv6Addr)>> {
    let mut q = AddressMessage::default();
    q.header.family = AddressFamily::Inet6;
    let mut out = vec![];
    for m in nl.dump(RouteNetlinkMessage::GetAddress(q))? {
        let RouteNetlinkMessage::NewAddress(m) = m else { continue };
        for a in &m.attributes {
            if let AddressAttribute::Address(IpAddr::V6(a)) = a {
                out.push((m.header.index, *a));
            }
        }
    }
    Ok(out)
}

/// What the kernel should hold. `ifindex` gives the index of an interface
/// that is up (see [`iface_up`]); routes via one that isn't are left out, so
/// the blackhole applies until it is. `links` says which carry IPv6.
pub fn desired(tables: &[TableSpec], lan: &[LanNet], ifindex: impl Fn(&str) -> Option<u32>, links: &V6Links) -> State {
    desired_for(tables, lan, ifindex, links, ipv6())
}

/// [`desired`], for a kernel with or without IPv6 (8.0d).
pub fn desired_for(tables: &[TableSpec], lan: &[LanNet], ifindex: impl Fn(&str) -> Option<u32>, links: &V6Links, v6: bool) -> State {
    let have_v6 = v6;
    let mut s = State::default();
    let mut any_v6_tunnel = false;
    for t in tables {
        let table = table_of(t.slot);
        let dns_table = dns_table_of(t.slot);
        for &v6 in families(have_v6) {
            s.rules.insert(RuleEntry { v6, priority: RULE_PRIORITY, fwmark: Some(table), table, dns: None });
            for p in [DnsProto::Udp, DnsProto::Tcp] {
                s.rules.insert(RuleEntry { v6, priority: DNS_RULE_PRIORITY, fwmark: Some(table), table: dns_table, dns: Some(p) });
            }
        }
        let tunnel = t.tunnel.as_deref().and_then(&ifindex);
        let tunnel_v6 = tunnel.filter(|i| have_v6 && links.with_address.contains(i));
        any_v6_tunnel |= tunnel_v6.is_some();
        for table in [table, dns_table] {
            for dst in [Net::default_v4(), Net::default_v6()].into_iter().filter(|d| have_v6 || !d.is_v6()) {
                s.routes.insert(RouteEntry { table, dst, metric: BLACKHOLE_METRIC, kind: Kind::Blackhole });
            }
            if let Some(i) = tunnel {
                s.routes.insert(RouteEntry { table, dst: Net::default_v4(), metric: TUNNEL_METRIC, kind: Kind::Dev(i) });
            }
            if let Some(i) = tunnel_v6 {
                s.routes.insert(RouteEntry { table, dst: Net::default_v6(), metric: TUNNEL_METRIC, kind: Kind::Dev(i) });
            }
        }
        for l in lan.iter().filter(|l| have_v6 || !l.net.is_v6()) {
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
    if let Some(lo) = links.lo.filter(|_| any_v6_tunnel) {
        s.last_resort_source = true;
        s.routes.insert(RouteEntry { table: LAST_RESORT_TABLE, dst: Net::default_v6(), metric: TUNNEL_METRIC, kind: Kind::LastResort(lo) });
        s.rules.insert(RuleEntry { v6: true, priority: LAST_RESORT_PRIORITY, fwmark: None, table: LAST_RESORT_TABLE, dns: None });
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
    /// Puts [`LAST_RESORT_SOURCE`] on `lo`, or takes it off.
    AddSource,
    DelSource,
}

/// The changes that turn `have` into `want`, in a fail-closed order:
/// blackholes, other routes, new rules, stale rules, then stale routes
/// (blackholes last). The last-resort route's source address comes before
/// and goes after everything: the route needs it.
pub fn diff(have: &State, want: &State) -> Vec<Op> {
    let mut ops = vec![];
    if want.last_resort_source && !have.last_resort_source {
        ops.push(Op::AddSource);
    }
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
    if have.last_resort_source && !want.last_resort_source {
        ops.push(Op::DelSource);
    }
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
            (false, Kind::Dev(_) | Kind::LastResort(_)) => RouteScope::Link,
            (false, _) => RouteScope::Universe,
        },
        kind: match r.kind {
            Kind::Blackhole => RtType::BlackHole,
            Kind::Dev(_) | Kind::LastResort(_) => RtType::Unicast,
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
    if let Kind::Dev(i) | Kind::LastResort(i) = r.kind {
        m.attributes.push(RouteAttribute::Oif(i));
    }
    if let Kind::LastResort(_) = r.kind {
        m.attributes.push(RouteAttribute::PrefSource(RouteAddress::Inet6(LAST_RESORT_SOURCE)));
        m.attributes.push(RouteAttribute::Metrics(vec![RouteMetric::Mtu(LAST_RESORT_MTU)]));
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
    if let Some(p) = r.dns {
        m.attributes.push(RuleAttribute::IpProtocol(match p {
            DnsProto::Udp => netlink_packet_route::IpProtocol::Udp,
            DnsProto::Tcp => netlink_packet_route::IpProtocol::Tcp,
        }));
        m.attributes.push(RuleAttribute::DestinationPortRange(netlink_packet_route::rule::RulePortRange { start: 53, end: 53 }));
    }
    if add {
        m.attributes.push(RuleAttribute::Protocol(RouteProtocol::Other(PROTO)));
    }
    m
}

/// Parses a dumped route, if it's in one of Gate's tables.
fn parse_route(m: &RouteMessage) -> Option<RouteEntry> {
    let mut table = m.header.table as u32;
    let (mut dst, mut metric, mut oif, mut gateway, mut last_resort) = (None, 0, None, false, false);
    for a in &m.attributes {
        match a {
            RouteAttribute::Table(t) => table = *t,
            RouteAttribute::Destination(RouteAddress::Inet(a)) => dst = Some(IpAddr::V4(*a)),
            RouteAttribute::Destination(RouteAddress::Inet6(a)) => dst = Some(IpAddr::V6(*a)),
            RouteAttribute::Priority(p) => metric = *p,
            RouteAttribute::PrefSource(RouteAddress::Inet6(LAST_RESORT_SOURCE)) => last_resort = true,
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
        (RtType::Unicast, Some(i), false) if last_resort => Kind::LastResort(i),
        (RtType::Unicast, Some(i), false) => Kind::Dev(i),
        _ => Kind::Other,
    };
    Some(RouteEntry { table, dst, metric, kind })
}

/// Parses a dumped rule, if it's Gate's: tagged with [`PROTO`], or pointing
/// at a Gate table or Gate mark.
fn parse_rule(m: &RuleMessage) -> Option<RuleEntry> {
    let (mut priority, mut fwmark, mut table, mut ours) = (0, None, m.header.table as u32, false);
    // Gate only ever makes protocol rules for UDP or TCP to port 53.
    let mut dns = None;
    for a in &m.attributes {
        match a {
            RuleAttribute::Priority(p) => priority = *p,
            RuleAttribute::FwMark(f) => fwmark = Some(*f),
            RuleAttribute::Table(t) => table = *t,
            RuleAttribute::Protocol(RouteProtocol::Other(PROTO)) => ours = true,
            RuleAttribute::IpProtocol(netlink_packet_route::IpProtocol::Udp) => dns = Some(DnsProto::Udp),
            RuleAttribute::IpProtocol(netlink_packet_route::IpProtocol::Tcp) => dns = Some(DnsProto::Tcp),
            _ => {}
        }
    }
    let gate_mark = fwmark.is_some_and(|f| f & 0xffff_0000 == MARK_BASE);
    (ours || is_gate_table(table) || gate_mark).then_some(RuleEntry {
        v6: m.header.family == AddressFamily::Inet6,
        priority,
        fwmark,
        table,
        dns,
    })
}

// ---- Local networks (5.6, decision 10) ---------------------------------------

/// The narrowest a "local network" may be: an on-link route wider than
/// this (a hotspot handing out `0.0.0.0/1`, say) would take a big part of
/// the internet around the tunnel under Allow, so it's ignored.
pub const LAN_MIN_V4: u8 = 8;
pub const LAN_MIN_V6: u8 = 32;

/// What finding local networks needs from one main-table route.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MainRoute {
    pub dst: Net,
    pub oif: Option<u32>,
    /// Through a router (`via`), not on-link.
    pub gateway: bool,
    pub unicast: bool,
}

/// The networks the machine is directly on (decision 10): main-table
/// routes without a gateway, out of anything but loopback and Gate's own
/// tunnels, no wider than the caps, not multicast or loopback ranges; plus
/// IPv4 link-local on the uplink of the default route. One entry per
/// network: if two interfaces claim it, the default route's uplink wins,
/// then the lower index. `name` gives an interface's name by index.
pub fn lan_nets(main: &[MainRoute], name: impl Fn(u32) -> Option<String>) -> Vec<LanNet> {
    let uplink = main.iter().find(|r| r.dst.len == 0 && r.gateway && !r.dst.is_v6()).and_then(|r| r.oif);
    let usable = |dev: &str| dev != "lo" && !dev.starts_with(crate::ruleset::IFACE_PREFIX);
    let mut candidates: Vec<(bool, u32, Net, String)> = main
        .iter()
        .filter(|r| r.unicast && !r.gateway && r.dst.len > 0)
        .filter(|r| match r.dst.addr {
            IpAddr::V4(a) => r.dst.len >= LAN_MIN_V4 && !a.is_loopback() && !a.is_multicast(),
            IpAddr::V6(a) => r.dst.len >= LAN_MIN_V6 && !a.is_loopback() && !a.is_multicast(),
        })
        .filter_map(|r| {
            let oif = r.oif?;
            let dev = name(oif).filter(|n| usable(n))?;
            Some((Some(oif) != uplink, oif, r.dst, dev))
        })
        .collect();
    candidates.sort();
    let mut out: Vec<LanNet> = vec![];
    for (_, _, net, dev) in candidates {
        if !out.iter().any(|l| l.net == net) {
            out.push(LanNet { net, dev });
        }
    }
    let link_local = Net::new(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16).expect("valid");
    let ll_dev = uplink.and_then(&name).filter(|n| usable(n)).or_else(|| out.iter().find(|l| !l.net.is_v6()).map(|l| l.dev.clone()));
    if let Some(dev) = ll_dev.filter(|_| !out.iter().any(|l| l.net == link_local)) {
        out.push(LanNet { net: link_local, dev });
    }
    out
}

/// The main table's routes, for [`lan_nets`].
pub fn read_main(nl: &mut Netlink) -> io::Result<Vec<MainRoute>> {
    const RT_TABLE_MAIN: u32 = 254;
    let mut out = vec![];
    for &v6 in families(ipv6()) {
        let mut q = RouteMessage::default();
        q.header.address_family = family(v6);
        for m in nl.dump(RouteNetlinkMessage::GetRoute(q))? {
            let RouteNetlinkMessage::NewRoute(m) = m else { continue };
            let mut table = m.header.table as u32;
            let (mut dst, mut oif, mut gateway) = (None, None, false);
            for a in &m.attributes {
                match a {
                    RouteAttribute::Table(t) => table = *t,
                    RouteAttribute::Destination(RouteAddress::Inet(a)) => dst = Some(IpAddr::V4(*a)),
                    RouteAttribute::Destination(RouteAddress::Inet6(a)) => dst = Some(IpAddr::V6(*a)),
                    RouteAttribute::Oif(i) => oif = Some(*i),
                    RouteAttribute::Gateway(_) | RouteAttribute::Via(_) | RouteAttribute::MultiPath(_) => gateway = true,
                    _ => {}
                }
            }
            if table != RT_TABLE_MAIN || m.header.flags.contains(netlink_packet_route::route::RouteFlags::Cloned) {
                continue;
            }
            let unspec = if v6 { IpAddr::V6(Ipv6Addr::UNSPECIFIED) } else { IpAddr::V4(Ipv4Addr::UNSPECIFIED) };
            let Some(dst) = Net::new(dst.unwrap_or(unspec), m.header.destination_prefix_length) else { continue };
            out.push(MainRoute { dst, oif, gateway, unicast: m.header.kind == RtType::Unicast });
        }
    }
    Ok(out)
}

/// An interface's name by index, if it exists. (`if_indextoname` can
/// report a deleted interface as an empty name, so the name must map back.)
pub fn name_of(index: u32) -> Option<String> {
    let n = nix::net::if_::if_indextoname(index).ok()?;
    (nix::net::if_::if_nametoindex(n.as_c_str()).ok()? == index).then(|| n.to_string_lossy().into_owned())
}

/// Gate's current rules and routes, as the kernel has them.
pub fn read(nl: &mut Netlink) -> io::Result<State> {
    read_for(nl, ipv6())
}

/// [`read`], for a kernel with or without IPv6 (8.0d).
pub fn read_for(nl: &mut Netlink, v6: bool) -> io::Result<State> {
    let last_resort_source = v6 && v6_addresses(nl)?.iter().any(|(_, a)| *a == LAST_RESORT_SOURCE);
    let mut s = State { last_resort_source, ..State::default() };
    for &v6 in families(v6) {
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

/// `fd47:6174:6500::1/128` on `lo`, without a route of its own.
fn source_msg() -> io::Result<AddressMessage> {
    let mut m = AddressMessage::default();
    m.header.family = AddressFamily::Inet6;
    m.header.prefix_len = 128;
    m.header.scope = AddressScope::Universe;
    m.header.index = nix::net::if_::if_nametoindex("lo")?;
    m.attributes.push(AddressAttribute::Local(LAST_RESORT_SOURCE.into()));
    m.attributes.push(AddressAttribute::Address(LAST_RESORT_SOURCE.into()));
    m.attributes.push(AddressAttribute::Flags(AddressFlags::Noprefixroute | AddressFlags::Nodad));
    Ok(m)
}

pub fn apply(nl: &mut Netlink, op: &Op) -> io::Result<()> {
    let (msg, flags) = match op {
        Op::SetRoute(r) => (RouteNetlinkMessage::NewRoute(route_msg(r, false)), NLM_F_CREATE | NLM_F_REPLACE),
        Op::DelRoute(r) => (RouteNetlinkMessage::DelRoute(route_msg(r, true)), 0),
        Op::AddRule(r) => (RouteNetlinkMessage::NewRule(rule_msg(r, true)), NLM_F_CREATE | NLM_F_EXCL),
        Op::DelRule(r) => (RouteNetlinkMessage::DelRule(rule_msg(r, false)), 0),
        Op::AddSource => (RouteNetlinkMessage::NewAddress(source_msg()?), NLM_F_CREATE | NLM_F_REPLACE),
        Op::DelSource => (RouteNetlinkMessage::DelAddress(source_msg()?), 0),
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

    fn main_route(dst: &str, oif: u32, gateway: bool) -> MainRoute {
        MainRoute { dst: n(dst), oif: Some(oif), gateway, unicast: true }
    }

    fn names(i: u32) -> Option<String> {
        Some(match i {
            1 => "lo",
            2 => "wlp1s0",
            3 => "docker0",
            4 => "gate-0001",
            5 => "enp0s31f6",
            _ => return None,
        }.into())
    }

    fn locals(main: &[MainRoute]) -> Vec<(String, String)> {
        lan_nets(main, names).into_iter().map(|l| (format!("{}/{}", l.net.addr, l.net.len), l.dev)).collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn local_networks_on_the_dev_machine() {
        // `ip route` / `ip -6 route` on the dev machine, plus a tunnel.
        let main = [
            main_route("0.0.0.0/0", 2, true),
            main_route("192.168.32.0/24", 2, false),
            main_route("fe80::/64", 2, false),
            main_route("10.2.0.2/32", 4, false),
        ];
        assert_eq!(locals(&main), pairs(&[("192.168.32.0/24", "wlp1s0"), ("fe80::/64", "wlp1s0"), ("169.254.0.0/16", "wlp1s0")]));
    }

    #[test]
    fn what_isnt_local() {
        let main = [
            main_route("0.0.0.0/0", 2, true),
            main_route("192.168.32.0/24", 2, false),
            main_route("10.8.0.0/16", 2, true),       // through a router
            main_route("0.0.0.0/1", 2, false),        // too wide: would carry half the internet
            main_route("2000::/3", 2, false),         // too wide
            main_route("127.0.0.0/8", 1, false),      // loopback
            main_route("224.0.0.0/4", 2, false),      // multicast (handled by nft, decision 10)
            main_route("224.0.0.0/24", 2, false),     // multicast, narrow enough to pass the cap
            main_route("127.0.0.0/8", 2, false),      // loopback range on a real interface
            main_route("ff00::/8", 2, false),
            main_route("10.9.0.0/24", 4, false),      // Gate's own tunnel
            MainRoute { dst: n("192.0.2.0/24"), oif: Some(9), gateway: false, unicast: true }, // gone interface
            MainRoute { dst: n("198.51.100.0/24"), oif: Some(2), gateway: false, unicast: false }, // not unicast
            MainRoute { dst: n("203.0.113.0/24"), oif: None, gateway: false, unicast: true },
        ];
        assert_eq!(locals(&main), pairs(&[("192.168.32.0/24", "wlp1s0"), ("169.254.0.0/16", "wlp1s0")]));
        let caps = [main_route("10.0.0.0/8", 2, false), main_route("2001:db8::/32", 2, false)];
        assert_eq!(locals(&caps).len(), 3, "the caps themselves are allowed (plus link-local)");
    }

    #[test]
    fn one_entry_per_network_the_uplink_first() {
        let main = [
            main_route("0.0.0.0/0", 5, true),
            main_route("172.17.0.0/16", 3, false),
            main_route("fe80::/64", 3, false),
            main_route("fe80::/64", 5, false),
            main_route("192.168.1.0/24", 5, false),
        ];
        assert_eq!(
            locals(&main),
            pairs(&[("192.168.1.0/24", "enp0s31f6"), ("fe80::/64", "enp0s31f6"), ("172.17.0.0/16", "docker0"), ("169.254.0.0/16", "enp0s31f6")])
        );
        // No default route: link-local on the first LAN's interface; none at all without one.
        assert_eq!(locals(&[main_route("192.168.1.0/24", 5, false)]), pairs(&[("192.168.1.0/24", "enp0s31f6"), ("169.254.0.0/16", "enp0s31f6")]));
        assert!(locals(&[]).is_empty());
        // Link-local already on-link: once.
        let ll = [main_route("169.254.0.0/16", 2, false)];
        assert_eq!(locals(&ll), pairs(&[("169.254.0.0/16", "wlp1s0")]));
    }

    #[test]
    fn local_networks_in_every_table() {
        let tables = [TableSpec { slot: Slot(1), tunnel: None, lan: LanMode::Allow }, TableSpec { slot: Slot(2), tunnel: None, lan: LanMode::Block }];
        let l = lan_nets(&[main_route("0.0.0.0/0", 2, true), main_route("192.168.32.0/24", 2, false)], names);
        let s = desired(&tables, &l, |n| (n == "wlp1s0").then_some(2), &V6Links::default());
        let entry = |slot: u16, dst: &str| s.routes.iter().find(|r| r.table == Slot(slot).mark() && r.dst == n(dst)).map(|r| r.kind);
        assert_eq!(entry(1, "192.168.32.0/24"), Some(Kind::Dev(2)), "Allow: straight to the LAN");
        assert_eq!(entry(2, "192.168.32.0/24"), Some(Kind::Blackhole), "Block: dropped");
        assert_eq!(entry(1, "169.254.0.0/16"), Some(Kind::Dev(2)));
        assert_eq!(entry(2, "169.254.0.0/16"), Some(Kind::Blackhole));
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
        let s = desired_for(&[spec(1, Some("gate-a"), LanMode::Allow), spec(2, Some("gate-b"), LanMode::Block)], &lan(), up, &V6Links::default(), true);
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
        // Each route's DNS table: the tunnel and the blackholes, never the LAN.
        let (d1, d2) = (dns_table_of(Slot(1)), dns_table_of(Slot(2)));
        for d in [d1, d2] {
            assert!(has(d, "0.0.0.0/0", BLACKHOLE_METRIC, Kind::Blackhole));
            assert!(has(d, "::/0", BLACKHOLE_METRIC, Kind::Blackhole));
            assert!(s.routes.iter().filter(|r| r.table == d).all(|r| r.dst.len == 0), "only defaults in a DNS table: no local networks");
        }
        assert!(has(d1, "0.0.0.0/0", TUNNEL_METRIC, Kind::Dev(7)));
        assert!(!s.routes.iter().any(|r| r.table == d2 && matches!(r.kind, Kind::Dev(_))));
        assert_eq!(s.routes.len(), (3 + 3) + (2 + 3) + 3 + 2);
        // Per route and family: all traffic to its table, and UDP/TCP to port 53, ahead of it, to its DNS table.
        assert_eq!(s.rules.len(), 2 * 2 * 3);
        for slot in [1, 2] {
            let (t, d) = (table_of(Slot(slot)), dns_table_of(Slot(slot)));
            for v6 in [false, true] {
                assert!(s.rules.contains(&RuleEntry { v6, priority: RULE_PRIORITY, fwmark: Some(t), table: t, dns: None }));
                for p in [DnsProto::Udp, DnsProto::Tcp] {
                    assert!(s.rules.contains(&RuleEntry { v6, priority: DNS_RULE_PRIORITY, fwmark: Some(t), table: d, dns: Some(p) }));
                }
            }
        }
        const { assert!(DNS_RULE_PRIORITY < RULE_PRIORITY, "the DNS rule comes first") };
        assert!(is_gate_table(d1) && is_gate_table(t1) && !is_gate_table(DNS_TABLE_BASE) && !is_gate_table(254));
    }

    /// 7.7: a tunnel with an IPv6 address gets an IPv6 default, and brings
    /// the last-resort route; a tunnel without one changes nothing.
    #[test]
    fn ipv6_goes_into_tunnels_that_have_it() {
        let up = |n: &str| match n {
            "gate-a" => Some(7),
            "gate-b" => Some(8),
            _ => None,
        };
        let specs = [spec(1, Some("gate-a"), LanMode::Allow), spec(2, Some("gate-b"), LanMode::Allow), spec(3, None, LanMode::Allow)];
        let links = |ifs: &[u32], lo| V6Links { with_address: ifs.iter().copied().collect(), lo };
        let s = desired_for(&specs, &[], up, &links(&[7], Some(1)), true);
        let v6_dev = |s: &State, t| s.routes.iter().find(|r| r.table == t && r.dst == Net::default_v6() && r.kind != Kind::Blackhole).map(|r| r.kind);
        for t in [table_of(Slot(1)), dns_table_of(Slot(1))] {
            assert_eq!(v6_dev(&s, t), Some(Kind::Dev(7)));
            assert!(s.routes.contains(&RouteEntry { table: t, dst: Net::default_v6(), metric: BLACKHOLE_METRIC, kind: Kind::Blackhole }), "the blackhole stays underneath");
        }
        for slot in [2, 3] {
            assert_eq!(v6_dev(&s, table_of(Slot(slot))), None, "no IPv6 address, or no tunnel: blackholed");
        }
        assert_eq!(v6_dev(&s, LAST_RESORT_TABLE), Some(Kind::LastResort(1)));
        assert!(s.last_resort_source);
        assert!(s.rules.contains(&RuleEntry { v6: true, priority: LAST_RESORT_PRIORITY, fwmark: None, table: LAST_RESORT_TABLE, dns: None }));
        const { assert!(LAST_RESORT_PRIORITY > 32767, "only when the main table has nothing") };

        // Nothing of the last resort without a tunnel that needs it: none has IPv6, only another interface has, or it's down.
        let without = desired_for(&specs, &[], up, &V6Links::default(), true);
        for links in [links(&[], Some(1)), links(&[2], Some(1))] {
            assert_eq!(desired_for(&specs, &[], up, &links, true), without);
        }
        assert!(!desired_for(&specs, &[], |_| None, &links(&[7], Some(1)), true).last_resort_source, "the tunnel is down");
        // `lo` without IPv6: the tunnel's route, but no last resort.
        let s = desired_for(&specs, &[], up, &links(&[7], None), true);
        assert_eq!((v6_dev(&s, table_of(Slot(1))), v6_dev(&s, LAST_RESORT_TABLE), s.last_resort_source), (Some(Kind::Dev(7)), None, false));
        // No IPv6 in the kernel: none of it, whatever the links say.
        assert!(!desired_for(&specs, &[], up, &links(&[7], Some(1)), false).routes.iter().any(|r| r.dst.is_v6()));

        // The address comes first and goes last.
        let s = desired_for(&specs, &[], up, &links(&[7], Some(1)), true);
        assert_eq!(diff(&without, &s).first(), Some(&Op::AddSource));
        assert_eq!(diff(&s, &without).last(), Some(&Op::DelSource));
        assert_eq!(diff(&s, &State::default()).last(), Some(&Op::DelSource), "removing Gate removes it");
    }

    /// 8.0d: on a kernel without IPv6 nothing IPv6 is asked for (the
    /// kernel would refuse it all, and enforcing would stop there); IPv4 is
    /// exactly what it is with IPv6.
    #[test]
    fn without_ipv6_only_ipv4() {
        let specs = [spec(1, Some("gate-a"), LanMode::Allow), spec(2, Some("gate-b"), LanMode::Block)];
        let with = desired_for(&specs, &lan(), up, &V6Links::default(), true);
        let without = desired_for(&specs, &lan(), up, &V6Links::default(), false);
        assert!(!without.rules.iter().any(|r| r.v6), "{:?}", without.rules);
        assert!(!without.routes.iter().any(|r| r.dst.is_v6()), "{:?}", without.routes);
        let v4 = |s: &State| (s.rules.iter().filter(|r| !r.v6).cloned().collect::<Vec<_>>(), s.routes.iter().filter(|r| !r.dst.is_v6()).cloned().collect::<Vec<_>>());
        assert_eq!(v4(&without), v4(&with));
        assert!(!without.routes.is_empty() && !without.rules.is_empty());
        assert_eq!(families(false), &[false]);
        assert_eq!(families(true), &[false, true]);
    }

    #[test]
    fn allow_with_the_uplink_down_adds_no_lan_entry() {
        let s = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), |n| (n == "gate-a").then_some(7), &V6Links::default());
        assert_eq!(s.routes.len(), 3 + 3, "the route's table and its DNS table: blackholes and the tunnel");
    }

    #[test]
    fn diff_is_fail_closed_in_order() {
        let want = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), up, &V6Links::default());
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
        let allow = desired(&[spec(1, Some("gate-a"), LanMode::Allow)], &lan(), up, &V6Links::default());
        let block = desired(&[spec(1, Some("gate-a"), LanMode::Block)], &lan(), up, &V6Links::default());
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
