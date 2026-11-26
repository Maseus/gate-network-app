//! Real tunnels (roadmap 5.2): kernel WireGuard for WireGuard and Proton
//! routes. `gated --enforce` without `--fake-tunnels`.
//!
//! Connecting a route builds `gate-<slot>` from its imported config (5.1):
//! the interface, the key and peers over generic netlink ([`crate::genl`]),
//! its addresses and MTU, `rp_filter=2` and `route_localnet=1` (the spikes'
//! rules), then brings it up and waits for the first handshake. The route
//! counts as Up only after that.
//!
//! **No routes in the main table.** The interface gets addresses only, with
//! `IFA_F_NOPREFIXROUTE`, so not even their subnets get routes; the route's own table
//! gets `default dev gate-<slot>` from [`crate::routing`] once the
//! interface is up, and the blackhole covers every moment it isn't. The
//! tunnel's own encrypted packets carry [`TUNNEL_MARK`] (the socket's
//! `fwmark`), so they leave through the main table even though their
//! kernel socket belongs to whatever cgroup gated runs in.
//!
//! Disconnecting deletes the interface; the kernel drops its routes and the
//! table's blackhole is what's left. An interface that vanishes (deleted
//! by hand, the module unloaded) shows up in [`Driver::dropped`].

use crate::enforce::SlotTable;
use crate::genl::{DeviceConfig, PeerConfig, Wg};
use crate::netlink::Netlink;
use crate::routing::tunnel_iface;
use crate::ruleset::TUNNEL_MARK;
use crate::stats::{Stats, Ticks};
use gate_core::driver::{Connected, Driver};
use gate_core::model::{App, ErrorKind, Route, RouteStatus, RouteType};
use gate_core::state::ConfigStore;
use gate_core::wgconf::{self, WgConfig};
use netlink_packet_core::{NLM_F_CREATE, NLM_F_EXCL, NLM_F_REPLACE};
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a connect waits for the first handshake.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keepalive for peers whose config sets none: it also starts the first
/// handshake as soon as the interface is up, and keeps NAT mappings open.
pub const DEFAULT_KEEPALIVE: u16 = 25;
/// Tunnel interfaces are named `gate-xxxx`.
const PREFIX: &str = "gate-";

// ---- Links -------------------------------------------------------------------

fn link_msg(index: u32) -> LinkMessage {
    let mut m = LinkMessage::default();
    m.header.index = index;
    m
}

/// WireGuard links named `gate-…`, as (index, name).
pub fn gate_links(nl: &mut Netlink) -> io::Result<Vec<(u32, String)>> {
    let mut out = vec![];
    for msg in nl.dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))? {
        let RouteNetlinkMessage::NewLink(l) = msg else { continue };
        let name = l.attributes.iter().find_map(|a| match a {
            LinkAttribute::IfName(n) => Some(n.clone()),
            _ => None,
        });
        let wireguard = l.attributes.iter().any(|a| match a {
            LinkAttribute::LinkInfo(infos) => infos.iter().any(|i| matches!(i, LinkInfo::Kind(InfoKind::Wireguard))),
            _ => false,
        });
        if let Some(name) = name.filter(|n| n.starts_with(PREFIX) && wireguard) {
            out.push((l.header.index, name));
        }
    }
    Ok(out)
}

fn index_of(name: &str) -> Option<u32> {
    nix::net::if_::if_nametoindex(name).ok()
}

/// Deletes interface `name` if it exists.
pub fn delete_link(nl: &mut Netlink, name: &str) -> io::Result<()> {
    let Some(index) = index_of(name) else { return Ok(()) };
    match nl.request(RouteNetlinkMessage::DelLink(link_msg(index)), 0) {
        Err(e) if e.raw_os_error() == Some(nix::libc::ENODEV) => Ok(()),
        r => r,
    }
}

/// Removes Gate's WireGuard interfaces left by an earlier gated (a crash,
/// `kill -9`): their routes reconnect from scratch. Fake tunnels (veth)
/// are left alone. Returns the names removed.
pub fn remove_stale(nl: &mut Netlink) -> io::Result<Vec<String>> {
    let mut gone = vec![];
    for (index, name) in gate_links(nl)? {
        match nl.request(RouteNetlinkMessage::DelLink(link_msg(index)), 0) {
            Err(e) if e.raw_os_error() != Some(nix::libc::ENODEV) => return Err(e),
            _ => gone.push(name),
        }
    }
    Ok(gone)
}

fn create_link(nl: &mut Netlink, name: &str) -> io::Result<u32> {
    let mut m = LinkMessage::default();
    m.attributes.push(LinkAttribute::IfName(name.to_string()));
    m.attributes.push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Wireguard)]));
    nl.request(RouteNetlinkMessage::NewLink(m), NLM_F_CREATE | NLM_F_EXCL)
        .map_err(|e| io::Error::new(e.kind(), format!("can't create {name}: {e}")))?;
    index_of(name).ok_or_else(|| io::Error::other(format!("{name} vanished right after it was created")))
}

fn add_address(nl: &mut Netlink, index: u32, addr: IpAddr, prefix: u8) -> io::Result<()> {
    let mut m = AddressMessage::default();
    m.header.family = if addr.is_ipv4() { AddressFamily::Inet } else { AddressFamily::Inet6 };
    m.header.prefix_len = prefix;
    m.header.index = index;
    m.attributes.push(AddressAttribute::Local(addr));
    m.attributes.push(AddressAttribute::Address(addr));
    // No route for the address's subnet: by default the kernel adds one to
    // the main table (`10.8.0.0/24 dev gate-…`, and for IPv6 even a /128),
    // which would send that traffic into the tunnel for every app.
    m.attributes.push(AddressAttribute::Flags(AddressFlags::Noprefixroute));
    nl.request(RouteNetlinkMessage::NewAddress(m), NLM_F_CREATE | NLM_F_REPLACE)
}

fn set_up(nl: &mut Netlink, index: u32, mtu: Option<u16>) -> io::Result<()> {
    let mut m = link_msg(index);
    m.header.flags = LinkFlags::Up;
    m.header.change_mask = LinkFlags::Up;
    if let Some(mtu) = mtu {
        m.attributes.push(LinkAttribute::Mtu(mtu as u32));
    }
    nl.request(RouteNetlinkMessage::SetLink(m), 0)
}

fn sysctl(iface: &str, key: &str, value: &str) -> io::Result<()> {
    std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/{key}"), value)
        .map_err(|e| io::Error::new(e.kind(), format!("can't set {key} on {iface}: {e}")))
}

// ---- Bringing a tunnel up ------------------------------------------------------

/// Turns a hostname endpoint into an address (IPv4 first). This lookup
/// goes out the normal way: the tunnel isn't up yet.
pub fn resolve(host: &str, port: u16) -> io::Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or(addrs.first())
        .copied()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{host} has no address")))
}

/// The kernel's view of a parsed config.
pub fn device_config(cfg: &WgConfig, resolve: impl Fn(&str, u16) -> io::Result<SocketAddr>) -> io::Result<DeviceConfig> {
    let peers = cfg
        .peers
        .iter()
        .map(|p| {
            let endpoint = match &p.endpoint {
                None => None,
                Some(e) => match e.host.parse::<IpAddr>() {
                    Ok(ip) => Some(SocketAddr::new(ip, e.port)),
                    Err(_) => Some(resolve(&e.host, e.port).map_err(|err| io::Error::new(err.kind(), format!("can't find the server {}: {err}", e.host)))?),
                },
            };
            Ok(PeerConfig {
                public_key: p.public_key.0,
                preshared_key: p.preshared_key.as_ref().map(|k| k.0),
                endpoint,
                allowed_ips: p.allowed_ips.iter().map(|c| (c.addr, c.prefix)).collect(),
                keepalive: p.keepalive.unwrap_or(DEFAULT_KEEPALIVE),
            })
        })
        .collect::<io::Result<_>>()?;
    Ok(DeviceConfig { private_key: cfg.interface.private_key.0, listen_port: cfg.interface.listen_port, fwmark: TUNNEL_MARK, peers })
}

/// Builds `iface` from scratch (an old one of that name goes first: a
/// reconnect gets fresh state) and brings it up. Returns its index. On
/// failure, nothing is left behind.
pub fn bring_up(nl: &mut Netlink, wg: &mut Wg, iface: &str, cfg: &WgConfig, dev: &DeviceConfig) -> io::Result<u32> {
    delete_link(nl, iface)?;
    let index = create_link(nl, iface)?;
    let result = (|| {
        wg.set_device(index, dev).map_err(|e| io::Error::new(e.kind(), format!("can't configure {iface}: {e}")))?;
        for a in &cfg.interface.addresses {
            if let Err(e) = add_address(nl, index, a.addr, a.prefix) {
                // IPv6 may be off on this machine; IPv6 routing waits for 7.7 anyway.
                if a.addr.is_ipv6() {
                    eprintln!("gated: {iface}: not adding {a}: {e}");
                    continue;
                }
                return Err(io::Error::new(e.kind(), format!("can't add {a} to {iface}: {e}")));
            }
        }
        sysctl(iface, "rp_filter", "2")?;
        sysctl(iface, "route_localnet", "1")?;
        // The kernel opens the listening port only now, so a taken one fails here.
        set_up(nl, index, cfg.interface.mtu).map_err(|e| io::Error::new(e.kind(), format!("can't bring {iface} up: {e}")))
    })();
    if result.is_err() {
        let _ = delete_link(nl, iface);
    }
    result.map(|()| index)
}

/// Waits until some peer of `index` has a handshake newer than `since`.
pub fn await_handshake(wg: &mut Wg, index: u32, since: std::time::SystemTime, timeout: Duration) -> io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        let dev = wg.get_device(index)?;
        if dev.peers.iter().any(|p| p.last_handshake.is_some_and(|t| t >= since)) {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ---- The driver ------------------------------------------------------------------

fn has_tunnel(kind: RouteType) -> bool {
    matches!(kind, RouteType::Wg | RouteType::Proton)
}

pub struct TunnelDriver {
    uid: u32,
    slots: Arc<SlotTable>,
    stats: Arc<Stats>,
    configs: ConfigStore,
    ticks: Mutex<Ticks>,
    /// Route id → interface, for the routes this driver brought up.
    up: Mutex<HashMap<String, String>>,
    handshake_timeout: Duration,
}

impl TunnelDriver {
    pub fn new(uid: u32, slots: Arc<SlotTable>, stats: Arc<Stats>, configs: ConfigStore) -> Self {
        TunnelDriver { uid, slots, stats, configs, ticks: Mutex::default(), up: Mutex::default(), handshake_timeout: HANDSHAKE_TIMEOUT }
    }

    /// For tests: give up on a handshake sooner.
    pub fn with_handshake_timeout(mut self, t: Duration) -> Self {
        self.handshake_timeout = t;
        self
    }

    fn up(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.up.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn config(&self, route: &Route) -> Result<WgConfig, (ErrorKind, String)> {
        let text = self
            .configs
            .load(&route.id)
            .map_err(|e| (ErrorKind::Config, format!("Can't read this route's config: {e}")))?
            .ok_or((ErrorKind::Config, "No config imported: delete this route and add it again with a .conf file".to_string()))?;
        wgconf::parse(&text).map_err(|e| (ErrorKind::Config, format!("The stored config is damaged: {e}")))
    }

    fn connect_wg(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        let cfg = self.config(route)?;
        let net = |e: io::Error| (ErrorKind::Network, e.to_string());
        let dev = device_config(&cfg, resolve).map_err(net)?;
        let slot = self.slots.slot(self.uid, &route.id).map_err(|e| (ErrorKind::Config, e.to_string()))?;
        let iface = tunnel_iface(slot);
        let mut nl = Netlink::open().map_err(net)?;
        let mut wg = Wg::open().map_err(|e| (ErrorKind::Config, e.to_string()))?;
        let started = Instant::now();
        let since = std::time::SystemTime::now() - Duration::from_secs(1);
        let index = bring_up(&mut nl, &mut wg, &iface, &cfg, &dev).map_err(net)?;
        self.up().insert(route.id.clone(), iface.clone());
        match await_handshake(&mut wg, index, since, self.handshake_timeout) {
            Ok(true) => Ok(Connected { latency: started.elapsed().as_millis().max(1) as u32, dns: None }),
            result => {
                self.up().remove(&route.id);
                let _ = delete_link(&mut nl, &iface);
                Err(match result {
                    Err(e) => net(e),
                    _ => (ErrorKind::Network, format!("No answer from {} within {} s", cfg.server(), self.handshake_timeout.as_secs())),
                })
            }
        }
    }
}

impl Driver for TunnelDriver {
    fn connect(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        match route.kind {
            RouteType::Direct => Ok(Connected { latency: 1, dns: None }),
            RouteType::Wg | RouteType::Proton => self.connect_wg(route),
            RouteType::Ovpn => Err((ErrorKind::Config, "OpenVPN routes aren't supported yet".into())),
            RouteType::Tor => Err((ErrorKind::Config, "Tor routes aren't supported yet".into())),
        }
    }

    fn disconnect(&self, route: &Route) {
        if !has_tunnel(route.kind) {
            return;
        }
        self.up().remove(&route.id);
        // The interface is named after the slot, whether or not this driver made it.
        let Some(slot) = self.slots.get(self.uid, &route.id) else { return };
        match Netlink::open().and_then(|mut nl| delete_link(&mut nl, &tunnel_iface(slot))) {
            Ok(()) => {}
            Err(e) => eprintln!("gated: couldn't remove {}: {e}", tunnel_iface(slot)),
        }
    }

    fn rates(&self, routes: &[Route], _load: &HashMap<String, usize>) -> HashMap<String, f64> {
        let totals = self.stats.totals();
        let per_route = routes.iter().map(|r| {
            let bytes = self.slots.get(self.uid, &r.id).and_then(|s| totals.get(&s).copied()).unwrap_or(0);
            (r.id.clone(), bytes)
        });
        self.ticks.lock().unwrap_or_else(|e| e.into_inner()).kb(per_route.collect::<Vec<_>>())
    }

    fn blocked_attempts(&self, _blocked: &[&App]) -> Vec<String> {
        vec![] // 6.2
    }

    fn app_changes(&self, _apps: &[App]) -> Vec<(String, bool)> {
        vec![] // the cgroup watcher (4.4) reports apps
    }

    fn dropped(&self, routes: &[Route]) -> Vec<(String, ErrorKind, String)> {
        let mut up = self.up();
        let lost: Vec<String> = routes
            .iter()
            .filter(|r| r.status == RouteStatus::Up && has_tunnel(r.kind))
            .filter(|r| up.get(&r.id).is_none_or(|iface| index_of(iface).is_none()))
            .map(|r| r.id.clone())
            .collect();
        for id in &lost {
            up.remove(id);
        }
        lost.into_iter().map(|id| (id, ErrorKind::Network, "Connection lost".to_string())).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_prefer_ipv4_but_take_ipv6() {
        assert_eq!(resolve("127.0.0.1", 51820).unwrap(), "127.0.0.1:51820".parse().unwrap());
        assert_eq!(resolve("::1", 443).unwrap(), "[::1]:443".parse().unwrap(), "IPv6 when that's all there is");
    }

    #[test]
    fn device_config_from_a_parsed_file() {
        let text = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.2.0.2/32\nListenPort = 51000\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0\nEndpoint = vpn.example.com:51820\nPersistentKeepalive = 15\n";
        let cfg = wgconf::parse(text).unwrap();
        let dev = device_config(&cfg, |host, port| {
            assert_eq!(host, "vpn.example.com");
            Ok(SocketAddr::new("192.0.2.9".parse().unwrap(), port))
        })
        .unwrap();
        assert_eq!(dev.listen_port, Some(51000));
        assert_eq!(dev.peers[0].endpoint, Some("192.0.2.9:51820".parse().unwrap()));
        assert_eq!(dev.peers[0].keepalive, 15, "the config's own keepalive wins");
        let e = device_config(&cfg, |_, _| Err(io::Error::other("no DNS"))).err().unwrap();
        assert_eq!(e.to_string(), "can't find the server vpn.example.com: no DNS");
    }
}
