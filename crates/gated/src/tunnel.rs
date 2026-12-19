//! Real tunnels (roadmap 5.2): kernel WireGuard for WireGuard and Proton
//! routes, and openvpn for OpenVPN routes (7.2, [`crate::ovpn`]).
//! `gated --enforce` without `--fake-tunnels`.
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
//! `fwmark`), so they leave through the main table even though they still
//! point at the app's socket, and so look like the app's traffic, to the
//! cgroup match.
//!
//! Disconnecting deletes the interface; the kernel drops its routes and the
//! table's blackhole is what's left. An interface that vanishes (deleted
//! by hand, the module unloaded) shows up in [`Driver::dropped`].

use crate::enforce::SlotTable;
use crate::genl::{DeviceConfig, PeerConfig, Wg};
use crate::health::{self, Health, HealthConfig, Sample};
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

/// WireGuard and tun (OpenVPN, 7.2) links named `gate-…`, as (index, name).
pub fn gate_links(nl: &mut Netlink) -> io::Result<Vec<(u32, String)>> {
    let mut out = vec![];
    for msg in nl.dump(RouteNetlinkMessage::GetLink(LinkMessage::default()))? {
        let RouteNetlinkMessage::NewLink(l) = msg else { continue };
        let name = l.attributes.iter().find_map(|a| match a {
            LinkAttribute::IfName(n) => Some(n.clone()),
            _ => None,
        });
        let wireguard = l.attributes.iter().any(|a| match a {
            LinkAttribute::LinkInfo(infos) => infos.iter().any(|i| matches!(i, LinkInfo::Kind(InfoKind::Wireguard | InfoKind::Tun))),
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

/// Removes Gate's WireGuard and tun interfaces left by an earlier gated (a
/// crash, `kill -9`): their routes reconnect from scratch. (An openvpn dies
/// with gated and its tun device with it; this catches the rest.) Fake
/// tunnels (veth) are left alone. Returns the names removed.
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

pub(crate) fn add_address(nl: &mut Netlink, index: u32, addr: IpAddr, prefix: u8) -> io::Result<()> {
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

pub(crate) fn set_up(nl: &mut Netlink, index: u32, mtu: Option<u16>) -> io::Result<()> {
    let mut m = link_msg(index);
    m.header.flags = LinkFlags::Up;
    m.header.change_mask = LinkFlags::Up;
    if let Some(mtu) = mtu {
        m.attributes.push(LinkAttribute::Mtu(mtu as u32));
    }
    nl.request(RouteNetlinkMessage::SetLink(m), 0)
}

pub(crate) fn sysctl(iface: &str, key: &str, value: &str) -> io::Result<()> {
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
                // IPv6 may be off on this machine: without the address,
                // routing keeps the route's IPv6 blackholed (7.7).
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

/// Routes with something of their own to bring up and watch: a tunnel
/// device, or a tor (7.4).
fn has_tunnel(kind: RouteType) -> bool {
    matches!(kind, RouteType::Wg | RouteType::Proton | RouteType::Ovpn | RouteType::Tor)
}

/// What the health thread found (5.3).
#[derive(Default)]
struct Status {
    latency: Option<u32>,
    /// Why the tunnel is down, once it is.
    failure: Option<String>,
}

/// A tunnel this driver brought up, and what its health thread found.
struct Tunnel {
    iface: String,
    index: u32,
    status: Arc<Mutex<Status>>,
    /// The openvpn behind an OpenVPN route's tunnel (7.2); dropping it
    /// stops openvpn, and the device goes with it.
    ovpn: Option<crate::ovpn::Session>,
    /// A Tor route's tor (7.4): no device of its own; dropping it stops tor.
    tor: Option<crate::tor::Session>,
}

impl Tunnel {
    fn failure(&self) -> Option<String> {
        if let Some(t) = &self.tor {
            return t.failure.lock().unwrap_or_else(|e| e.into_inner()).clone();
        }
        match &self.ovpn {
            Some(s) => s.failure.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            None => self.status.lock().unwrap_or_else(|e| e.into_inner()).failure.clone(),
        }
    }

    /// Its device is gone or was re-created by someone else (a new index).
    /// A tor has none.
    fn device_lost(&self) -> bool {
        self.tor.is_none() && index_of(&self.iface) != Some(self.index)
    }

    fn latency(&self) -> Option<u32> {
        match &self.ovpn {
            Some(s) => *s.latency.lock().unwrap_or_else(|e| e.into_inner()),
            None => self.status.lock().unwrap_or_else(|e| e.into_inner()).latency,
        }
    }
}

/// Watches tunnel `index` until it fails or its interface is gone.
/// Disconnecting and reconnecting both delete the interface (a rebuilt one
/// has a new index), so that's also how the thread ends.
fn watch(iface: String, index: u32, mut health: Health, cfg: HealthConfig, target: Option<IpAddr>, status: Arc<Mutex<Status>>) {
    std::thread::spawn(move || {
        let Ok(mut wg) = Wg::open() else { return };
        loop {
            std::thread::sleep(cfg.probe_every);
            // Gone (deleted, re-created): `dropped` notices by its index.
            let Ok(dev) = wg.get_device(index) else { return };
            let probe = target.and_then(|t| health::probe(&iface, t, cfg.probe_every.min(Duration::from_secs(2))).ok().flatten());
            let sample = Sample {
                at: Instant::now(),
                handshake_age: dev.peers.iter().filter_map(|p| p.last_handshake?.elapsed().ok()).min(),
                probe,
            };
            let failure = health.observe(sample);
            let mut s = status.lock().unwrap_or_else(|e| e.into_inner());
            s.latency = health.latency;
            if failure.is_some() {
                s.failure = failure;
                return;
            }
        }
    });
}

pub struct TunnelDriver {
    uid: u32,
    slots: Arc<SlotTable>,
    stats: Arc<Stats>,
    configs: ConfigStore,
    ticks: Mutex<Ticks>,
    /// Route id → the tunnel this driver brought up for it.
    up: Mutex<HashMap<String, Tunnel>>,
    handshake_timeout: Duration,
    health: HealthConfig,
    /// Blocked apps' attempts (6.2); none without it.
    attempts: Option<crate::attempts::Watch>,
    ovpn: crate::ovpn::OvpnSetup,
    tor: crate::tor::TorSetup,
}

impl TunnelDriver {
    pub fn new(uid: u32, slots: Arc<SlotTable>, stats: Arc<Stats>, configs: ConfigStore) -> Self {
        TunnelDriver {
            uid,
            slots,
            stats,
            configs,
            ticks: Mutex::default(),
            up: Mutex::default(),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            health: HealthConfig::default(),
            attempts: None,
            ovpn: crate::ovpn::OvpnSetup::new("/run/gate/ovpn".into()),
            tor: crate::tor::TorSetup::new("/run/gate/tor".into(), "/var/lib/gate-tor".into()),
        }
    }

    /// Where tor is, who it runs as, where its files go (7.4).
    pub fn with_tor(mut self, setup: crate::tor::TorSetup) -> Self {
        self.tor = setup;
        self
    }

    /// Where openvpn is and where its files go (7.2).
    pub fn with_ovpn(mut self, setup: crate::ovpn::OvpnSetup) -> Self {
        self.ovpn = setup;
        self
    }

    /// Reports blocked apps' attempts from the ruleset's counts (6.2).
    pub fn with_attempts(mut self, w: crate::attempts::Watch) -> Self {
        self.attempts = Some(w);
        self
    }

    /// How quickly a dead tunnel counts as Down (tests make it quick).
    pub fn with_health(mut self, h: HealthConfig) -> Self {
        self.health = h;
        self
    }

    /// For tests: give up on a handshake sooner.
    pub fn with_handshake_timeout(mut self, t: Duration) -> Self {
        self.handshake_timeout = t;
        self
    }

    fn up(&self) -> std::sync::MutexGuard<'_, HashMap<String, Tunnel>> {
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
        // A reconnect replaces the old tunnel (bring_up deletes its interface).
        self.up().remove(&route.id);
        let index = bring_up(&mut nl, &mut wg, &iface, &cfg, &dev).map_err(net)?;
        match await_handshake(&mut wg, index, since, self.handshake_timeout) {
            Ok(true) => {
                let status = Arc::new(Mutex::new(Status::default()));
                // Probe the tunnel's own DNS server, if the config names one.
                let target = cfg.interface.dns.first().copied();
                let health = Health::new(self.health, cfg.server().to_string(), Instant::now());
                watch(iface.clone(), index, health, self.health, target, Arc::clone(&status));
                self.up().insert(route.id.clone(), Tunnel { iface, index, status, ovpn: None, tor: None });
                Ok(Connected { latency: started.elapsed().as_millis().max(1) as u32, dns: None, ..Default::default() })
            }
            result => {
                let _ = delete_link(&mut nl, &iface);
                Err(match result {
                    Err(e) => net(e),
                    _ => (ErrorKind::Network, format!("No answer from {} within {} s", cfg.server(), self.handshake_timeout.as_secs())),
                })
            }
        }
    }
}

impl TunnelDriver {
    /// An OpenVPN route (7.2): the stored profile, checked and rebuilt
    /// again (gated never trusts what's on disk more than what came over
    /// the socket), and its credentials.
    fn connect_ovpn(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        let text = self
            .configs
            .load(&route.id)
            .map_err(|e| (ErrorKind::Config, format!("Can't read this route's profile: {e}")))?
            .ok_or((ErrorKind::Config, "No profile imported: delete this route and add it again with an .ovpn file".to_string()))?;
        let profile = gate_core::ovpnconf::parse(&text).map_err(|e| (ErrorKind::Config, format!("The stored profile can't be used: {e}")))?;
        let creds = self.configs.load_credentials(&route.id).map_err(|e| (ErrorKind::Auth, format!("Can't read the stored username and password ({e}): enter them again")))?;
        let slot = self.slots.slot(self.uid, &route.id).map_err(|e| (ErrorKind::Config, e.to_string()))?;
        let iface = tunnel_iface(slot);
        // A reconnect replaces the old one: stopping its openvpn removes its device.
        self.up().remove(&route.id);
        if let Ok(mut nl) = Netlink::open() {
            let _ = delete_link(&mut nl, &iface);
        }
        let started = Instant::now();
        let session = crate::ovpn::connect(&self.ovpn, &profile, creds.as_ref(), &iface)?;
        crate::ovpn::watch_health(&session, self.health, profile.server());
        let dns = session.dns.clone();
        let tunnel = Tunnel { iface, index: session.index, status: Arc::default(), ovpn: Some(session), tor: None };
        self.up().insert(route.id.clone(), tunnel);
        Ok(Connected { latency: started.elapsed().as_millis().max(1) as u32, dns, ..Default::default() })
    }
}

impl TunnelDriver {
    /// A Tor route (7.4): its own tor, Up once bootstrapped. The ports it
    /// picked go to the engine, and from there into the ruleset.
    fn connect_tor(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        let slot = self.slots.slot(self.uid, &route.id).map_err(|e| (ErrorKind::Config, e.to_string()))?;
        // A reconnect replaces the old tor (dropping it stops it).
        self.up().remove(&route.id);
        let started = Instant::now();
        let session = crate::tor::connect(&self.tor, self.uid, &route.id, slot.0)?;
        let ports = session.ports;
        let tunnel = Tunnel { iface: String::new(), index: 0, status: Arc::default(), ovpn: None, tor: Some(session) };
        self.up().insert(route.id.clone(), tunnel);
        Ok(Connected { latency: started.elapsed().as_millis().max(1) as u32, dns: Some(format!("127.0.0.1:{}", ports.dns)), trans_port: Some(ports.trans) })
    }
}

impl Driver for TunnelDriver {
    fn connect(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        match route.kind {
            // No tunnel: nothing to bring up or measure (the UI shows no latency for Direct).
            RouteType::Direct => Ok(Connected { latency: 1, dns: None, ..Default::default() }),
            RouteType::Wg | RouteType::Proton => self.connect_wg(route),
            RouteType::Ovpn => self.connect_ovpn(route),
            RouteType::Tor => self.connect_tor(route),
        }
    }

    fn disconnect(&self, route: &Route) {
        if !has_tunnel(route.kind) {
            return;
        }
        // Dropping an OpenVPN tunnel stops its openvpn first.
        let gone = self.up().remove(&route.id);
        drop(gone);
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

    fn blocked_attempts(&self, blocked: &[&App]) -> Vec<String> {
        self.attempts.as_ref().map_or_else(Vec::new, |w| w.blocked_attempts(blocked))
    }

    fn app_changes(&self, _apps: &[App]) -> Vec<(String, bool)> {
        vec![] // the cgroup watcher (4.4) reports apps
    }

    fn dropped(&self, routes: &[Route]) -> Vec<(String, ErrorKind, String)> {
        let mut up = self.up();
        let mut lost = vec![];
        for r in routes.iter().filter(|r| r.status == RouteStatus::Up && has_tunnel(r.kind)) {
            let why = match up.get(&r.id) {
                // Gone, or re-created by someone else (a new index).
                None => Some("Connection lost".to_string()),
                Some(t) if t.device_lost() => Some("Connection lost".to_string()),
                Some(t) => t.failure(),
            };
            if let Some(msg) = why {
                // A WireGuard interface stays until the reconnect rebuilds
                // it; the route's apps already use their fallback (or are
                // blocked). An openvpn is stopped now, so it can't come
                // back on its own.
                up.remove(&r.id);
                lost.push((r.id.clone(), ErrorKind::Network, msg));
            }
        }
        lost
    }

    fn latencies(&self, routes: &[Route]) -> HashMap<String, u32> {
        // Only Up routes take a latency (Engine::set_latency).
        let up = self.up();
        routes
            .iter()
            .filter_map(|r| Some((r.id.clone(), up.get(&r.id)?.latency()?)))
            .collect()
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
