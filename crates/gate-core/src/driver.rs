//! The seam between Gate's rules and the operating system.
//!
//! `MockDriver` fakes the network side, as the design prototype does. The real
//! driver will be the client side of the connection to the privileged `gated`
//! helper (decision 2), which owns nftables, policy routing and the tunnels.

use crate::model::{App, AppKind, ErrorKind, Route, RouteType};

/// A tunnel that came up.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Connected {
    pub latency: u32,
    /// DNS server the tunnel pushed while connecting (OpenVPN), or tor's
    /// DNSPort (Tor), if any.
    pub dns: Option<String>,
    /// Tor's TransPort on 127.0.0.1, where a Tor route's TCP is redirected
    /// (7.4). Tor routes only.
    pub trans_port: Option<u16>,
}
use rand::Rng;
use std::collections::HashMap;
use std::thread;
use std::time::Duration;

pub trait Driver: Send + Sync + 'static {
    /// Brings a tunnel up. Blocks until it is up or has failed, so call it off the
    /// main thread. Returns the measured latency and any pushed DNS server, or why it failed.
    fn connect(&self, route: &Route) -> Result<Connected, (ErrorKind, String)>;

    fn disconnect(&self, route: &Route);

    /// Current throughput in KB/s for each route, given how many running apps it carries.
    fn rates(&self, routes: &[Route], load: &HashMap<String, usize>) -> HashMap<String, f64>;

    /// Ids of blocked, running apps that tried to connect since the last call.
    fn blocked_attempts(&self, blocked: &[&App]) -> Vec<String>;

    /// Ids of apps that started or stopped since the last call (systemd
    /// `UnitNew` / `UnitRemoved` in the real driver, decision 1).
    fn app_changes(&self, apps: &[App]) -> Vec<(String, bool)>;

    /// Up routes whose tunnel dropped since the last call, with the reason.
    fn dropped(&self, routes: &[Route]) -> Vec<(String, ErrorKind, String)>;

    /// The latest measured latency (ms) of Up routes, where there's a new
    /// one (5.3). Drivers that only know it at connect time return none.
    fn latencies(&self, _routes: &[Route]) -> HashMap<String, u32> {
        HashMap::new()
    }
}

pub struct MockDriver;

impl MockDriver {
    fn profile(kind: RouteType) -> (u32, f64) {
        // (typical latency ms, base throughput KB/s)
        match kind {
            RouteType::Direct => (6, 2400.0),
            RouteType::Wg => (20, 650.0),
            RouteType::Ovpn => (34, 420.0),
            RouteType::Proton => (41, 1500.0),
            RouteType::Tor => (310, 110.0),
        }
    }
}

impl Driver for MockDriver {
    fn connect(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        // Connecting takes 1.5 s. The sample work VPN is flaky, so retry with
        // backoff and the 10 s switch-back window can be seen in action.
        thread::sleep(Duration::from_millis(1500));
        let mut rng = rand::thread_rng();
        if route.server.ends_with(".work.lan") && rng.gen_bool(0.6) {
            return Err((ErrorKind::Network, "Server unreachable".into()));
        }
        let (ms, _) = Self::profile(route.kind);
        let latency = (ms as f64 * rng.gen_range(0.85..1.25)).round() as u32;
        // OpenVPN servers push their DNS server on connect; tor's DNSPort is
        // learned on connect too, as gated does (without it the mock's Tor
        // showed "no DNS server" once it came up, 8.2's check).
        Ok(match route.kind {
            RouteType::Ovpn => Connected { latency, dns: Some("10.8.0.1".into()), ..Default::default() },
            RouteType::Tor => Connected { latency, dns: Some("127.0.0.1:9053".into()), trans_port: Some(9040) },
            _ => Connected { latency, ..Default::default() },
        })
    }

    fn disconnect(&self, _route: &Route) {}

    fn rates(&self, routes: &[Route], load: &HashMap<String, usize>) -> HashMap<String, f64> {
        let mut rng = rand::thread_rng();
        routes
            .iter()
            .map(|r| {
                let n = *load.get(&r.id).unwrap_or(&0) as f64;
                let (_, base) = Self::profile(r.kind);
                let rate = if n > 0.0 { base * (n / 3.0) * rng.gen_range(0.55..1.45) } else { 0.0 };
                (r.id.clone(), rate)
            })
            .collect()
    }

    fn blocked_attempts(&self, blocked: &[&App]) -> Vec<String> {
        let mut rng = rand::thread_rng();
        if blocked.is_empty() || !rng.gen_bool(0.18) {
            return vec![];
        }
        vec![blocked[rng.gen_range(0..blocked.len())].id.clone()]
    }

    fn app_changes(&self, apps: &[App]) -> Vec<(String, bool)> {
        // Every ~20 s a desktop app or CLI tool starts or quits. Services keep running.
        let mut rng = rand::thread_rng();
        let candidates: Vec<&App> = apps.iter().filter(|a| a.kind != AppKind::Service).collect();
        if candidates.is_empty() || !rng.gen_bool(0.05) {
            return vec![];
        }
        let a = candidates[rng.gen_range(0..candidates.len())];
        vec![(a.id.clone(), !a.running)]
    }

    fn dropped(&self, routes: &[Route]) -> Vec<(String, ErrorKind, String)> {
        // The flaky work VPN drops about once every two minutes while up.
        let mut rng = rand::thread_rng();
        routes
            .iter()
            .filter(|r| r.status == crate::model::RouteStatus::Up && r.server.ends_with(".work.lan"))
            .filter(|_| rng.gen_bool(0.008))
            .map(|r| (r.id.clone(), ErrorKind::Network, "Connection lost".to_string()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample::sample_engine;

    #[test]
    fn mock_tor_learns_its_dns_on_connect_like_gated() {
        let snap = sample_engine().snapshot(0);
        let tor = snap.routes.iter().find(|r| r.kind == RouteType::Tor).unwrap();
        let c = MockDriver.connect(tor).unwrap();
        assert_eq!(c.dns.as_deref(), Some("127.0.0.1:9053"));
        assert_eq!(c.trans_port, Some(9040));
    }
}
