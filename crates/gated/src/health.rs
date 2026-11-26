//! Is a tunnel still working? (roadmap 5.3)
//!
//! An Up WireGuard interface says little: WireGuard is silent, and a dead
//! server looks the same as an idle one until keys expire. So each tunnel
//! gets a check every few seconds:
//!
//! - **A probe through the tunnel:** a DNS query to the tunnel's own DNS
//!   server, from a socket bound to the tunnel interface. Any answer, even
//!   an error, means the server end works; its round trip is the latency
//!   the card shows.
//! - **Traffic from the server:** received bytes growing also count as
//!   alive, so a busy tunnel whose resolver drops a query isn't marked Down.
//! - **Handshake age:** WireGuard renews keys every 2 minutes while there's
//!   traffic (the keepalive makes sure there is) and rejects them after 3.
//!   A handshake older than [`HealthConfig::handshake_stale`] means the
//!   tunnel can't carry anything.
//!
//! With no sign of life for [`HealthConfig::down_after`], the route goes
//! Down (a network error: it retries with backoff, decision 3). A config
//! without a DNS server can't be probed; only the handshake age applies.
//!
//! The decision ([`Health`]) is pure, so it's tested without a network.

use crate::ruleset::TUNNEL_MARK;
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthConfig {
    /// How often to look.
    pub probe_every: Duration,
    /// No sign of life for this long: Down.
    pub down_after: Duration,
    /// A handshake older than this: Down. WireGuard rejects keys after 180 s.
    pub handshake_stale: Duration,
}

impl Default for HealthConfig {
    fn default() -> Self {
        HealthConfig { probe_every: Duration::from_secs(5), down_after: Duration::from_secs(15), handshake_stale: Duration::from_secs(190) }
    }
}

impl HealthConfig {
    /// For tests: down after `down_after`, looking three times as often.
    pub fn quick(down_after: Duration) -> Self {
        HealthConfig { probe_every: (down_after / 3).max(Duration::from_millis(100)), down_after, ..HealthConfig::default() }
    }
}

/// One look at a tunnel.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub at: Instant,
    /// Bytes received from all peers so far.
    pub rx_bytes: u64,
    /// Since the newest handshake; `None` if there's never been one.
    pub handshake_age: Option<Duration>,
    /// The probe's round trip; `None` if it got no answer or there's nothing
    /// to probe.
    pub probe: Option<Duration>,
}

/// What's known about one tunnel since it came up.
#[derive(Clone, Debug)]
pub struct Health {
    cfg: HealthConfig,
    /// The server, for messages (`185.177.124.84:51820`).
    server: String,
    /// Whether there's a DNS server to probe.
    probing: bool,
    last_alive: Instant,
    last_rx: u64,
    /// The latest probe's round trip, in ms.
    pub latency: Option<u32>,
}

impl Health {
    /// Starts counting when the tunnel came up (its first handshake).
    pub fn new(cfg: HealthConfig, server: String, probing: bool, up_at: Instant, rx_bytes: u64) -> Health {
        Health { cfg, server, probing, last_alive: up_at, last_rx: rx_bytes, latency: None }
    }

    /// Takes in a look; returns why the tunnel is down, if it is.
    pub fn observe(&mut self, s: Sample) -> Option<String> {
        if s.rx_bytes > self.last_rx {
            self.last_alive = s.at;
        }
        self.last_rx = s.rx_bytes;
        if let Some(rtt) = s.probe {
            self.last_alive = s.at;
            self.latency = Some(rtt.as_millis().clamp(1, u32::MAX as u128) as u32);
        }
        let secs = |d: Duration| d.as_secs();
        match s.handshake_age {
            Some(age) if age > self.cfg.handshake_stale => {
                return Some(format!("No handshake with {} for {} s", self.server, secs(age)));
            }
            None if s.at.duration_since(self.last_alive) > self.cfg.handshake_stale => {
                return Some(format!("No handshake with {}", self.server));
            }
            _ => {}
        }
        let quiet = s.at.duration_since(self.last_alive);
        (self.probing && quiet > self.cfg.down_after).then(|| format!("No answer from {} for {} s", self.server, secs(quiet).max(secs(self.cfg.down_after))))
    }
}

// ---- The probe ---------------------------------------------------------------

/// A DNS query for the root's NS records: tiny, and any resolver answers it.
fn query(id: u16) -> [u8; 17] {
    let [a, b] = id.to_be_bytes();
    // Header: id, flags (recursion desired), 1 question; then ".", NS, IN.
    [a, b, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1]
}

/// Whether `reply` answers query `id`: same id, the response bit set.
fn answers(reply: &[u8], id: u16) -> bool {
    reply.len() >= 12 && reply[..2] == id.to_be_bytes() && reply[2] & 0x80 != 0
}

/// Sends one DNS query to `server` through interface `iface` and times the
/// answer. The socket is bound to the interface (so it can only go through
/// the tunnel) and carries the tunnel mark (so Gate's own rules don't
/// re-route it by gated's cgroup).
pub fn probe(iface: &str, server: IpAddr, timeout: Duration) -> io::Result<Option<Duration>> {
    use nix::sys::socket::{setsockopt, sockopt};
    let bind: SocketAddr = if server.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
    let sock = UdpSocket::bind(bind)?;
    setsockopt(&sock.as_fd(), sockopt::BindToDevice, &std::ffi::OsString::from(iface)).map_err(io::Error::from)?;
    setsockopt(&sock.as_fd(), sockopt::Mark, &TUNNEL_MARK).map_err(io::Error::from)?;
    sock.connect((server, 53))?;
    // Not a secret (the tunnel carries it); it only has to tell this answer from stray ones.
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    let id = (nanos ^ (nanos >> 16)) as u16;
    let started = Instant::now();
    sock.send(&query(id))?;
    let mut buf = [0u8; 512];
    loop {
        let left = timeout.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Ok(None);
        }
        sock.set_read_timeout(Some(left))?;
        match sock.recv(&mut buf) {
            Ok(n) if answers(&buf[..n], id) => return Ok(Some(started.elapsed())),
            Ok(_) => continue, // something else; keep waiting
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Ok(None),
            // ICMP unreachable from the far end: it's there, just not serving DNS.
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => return Ok(Some(started.elapsed())),
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: u64 = 1;

    fn cfg() -> HealthConfig {
        HealthConfig::default()
    }

    fn at(t0: Instant, secs: u64) -> Instant {
        t0 + Duration::from_secs(secs)
    }

    fn look(t0: Instant, secs: u64, rx: u64, hs: u64, probe_ms: Option<u64>) -> Sample {
        Sample { at: at(t0, secs), rx_bytes: rx, handshake_age: Some(Duration::from_secs(hs)), probe: probe_ms.map(Duration::from_millis) }
    }

    #[test]
    fn answers_keep_it_up_and_give_the_latency() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "192.0.2.1:51820".into(), true, t0, 0);
        for i in 1..20 {
            assert_eq!(h.observe(look(t0, i * 5, 0, 10, Some(30 + i))), None);
        }
        assert_eq!(h.latency, Some(49));
    }

    #[test]
    fn no_answers_for_15_s_is_down() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "192.0.2.1:51820".into(), true, t0, 0);
        assert_eq!(h.observe(look(t0, 5, 0, 5, Some(20))), None);
        assert_eq!(h.observe(look(t0, 10, 0, 10, None)), None);
        assert_eq!(h.observe(look(t0, 20, 0, 20, None)), None, "15 s since the last answer, not more");
        assert_eq!(h.observe(look(t0, 21, 0, 21, None)).as_deref(), Some("No answer from 192.0.2.1:51820 for 16 s"));
        assert_eq!(h.latency, Some(20), "the last measured latency stays");
    }

    #[test]
    fn traffic_from_the_server_counts_as_alive() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "s".into(), true, t0, 1000);
        // The resolver stops answering, but data keeps arriving.
        for i in 1..10 {
            assert_eq!(h.observe(look(t0, i * 5, 1000 + i * 500, 30, None)), None);
        }
        // Then nothing at all.
        assert_eq!(h.observe(look(t0, 60, 5500, 30, None)), None);
        assert!(h.observe(look(t0, 61, 5500, 30, None)).is_some());
    }

    #[test]
    fn a_stale_handshake_is_down_even_with_answers() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "s".into(), true, t0, 0);
        assert_eq!(h.observe(look(t0, 5, 0, 190, Some(10))), None);
        assert_eq!(h.observe(look(t0, 10, 0, 191, Some(10))).as_deref(), Some("No handshake with s for 191 s"));
    }

    #[test]
    fn without_a_dns_server_only_the_handshake_counts() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "s".into(), false, t0, 0);
        // Idle for minutes: fine, as long as handshakes renew.
        assert_eq!(h.observe(look(t0, 600, 0, 120, None)), None);
        assert!(h.observe(look(t0, 605, 0, 200, None)).is_some());
        assert_eq!(h.latency, None);
    }

    #[test]
    fn never_a_handshake() {
        let t0 = Instant::now();
        let mut h = Health::new(cfg(), "s".into(), false, t0, 0);
        let none = |secs| Sample { at: at(t0, secs), rx_bytes: 0, handshake_age: None, probe: None };
        assert_eq!(h.observe(none(100)), None);
        assert_eq!(h.observe(none(191)).as_deref(), Some("No handshake with s"));
    }

    #[test]
    fn quick_settings_for_tests() {
        let q = HealthConfig::quick(Duration::from_secs(3 * S));
        assert_eq!((q.probe_every, q.down_after), (Duration::from_secs(1), Duration::from_secs(3)));
        assert_eq!(HealthConfig::quick(Duration::from_millis(30)).probe_every, Duration::from_millis(100));
    }

    #[test]
    fn dns_query_and_answers() {
        let q = query(0xbeef);
        assert_eq!(&q[..2], &[0xbe, 0xef]);
        assert_eq!(&q[4..6], &[0, 1], "one question");
        assert_eq!(&q[12..], &[0, 0, 2, 0, 1], "root, NS, IN");
        let mut reply = q.to_vec();
        assert!(!answers(&reply, 0xbeef), "a query isn't an answer");
        reply[2] |= 0x80;
        assert!(answers(&reply, 0xbeef));
        assert!(!answers(&reply, 0xbeee), "another query's answer");
        assert!(!answers(&reply[..11], 0xbeef));
    }
}
