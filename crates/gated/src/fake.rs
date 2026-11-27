//! Fake tunnels (roadmap 3.4): exercise the kernel side end to end without
//! a VPN, as the spikes did. `gated --enforce --fake-tunnels` only.
//!
//! A route's "tunnel" is a veth pair: `gate-<slot>` on the host, `eth0` in a
//! network namespace held by a child process (`gated --fake-far-end`). That
//! child is a tiny fake internet: every IPv4 address in it is local (AnyIP),
//! and it answers
//! - HTTP on port 80 with `<its name> <client address>`,
//! - a line echo on port 7, each line prefixed with its name,
//! - a sink on port 9 (discard: reads and drops everything), and on port 19
//!   a source: send `N\n`, get N bytes back (for counting traffic, 3.5),
//! - DNS on port 53 (UDP and TCP): every A query gets its own address,
//!
//! so an answer tells which tunnel carried the request. The child's stdin is a
//! pipe from gated: when gated goes away, even by `kill -9`, it exits, its
//! namespace and the veth pair vanish, and the kernel drops the tunnel's
//! routes. Exactly what a dead VPN looks like to the rest of Gate.
//!
//! Addresses: one /31 per slot in 198.18.0.0/15 (reserved for testing, and
//! clear of Tailscale's 100.64.0.0/10): the host side `198.18.0.0 + 2*slot`,
//! the far end the next one. The far end's address is the route's DNS server.
//!
//! This is a test fixture, so it builds interfaces with `ip`; gated's own
//! routing goes over netlink.

use crate::enforce::SlotTable;
use crate::routing::tunnel_iface;
use crate::stats::{Stats, Ticks};
use gate_core::driver::{Connected, Driver};
use gate_core::model::{App, ErrorKind, Route, RouteStatus, RouteType};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, ChildStdout, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;

/// The host and far-end addresses of a slot's tunnel.
pub fn addresses(slot: u16) -> (Ipv4Addr, Ipv4Addr) {
    let base = u32::from(Ipv4Addr::new(198, 18, 0, 0)) + 2 * slot as u32;
    (Ipv4Addr::from(base), Ipv4Addr::from(base + 1))
}

fn ip(args: &[&str]) -> io::Result<()> {
    let out = Command::new("ip").args(args).stdin(Stdio::null()).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("ip {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim())))
    }
}

/// Reads one line from the child, or fails after `timeout`.
fn read_line(rx: &mpsc::Receiver<String>, timeout: Duration) -> io::Result<String> {
    rx.recv_timeout(timeout).map_err(|_| io::Error::other("the fake far end didn't answer"))
}

fn lines(out: ChildStdout) -> mpsc::Receiver<String> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            if tx.send(line).is_err() {
                break;
            }
        }
    });
    rx
}

struct FarEnd {
    child: Child,
    iface: String,
}

impl Drop for FarEnd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        // The namespace's end goes with the child; make sure ours does too.
        let _ = ip(&["link", "del", &self.iface]);
    }
}

/// Starts a far end for `slot` and wires up the host side.
fn start(slot: u16) -> io::Result<(FarEnd, Ipv4Addr)> {
    let iface = tunnel_iface(crate::ruleset::Slot(slot));
    let (host, far) = addresses(slot);
    // Left over from an earlier gated, if any.
    let _ = ip(&["link", "del", &iface]);
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--fake-far-end", &iface, &format!("{far}/31"), &host.to_string()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let rx = lines(child.stdout.take().expect("piped"));
    let far_end = FarEnd { child, iface: iface.clone() };
    if read_line(&rx, Duration::from_secs(5))? != "netns" {
        return Err(io::Error::other("the fake far end failed to start"));
    }
    let pid = far_end.child.id().to_string();
    ip(&["link", "add", &iface, "type", "veth", "peer", "name", "eth0", "netns", &pid])?;
    ip(&["addr", "add", &format!("{host}/31"), "dev", &iface])?;
    // The spikes' interface rules (netroute 6, dnslan 1).
    for (key, value) in [("rp_filter", "2"), ("route_localnet", "1")] {
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{iface}/{key}"), value)?;
    }
    ip(&["link", "set", &iface, "up"])?;
    if read_line(&rx, Duration::from_secs(5))? != "up" {
        return Err(io::Error::other("the fake far end didn't come up"));
    }
    Ok((far_end, far))
}

/// A driver whose tunnels are fake far ends, one per route that has a tunnel.
pub struct FakeDriver {
    uid: u32,
    slots: Arc<SlotTable>,
    stats: Arc<Stats>,
    ticks: Mutex<Ticks>,
    tunnels: Mutex<HashMap<String, FarEnd>>,
    /// Blocked apps' attempts (6.2); none without it.
    attempts: Option<crate::attempts::Watch>,
}

impl FakeDriver {
    pub fn new(uid: u32, slots: Arc<SlotTable>, stats: Arc<Stats>) -> Self {
        FakeDriver { uid, slots, stats, ticks: Mutex::default(), tunnels: Mutex::default(), attempts: None }
    }

    /// Reports blocked apps' attempts from the ruleset's counts (6.2).
    pub fn with_attempts(mut self, w: crate::attempts::Watch) -> Self {
        self.attempts = Some(w);
        self
    }

    fn tunnels(&self) -> std::sync::MutexGuard<'_, HashMap<String, FarEnd>> {
        self.tunnels.lock().unwrap_or_else(|e| e.into_inner())
    }
}

fn has_tunnel(kind: RouteType) -> bool {
    // Direct uses the main table; Tor is redirected in nftables (decision 13).
    !matches!(kind, RouteType::Direct | RouteType::Tor)
}

impl Driver for FakeDriver {
    fn connect(&self, route: &Route) -> Result<Connected, (ErrorKind, String)> {
        if !has_tunnel(route.kind) {
            return Ok(Connected { latency: 1, dns: None, ..Default::default() });
        }
        self.tunnels().remove(&route.id); // a reconnect replaces the old one
        let slot = self.slots.slot(self.uid, &route.id).map_err(|e| (ErrorKind::Config, e.to_string()))?;
        let (far_end, far) = start(slot.0).map_err(|e| (ErrorKind::Network, e.to_string()))?;
        self.tunnels().insert(route.id.clone(), far_end);
        Ok(Connected { latency: 1, dns: Some(far.to_string()), ..Default::default() })
    }

    fn disconnect(&self, route: &Route) {
        self.tunnels().remove(&route.id);
    }

    /// Real bytes from Gate's counters (3.5): KB since the last tick.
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

    /// Running apps come from the cgroup tree (4.5), not the driver.
    fn app_changes(&self, _apps: &[App]) -> Vec<(String, bool)> {
        vec![]
    }

    /// A tunnel is lost when its far end exits or its interface goes away.
    fn dropped(&self, routes: &[Route]) -> Vec<(String, ErrorKind, String)> {
        let mut tunnels = self.tunnels();
        let lost: Vec<String> = routes
            .iter()
            .filter(|r| r.status == RouteStatus::Up && has_tunnel(r.kind))
            .filter(|r| match tunnels.get_mut(&r.id) {
                None => true,
                Some(t) => t.child.try_wait().ok().flatten().is_some() || nix::net::if_::if_nametoindex(t.iface.as_str()).is_err(),
            })
            .map(|r| r.id.clone())
            .collect();
        for id in &lost {
            tunnels.remove(id);
        }
        lost.into_iter().map(|id| (id, ErrorKind::Network, "Connection lost".to_string())).collect()
    }
}

// ---- The far end (a child process) ------------------------------------------

/// `gated --fake-far-end NAME ADDR/LEN PEER`: becomes a fake far end. Never returns.
pub fn far_end(args: &[String]) -> ! {
    let fail = |msg: String| -> ! {
        eprintln!("gated fake far end: {msg}");
        std::process::exit(1)
    };
    let [name, addr, peer] = args else { fail("usage: --fake-far-end NAME ADDR/LEN PEER".into()) };
    let far: Ipv4Addr = addr.split('/').next().and_then(|a| a.parse().ok()).unwrap_or_else(|| fail(format!("bad address {addr}")));
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).unwrap_or_else(|e| fail(format!("can't make a network namespace: {e}")));
    // gated moves our end of the veth pair in now.
    println!("netns");
    let _ = io::stdout().flush();
    for _ in 0..500 {
        if nix::net::if_::if_nametoindex("eth0").is_ok() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let peer_host = format!("{peer}/32");
    let setup = [
        vec!["link", "set", "lo", "up"],
        vec!["addr", "add", addr, "dev", "eth0"],
        vec!["link", "set", "eth0", "up"],
        vec!["route", "add", "default", "via", peer, "dev", "eth0"],
        // Every address is ours (AnyIP)...
        vec!["route", "add", "local", "0.0.0.0/0", "dev", "lo", "table", "local"],
        // ...except gated's end of the link, which replies must reach.
        vec!["route", "add", &peer_host, "dev", "eth0", "table", "local"],
    ];
    for step in &setup {
        ip(step).unwrap_or_else(|e| fail(e.to_string()));
    }
    let tag = name.clone();
    let http = TcpListener::bind("0.0.0.0:80").unwrap_or_else(|e| fail(format!("port 80: {e}")));
    let echo = TcpListener::bind("0.0.0.0:7").unwrap_or_else(|e| fail(format!("port 7: {e}")));
    let dns_udp = UdpSocket::bind("0.0.0.0:53").unwrap_or_else(|e| fail(format!("port 53: {e}")));
    let dns_tcp = TcpListener::bind("0.0.0.0:53").unwrap_or_else(|e| fail(format!("port 53/tcp: {e}")));
    let sink = TcpListener::bind("0.0.0.0:9").unwrap_or_else(|e| fail(format!("port 9: {e}")));
    let source = TcpListener::bind("0.0.0.0:19").unwrap_or_else(|e| fail(format!("port 19: {e}")));
    serve_tcp(sink, |mut s| {
        let _ = io::copy(&mut s, &mut io::sink());
    });
    serve_tcp(source, |s| {
        let mut out = s.try_clone().expect("clone");
        let mut line = String::new();
        if BufReader::new(s).read_line(&mut line).is_err() {
            return;
        }
        let Ok(mut n) = line.trim().parse::<u64>() else { return };
        let chunk = [0u8; 16 * 1024];
        while n > 0 {
            let k = n.min(chunk.len() as u64) as usize;
            if out.write_all(&chunk[..k]).is_err() {
                return;
            }
            n -= k as u64;
        }
    });
    serve_tcp(http, {
        let tag = tag.clone();
        move |mut s| {
            let peer = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
            let mut buf = [0u8; 2048];
            let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = s.read(&mut buf);
            let body = format!("{tag} {peer}\n");
            let _ = write!(s, "HTTP/1.0 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        }
    });
    serve_tcp(echo, {
        let tag = tag.clone();
        move |s| {
            let mut out = s.try_clone().expect("clone");
            for line in BufReader::new(s).lines() {
                let Ok(line) = line else { break };
                if writeln!(out, "{tag} {line}").is_err() {
                    break;
                }
            }
        }
    });
    serve_tcp(dns_tcp, move |mut s| {
        // TCP DNS: a two-byte length before each message.
        let mut len = [0u8; 2];
        while s.read_exact(&mut len).is_ok() {
            let mut q = vec![0; u16::from_be_bytes(len) as usize];
            if s.read_exact(&mut q).is_err() {
                break;
            }
            let Some(a) = dns_answer(&q, far) else { break };
            if s.write_all(&(a.len() as u16).to_be_bytes()).and_then(|_| s.write_all(&a)).is_err() {
                break;
            }
        }
    });
    thread::spawn(move || {
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = dns_udp.recv_from(&mut buf) {
            if let Some(a) = dns_answer(&buf[..n], far) {
                let _ = dns_udp.send_to(&a, from);
            }
        }
    });
    println!("up");
    let _ = io::stdout().flush();
    // Exit when gated goes away: our stdin is its pipe.
    let _ = io::copy(&mut io::stdin(), &mut io::sink());
    std::process::exit(0)
}

fn serve_tcp(l: TcpListener, handle: impl Fn(TcpStream) + Send + Sync + Clone + 'static) {
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = handle.clone();
            thread::spawn(move || h(s));
        }
    });
}

/// Answers a DNS query: an A query gets `addr`, anything else no records.
pub fn dns_answer(q: &[u8], addr: Ipv4Addr) -> Option<Vec<u8>> {
    if q.len() < 12 || q[2] & 0x80 != 0 || u16::from_be_bytes([q[4], q[5]]) != 1 {
        return None; // not a query with one question
    }
    // Skip the question's name.
    let mut i = 12;
    while *q.get(i)? != 0 {
        let len = q[i] as usize;
        if len & 0xc0 != 0 {
            return None;
        }
        i += 1 + len;
    }
    let end = i + 5; // the 0 byte, then type and class
    let question = q.get(12..end)?;
    let qtype = u16::from_be_bytes([q[i + 1], q[i + 2]]);
    let is_a = qtype == 1;
    let mut r = Vec::with_capacity(end + 16);
    r.extend_from_slice(&q[0..2]); // id
    r.extend_from_slice(&[0x81, 0x80]); // response, recursion desired and available
    r.extend_from_slice(&[0, 1, 0, is_a as u8, 0, 0, 0, 0]);
    r.extend_from_slice(question);
    if is_a {
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4]); // name ptr, A, IN, TTL 1, 4 bytes
        r.extend_from_slice(&addr.octets());
    }
    Some(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A query for `name`, type A, id 0x1234.
    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&[0, 1]);
        q
    }

    #[test]
    fn dns_answers() {
        let addr = Ipv4Addr::new(198, 18, 0, 5);
        let a = dns_answer(&query("example.com", 1), addr).unwrap();
        assert_eq!(&a[0..2], &[0x12, 0x34]);
        assert_eq!(u16::from_be_bytes([a[6], a[7]]), 1, "one answer");
        assert_eq!(&a[a.len() - 4..], &addr.octets());
        let aaaa = dns_answer(&query("example.com", 28), addr).unwrap();
        assert_eq!(u16::from_be_bytes([aaaa[6], aaaa[7]]), 0, "no AAAA records");
        assert!(dns_answer(&[0; 5], addr).is_none());
        assert!(dns_answer(&query("x", 1)[..14], addr).is_none(), "truncated");
    }

    #[test]
    fn addresses_per_slot() {
        assert_eq!(addresses(1), (Ipv4Addr::new(198, 18, 0, 2), Ipv4Addr::new(198, 18, 0, 3)));
        assert_eq!(addresses(0xfffe), (Ipv4Addr::new(198, 19, 255, 252), Ipv4Addr::new(198, 19, 255, 253)));
    }
}
