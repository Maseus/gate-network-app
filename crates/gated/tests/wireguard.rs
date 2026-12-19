//! Roadmap 5.2: real WireGuard, end to end, without root or a server. Runs in
//! an unprivileged user and network namespace (the client side, where Gate's
//! driver works) with a second network namespace as "the server": its own
//! WireGuard interface, reachable over a veth pair that stands in for the
//! internet. Every handshake here is a real one, done by the kernel.
//!
//! Skips (passes) without unprivileged namespaces or kernel WireGuard,
//! unless `GATE_REQUIRE_SANDBOX=1`.

use gate_core::b64;
use gate_core::driver::Driver;
use gate_core::engine::new_route;
use gate_core::model::{ErrorKind, Route, RouteStatus, RouteType};
use gate_core::state::Store;
use gated::enforce::SlotTable;
use gated::genl::{DeviceConfig, PeerConfig, Wg};
use gated::health::HealthConfig;
use gated::netlink::Netlink;
use gated::routing::{iface_up, tunnel_iface};
use gated::stats::{Reading, Stats};
use gated::tunnel::{self, TunnelDriver};
use std::io::Read;
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INNER: &str = "GATE_WIREGUARD_SANDBOX";
const UID: u32 = 1000;

fn require() -> bool {
    std::env::var_os("GATE_REQUIRE_SANDBOX").is_some()
}

#[test]
fn sandbox_wireguard() {
    run_in_sandbox("in_sandbox");
}

#[test]
fn sandbox_gated_real_tunnel() {
    // gated marks by cgroup: this test's own connections must be an app's.
    if own_cgroup().is_none() && !require() {
        return eprintln!("SKIPPED: not running in an app cgroup");
    }
    run_in_sandbox("in_sandbox_gated");
}

fn own_cgroup() -> Option<String> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let cg = cg.trim().strip_prefix("0::/")?.to_string();
    (gated::ruleset::cgroup_level(&cg) == Some(5)).then_some(cg)
}

/// Re-runs this binary's test `inner` under `unshare -rn`.
fn run_in_sandbox(inner: &str) {
    if std::env::var_os(INNER).is_some() {
        return; // the inner run only runs `inner`
    }
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", inner, "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require() => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !require() && (text.starts_with("unshare:") || text.contains("SKIPPED")) {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed") && text.contains("all checks passed"), "{text}");
    eprintln!("{inner}: all checks passed");
}

// ---- Helpers ---------------------------------------------------------------

fn sh(cmd: &str, args: &str) -> String {
    let out = Command::new(cmd).args(args.split_whitespace()).output().unwrap();
    assert!(out.status.success(), "{cmd} {args}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn ip(args: &str) -> String {
    sh("ip", args)
}

fn random_key() -> [u8; 32] {
    let mut k = [0; 32];
    std::fs::File::open("/dev/urandom").unwrap().read_exact(&mut k).unwrap();
    k
}

/// The server's namespace: a child process sitting in a network namespace
/// of its own. Gone (with everything in it) when dropped.
struct Server {
    child: Child,
}

impl Server {
    fn start() -> Server {
        let child = Command::new("unshare").args(["-n", "sleep", "120"]).stdin(Stdio::null()).spawn().unwrap();
        let pid = child.id();
        // Wait until the child is in its own namespace.
        let mine = std::fs::read_link("/proc/self/ns/net").unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while std::fs::read_link(format!("/proc/{pid}/ns/net")).ok().is_none_or(|n| n == mine) {
            assert!(Instant::now() < deadline, "the server namespace didn't appear");
            std::thread::sleep(Duration::from_millis(10));
        }
        Server { child }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn ip(&self, args: &str) -> String {
        sh("nsenter", &format!("-t {} -n ip {args}", self.pid()))
    }

    /// Runs `f` on a thread of its own inside the server's namespace, in
    /// the background.
    fn spawn(&self, f: impl FnOnce() + Send + 'static) {
        let ns = std::fs::File::open(format!("/proc/{}/ns/net", self.pid())).unwrap();
        std::thread::spawn(move || {
            nix::sched::setns(ns, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            f()
        });
    }

    /// Runs `f` on a thread inside the server's namespace (sockets opened
    /// there stay there).
    fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let ns = std::fs::File::open(format!("/proc/{}/ns/net", self.pid())).unwrap();
        std::thread::spawn(move || {
            nix::sched::setns(ns, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            f()
        })
        .join()
        .unwrap()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A key's public half, from the kernel (a throwaway interface).
fn public_key(private: [u8; 32]) -> [u8; 32] {
    ip("link add wgtmp type wireguard");
    let index = nix::net::if_::if_nametoindex("wgtmp").unwrap();
    let mut wg = Wg::open().unwrap();
    wg.set_device(index, &DeviceConfig { private_key: private, listen_port: None, fwmark: 0, peers: vec![] }).unwrap();
    let public = wg.get_device(index).unwrap().public_key.unwrap();
    ip("link del wgtmp");
    public
}

fn config(client: [u8; 32], server: [u8; 32], endpoint: &str) -> String {
    format!(
        "[Interface]\nPrivateKey = {}\nAddress = 10.9.0.2/24, fd00:9::2/128\nDNS = 10.9.0.1\nMTU = 1380\n\n[Peer]\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {endpoint}\n",
        b64::encode(&client),
        b64::encode(&server)
    )
}

fn route(id: &str, status: RouteStatus) -> Route {
    let mut r = new_route(id.into(), id.into(), RouteType::Wg, "test.conf".into());
    r.status = status;
    r
}

fn sysctl(iface: &str, key: &str) -> String {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{iface}/{key}")).unwrap().trim().to_string()
}

/// The server peer's (last handshake, rx bytes), as the server sees it.
fn server_view(server: &Server) -> (bool, u64) {
    server.run(|| {
        let index = nix::net::if_::if_nametoindex("wgsrv").unwrap();
        let dev = Wg::open().unwrap().get_device(index).unwrap();
        let p = &dev.peers[0];
        (p.last_handshake.is_some(), p.rx_bytes)
    })
}

// ---- The test ----------------------------------------------------------------

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    if let Err(e) = Wg::open() {
        if !require() {
            return println!("SKIPPED: no kernel WireGuard here ({e})");
        }
        panic!("{e}");
    }
    ip("link set lo up");

    // "The internet": a veth pair, 192.0.2.2 here, 192.0.2.1 at the server.
    let server = Server::start();
    ip(&format!("link add isp0 type veth peer name eth0 netns {}", server.pid()));
    ip("addr add 192.0.2.2/24 dev isp0");
    ip("link set isp0 up");
    // Like any real uplink. (Loose rp_filter on the tunnel wants some route
    // back to a reply's sender, or it drops the reply.)
    ip("route add default via 192.0.2.1 dev isp0");
    server.ip("link set lo up");
    server.ip("addr add 192.0.2.1/24 dev eth0");
    server.ip("link set eth0 up");

    // The server: wgsrv, 10.9.0.1, listening on 51820.
    let (client_key, server_key) = (random_key(), random_key());
    let client_pub = public_key(client_key);
    server.ip("link add wgsrv type wireguard");
    let server_pub = server.run(move || {
        let index = nix::net::if_::if_nametoindex("wgsrv").unwrap();
        let mut wg = Wg::open().unwrap();
        let peer = PeerConfig {
            public_key: client_pub,
            preshared_key: None,
            endpoint: None,
            allowed_ips: vec![("10.9.0.2".parse().unwrap(), 32)],
            // Like Proton's servers: it sends keepalives of its own, so data
            // keeps arriving even when our side can't send (5.3's check found that).
            keepalive: 1,
        };
        wg.set_device(index, &DeviceConfig { private_key: server_key, listen_port: Some(51820), fwmark: 0, peers: vec![peer] }).unwrap();
        wg.get_device(index).unwrap().public_key.unwrap()
    });
    server.ip("addr add 10.9.0.1/24 dev wgsrv");
    server.ip("link set wgsrv up");
    // The tunnel's DNS server, which the health check probes (5.3).
    let (tx, rx) = std::sync::mpsc::channel();
    server.spawn(move || {
        let sock = UdpSocket::bind("10.9.0.1:53").unwrap();
        tx.send(()).unwrap();
        let mut buf = [0u8; 512];
        while let Ok((n, from)) = sock.recv_from(&mut buf) {
            if let Some(answer) = gated::fake::dns_answer(&buf[..n], "10.9.0.1".parse().unwrap()) {
                let _ = sock.send_to(&answer, from);
            }
        }
    });
    rx.recv().unwrap();

    // Gate's side: a state dir with the imported config, slots, the driver.
    let dir = std::env::temp_dir().join(format!("gate-wg-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let configs = Store::for_user(&dir, UID).configs();
    configs.save("r1", &config(client_key, server_pub, "192.0.2.1:51820")).unwrap();
    let mut nl = Netlink::open().unwrap();
    let slots = SlotTable::open(&dir, &mut nl).unwrap();
    let stats = Arc::new(Stats::new(|| Ok(Reading::new())));
    let down_after = Duration::from_millis(1500);
    let driver = TunnelDriver::new(UID, Arc::clone(&slots), stats, Store::for_user(&dir, UID).configs())
        .with_handshake_timeout(Duration::from_secs(2))
        .with_health(HealthConfig::quick(down_after));

    // 1. Connect: up only after a real handshake.
    let up = driver.connect(&route("r1", RouteStatus::Connecting)).expect("connects");
    assert!(up.latency >= 1);
    let iface = tunnel_iface(slots.get(UID, "r1").unwrap());
    let first_index = iface_up(&iface).expect("the tunnel interface is up");
    assert!(server_view(&server).0, "the server saw the handshake");
    let link = ip(&format!("-d -o link show dev {iface}"));
    assert!(link.contains("wireguard") && link.contains("mtu 1380"), "{link}");
    let addrs = ip(&format!("-o addr show dev {iface}"));
    assert!(addrs.contains("10.9.0.2/24") && addrs.contains("fd00:9::2/128"), "{addrs}");
    assert_eq!((sysctl(&iface, "rp_filter").as_str(), sysctl(&iface, "route_localnet").as_str()), ("2", "1"));
    // What the kernel holds matches the config: peer, endpoint, AllowedIPs, keepalive.
    let dev = Wg::open().unwrap().get_device(first_index).unwrap();
    assert_eq!(dev.peers.len(), 1);
    let p = &dev.peers[0];
    assert_eq!(p.public_key, server_pub);
    assert_eq!(p.endpoint, Some("192.0.2.1:51820".parse().unwrap()));
    assert_eq!(p.allowed_ips.len(), 2);
    assert_eq!(p.keepalive, tunnel::DEFAULT_KEEPALIVE, "the config has none: the default");
    assert_eq!(dev.fwmark, gated::ruleset::TUNNEL_MARK, "the tunnel's own packets carry Gate's tunnel mark");

    // 2. No routes in the main table (IPv4 or IPv6): only the route's own table gets one (routing.rs).
    //    Addresses add none either: not 10.9.0.0/24, not even IPv6's route for a /128 (the dev machine's Proton check found that one).
    for fam in ["-4", "-6"] {
        let main = ip(&format!("{fam} route show table main"));
        assert!(!main.contains(&iface), "main table ({fam}) uses the tunnel:\n{main}");
    }

    // 3. Traffic through it reaches the server, encrypted (its rx counter grows).
    let before = server_view(&server).1;
    ip(&format!("route add 10.9.0.1/32 dev {iface} table 99"));
    ip("rule add to 10.9.0.1/32 table 99 priority 100");
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    for _ in 0..5 {
        s.send_to(&[0u8; 500], "10.9.0.1:9").unwrap();
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while server_view(&server).1 < before + 2500 {
        assert!(Instant::now() < deadline, "the server didn't receive our packets");
        std::thread::sleep(Duration::from_millis(20));
    }
    ip("rule del to 10.9.0.1/32 table 99 priority 100");

    // 3b. Health (5.3): the probe through the tunnel gives a latency, and a
    //     healthy tunnel isn't reported lost.
    let up_routes = [route("r1", RouteStatus::Up)];
    wait_for("a probed latency", 5, || driver.latencies(&up_routes).contains_key("r1"));
    std::thread::sleep(down_after * 2);
    assert!(driver.dropped(&up_routes).is_empty(), "a working tunnel stays up");
    // The endpoint gets blocked (a firewall, a dead server): Down, and why.
    sh("nft", "add table inet blockep");
    sh("nft", "add chain inet blockep out { type filter hook output priority 0 ; }");
    sh("nft", "add rule inet blockep out ip daddr 192.0.2.1 udp dport 51820 drop");
    let blocked = Instant::now();
    let mut lost = vec![];
    wait_for("the blocked tunnel reported lost", 6, || {
        lost = driver.dropped(&up_routes);
        !lost.is_empty()
    });
    assert!(blocked.elapsed() >= down_after, "not before the grace period");
    assert_eq!(lost.len(), 1);
    assert_eq!(lost[0].1, ErrorKind::Network, "network errors retry");
    assert!(lost[0].2.starts_with("No answer from 192.0.2.1:51820 for "), "{}", lost[0].2);
    assert!(driver.latencies(&up_routes).is_empty(), "lost: no latency");
    // While blocked, reconnecting fails (and retries later); unblocked, it works.
    assert_eq!(driver.connect(&route("r1", RouteStatus::Failed)).unwrap_err().0, ErrorKind::Network);
    sh("nft", "delete table inet blockep");
    driver.connect(&route("r1", RouteStatus::Failed)).expect("reconnects once unblocked");

    // 3c. A config without DNS can't be probed: an idle tunnel stays up (handshake age only).
    configs.save("r-nodns", &config(client_key, server_pub, "192.0.2.1:51820").replace("DNS = 10.9.0.1\n", "")).unwrap();
    driver.disconnect(&route("r1", RouteStatus::Up));
    driver.connect(&route("r-nodns", RouteStatus::Connecting)).expect("connects");
    std::thread::sleep(down_after * 2);
    let nodns = [route("r-nodns", RouteStatus::Up)];
    assert!(driver.dropped(&nodns).is_empty(), "no probe target: not declared dead for being quiet");
    assert!(driver.latencies(&nodns).is_empty());
    driver.disconnect(&nodns[0]);
    driver.connect(&route("r1", RouteStatus::Connecting)).unwrap();
    let first_index = iface_up(&iface).unwrap();

    // 4. Reconnecting builds a fresh interface (new index); the old one goes.
    driver.connect(&route("r1", RouteStatus::Up)).expect("reconnects");
    let second_index = iface_up(&iface).unwrap();
    assert_ne!(first_index, second_index, "a re-created interface has a new index");
    assert_eq!(tunnel::gate_links(&mut nl).unwrap().len(), 1);

    // 5. A tunnel that vanishes is reported lost; Down routes aren't.
    assert!(driver.dropped(&[route("r1", RouteStatus::Up)]).is_empty());
    ip(&format!("link del {iface}"));
    assert!(driver.dropped(&[route("r1", RouteStatus::Failed)]).is_empty(), "only Up routes can be lost");
    let lost = driver.dropped(&[route("r1", RouteStatus::Up)]);
    assert_eq!(lost, [("r1".to_string(), ErrorKind::Network, "Connection lost".to_string())]);

    // 6. Disconnect removes the interface.
    driver.connect(&route("r1", RouteStatus::Connecting)).unwrap();
    driver.disconnect(&route("r1", RouteStatus::Up));
    assert!(iface_up(&iface).is_none() && nix::net::if_::if_nametoindex(iface.as_str()).is_err());

    // 7. Failures say why, and leave no interface behind.
    let e = driver.connect(&route("r-none", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Config);
    assert!(e.1.starts_with("No config imported"), "{}", e.1);
    configs.save("r-wrong", &config(client_key, random_key(), "192.0.2.1:51820")).unwrap();
    let t = Instant::now();
    let e = driver.connect(&route("r-wrong", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e, (ErrorKind::Network, "No answer from 192.0.2.1:51820 within 2 s".into()), "a server that doesn't know us");
    assert!(t.elapsed() < Duration::from_secs(4));
    configs.save("r-name", &config(client_key, server_pub, "nonexistent.invalid:51820")).unwrap();
    let e = driver.connect(&route("r-name", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Network);
    assert!(e.1.contains("can't find the server nonexistent.invalid"), "{}", e.1);
    configs.save("r-bad", "[Interface]\nnonsense\n").unwrap();
    let e = driver.connect(&route("r-bad", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Config);
    assert!(e.1.starts_with("The stored config is damaged: line 2"), "{}", e.1);
    // The kernel refuses part of the setup (the port is taken): the half-built interface goes.
    let taken = UdpSocket::bind("0.0.0.0:51830").unwrap();
    let text = config(client_key, server_pub, "192.0.2.1:51820").replace("MTU = 1380\n", "MTU = 1380\nListenPort = 51830\n");
    configs.save("r-port", &text).unwrap();
    let e = driver.connect(&route("r-port", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Network);
    assert!(e.1.contains("can't bring gate-") && e.1.contains("Address already in use"), "{}", e.1);
    drop(taken);
    assert!(tunnel::gate_links(&mut nl).unwrap().is_empty(), "failed connects leave nothing");

    // 8. Leftovers from an earlier gated: Gate's WireGuard links go, a fake tunnel (veth) stays.
    ip("link add gate-00fe type wireguard");
    ip("link add gate-00ff type veth peer name fake-peer");
    assert_eq!(tunnel::remove_stale(&mut nl).unwrap(), ["gate-00fe"]);
    assert!(nix::net::if_::if_nametoindex("gate-00ff").is_ok());

    let _ = std::fs::remove_dir_all(&dir);
    println!("wireguard sandbox: all checks passed");
}

// ---- gated with a real tunnel ---------------------------------------------------

/// The body of an HTTP answer from `dst`: the fake internet says
/// `<name> <the address it saw us as>`, so it tells tunnel from direct.
fn http(dst: &str) -> Option<String> {
    use std::io::Write;
    let addr: std::net::SocketAddr = format!("{dst}:80").parse().unwrap();
    let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
    s.write_all(b"GET / HTTP/1.0\r\n\r\n").ok()?;
    let mut body = String::new();
    s.read_to_string(&mut body).ok()?;
    Some(body.split("\r\n\r\n").nth(1)?.trim().to_string())
}

/// The A record a lookup for example.com sent to `server` (UDP or TCP)
/// gets. The fake internet answers with the address the query reached.
fn lookup(server: &str, tcp: bool) -> Option<String> {
    use std::io::Write;
    let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    let reply = if tcp {
        let addr: std::net::SocketAddr = format!("{server}:53").parse().ok()?;
        let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
        s.write_all(&(q.len() as u16).to_be_bytes()).ok()?;
        s.write_all(&q).ok()?;
        let mut len = [0u8; 2];
        s.read_exact(&mut len).ok()?;
        let mut r = vec![0; u16::from_be_bytes(len) as usize];
        s.read_exact(&mut r).ok()?;
        r
    } else {
        let s = UdpSocket::bind("0.0.0.0:0").ok()?;
        s.set_read_timeout(Some(Duration::from_secs(1))).ok()?;
        s.send_to(&q, format!("{server}:53")).ok()?;
        let mut buf = [0u8; 512];
        let n = s.recv(&mut buf).ok()?;
        buf[..n].to_vec()
    };
    let n = reply.len();
    (n >= 16).then(|| format!("{}.{}.{}.{}", reply[n - 4], reply[n - 3], reply[n - 2], reply[n - 1]))
}

/// Fetches from an IPv6 address (port 80) how the far side sees us, and
/// `size` bytes after it. An error comes back as its kind and how long it took.
fn http6(site: &str, size: usize) -> Result<String, (std::io::ErrorKind, Duration)> {
    use std::io::Write;
    let t = Instant::now();
    (|| {
        let addr: std::net::SocketAddr = format!("[{site}]:80").parse().unwrap();
        let mut s = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(1))?;
        s.set_read_timeout(Some(Duration::from_secs(2)))?;
        s.write_all(&vec![b'x'; size])?;
        s.shutdown(std::net::Shutdown::Write)?;
        let mut got = String::new();
        s.read_to_string(&mut got)?;
        let (who, rest) = got.split_once('\n').unwrap_or((&got, ""));
        assert_eq!(rest.len(), size, "the whole answer");
        Ok(who.to_string())
    })()
    .map_err(|e: std::io::Error| (e.kind(), t.elapsed()))
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("timed out waiting for: {what}");
}

fn ctl(socket: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_gatectl")).args(args).env("GATE_SOCKET", socket).output().unwrap();
    assert!(out.status.success(), "gatectl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn route_status(socket: &std::path::Path, id: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(&ctl(socket, &["json"])).unwrap();
    v["routes"].as_array().unwrap().iter().find(|r| r["id"] == id).map(|r| r["status"].as_str().unwrap().to_string()).unwrap_or_default()
}

/// gated (real tunnels) with one WireGuard route, Always on, carrying this
/// test's own connections (`cli:curl`, mapped to our cgroup); no fallback,
/// so its traffic is blocked whenever the tunnel isn't there.
#[test]
fn in_sandbox_gated() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    if let Err(e) = Wg::open() {
        if !require() {
            return println!("SKIPPED: no kernel WireGuard here ({e})");
        }
        panic!("{e}");
    }
    use gate_core::engine::Engine;
    use gate_core::model::{App, AppKind, Policy};
    use gate_core::state::SavedState;
    const SITE: &str = "203.0.113.5";

    // The uplink: the fake internet (every IPv4 address answers), which also
    // runs the WireGuard server.
    ip("link set lo up");
    let mut isp = Command::new(env!("CARGO_BIN_EXE_gated"))
        .args(["--fake-far-end", "isp", "192.0.2.1/31", "192.0.2.0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = std::io::BufReader::new(isp.stdout.take().unwrap());
    let mut line = String::new();
    use std::io::BufRead;
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "netns");
    ip(&format!("link add up0 type veth peer name eth0 netns {}", isp.id()));
    ip("addr add 192.0.2.0/31 dev up0");
    ip("link set up0 up");
    line.clear();
    out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "up");
    ip("route add default via 192.0.2.1 dev up0");
    assert_eq!(http(SITE).as_deref(), Some("isp 192.0.2.0"), "baseline: direct, as ourselves");

    let server = Server { child: isp };
    let (client_key, server_key) = (random_key(), random_key());
    let client_pub = public_key(client_key);
    server.ip("link add wgsrv type wireguard");
    let server_pub = server.run(move || {
        let index = nix::net::if_::if_nametoindex("wgsrv").unwrap();
        let mut wg = Wg::open().unwrap();
        let peer = PeerConfig { public_key: client_pub, preshared_key: None, endpoint: None, allowed_ips: vec![("10.9.0.2".parse().unwrap(), 32), ("fd00:9::2".parse().unwrap(), 128)], keepalive: 1 };
        wg.set_device(index, &DeviceConfig { private_key: server_key, listen_port: Some(51820), fwmark: 0, peers: vec![peer] }).unwrap();
        wg.get_device(index).unwrap().public_key.unwrap()
    });
    server.ip("addr add 10.9.0.1/24 dev wgsrv");
    server.ip("link set wgsrv up");
    // Every address is local there; answers to the tunnel go back into it.
    server.ip("route add 10.9.0.2/32 dev wgsrv table local");

    // Gate's state: just the app (this test's connections), unrouted, under Block.
    let dir = std::env::temp_dir().join(format!("gate-wg-gated-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let socket = std::path::PathBuf::from(format!("/tmp/gate-wg-{}.sock", std::process::id()));
    let app = App {
        id: "a1".into(), app_id: "cli:curl".into(), name: "curl".into(), kind: AppKind::Cli, categories: vec![],
        route_id: None, locked: false, running: true, tried_at: None, background: false, transient: false, icon: None,
    };
    let mut engine = Engine::new(vec![], vec![app], vec![], Default::default());
    engine.policy = Policy::Block;
    Store::for_user(&dir.join("state"), 0).save(&SavedState::capture(&engine)).unwrap();
    // A leftover from "an earlier gated": removed at start.
    ip("link add gate-0f00 type wireguard");

    let start_gated = || {
        let log = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("gated.log")).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_gated"))
            .args(["--enforce", "--down-after", "2", "--app-cgroup", &format!("cli:curl={}", own_cgroup().expect("an app cgroup"))])
            // The session the unrouted policy blocks: ours (gated sees us as uid 0 here).
            .args(["--session-cgroup", &own_cgroup().unwrap().splitn(3, '/').take(2).collect::<Vec<_>>().join("/")])
            .arg("--state-dir")
            .arg(dir.join("state"))
            .arg("--socket")
            .arg(&socket)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        // A failed check mustn't leave gated running (it would hold the sandbox open).
        Server { child }
    };
    let mut gated = start_gated();
    let log = || std::fs::read_to_string(dir.join("gated.log")).unwrap_or_default();
    wait_for("gated's socket", 5, || socket.exists());
    assert_eq!(http(SITE), None, "unrouted under Block: blocked");
    // Blocked attempts (6.2): the app's "tried" time comes from the ruleset's count.
    let tried_at = || -> Option<u64> {
        let v: serde_json::Value = serde_json::from_str(&ctl(&socket, &["json"])).unwrap();
        v["apps"].as_array().unwrap().iter().find(|a| a["id"] == "a1")?["triedAt"].as_u64()
    };
    wait_for("the blocked attempt reported", 5, || tried_at().is_some());
    // "No attempt, no new time" is the unit tests' (attempts.rs): here the
    // kernel's own ICMPv6 socket for this namespace belongs to our cgroup
    // (we created the namespace), so its router solicitations and MLD
    // reports count as our attempts too. Not so on a real machine, where
    // those sockets are created at boot, outside any session.
    std::thread::sleep(Duration::from_secs(1));
    let first = tried_at().unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
    assert!(udp.send_to(b"try", "203.0.113.5:9").is_err(), "blocked: refused at once");
    wait_for("the next attempt reported", 5, || tried_at().is_some_and(|t| t > first));
    // Once routed, its traffic isn't blocked, so it stops "trying" (checked after step 1).

    // 0. The unrouted policy (6.1), and the start-up race (4.5). A brand-new
    //    scope in the session sends to the internet from its first moment,
    //    before gated has seen it (~25 ms) and after. Under Block nothing may
    //    leave, while it still reaches a local service and gets no DNS; under
    //    Allow direct it goes out directly.
    let new_scope = |policy: &str| -> (u64, bool, String) {
        let own = own_cgroup().unwrap();
        let cg = format!("{}/gate-race-{}-{policy}.scope", own.rsplit_once('/').unwrap().0, std::process::id());
        let dir = std::path::Path::new("/sys/fs/cgroup").join(&cg);
        std::fs::create_dir(&dir).unwrap();
        let watch = "table inet racewatch {\n  counter out {}\n  chain post {\n    type filter hook postrouting priority 0; policy accept;\n    oifname \"up0\" ip daddr 203.0.113.9 counter name out\n  }\n}\n";
        let _ = Command::new("nft").args(["delete", "table", "inet", "racewatch"]).output();
        let path = std::env::temp_dir().join(format!("racewatch-{}.nft", std::process::id()));
        std::fs::write(&path, watch).unwrap();
        sh("nft", &format!("-f {}", path.display()));
        let _ = std::fs::remove_file(&path);
        let local = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = local.local_addr().unwrap().port();
        local.set_nonblocking(true).unwrap();
        // Joins the new scope first thing, then floods at once.
        let child = format!(
            "import socket, time\n\
             s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n\
             end = time.time() + 0.4\n\
             while time.time() < end:\n    try: s.sendto(b'x', ('203.0.113.9', 9))\n    except OSError: pass\n\
             t = socket.create_connection(('127.0.0.1', {port}), timeout=2); t.sendall(b'local ok'); t.close()\n\
             q = bytes([0x12,0x34,1,0,0,1,0,0,0,0,0,0]) + b'\\x07example\\x03com\\x00\\x00\\x01\\x00\\x01'\n\
             d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.settimeout(0.7)\n\
             try:\n    d.sendto(q, ('192.0.2.1', 53)); d.recv(512); print('dns:answered')\n\
             except OSError: print('dns:none')\n"
        );
        let out = Command::new("sh")
            .args(["-c", &format!("echo $$ > {}/cgroup.procs && exec python3 -I -c \"$0\"", dir.display()), &child])
            .output()
            .unwrap();
        let mut got = String::new();
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline && got.is_empty() {
            if let Ok((mut c, _)) = local.accept() {
                c.set_nonblocking(false).unwrap();
                c.read_to_string(&mut got).unwrap();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let text = sh("nft", "list counter inet racewatch out");
        let leaked: u64 = text.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap();
        let _ = Command::new("nft").args(["delete", "table", "inet", "racewatch"]).output();
        // The scope is empty once the child is gone.
        let _ = std::fs::remove_dir(&dir);
        (leaked, got == "local ok", String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let (leaked, local_ok, dns) = new_scope("block");
    assert_eq!(leaked, 0, "Block: nothing from a new scope left, not even in its first moments ({})", log());
    assert!(local_ok, "Block: a local service is still reachable");
    assert_eq!(dns, "dns:none", "Block: no DNS for unrouted apps (decision 9)");
    ctl(&socket, &["send", r#"{"cmd":"setPolicy","policy":"direct"}"#]);
    std::thread::sleep(Duration::from_millis(500));
    let (leaked, local_ok, dns) = new_scope("direct");
    assert!(leaked > 0, "Allow direct: an unrouted app goes out directly");
    assert!(local_ok);
    assert_eq!(dns, "dns:answered", "Allow direct: system DNS");
    ctl(&socket, &["send", r#"{"cmd":"setPolicy","policy":"block"}"#]);
    wait_for("Block again", 5, || http(SITE).is_none());

    // As the app does it: import the config (over stdin, so the key isn't
    // in the process list), put the app on the route, keep it always on.
    let import = serde_json::json!({
        "cmd": "addRoute", "kind": "wg", "name": "",
        "config": { "fileName": "home.conf", "text": config(client_key, server_pub, "192.0.2.1:51820") },
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_gatectl"))
        .args(["send", "-"])
        .env("GATE_SOCKET", &socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(child.stdin.as_mut().unwrap(), import.to_string().as_bytes()).unwrap();
    drop(child.stdin.take());
    let reply = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    let reply: serde_json::Value = serde_json::from_str(reply.trim().strip_prefix("ok ").expect("ok")).unwrap();
    let id = reply["value"].as_str().unwrap().to_string();
    assert!(dir.join(format!("state/0/wg/{id}.conf")).exists(), "stored for gated");
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setConnectMode","id":"{id}","mode":"always"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{id}"}}"#)]);
    wait_for("the route up", 10, || route_status(&socket, &id) == "up");
    assert!(nix::net::if_::if_nametoindex("gate-0f00").is_err(), "leftover removed:\n{}", log());
    let slots: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("state/slots.json")).unwrap()).unwrap();
    let iface = format!("gate-{:04x}", slots["slots"][format!("0/{id}")].as_u64().unwrap());
    let show = sh(env!("CARGO_BIN_EXE_gated"), &format!("--wg-show {iface}"));
    assert!(show.contains("latest handshake: ") && show.contains(" s ago") && show.contains("fwmark: 0x47620000"), "{show}");
    assert!(show.contains(&b64::encode(&server_pub)) && !show.contains(&b64::encode(&client_key)), "public keys only:\n{show}");

    // 1. Our traffic goes through the tunnel: the far side sees the tunnel address.
    let mut last = None;
    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end && last.as_deref() != Some("isp 10.9.0.2") {
        last = http(SITE);
    }
    if last.as_deref() != Some("isp 10.9.0.2") {
        let nft = Command::new("nft").args(["list", "table", "inet", "gate"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
        panic!(
            "not through the tunnel: {last:?}\nrules:\n{}\nroutes:\n{}\nlink:\n{}\nnft:\n{nft}\nlog:\n{}",
            ip("rule"), ip("route show table all"), ip(&format!("-d link show dev {iface}")), log()
        );
    }
    assert!(!ip("-4 route show table main").contains(&iface), "nothing in the main table");
    // Routed now: nothing of its is blocked, so its "tried" time stays.
    let routed_since = tried_at();
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(tried_at(), routed_since, "a routed app doesn't count as trying");
    // 1a. IPv6 (7.7, decision 23). The config's tunnel has an IPv6 address;
    //     this network has no IPv6 at all (no address, no default route), so
    //     without the last-resort route connect() would fail before Gate
    //     sees a packet.
    const SITE6: &str = "2001:db8:9::1";
    const DIRECT6: &str = "2001:db8:50::2";
    server.ip("-6 addr add fd00:9::1/64 dev wgsrv");
    server.ip(&format!("-6 addr add {SITE6}/128 dev lo"));
    server.spawn(|| {
        use std::io::Write;
        let l = std::net::TcpListener::bind("[::]:80").or_else(|_| std::net::TcpListener::bind(format!("[{SITE6}]:80"))).unwrap();
        for s in l.incoming() {
            std::thread::spawn(move || {
                let mut s = s.unwrap();
                let who = s.peer_addr().unwrap().ip();
                let mut got = vec![];
                let _ = s.read_to_end(&mut got);
                let _ = s.write_all(format!("{who}\n").as_bytes()).and_then(|()| s.write_all(&got));
            });
        }
    });
    std::thread::sleep(Duration::from_millis(200));
    let last_resort = || (ip("-6 rule").contains("33000:"), ip("-6 addr show dev lo").contains("fd47:6174:6500::1"));
    assert!(!ip("-6 route show default").contains("default"), "no IPv6 on this network");
    assert_eq!(last_resort(), (true, true), "the last-resort route is there while the tunnel has IPv6");
    assert_eq!(http6(SITE6, 10).as_deref(), Ok("fd00:9::2"), "IPv6 through the tunnel on a network without IPv6\n{}\n{}", ip("-6 rule"), ip("-6 route show table all"));
    assert_eq!(http6(SITE6, 2_000_000).as_deref(), Ok("fd00:9::2"), "big transfers, both ways");
    // A strict reverse-path check, as firewalld has for IPv6.
    sh("nft", "add table inet rpf");
    sh("nft", "add chain inet rpf pre { type filter hook prerouting priority -140 ; }");
    sh("nft", "add rule inet rpf pre meta nfproto ipv6 icmpv6 type { nd-router-advert, nd-neighbor-solicit } accept");
    sh("nft", "add rule inet rpf pre meta nfproto ipv6 fib saddr . mark . iif oif missing counter drop");
    assert_eq!(http6(SITE6, 10).as_deref(), Ok("fd00:9::2"), "past a strict reverse-path check\n{}", sh("nft", "list table inet rpf"));
    sh("nft", "delete table inet rpf");
    // What leaves by the uplink as IPv6, other than neighbour discovery and the like.
    sh("nft", "add table inet v6watch");
    sh("nft", "add counter inet v6watch out");
    sh("nft", "add chain inet v6watch post { type filter hook postrouting priority 0 ; }");
    sh("nft", "add rule inet v6watch post oifname up0 meta nfproto ipv6 meta l4proto { tcp, udp } counter name out");
    let leaked6 = || !sh("nft", "list counter inet v6watch out").contains("packets 0 ");
    // An app that isn't in a tunnel has no IPv6 here, and learns it at once:
    // unrouted under Allow direct, then on a Direct route (whose packets are
    // marked). It also keeps preferring IPv4 where a name has both.
    // A server on this machine mustn't get it (the last resort is on `lo`).
    let local = std::net::TcpListener::bind("[::]:80").unwrap();
    local.set_nonblocking(true).unwrap();
    let refused = |what: &str| {
        let (kind, took) = http6(SITE6, 1).expect_err(what);
        assert!(took < Duration::from_millis(500), "{what}: {kind:?} after {took:?}");
        let u = UdpSocket::bind("[::]:0").unwrap();
        u.connect((SITE6, 9)).unwrap();
        assert_eq!(u.local_addr().unwrap().ip(), std::net::IpAddr::from(gated::routing::LAST_RESORT_SOURCE), "{what}: a private source, so address sorting puts IPv4 first");
        assert!(local.accept().is_err(), "{what}: not to this machine's own server");
    };
    ctl(&socket, &["send", r#"{"cmd":"setPolicy","policy":"direct"}"#]);
    ctl(&socket, &["send", r#"{"cmd":"moveApp","appId":"a1","routeId":null}"#]);
    wait_for("unrouted: direct", 5, || http(SITE).as_deref() == Some("isp 192.0.2.0"));
    refused("unrouted");
    let reply = ctl(&socket, &["send", r#"{"cmd":"addRoute","kind":"direct","name":"D6"}"#]);
    let reply: serde_json::Value = serde_json::from_str(reply.trim().strip_prefix("ok ").expect("ok")).unwrap();
    let d6 = reply["value"].as_str().unwrap().to_string();
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setConnectMode","id":"{d6}","mode":"always"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{d6}"}}"#)]);
    wait_for("the Direct route up", 10, || route_status(&socket, &d6) == "up");
    wait_for("on the Direct route", 5, || http(SITE).as_deref() == Some("isp 192.0.2.0"));
    refused("on a Direct route");
    drop(local);
    // Blocked: nothing, as ever.
    ctl(&socket, &["send", r#"{"cmd":"setPolicy","policy":"block"}"#]);
    ctl(&socket, &["send", r#"{"cmd":"moveApp","appId":"a1","routeId":null}"#]);
    wait_for("unrouted under Block", 5, || http(SITE).is_none());
    assert!(http6(SITE6, 1).is_err(), "Block: no IPv6 either");
    ctl(&socket, &["send", &format!(r#"{{"cmd":"deleteRoute","id":"{d6}"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{id}"}}"#)]);
    wait_for("back through the tunnel", 5, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    assert!(!leaked6(), "nothing left by the uplink");
    // A network with IPv6: the tunnel still, not the uplink.
    ip(&format!("-6 addr add {DIRECT6}/64 dev up0 nodad"));
    ip("-6 route add default via 2001:db8:50::1 dev up0");
    wait_for("through the tunnel on a network with IPv6", 5, || http6(SITE6, 10).as_deref() == Ok("fd00:9::2"));
    assert_eq!(http6(SITE6, 2_000_000).as_deref(), Ok("fd00:9::2"), "big transfers, both ways");
    assert!(!leaked6(), "nothing left by the uplink");
    // The tunnel off: IPv6 is blocked, not sent out the uplink, and the last resort is gone.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"disconnect","id":"{id}"}}"#)]);
    wait_for("the last resort gone with the tunnel", 5, || last_resort() == (false, false));
    assert!(http6(SITE6, 1).is_err(), "no tunnel: blocked");
    assert!(!leaked6(), "nothing left by the uplink");
    ip("-6 route del default via 2001:db8:50::1 dev up0");
    ip(&format!("-6 addr del {DIRECT6}/64 dev up0"));
    sh("nft", "delete table inet v6watch");
    ctl(&socket, &["send", &format!(r#"{{"cmd":"connect","id":"{id}"}}"#)]);
    wait_for("the tunnel back", 15, || route_status(&socket, &id) == "up" && http(SITE).as_deref() == Some("isp 10.9.0.2"));
    wait_for("the last resort back", 5, || last_resort() == (true, true));

    let table = ip(&format!("-4 route show table all dev {iface}"));
    assert!(table.contains("default"), "the route's table sends to the tunnel:\n{table}");

    // 1b. DNS for the route (5.5, decision 9). Before Gate the app would ask
    //     the ISP (192.0.2.1), a local stub (resolved's 127.0.0.53) or any
    //     server; every lookup must go to the route's DNS server through the
    //     tunnel, over UDP and TCP (the stub needs route_localnet and the
    //     masquerade). The fake internet answers every lookup the same, so
    //     the direct way for DNS is cut here: any answer came through the
    //     tunnel, and counters on the tunnel say to which server.
    let watch = format!(
        "table inet dnswatch {{\n  counter to_tunnel_dns {{}}\n  counter to_custom {{}}\n  chain post {{\n    type filter hook postrouting priority 0; policy accept;\n    oifname \"up0\" th dport 53 drop\n    oifname \"{iface}\" ip daddr 10.9.0.1 th dport 53 counter name to_tunnel_dns\n    oifname \"{iface}\" ip daddr 198.51.100.53 th dport 53 counter name to_custom\n  }}\n}}\n"
    );
    let path = dir.join("dnswatch.nft");
    std::fs::write(&path, watch).unwrap();
    sh("nft", &format!("-f {}", path.display()));
    let count = |name: &str| -> u64 {
        let out = sh("nft", &format!("list counter inet dnswatch {name}"));
        out.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap()
    };
    for server in ["192.0.2.1", "127.0.0.53", "9.9.9.9"] {
        for tcp in [false, true] {
            let before = count("to_tunnel_dns");
            assert!(lookup(server, tcp).is_some(), "a lookup to {server} (tcp: {tcp}) got through the tunnel");
            assert!(count("to_tunnel_dns") > before, "a lookup to {server} (tcp: {tcp}) went to the tunnel's DNS server");
        }
    }
    // A custom server instead.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setDns","id":"{id}","mode":"custom","server":"198.51.100.53"}}"#)]);
    wait_for("lookups to the custom server", 5, || {
        let before = count("to_custom");
        lookup("127.0.0.53", false).is_some() && count("to_custom") > before
    });
    let (before, tunnel_dns) = (count("to_custom"), count("to_tunnel_dns"));
    assert!(lookup("192.0.2.1", true).is_some());
    assert!(count("to_custom") > before && count("to_tunnel_dns") == tunnel_dns, "TCP lookups go to the custom server too");
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setDns","id":"{id}","mode":"tunnel","server":null}}"#)]);
    wait_for("back to the tunnel's DNS", 5, || {
        let before = count("to_tunnel_dns");
        lookup("192.0.2.1", false).is_some() && count("to_tunnel_dns") > before
    });
    // A route without a DNS server: no lookups at all (fail closed), traffic still flows.
    let import = serde_json::json!({
        "cmd": "addRoute", "kind": "wg", "name": "",
        "config": { "fileName": "nodns.conf", "text": config(client_key, server_pub, "192.0.2.1:51820").replace("DNS = 10.9.0.1\n", "") },
    });
    let reply = ctl(&socket, &["send", &import.to_string()]);
    let reply: serde_json::Value = serde_json::from_str(reply.trim().strip_prefix("ok ").expect("ok")).unwrap();
    let nodns = reply["value"].as_str().unwrap().to_string();
    // The same keys can't be up twice; take the first route down while this one runs.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"disconnect","id":"{id}"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setConnectMode","id":"{nodns}","mode":"always"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{nodns}"}}"#)]);
    wait_for("the no-DNS route up", 10, || route_status(&socket, &nodns) == "up");
    wait_for("traffic through it", 5, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    for server in ["192.0.2.1", "127.0.0.53"] {
        for tcp in [false, true] {
            assert_eq!(lookup(server, tcp), None, "no DNS server: lookups to {server} (tcp: {tcp}) are blocked, not sent elsewhere");
        }
    }
    sh("nft", "delete table inet dnswatch");
    // Back to the first route for the rest.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"deleteRoute","id":"{nodns}"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"connect","id":"{id}"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{id}"}}"#)]);
    wait_for("the first route up again", 10, || route_status(&socket, &id) == "up");
    wait_for("traffic through it again", 5, || http(SITE).as_deref() == Some("isp 10.9.0.2"));

    // 1c. The local network (5.6, decision 10). The fake internet is also
    //     the "router" here (192.0.2.1, on up0's network). Allow (the
    //     default): the app reaches it directly, outside the tunnel, while
    //     the internet still goes through the tunnel. Block: nothing, and no
    //     multicast either.
    let table = 0x4761_0000u32 | slots["slots"][format!("0/{id}")].as_u64().unwrap() as u32;
    let entries = || ip(&format!("-4 route show table {table}"));
    wait_for("the local network in the route's table", 5, || entries().contains("192.0.2.0/31 dev up0"));
    assert!(entries().contains("169.254.0.0/16 dev up0"), "{}", entries());
    assert!(!ip("-4 route show table main").contains("gate-"), "nothing of Gate's in the main table");
    assert_eq!(http("192.0.2.1").as_deref(), Some("isp 192.0.2.0"), "Allow: the router, directly");
    assert_eq!(http(SITE).as_deref(), Some("isp 10.9.0.2"), "the internet still through the tunnel");
    let mdns = || -> u64 {
        let watch = "table inet lanwatch {\n  counter mdns {}\n  chain post {\n    type filter hook postrouting priority 0; policy accept;\n    oifname \"up0\" ip daddr 224.0.0.251 udp dport 5353 counter name mdns\n  }\n}\n";
        let path = dir.join("lanwatch.nft");
        std::fs::write(&path, watch).unwrap();
        let _ = Command::new("nft").args(["delete", "table", "inet", "lanwatch"]).output();
        sh("nft", &format!("-f {}", path.display()));
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        for _ in 0..3 {
            let _ = s.send_to(b"mdns", "224.0.0.251:5353");
        }
        std::thread::sleep(Duration::from_millis(100));
        let out = sh("nft", "list counter inet lanwatch mdns");
        out.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap()
    };
    assert!(mdns() > 0, "Allow: multicast goes out the uplink");
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setLan","id":"{id}","lan":"block"}}"#)]);
    wait_for("Block in the route's table", 5, || entries().contains("blackhole 192.0.2.0/31"));
    assert_eq!(http("192.0.2.1"), None, "Block: the router is unreachable");
    assert_eq!(http(SITE).as_deref(), Some("isp 10.9.0.2"), "the internet still through the tunnel");
    assert_eq!(mdns(), 0, "Block: multicast is dropped too (routes can't stop it; nft does)");
    // Lookups still work under Block, also to a DNS server on the local
    // network (most routers are): they go to the route's DNS server
    // through the tunnel, whatever the Local network setting (decision 9).
    // (The dev machine's check found these dropped: the mark re-routes them
    // into the LAN blackhole before the DNS redirect can rewrite them.)
    for tcp in [false, true] {
        assert!(lookup("192.0.2.1", tcp).is_some(), "Block: a lookup to the router (tcp: {tcp}) still works, through the tunnel");
    }
    // A new network (another Wi-Fi): its subnet shows up at once, and goes with it.
    ip("addr add 198.18.50.1/24 dev up0");
    wait_for("the new network blocked", 5, || entries().contains("blackhole 198.18.50.0/24"));
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setLan","id":"{id}","lan":"allow"}}"#)]);
    wait_for("the new network allowed", 5, || entries().contains("198.18.50.0/24 dev up0"));
    ip("addr del 198.18.50.1/24 dev up0");
    wait_for("the old network gone", 5, || !entries().contains("198.18.50.0/24"));
    assert_eq!(http("192.0.2.1").as_deref(), Some("isp 192.0.2.0"), "back to Allow");
    let _ = Command::new("nft").args(["delete", "table", "inet", "lanwatch"]).output();

    // 1d. Pause and Always protected (6.3, decision 2). Paused: unmanaged,
    //     so new connections go direct and nothing in the session is blocked
    //     (no catch-all), but a locked app stays blocked. Tunnels stay up,
    //     so resuming is immediate.
    ctl(&socket, &["send", r#"{"cmd":"setOn","on":false}"#]);
    wait_for("paused: direct", 5, || http(SITE).as_deref() == Some("isp 192.0.2.0"));
    assert_eq!(route_status(&socket, &id), "up", "the tunnel stays up while paused");
    let (leaked, _, dns) = new_scope("paused");
    assert!(leaked > 0 && dns == "dns:answered", "paused under Block: a new scope is unmanaged too");
    ctl(&socket, &["send", r#"{"cmd":"setLocked","appId":"a1","locked":true}"#]);
    wait_for("paused, locked: blocked", 5, || http(SITE).is_none());
    assert_eq!(lookup("192.0.2.1", false), None, "a locked app gets no DNS while paused either");
    ctl(&socket, &["send", r#"{"cmd":"setLocked","appId":"a1","locked":false}"#]);
    wait_for("paused, unlocked: direct again", 5, || http(SITE).as_deref() == Some("isp 192.0.2.0"));
    ctl(&socket, &["send", r#"{"cmd":"setLocked","appId":"a1","locked":true}"#]);
    ctl(&socket, &["send", r#"{"cmd":"setOn","on":true}"#]);
    wait_for("resumed: through the tunnel at once", 5, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    assert_eq!(http(SITE).as_deref(), Some("isp 10.9.0.2"), "locked and on: on its route (the lock only matters while paused)");
    ctl(&socket, &["send", r#"{"cmd":"setLocked","appId":"a1","locked":false}"#]);

    // 1e. A Direct route (7.1): the app's traffic goes out the normal way
    //     (main table: no table or rule of its own), counted like any route's,
    //     with system DNS (nothing rewritten) and the local network always
    //     reachable (decision 10).
    let reply = ctl(&socket, &["send", r#"{"cmd":"addRoute","kind":"direct","name":"Direct"}"#]);
    let reply: serde_json::Value = serde_json::from_str(reply.trim().strip_prefix("ok ").expect("ok")).unwrap();
    let direct = reply["value"].as_str().unwrap().to_string();
    ctl(&socket, &["send", &format!(r#"{{"cmd":"setConnectMode","id":"{direct}","mode":"always"}}"#)]);
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{direct}"}}"#)]);
    wait_for("the Direct route up", 10, || route_status(&socket, &direct) == "up");
    wait_for("the app out directly", 5, || http(SITE).as_deref() == Some("isp 192.0.2.0"));
    let slots: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join("state/slots.json")).unwrap()).unwrap();
    let direct_mark = 0x4761_0000u32 | slots["slots"][format!("0/{direct}")].as_u64().unwrap() as u32;
    assert!(!ip("rule").contains(&format!("{direct_mark:#x}")), "no ip rule for the Direct route: its traffic takes the main table");
    let today = |rid: &str| -> f64 {
        let v: serde_json::Value = serde_json::from_str(&ctl(&socket, &["json"])).unwrap();
        v["today"][rid].as_f64().unwrap_or(0.0)
    };
    let before = today(&direct);
    for _ in 0..20 {
        let _ = http(SITE);
    }
    wait_for("the Direct route's traffic counted", 5, || today(&direct) > before);
    assert!(lookup("192.0.2.1", false).is_some(), "system DNS: answered by the server asked");
    assert_eq!(http("192.0.2.1").as_deref(), Some("isp 192.0.2.0"), "the local network is always reachable on Direct");
    // Back to the tunnel.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"moveApp","appId":"a1","routeId":"{id}"}}"#)]);
    wait_for("back through the tunnel", 5, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    ctl(&socket, &["send", &format!(r#"{{"cmd":"deleteRoute","id":"{direct}"}}"#)]);

    // 2. The tunnel vanishes: blocked at once (never direct), then reconnected
    //    on its own with a new interface, and routing follows its new index.
    let old = nix::net::if_::if_nametoindex(iface.as_str()).unwrap();
    ip(&format!("link del {iface}"));
    let mut seen_new = false;
    wait_for("back through a new tunnel", 20, || {
        let answer = http(SITE);
        assert_ne!(answer.as_deref(), Some("isp 192.0.2.0"), "leaked direct while the tunnel was gone:\n{}", log());
        seen_new = answer.as_deref() == Some("isp 10.9.0.2");
        seen_new
    });
    let new = nix::net::if_::if_nametoindex(iface.as_str()).unwrap();
    assert_ne!(old, new);
    assert_eq!(route_status(&socket, &id), "up");

    // 2b. Health (5.3): the probe's latency reaches the card.
    let latency = || -> Option<u64> {
        let v: serde_json::Value = serde_json::from_str(&ctl(&socket, &["json"])).unwrap();
        v["routes"].as_array().unwrap().iter().find(|r| r["id"] == id.as_str())?["latency"].as_u64()
    };
    wait_for("a latency", 5, || latency().is_some());
    // The endpoint is blocked by a firewall: Down within the grace period,
    // the app is blocked (no fallback), never direct, and the route keeps retrying.
    sh("nft", "add table inet blockep");
    sh("nft", "add chain inet blockep out { type filter hook output priority 0 ; }");
    sh("nft", "add rule inet blockep out ip daddr 192.0.2.1 udp dport 51820 drop");
    wait_for("the route down", 10, || route_status(&socket, &id) == "failed");
    let v: serde_json::Value = serde_json::from_str(&ctl(&socket, &["json"])).unwrap();
    let r = v["routes"].as_array().unwrap().iter().find(|r| r["id"] == id.as_str()).unwrap().clone();
    assert!(r["error"].as_str().unwrap().starts_with("No answer from 192.0.2.1:51820"), "{r}");
    assert_eq!(r["errorKind"], "network");
    assert!(r["retryAt"].is_u64(), "a network error retries: {r}");
    for _ in 0..5 {
        assert_eq!(http(SITE), None, "Down with no fallback: blocked, never direct");
    }
    // Unblocked: the next retry brings it back, and after the 10 s
    // switch-back window (decision 3) new connections use it again.
    sh("nft", "delete table inet blockep");
    wait_for("the route back up", 25, || route_status(&socket, &id) == "up");
    wait_for("traffic through the tunnel again", 15, || {
        let a = http(SITE);
        assert_ne!(a.as_deref(), Some("isp 192.0.2.0"), "never direct");
        a.as_deref() == Some("isp 10.9.0.2")
    });

    // 3. Disconnect: the interface goes and the app is blocked.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"disconnect","id":"{id}"}}"#)]);
    wait_for("interface removed", 5, || nix::net::if_::if_nametoindex(iface.as_str()).is_err());
    assert_eq!(http(SITE), None, "blocked, not direct");

    // 4. Connect again; then --remove-rules takes the tunnel away too.
    ctl(&socket, &["send", &format!(r#"{{"cmd":"connect","id":"{id}"}}"#)]);
    wait_for("the route up again", 10, || route_status(&socket, &id) == "up");

    // 5. Crash safety (6.4, decision 2): gated is killed outright. What it
    //    put in the kernel stays: the routed app keeps its tunnel (a kernel
    //    object) and never goes direct; the unrouted session stays blocked;
    //    nothing is removed. A restart reconciles: the same rules (no
    //    duplicates), a fresh tunnel, the app through it again.
    wait_for("traffic through the tunnel", 10, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    let rules_before = ip("rule");
    let table_before = sh("nft", "list table inet gate");
    let tunnel_before = nix::net::if_::if_nametoindex(iface.as_str()).unwrap();
    let _ = gated.child.kill(); // SIGKILL: no cleanup of any kind
    let _ = gated.child.wait();
    assert!(socket.exists(), "a killed gated leaves its socket file behind");
    assert_eq!(ip("rule"), rules_before, "the rules stay");
    assert_eq!(sh("nft", "list table inet gate").lines().count(), table_before.lines().count(), "the nft table stays");
    for _ in 0..3 {
        let a = http(SITE);
        assert_ne!(a.as_deref(), Some("isp 192.0.2.0"), "gated dead: never direct");
        assert_eq!(a.as_deref(), Some("isp 10.9.0.2"), "the tunnel is the kernel's: it still carries the app");
    }
    let (leaked, _, dns) = new_scope("dead");
    assert_eq!((leaked, dns.as_str()), (0, "dns:none"), "gated dead: a new scope is still blocked (the catch-all is in the kernel)");
    // Restart, same state.
    // The new gated replaces the stale socket file itself.
    gated = start_gated();
    wait_for("gated answering again", 5, || {
        Command::new(env!("CARGO_BIN_EXE_gatectl")).arg("status").env("GATE_SOCKET", &socket).output().is_ok_and(|o| o.status.success())
    });
    wait_for("the route up after the restart", 15, || {
        let a = http(SITE);
        assert_ne!(a.as_deref(), Some("isp 192.0.2.0"), "restarting: never direct");
        route_status(&socket, &id) == "up"
    });
    wait_for("through a fresh tunnel", 10, || http(SITE).as_deref() == Some("isp 10.9.0.2"));
    assert_ne!(nix::net::if_::if_nametoindex(iface.as_str()).unwrap(), tunnel_before, "the leftover tunnel was replaced");
    assert_eq!(ip("rule"), rules_before, "the same rules: reconciled, nothing doubled");
    assert!(log().contains("removed leftover tunnels"), "{}", log());

    let _ = gated.child.kill();
    let _ = gated.child.wait();
    let out = Command::new(env!("CARGO_BIN_EXE_gated")).arg("--remove-rules").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(nix::net::if_::if_nametoindex(iface.as_str()).is_err(), "--remove-rules removes tunnels");
    assert_eq!(last_resort(), (false, false), "and the last-resort IPv6 route");
    assert_eq!(http(SITE).as_deref(), Some("isp 192.0.2.0"), "after uninstall, traffic is direct again");

    // 6. Connections pinned by an earlier life (6.4). A flow pinned to a
    //    route without a tunnel (a Direct route: no masquerade, so the
    //    kernel never drops its entry) keeps its mark as long as it flows,
    //    like the game stream on the dev machine. --remove-rules forgets
    //    such pins, and so does a gated whose slots start afresh; otherwise
    //    a new route with the same slot would get the flow. Pins are set by
    //    hand here (no Gate rules around), then watched.
    let pinwatch = "table inet pinwatch {\n  counter pinned {}\n  chain o {\n    type filter hook output priority 0; policy accept;\n    ip daddr 203.0.113.5 udp dport 9 ct mark & 0xffff0000 == 0x47610000 counter name pinned\n  }\n}\n";
    let path = dir.join("pinwatch.nft");
    std::fs::write(&path, pinwatch).unwrap();
    sh("nft", &format!("-f {}", path.display()));
    let pinned = || -> u64 {
        let out = sh("nft", "list counter inet pinwatch pinned");
        out.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap()
    };
    let stream = UdpSocket::bind("0.0.0.0:0").unwrap();
    let pin = || {
        sh("nft", "add table inet pinset");
        sh("nft", "add chain inet pinset o { type filter hook output priority 10 ; }");
        sh("nft", "add rule inet pinset o ip daddr 203.0.113.5 udp dport 9 ct mark set 0x47610001");
        stream.send_to(b"stream", "203.0.113.5:9").unwrap();
        sh("nft", "delete table inet pinset");
        let before = pinned();
        stream.send_to(b"stream", "203.0.113.5:9").unwrap();
        assert_eq!(pinned(), before + 1, "pinned (by hand)");
    };
    pin();
    let out = Command::new(env!("CARGO_BIN_EXE_gated")).arg("--remove-rules").output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let before = pinned();
    stream.send_to(b"stream", "203.0.113.5:9").unwrap();
    assert_eq!(pinned(), before, "--remove-rules forgot the pinned flow");
    // Again, then a gated with no slots.json.
    pin();
    let fresh_dir = dir.join("fresh");
    let fresh_socket = std::path::PathBuf::from(format!("/tmp/gate-wg-fresh-{}.sock", std::process::id()));
    let fresh = Command::new(env!("CARGO_BIN_EXE_gated"))
        .args(["--enforce", "--state-dir"])
        .arg(&fresh_dir)
        .arg("--socket")
        .arg(&fresh_socket)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("fresh.log")).unwrap())
        .spawn()
        .unwrap();
    let mut fresh = Server { child: fresh };
    let fresh_log = || std::fs::read_to_string(dir.join("fresh.log")).unwrap_or_default();
    wait_for("the fresh gated forgetting old pins", 5, || fresh_log().contains("forgot connections pinned by an earlier gated"));
    let before = pinned();
    stream.send_to(b"stream", "203.0.113.5:9").unwrap();
    assert_eq!(pinned(), before, "a gated numbering routes afresh forgot the old pin");
    let _ = fresh.child.kill();
    let _ = fresh.child.wait();
    let _ = std::fs::remove_file(&fresh_socket);
    let _ = Command::new(env!("CARGO_BIN_EXE_gated")).arg("--remove-rules").output();
    sh("nft", "delete table inet pinwatch");

    drop(server);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&socket);
    println!("gated with a real tunnel: all checks passed");
}
