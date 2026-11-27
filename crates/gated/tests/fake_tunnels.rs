//! Roadmap 3.4: end to end through fake tunnels, the spikes' checks as a
//! test. Runs gated (`--enforce --fake-tunnels`) in an unprivileged user and
//! network namespace, with a fake ISP as the uplink, and the sample's `curl`
//! app mapped to this test's own cgroup, so the test's own connections are
//! that app's.
//!
//! Every far end (the ISP and each tunnel) answers HTTP with its name, and
//! DNS with its own address, so each answer says which way traffic went.
//! Skips (passes) without unprivileged namespaces or outside an app cgroup,
//! unless `GATE_REQUIRE_SANDBOX=1`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const INNER: &str = "GATE_FAKE_TUNNELS_SANDBOX";
const ISP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// Somewhere on "the internet".
const SITE: &str = "203.0.113.5";

fn require() -> bool {
    std::env::var_os("GATE_REQUIRE_SANDBOX").is_some()
}

fn own_cgroup() -> Option<String> {
    let cg = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let cg = cg.trim().strip_prefix("0::/")?.to_string();
    (gated::ruleset::cgroup_level(&cg) == Some(5)).then_some(cg)
}

/// Re-runs this binary's test `inner` under `unshare -rn`.
fn run_in_sandbox(inner: &str) {
    if own_cgroup().is_none() && !require() {
        return eprintln!("SKIPPED: not running in an app cgroup");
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
    if !out.status.success() && text.starts_with("unshare:") && !require() {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed"), "{text}");
}

#[test]
fn sandbox_fake_tunnels() {
    run_in_sandbox("in_sandbox");
}

#[test]
fn sandbox_statistics() {
    run_in_sandbox("in_sandbox_stats");
}

#[test]
fn sandbox_table_comes_back() {
    run_in_sandbox("in_sandbox_table");
}

// ---- Helpers ---------------------------------------------------------------

fn ip(args: &str) {
    let out = Command::new("ip").args(args.split_whitespace()).output().unwrap();
    assert!(out.status.success(), "ip {args}: {}", String::from_utf8_lossy(&out.stderr));
}

/// The far end's name from an HTTP request to `dst`, or `None` if it failed.
fn http(dst: &str) -> Option<String> {
    let addr: SocketAddr = format!("{dst}:80").parse().unwrap();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.write_all(b"GET / HTTP/1.0\r\n\r\n").ok()?;
    let mut body = String::new();
    s.read_to_string(&mut body).ok()?;
    body.split("\r\n\r\n").nth(1)?.split_whitespace().next().map(String::from)
}

fn dns_query(id: u16) -> Vec<u8> {
    let mut q = vec![(id >> 8) as u8, id as u8, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    q.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
    q
}

/// The A record a lookup sent to `server` gets, or `None`.
fn dns_udp(server: &str) -> Option<Ipv4Addr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    s.send_to(&dns_query(7), format!("{server}:53")).ok()?;
    let mut buf = [0u8; 512];
    let n = s.recv(&mut buf).ok()?;
    (n >= 16).then(|| Ipv4Addr::new(buf[n - 4], buf[n - 3], buf[n - 2], buf[n - 1]))
}

fn dns_tcp(server: &str) -> Option<Ipv4Addr> {
    let addr: SocketAddr = format!("{server}:53").parse().unwrap();
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let q = dns_query(8);
    s.write_all(&(q.len() as u16).to_be_bytes()).ok()?;
    s.write_all(&q).ok()?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).ok()?;
    let mut r = vec![0; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut r).ok()?;
    let n = r.len();
    (n >= 16).then(|| Ipv4Addr::new(r[n - 4], r[n - 3], r[n - 2], r[n - 1]))
}

/// A long-lived connection to a far end's line echo.
struct Echo(BufReader<TcpStream>);

impl Echo {
    fn open(dst: &str) -> Echo {
        let s = TcpStream::connect_timeout(&format!("{dst}:7").parse().unwrap(), Duration::from_secs(2)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        Echo(BufReader::new(s))
    }

    /// Which far end answers on this connection now.
    fn who(&mut self) -> Option<String> {
        self.0.get_mut().write_all(b"ping\n").ok()?;
        let mut line = String::new();
        self.0.read_line(&mut line).ok()?;
        line.split_whitespace().next().map(String::from)
    }
}

fn wait_for(what: &str, secs: u64, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < end {
        if ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("timed out waiting for: {what}");
}

struct Gated {
    child: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Gated {
    fn start(dir: &Path, socket: &Path, cgroup: &str) -> Gated {
        let child = Command::new(env!("CARGO_BIN_EXE_gated"))
            .args(["--enforce", "--fake-tunnels", "--app-cgroup", &format!("cli:curl={cgroup}")])
            .arg("--state-dir")
            .arg(dir.join("state"))
            .arg("--socket")
            .arg(socket)
            .stdin(Stdio::null())
            .stderr(std::fs::File::create(dir.join("gated.log")).unwrap())
            .spawn()
            .unwrap();
        let g = Gated { child, dir: dir.to_path_buf(), socket: socket.to_path_buf() };
        wait_for("gated's socket", 5, || socket.exists());
        g
    }

    fn ctl(&self, args: &[&str]) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_gatectl")).args(args).env("GATE_SOCKET", &self.socket).output().unwrap();
        assert!(out.status.success(), "gatectl {args:?}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    fn send(&self, json: &str) {
        self.ctl(&["send", json]);
    }

    /// A route's status word in `gatectl status` (up, down, off, connecting).
    fn status(&self, route: &str) -> String {
        let status = self.ctl(&["status"]);
        let line = status.lines().find(|l| l.split_whitespace().next() == Some(route)).unwrap_or_default().to_string();
        ["up", "down", "off", "connecting"].iter().find(|w| line.split_whitespace().any(|x| x == **w)).unwrap_or(&"?").to_string()
    }

    /// The tunnel interface (= far end name) of a route, from slots.json.
    fn tunnel(&self, route: &str) -> String {
        let text = std::fs::read_to_string(self.dir.join("state/slots.json")).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        format!("gate-{:04x}", v["slots"][format!("0/{route}")].as_u64().expect("route has a slot"))
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.join("gated.log")).unwrap_or_default()
    }
}

impl Drop for Gated {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn links() -> String {
    String::from_utf8_lossy(&Command::new("ip").args(["-o", "link"]).output().unwrap().stdout).into_owned()
}

// ---- The test --------------------------------------------------------------

/// A sandboxed world: a fake ISP as the uplink, and gated running the
/// sample (from scratch) for uid 0, with its Always route (r2) up.
struct World {
    isp: Child,
    dir: PathBuf,
    socket: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = self.isp.kill();
        let _ = self.isp.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
        let _ = std::fs::remove_file(&self.socket);
    }
}

fn setup(name: &str) -> (World, Gated) {
    let cgroup = own_cgroup().expect("an app cgroup");
    let dir = std::env::temp_dir().join(format!("gate-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Unix socket paths are short (108 bytes).
    let socket = PathBuf::from(format!("/tmp/gate-{name}-{}.sock", std::process::id()));

    // ---- The uplink: a fake ISP, also a fake far end ----
    ip("link set lo up");
    // No IPv6 router solicitations from interfaces made here. This network
    // namespace was created by this test, so the kernel's own ICMPv6
    // socket belongs to the test's cgroup, which is an app on a route here:
    // a solicitation from a tunnel interface coming up got that route's
    // mark and showed as traffic on it (once in a few runs, 56 bytes,
    // `nd-router-solicit` to ff02::2; found in 8.0c). On a real machine
    // the kernel's sockets belong to the root cgroup, which Gate never routes.
    for conf in ["all", "default"] {
        let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{conf}/router_solicitations"), "0");
    }
    let mut isp = Command::new(env!("CARGO_BIN_EXE_gated"))
        .args(["--fake-far-end", "isp", &format!("{ISP}/31"), "192.0.2.0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut isp_out = BufReader::new(isp.stdout.take().unwrap());
    let mut line = String::new();
    isp_out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "netns");
    ip(&format!("link add up0 type veth peer name eth0 netns {}", isp.id()));
    ip("addr add 192.0.2.0/31 dev up0");
    ip("link set up0 up");
    line.clear();
    isp_out.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "up");
    ip("route add default via 192.0.2.1 dev up0");
    assert_eq!(http(SITE).as_deref(), Some("isp"), "baseline: before gated, the ISP answers");

    let g = Gated::start(&dir, &socket, &cgroup);
    g.ctl(&["status"]); // uid 0's Gate: the sample, from scratch
    wait_for("Home WireGuard (r2, always on) up", 10, || g.status("r2") == "up");
    (World { isp, dir, socket }, g)
}

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return; // only meaningful when sandbox_fake_tunnels runs it
    }
    let (_world, g) = setup("fake");
    // curl, detected in this test's cgroup (--app-cgroup): unrouted at first.
    let curl = g.app("cli:curl");
    let report = |what: &str| format!("{what}\n--- gated log\n{}", g.log());
    let r2 = g.tunnel("r2");
    let (_, r2_dns) = gated::fake::addresses(u16::from_str_radix(&r2[5..], 16).unwrap());

    // ---- Unrouted under Block: nothing gets out ----
    // A new user starts on Allow direct (8.0a); Block is chosen.
    g.send(r#"{"cmd":"setPolicy","policy":"block"}"#);
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(http(SITE), None, "{}", report("unrouted app under Block reached the internet"));
    assert_eq!(dns_udp(&ISP.to_string()), None, "unrouted app under Block resolved a name");

    // ---- Allow direct: the ISP, with system DNS ----
    g.send(r#"{"cmd":"setPolicy","policy":"direct"}"#);
    wait_for("unrouted app going direct", 5, || http(SITE).as_deref() == Some("isp"));
    assert_eq!(dns_udp(&ISP.to_string()), Some(ISP), "direct: the ISP's DNS");
    g.send(r#"{"cmd":"setPolicy","policy":"block"}"#);
    wait_for("Block again", 5, || http(SITE).is_none());

    // ---- On a tunnel: traffic and every lookup go through it ----
    g.send(&format!(r#"{{"cmd":"moveApp","appId":"{curl}","routeId":"r2"}}"#));
    wait_for("the app on r2", 5, || http(SITE).as_deref() == Some(r2.as_str()));
    assert_eq!(dns_udp("127.0.0.53"), Some(r2_dns), "a lookup to the resolved stub goes to r2's DNS (decision 9)");
    assert_eq!(dns_udp(&ISP.to_string()), Some(r2_dns), "a lookup to the ISP's server goes to r2's DNS too");
    assert_eq!(dns_tcp("127.0.0.53"), Some(r2_dns), "DNS over TCP as well");

    // ---- A route change: new connections move, open ones stay (decision 3) ----
    let mut pinned = Echo::open(SITE);
    assert_eq!(pinned.who().as_deref(), Some(r2.as_str()));
    g.send(&format!(r#"{{"cmd":"moveApp","appId":"{curl}","routeId":"r3"}}"#));
    wait_for("ProtonVPN (r3) up on demand", 10, || g.status("r3") == "up");
    let r3 = g.tunnel("r3");
    wait_for("new connections on r3", 5, || http(SITE).as_deref() == Some(r3.as_str()));
    assert_eq!(pinned.who().as_deref(), Some(r2.as_str()), "the open connection stays on r2");

    // ---- r3 drops: its apps use the fallback, nothing leaks (decision 3) ----
    g.send(r#"{"cmd":"setFallback","id":"r3","fallback":"r2"}"#);
    ip(&format!("link del {r3}"));
    let mut seen = vec![];
    wait_for("the fallback (r2) carrying the app", 10, || {
        let who = http(SITE);
        seen.push(who.clone());
        who.as_deref() == Some(r2.as_str())
    });
    // r3 retries (2 s), comes back, and takes new connections after 10 s stable.
    wait_for("switch back to r3", 30, || {
        let who = http(SITE);
        seen.push(who.clone());
        who.as_deref() == Some(r3.as_str())
    });
    assert!(!seen.contains(&Some("isp".into())), "{}", report(&format!("traffic leaked to the ISP: {seen:?}")));

    // ---- gated is killed: tunnels die with it, and everything stays blocked ----
    let mut g = g;
    g.child.kill().unwrap(); // SIGKILL
    g.child.wait().unwrap();
    wait_for("the tunnels to go away with gated", 10, || !links().contains("gate-"));
    assert_eq!(http(SITE), None, "after gated died, the app reached the internet");
    assert_eq!(dns_udp("127.0.0.53"), None, "after gated died, the app resolved a name");
    assert_eq!(pinned.who(), None, "the pinned connection died with its tunnel");
}

// ---- Statistics (roadmap 3.5) ----------------------------------------------

/// Sends `n` bytes to a far end's sink (port 9), in 50 KB pieces every
/// `pace`, so the transfer is still going when something else happens.
fn upload(dst: &str, n: usize, pace: Duration) {
    let mut s = TcpStream::connect_timeout(&format!("{dst}:9").parse().unwrap(), Duration::from_secs(2)).unwrap();
    let piece = vec![0u8; 50_000];
    for _ in 0..n / piece.len() {
        s.write_all(&piece).unwrap();
        std::thread::sleep(pace);
    }
    s.shutdown(std::net::Shutdown::Write).unwrap();
    let _ = s.read(&mut [0u8; 1]); // until the far end closes
}

/// Fetches `n` bytes from a far end's source (port 19).
fn download(dst: &str, n: usize) {
    let mut s = TcpStream::connect_timeout(&format!("{dst}:19").parse().unwrap(), Duration::from_secs(2)).unwrap();
    writeln!(s, "{n}").unwrap();
    let mut got = 0;
    let mut buf = vec![0u8; 64 * 1024];
    while got < n {
        let k = s.read(&mut buf).unwrap();
        assert!(k > 0, "the source stopped after {got} of {n} bytes");
        got += k;
    }
}

impl Gated {
    /// The id gated gave the app with this app id, once it shows up.
    fn app(&self, app_id: &str) -> String {
        let mut id = None;
        wait_for(&format!("{app_id} in the app list"), 5, || {
            let v: serde_json::Value = serde_json::from_str(&self.ctl(&["json"])).unwrap();
            id = v["apps"].as_array().unwrap().iter().find(|a| a["appId"] == app_id).map(|a| a["id"].as_str().unwrap().to_string());
            id.is_some()
        });
        id.unwrap()
    }

    /// "Data today" per route, in KB, from the snapshot.
    fn today(&self) -> std::collections::HashMap<String, f64> {
        let v: serde_json::Value = serde_json::from_str(&self.ctl(&["json"])).unwrap();
        v["today"].as_object().unwrap().iter().map(|(k, x)| (k.clone(), x.as_f64().unwrap())).collect()
    }
}

#[test]
fn in_sandbox_stats() {
    if std::env::var_os(INNER).is_none() {
        return; // only meaningful when sandbox_statistics runs it
    }
    let (_world, g) = setup("stats");
    let curl = g.app("cli:curl");
    let r2 = g.tunnel("r2");
    g.send(&format!(r#"{{"cmd":"moveApp","appId":"{curl}","routeId":"r2"}}"#));
    wait_for("the app on r2", 5, || http(SITE).as_deref() == Some(r2.as_str()));
    // Let the ticks catch up with that test traffic before taking the baseline.
    std::thread::sleep(Duration::from_millis(2500));
    let before = g.today();

    // 5 MB through r2: 4 MB up, paced over about 2 s, with the nft table
    // replaced twice in the middle (adding a route does that, and restarts
    // its counters), then 1 MB down.
    let socket = g.socket.clone();
    let changes = std::thread::spawn(move || {
        let send = |json: &str| {
            let out = Command::new(env!("CARGO_BIN_EXE_gatectl")).args(["send", json]).env("GATE_SOCKET", &socket).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        };
        std::thread::sleep(Duration::from_millis(700));
        send(r#"{"cmd":"addRoute","kind":"wg","name":"Replaces the table"}"#);
        std::thread::sleep(Duration::from_millis(600));
        send(r#"{"cmd":"addRoute","kind":"wg","name":"And again"}"#);
    });
    upload(SITE, 4_000_000, Duration::from_millis(25));
    changes.join().unwrap();
    download(SITE, 1_000_000);
    std::thread::sleep(Duration::from_millis(2500));
    let after = g.today();

    let delta = |r: &str| after.get(r).copied().unwrap_or(0.0) - before.get(r).copied().unwrap_or(0.0);
    let kb = delta("r2");
    eprintln!("r2 counted {kb:.0} KB for 5000 KB of payload");
    // Headers and ACKs add a little (less than per-packet maths suggests:
    // the counters see GSO super-packets). Each table replacement loses the
    // traffic of its few milliseconds (see stats.rs): ~1-2% here, at 2 MB/s
    // through two replacements. Without folding the old counts in, more than
    // half goes missing.
    assert!((4800.0..5500.0).contains(&kb), "r2 counted {kb:.0} KB for 5000 KB of payload\n{}", g.log());
    for r in ["r1", "r3", "r4", "r5"] {
        assert!(delta(r).abs() < 1.0, "{r} counted {:.1} KB it didn't carry", delta(r));
    }
    // Idle again: throughput back to zero.
    let v: serde_json::Value = serde_json::from_str(&g.ctl(&["json"])).unwrap();
    assert_eq!(v["rates"]["r2"].as_f64(), Some(0.0), "r2's rate once idle");
}

fn nft(args: &str) -> String {
    let out = Command::new("nft").args(args.split_whitespace()).output().unwrap();
    assert!(out.status.success(), "nft {args}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Packets the app sent to SITE that left by the uplink, not a tunnel:
/// counted in a table of the test's own.
fn leaked() -> u64 {
    nft("list counter inet probe leak").split("packets ").nth(1).and_then(|s| s.split_whitespace().next()?.parse().ok()).unwrap_or(0)
}

/// Roadmap 8.0b: something else removes Gate's table (a firewall manager
/// deleting it, `systemctl restart nftables` flushing everything) under a
/// running gated. It's back at once (gated watches nftables), the routed
/// app goes through its tunnel again, and the gap is a few packets at most.
#[test]
fn in_sandbox_table() {
    if std::env::var_os(INNER).is_none() {
        return; // only meaningful when sandbox_table_comes_back runs it
    }
    let (_world, g) = setup("table");
    g.send(r#"{"cmd":"setPolicy","policy":"block"}"#);
    let curl = g.app("cli:curl");
    let r2 = g.tunnel("r2");
    g.send(&format!(r#"{{"cmd":"moveApp","appId":"{curl}","routeId":"r2"}}"#));
    wait_for("the app on r2", 5, || http(SITE).as_deref() == Some(r2.as_str()));

    // An independent count of the app's packets to SITE leaving by the uplink.
    nft("add table inet probe");
    nft("add counter inet probe leak");
    nft("add chain inet probe post { type filter hook postrouting priority 300 ; }");
    nft(&format!("add rule inet probe post oifname up0 ip daddr {SITE} udp dport 9 counter name leak"));
    // The app keeps sending, a packet every 5 ms.
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let s2 = std::sync::Arc::clone(&stop);
    let sender = std::thread::spawn(move || {
        let s = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        while !s2.load(std::sync::atomic::Ordering::Relaxed) {
            let _ = s.send_to(b"x", format!("{SITE}:9"));
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(leaked(), 0, "nothing leaks while the table is there");

    for (how, cmd) in [("deleted", "delete table inet gate"), ("flushed", "flush ruleset")] {
        let present = gated::enforce::table_present;
        assert!(present());
        let t = std::time::Instant::now();
        nft(cmd);
        while !present() {
            assert!(t.elapsed() < Duration::from_secs(10), "{how}: the table never came back\n{}", g.log());
            std::thread::sleep(Duration::from_millis(5));
        }
        let back = t.elapsed();
        eprintln!("{how}: Gate's table back after {} ms", back.as_millis());
        // The events make it quick; the 5 s periodic look is only a backstop.
        assert!(back < Duration::from_secs(2), "{how}: back only after {back:?}\n{}", g.log());
        wait_for(&format!("{how}: the app on r2 again"), 5, || http(SITE).as_deref() == Some(r2.as_str()));
        if how == "deleted" {
            // The probe survived: what got out meanwhile, and nothing after.
            let gap = leaked();
            eprintln!("{how}: {gap} packet(s) went out by the uplink while it was gone");
            assert!(gap <= 20, "{how}: {gap} packets out by the uplink");
            std::thread::sleep(Duration::from_millis(500));
            assert_eq!(leaked(), gap, "{how}: nothing more once it's back");
        }
        assert!(g.log().contains("table is gone"), "{how}: gated said what happened\n{}", g.log());
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    sender.join().unwrap();
}
