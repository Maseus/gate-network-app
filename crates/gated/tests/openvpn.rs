//! Roadmap 7.2: real OpenVPN, end to end, without root. Like the WireGuard
//! test: an unprivileged user and network namespace for Gate's side, a
//! second network namespace as "the server" running a real `openvpn
//! --server` (certificates made with openssl for the test, a password
//! check script), linked by a veth pair.
//!
//! Skips (passes) without unprivileged namespaces, openvpn or openssl,
//! unless `GATE_REQUIRE_SANDBOX=1`.

use gate_core::driver::Driver;
use gate_core::engine::new_route;
use gate_core::model::{ErrorKind, Route, RouteStatus, RouteType};
use gate_core::state::{Credentials, Store};
use gated::enforce::SlotTable;
use gated::health::HealthConfig;
use gated::netlink::Netlink;
use gated::ovpn::OvpnSetup;
use gated::routing::{iface_up, tunnel_iface};
use gated::stats::{Reading, Stats};
use gated::tunnel::{self, TunnelDriver};
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INNER: &str = "GATE_OPENVPN_SANDBOX";
const UID: u32 = 1000;
const USER: &str = "alice+pmp";
const PASS: &str = "s3cret \"quoted\" \\ and spaces ";

fn require() -> bool {
    std::env::var_os("GATE_REQUIRE_SANDBOX").is_some()
}

#[test]
fn sandbox_openvpn() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    for tool in ["openvpn", "openssl"] {
        if Command::new(tool).arg("version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_err() {
            assert!(!require(), "{tool} isn't installed");
            return eprintln!("SKIPPED: no {tool}");
        }
    }
    // With subordinate ids mapped (`--map-auto`) the `openvpn` user exists
    // in the sandbox and gated, root there, runs openvpn as it (8.4), as a
    // real gated does; without them, only root is mapped and openvpn runs
    // as root.
    let run = |args: &[&str]| {
        Command::new("unshare")
            .args(args)
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", "in_sandbox", "--nocapture", "--test-threads=1"])
            .env(INNER, "1")
            .output()
    };
    let mut own_user = true;
    let out = match run(&["--map-auto", "--map-root-user", "-n"]) {
        Ok(o) if String::from_utf8_lossy(&o.stderr).contains("newuidmap") || String::from_utf8_lossy(&o.stderr).contains("subordinate") => {
            eprintln!("NOTE: no subordinate ids; openvpn runs as root in this run");
            own_user = false;
            run(&["-rn"])
        }
        other => other,
    };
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
    if own_user && nix::unistd::User::from_name("openvpn").ok().flatten().is_some() {
        assert!(text.contains("openvpn runs as Some("), "with subordinate ids mapped, openvpn should run as its own user:\n{text}");
    }
}

// ---- Helpers ---------------------------------------------------------------

fn sh(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn ip(args: &str) -> String {
    sh("ip", &args.split_whitespace().collect::<Vec<_>>())
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// openvpn processes running Gate's tunnels (`--dev gate-…`).
fn gate_openvpns() -> Vec<u32> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| String::from_utf8_lossy(&c).contains("--dev\0gate-")))
        .collect()
}

/// A test PKI: a CA, a server certificate it signed, a tls-crypt key.
struct Pki {
    dir: PathBuf,
}

impl Pki {
    fn make(dir: &Path, name: &str) -> Pki {
        let d = dir.join(name);
        std::fs::create_dir_all(&d).unwrap();
        let run = |args: &str| {
            let out = Command::new("sh").arg("-c").arg(args).current_dir(&d).output().unwrap();
            assert!(out.status.success(), "{args}: {}", String::from_utf8_lossy(&out.stderr));
        };
        let ec = "-newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes";
        run(&format!("openssl req -x509 {ec} -keyout ca.key -out ca.crt -days 2 -subj /CN={name}-ca"));
        run(&format!("openssl req {ec} -keyout srv.key -out srv.csr -subj /CN=server"));
        std::fs::write(d.join("ext"), "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n").unwrap();
        run("openssl x509 -req -in srv.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out srv.crt -days 2 -extfile ext");
        run("openvpn --genkey tls-crypt tc.key");
        Pki { dir: d }
    }

    fn read(&self, f: &str) -> String {
        std::fs::read_to_string(self.dir.join(f)).unwrap()
    }
}

/// The server's namespace and the openvpn server in it.
struct Server {
    ns: Child,
    vpn: Option<Child>,
    conf: PathBuf,
}

impl Server {
    fn start() -> Server {
        let ns = Command::new("unshare").args(["-n", "sleep", "300"]).stdin(Stdio::null()).spawn().unwrap();
        let pid = ns.id();
        let mine = std::fs::read_link("/proc/self/ns/net").unwrap();
        wait_for("the server namespace", 5, || std::fs::read_link(format!("/proc/{pid}/ns/net")).is_ok_and(|n| n != mine));
        Server { ns, vpn: None, conf: PathBuf::new() }
    }

    fn pid(&self) -> u32 {
        self.ns.id()
    }

    fn ip(&self, args: &str) -> String {
        let pid = self.pid().to_string();
        let mut a = vec!["-t", &pid, "-n", "ip"];
        a.extend(args.split_whitespace());
        sh("nsenter", &a)
    }

    fn run_vpn(&mut self) {
        let pid = self.pid().to_string();
        let log = std::fs::File::create(self.conf.with_extension("log")).unwrap();
        let child = Command::new("nsenter")
            .args(["-t", &pid, "-n", "openvpn", "--config"])
            .arg(&self.conf)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.vpn = Some(child);
        wait_for("the server's tun0", 10, || self.ip("-o addr show").contains("10.8.0.1/24"));
    }

    fn stop_vpn(&mut self) {
        if let Some(mut c) = self.vpn.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// A DNS server on the tunnel's far end (what the health probe asks).
    fn dns(&self) {
        let ns = std::fs::File::open(format!("/proc/{}/ns/net", self.pid())).unwrap();
        std::thread::spawn(move || {
            nix::sched::setns(ns, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
            loop {
                // tun0 comes and goes with the server.
                let Ok(sock) = UdpSocket::bind("10.8.0.1:53") else {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                };
                sock.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
                let mut buf = [0u8; 512];
                loop {
                    match sock.recv_from(&mut buf) {
                        Ok((n, from)) => {
                            if let Some(a) = gated::fake::dns_answer(&buf[..n], "10.8.0.1".parse().unwrap()) {
                                let _ = sock.send_to(&a, from);
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            if nix::net::if_::if_nametoindex("tun0").is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        });
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop_vpn();
        let _ = self.ns.kill();
        let _ = self.ns.wait();
    }
}

fn server_conf(dir: &Path, pki: &Pki) -> PathBuf {
    let check = dir.join("check-pass.sh");
    std::fs::write(&check, format!("#!/bin/sh\n{{ IFS= read -r u; IFS= read -r p; }} < \"$1\"\n[ \"$u\" = '{USER}' ] && [ \"$p\" = '{}' ]\n", PASS.replace('\'', "'\\''"))).unwrap();
    sh("chmod", &["+x", check.to_str().unwrap()]);
    let d = pki.dir.display();
    let conf = format!(
        "dev tun0\nproto udp\nport 1194\ntopology subnet\nserver 10.8.0.0 255.255.255.0\nserver-ipv6 fd00:8::/64\n\
         ca {d}/ca.crt\ncert {d}/srv.crt\nkey {d}/srv.key\ndh none\ntls-crypt {d}/tc.key\n\
         verify-client-cert none\nscript-security 2\nauth-user-pass-verify {} via-file\nusername-as-common-name\n\
         push \"dhcp-option DNS 10.8.0.1\"\npush \"redirect-gateway def1\"\npush \"route 198.51.100.0 255.255.255.0\"\npush \"route 203.0.113.0 255.255.255.0 net_gateway\"\n\
         push \"tun-mtu 1400\"\nkeepalive 1 4\ndisable-dco\nverb 3\n",
        check.display()
    );
    let path = dir.join("server.conf");
    std::fs::write(&path, conf).unwrap();
    path
}

/// A client profile in a provider's shape, for `pki`'s server.
fn profile(pki: &Pki, port: u16) -> String {
    format!(
        "client\ndev tun\nproto udp\nremote 192.0.2.1 {port}\nnobind\nremote-cert-tls server\nauth-user-pass\n\
         persist-tun\nresolv-retry infinite\n\
         <ca>\n{}</ca>\n<tls-crypt>\n{}</tls-crypt>\n",
        pki.read("ca.crt"),
        pki.read("tc.key")
    )
}

fn route(id: &str, status: RouteStatus) -> Route {
    let mut r = new_route(id.into(), id.into(), RouteType::Ovpn, "test.ovpn".into());
    r.status = status;
    r
}

fn sysctl(iface: &str, key: &str) -> String {
    std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{iface}/{key}")).unwrap().trim().to_string()
}

fn nft_count(rule: &str) -> u64 {
    let out = sh("nft", &["list", "chain", "inet", "probe", "out"]);
    out.lines()
        .find(|l| l.contains(rule))
        .and_then(|l| l.split("packets ").nth(1)?.split_whitespace().next()?.parse().ok())
        .unwrap_or(0)
}

/// Removes the test's directories however the test ends.
struct Tidy(Vec<PathBuf>);

impl Drop for Tidy {
    fn drop(&mut self) {
        for d in &self.0 {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

// ---- The test ----------------------------------------------------------------

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    ip("link set lo up");
    let dir = std::env::temp_dir().join(format!("gate-ovpn-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let pki = Pki::make(&dir, "good");

    // "The internet": a veth pair, 192.0.2.2 here, 192.0.2.1 at the server.
    let mut server = Server::start();
    ip(&format!("link add isp0 type veth peer name eth0 netns {}", server.pid()));
    ip("addr add 192.0.2.2/24 dev isp0");
    ip("link set isp0 up");
    ip("route add default via 192.0.2.1 dev isp0");
    server.ip("link set lo up");
    server.ip("addr add 192.0.2.1/24 dev eth0");
    server.ip("link set eth0 up");
    server.conf = server_conf(&dir, &pki);
    server.run_vpn();
    server.dns();

    // Counts openvpn's own packets to the server by their mark.
    let mark = gated::ruleset::TUNNEL_MARK;
    sh("nft", &["add", "table", "inet", "probe"]);
    sh("nft", &"add chain inet probe out { type filter hook output priority 0 ; }".split(' ').collect::<Vec<_>>());
    sh("nft", &["add", "rule", "inet", "probe", "out", "ip", "daddr", "192.0.2.1", "udp", "dport", "1194", "meta", "mark", &format!("{mark:#x}"), "counter"]);
    sh("nft", &["add", "rule", "inet", "probe", "out", "ip", "daddr", "192.0.2.1", "udp", "dport", "1194", "meta", "mark", "!=", &format!("{mark:#x}"), "counter"]);

    // Gate's side.
    let state = dir.join("state");
    let configs = Store::for_user(&state, UID).configs();
    let creds = Credentials { username: USER.into(), password: PASS.into() };
    // The profile carries a script that would leave a mark if it ever ran.
    let marker = dir.join("script-ran");
    let evil = format!("script-security 2\nup \"/bin/sh -c 'touch {}'\"\n", marker.display());
    configs.save("r1", &(profile(&pki, 1194) + &evil)).unwrap();
    configs.save_credentials("r1", &creds).unwrap();
    let mut nl = Netlink::open().unwrap();
    let slots = SlotTable::open(&state, &mut nl).unwrap();
    let stats = Arc::new(Stats::new(|| Ok(Reading::new())));
    // Short paths: unix sockets fit in 108 bytes.
    let run_dir = PathBuf::from(format!("/tmp/gov-{}", std::process::id()));
    let _tidy = Tidy(vec![dir.clone(), run_dir.clone()]);
    let mut setup = OvpnSetup::new(run_dir.clone());
    setup.connect_timeout = Duration::from_secs(4);
    let own_user = setup.installed().user;
    println!("openvpn runs as {own_user:?}");
    let down_after = Duration::from_millis(1500);
    let driver = Arc::new(TunnelDriver::new(UID, Arc::clone(&slots), stats, Store::for_user(&state, UID).configs()).with_health(HealthConfig::quick(down_after)).with_ovpn(setup));

    // 1. Connect: from a thread that then ends, as gated's connect threads
    //    do. openvpn must outlive it (PR_SET_PDEATHSIG follows the thread
    //    that forked: the spawner thread is what keeps it alive).
    let d = Arc::clone(&driver);
    let up = std::thread::spawn(move || d.connect(&route("r1", RouteStatus::Connecting))).join().unwrap().expect("connects");
    assert_eq!(up.dns.as_deref(), Some("10.8.0.1"), "the pushed DNS server");
    let iface = tunnel_iface(slots.get(UID, "r1").unwrap());
    let index = iface_up(&iface).expect("the tunnel device is up");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(gate_openvpns().len(), 1, "openvpn outlived the thread that started it");
    // 8.4: as its own user, with CAP_NET_ADMIN alone.
    if let Some((uid, _)) = own_user {
        let status = std::fs::read_to_string(format!("/proc/{}/status", gate_openvpns()[0])).unwrap();
        let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).unwrap().split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(field("Uid:"), vec![uid.to_string(); 4], "openvpn's uids");
        for set in ["CapEff:", "CapPrm:", "CapAmb:"] {
            assert_eq!(field(set), vec!["0000000000001000"], "{set} is CAP_NET_ADMIN alone");
        }
        assert_eq!(field("Groups:"), Vec::<String>::new(), "no supplementary groups");
        let run_mode = std::fs::metadata(&run_dir).unwrap();
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&run_mode.permissions()) & 0o777, 0o711);
        let dir = std::fs::metadata(run_dir.join(&iface)).unwrap();
        assert_eq!(std::os::unix::fs::MetadataExt::uid(&dir), uid, "its directory is its own");
    }
    let link = ip(&format!("-d -o link show dev {iface}"));
    assert!(link.contains("tun") && link.contains("mtu 1500"), "the server's last tun-mtu wins: {link}");
    let addrs = ip(&format!("-o addr show dev {iface}"));
    assert!(addrs.contains("10.8.0.2/32") && addrs.contains("noprefixroute"), "{addrs}");
    // The server's IPv6 address for us: routing sends the route's IPv6 here (7.7).
    assert!(addrs.contains("fd00:8::1000/128"), "{addrs}");
    assert!(gated::routing::V6Links::read(&mut Netlink::open().unwrap()).unwrap().with_address.contains(&index));
    assert_eq!((sysctl(&iface, "rp_filter").as_str(), sysctl(&iface, "route_localnet").as_str()), ("2", "1"));
    assert!(!marker.exists(), "the profile's up script ran");

    // 2. Nothing pushed reached any table: no redirect-gateway, no pushed
    //    route, no route for the tunnel's subnet. Only gated's own (routing.rs).
    let all = ip("route show table all");
    // (203.0.113.0/24 goes via `net_gateway`, the uplink: the one a
    // pushed route could actually get, since the others need the tunnel.)
    assert!(!all.contains("198.51.100.0") && !all.contains("203.0.113.0") && !all.contains("10.8.0.0") && !all.contains("0.0.0.0/1"), "{all}");
    for fam in ["-4", "-6"] {
        let main = ip(&format!("{fam} route show table main"));
        assert!(!main.contains(&iface), "main table ({fam}) uses the tunnel:\n{main}");
    }
    assert!(ip("rule show").lines().count() <= 3, "openvpn added rules: {}", ip("rule show"));

    // 3. openvpn's own packets carry the tunnel mark, all of them.
    assert!(nft_count("meta mark 0x47620000") > 0, "{}", sh("nft", &["list", "table", "inet", "probe"]));
    assert_eq!(nft_count("meta mark != 0x47620000"), 0, "unmarked packets to the server");

    // 4. Health: the probe through the tunnel gives a latency; a working
    //    tunnel isn't reported lost.
    let up_routes = [route("r1", RouteStatus::Up)];
    wait_for("a probed latency", 6, || driver.latencies(&up_routes).contains_key("r1"));
    std::thread::sleep(down_after * 2);
    assert!(driver.dropped(&up_routes).is_empty(), "a working tunnel stays up");
    assert_eq!(iface_up(&iface), Some(index));

    // 5. The server goes away: lost (a network error, so it retries), and
    //    openvpn is stopped rather than left reconnecting on its own.
    server.stop_vpn();
    let mut lost = vec![];
    wait_for("the dead server reported", 10, || {
        lost = driver.dropped(&up_routes);
        !lost.is_empty()
    });
    assert_eq!(lost[0].1, ErrorKind::Network, "{lost:?}");
    wait_for("openvpn stopped", 5, || gate_openvpns().is_empty());
    assert!(nix::net::if_::if_nametoindex(iface.as_str()).is_err(), "its device went with it");
    // While the server is down, connecting fails as a network error, in time.
    let t = Instant::now();
    let e = driver.connect(&route("r1", RouteStatus::Failed)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Network, "{e:?}");
    assert!(t.elapsed() < Duration::from_secs(7), "{:?}", t.elapsed());
    assert!(gate_openvpns().is_empty() && nix::net::if_::if_nametoindex(iface.as_str()).is_err(), "a failed connect leaves nothing");

    // 6. Back up: reconnects; reconnecting again replaces the openvpn.
    server.run_vpn();
    driver.connect(&route("r1", RouteStatus::Failed)).expect("reconnects");
    let first = gate_openvpns();
    driver.connect(&route("r1", RouteStatus::Up)).expect("reconnects again");
    let second = gate_openvpns();
    assert_eq!(second.len(), 1);
    assert_ne!(first, second, "a fresh openvpn");

    // 7. Disconnect: openvpn, its device and its files are gone.
    driver.disconnect(&up_routes[0]);
    assert!(gate_openvpns().is_empty());
    assert!(nix::net::if_::if_nametoindex(iface.as_str()).is_err());
    assert_eq!(std::fs::read_dir(&run_dir).unwrap().count(), 0, "profile and socket removed");

    // 8. Credentials (decision 3): wrong ones are an auth error, quickly;
    //    none stored, an auth error before openvpn even runs.
    configs.save("r-pw", &profile(&pki, 1194)).unwrap();
    configs.save_credentials("r-pw", &Credentials { username: USER.into(), password: "wrong".into() }).unwrap();
    let t = Instant::now();
    let e = driver.connect(&route("r-pw", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e, (ErrorKind::Auth, "The server refused the username or password".into()));
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    configs.save("r-nopw", &profile(&pki, 1194)).unwrap();
    let e = driver.connect(&route("r-nopw", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e, (ErrorKind::Auth, "Enter the username and password for this profile".into()));

    // 9. Config errors: a server whose certificate isn't from the profile's
    //    CA, a damaged certificate, a profile that's been tampered with on disk.
    let other = Pki::make(&dir, "other");
    let mut mismatched = profile(&pki, 1194);
    mismatched = mismatched.replace(&pki.read("ca.crt"), &other.read("ca.crt"));
    configs.save("r-ca", &mismatched).unwrap();
    configs.save_credentials("r-ca", &creds).unwrap();
    let e = driver.connect(&route("r-ca", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e, (ErrorKind::Config, "The server's certificate doesn't match the profile".into()));
    configs.save("r-junk", &profile(&pki, 1194).replace("-----BEGIN CERTIFICATE-----\n", "-----BEGIN CERTIFICATE-----\nnot base64 at all\n")).unwrap();
    configs.save_credentials("r-junk", &creds).unwrap();
    let e = driver.connect(&route("r-junk", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Config, "{e:?}");
    assert!(e.1.starts_with("OpenVPN couldn't use this profile"), "{}", e.1);
    configs.save("r-evil", &(profile(&pki, 1194) + "plugin /tmp/evil.so\n")).unwrap();
    let e = driver.connect(&route("r-evil", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Config);
    assert!(e.1.contains("\"plugin\" runs a program"), "{}", e.1);

    // 10. Nobody there: a network error after the timeout.
    configs.save("r-port", &profile(&pki, 1195)).unwrap();
    configs.save_credentials("r-port", &creds).unwrap();
    let e = driver.connect(&route("r-port", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Network, "{e:?}");
    assert!(e.1.contains("192.0.2.1:1195"), "{}", e.1);
    assert!(gate_openvpns().is_empty() && tunnel::gate_links(&mut nl).unwrap().is_empty(), "failed connects leave nothing");
    assert!(!marker.exists());

    // 11. Leftovers from an earlier gated: Gate's tun devices go, fakes stay.
    ip("tuntap add dev gate-00fd mode tun");
    ip("link add gate-00ff type veth peer name fake-peer");
    assert_eq!(tunnel::remove_stale(&mut nl).unwrap(), ["gate-00fd"]);
    assert!(nix::net::if_::if_nametoindex("gate-00ff").is_ok());

    println!("openvpn sandbox: all checks passed");
}
