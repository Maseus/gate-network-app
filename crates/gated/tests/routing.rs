//! Roadmap 3.2: per-route tables and rules, against a real kernel.
//!
//! `sandbox_routing` re-runs this test binary under `unshare -rn`, so
//! `in_sandbox` gets a fresh network namespace where it is root: veth pairs
//! stand in for the uplink and a tunnel, and the netlink code changes real
//! routing state. Nothing on the host is touched. Without unprivileged
//! namespaces the test says so and passes, unless `GATE_REQUIRE_SANDBOX=1`.

use gate_core::model::LanMode;
use gated::netlink::Netlink;
use gated::routing::*;
use gated::ruleset::Slot;
use std::process::Command;

const INNER: &str = "GATE_ROUTING_SANDBOX";

#[test]
fn sandbox_routing() {
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(exe)
        .args(["--exact", "in_sandbox", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output();
    let require = std::env::var_os("GATE_REQUIRE_SANDBOX").is_some();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !out.status.success() && text.contains("unshare:") && !require {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed"), "sandbox run failed:\n{text}");
}

/// Runs a setup or inspection command; returns (success, output).
fn ip(args: &str) -> (bool, String) {
    let out = Command::new("ip").args(args.split_whitespace()).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn must(args: &str) -> String {
    let (ok, out) = ip(args);
    assert!(ok, "ip {args}: {out}");
    out
}

/// Where a packet to `dst` with `mark` goes: `Some(device)`, or `None` when
/// the kernel has no way out for it (blackhole).
fn route_get(dst: &str, mark: Option<u32>) -> Option<String> {
    let fam = if dst.contains(':') { "-6 " } else { "" };
    let mark = mark.map(|m| format!(" mark {m:#x}")).unwrap_or_default();
    let (ok, out) = ip(&format!("{fam}route get {dst}{mark}"));
    if !ok {
        return None;
    }
    let words: Vec<&str> = out.split_whitespace().collect();
    words.windows(2).find(|w| w[0] == "dev").map(|w| w[1].to_string())
}

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return; // only meaningful when sandbox_routing runs it
    }
    // An uplink with IPv4 and IPv6 defaults in main, and one tunnel.
    must("link set lo up");
    must("link add up0 type veth peer name up0p");
    must("link set up0 up");
    must("link set up0p up");
    must("addr add 192.168.50.2/24 dev up0");
    must("addr add 2001:db8:50::2/64 dev up0 nodad");
    must("route add default via 192.168.50.1 dev up0");
    must("-6 route add default via 2001:db8:50::1 dev up0");
    must("link add gate-t1 type veth peer name gate-t1p");
    must("link set gate-t1 up");
    must("link set gate-t1p up");
    must("addr add 10.200.0.1/30 dev gate-t1");

    // Other software's routing, which Gate must leave alone. One rule even
    // shares Gate's priority, one table sits just outside Gate's range.
    must("rule add fwmark 0x1 table 100 priority 9000");
    must("route add blackhole default table 100");
    must("route add 10.0.0.0/8 dev up0 table 0x47620001");
    let foreign_rules = must("rule show");
    // A leftover in Gate's range (say, from an older gated): must be removed.
    must("rule add fwmark 0x47610009 table 0x47610009 priority 1234");
    must("route add 10.9.0.0/16 dev up0 table 0x47610009");

    let lan = vec![
        LanNet { net: "192.168.50.0/24".parse().unwrap(), dev: "up0".into() },
        LanNet { net: "169.254.0.0/16".parse().unwrap(), dev: "up0".into() },
        LanNet { net: "fe80::/10".parse().unwrap(), dev: "up0".into() },
    ];
    let specs = |lan1| {
        vec![
            TableSpec { slot: Slot(1), tunnel: Some("gate-t1".into()), lan: lan1 },
            // A tunnel that isn't up.
            TableSpec { slot: Slot(2), tunnel: Some("gate-t2".into()), lan: LanMode::Allow },
            // Tor: no interface, LAN blocked.
            TableSpec { slot: Slot(3), tunnel: None, lan: LanMode::Block },
        ]
    };
    let (m1, m2, m3) = (Slot(1).mark(), Slot(2).mark(), Slot(3).mark());
    let mut nl = Netlink::open().unwrap();

    // ---- First apply --------------------------------------------------------
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    let t1 = iface_up("gate-t1").expect("gate-t1 is up");
    assert!(want.routes.iter().any(|r| r.kind == Kind::Dev(t1)), "the tunnel route is wanted: {want:?}");
    let ops = reconcile(&mut nl, &want).unwrap();
    assert!(!ops.is_empty());
    assert!(ops.iter().any(|o| matches!(o, Op::DelRule(r) if r.table == 0x47610009)), "{ops:?}");
    assert!(ops.iter().any(|o| matches!(o, Op::DelRoute(r) if r.table == 0x47610009)), "{ops:?}");
    assert_eq!(read(&mut nl).unwrap(), want);
    assert!(must(&format!("route show table {m1:#x}")).contains("proto 71"));
    // Applying again changes nothing.
    assert_eq!(reconcile(&mut nl, &want).unwrap(), vec![]);

    // ---- Where packets go ---------------------------------------------------
    assert_eq!(route_get("1.1.1.1", None).as_deref(), Some("up0"), "unmarked: main table");
    assert_eq!(route_get("1.1.1.1", Some(m1)).as_deref(), Some("gate-t1"), "route 1: its tunnel");
    assert_eq!(route_get("192.168.50.7", Some(m1)).as_deref(), Some("up0"), "route 1, LAN Allow: the uplink");
    assert_eq!(route_get("169.254.1.1", Some(m1)).as_deref(), Some("up0"), "route 1, link-local: the uplink");
    assert_eq!(route_get("2001:db8::1", None).as_deref(), Some("up0"), "unmarked IPv6: main table");
    assert_eq!(route_get("2001:db8::1", Some(m1)), None, "route 1, IPv6: blackholed");
    assert_eq!(route_get("1.1.1.1", Some(m2)), None, "route 2, tunnel down: blackholed");
    assert_eq!(route_get("192.168.50.7", Some(m2)).as_deref(), Some("up0"), "route 2, LAN Allow: the uplink");
    assert_eq!(route_get("1.1.1.1", Some(m3)), None, "Tor: blackholed");
    assert_eq!(route_get("192.168.50.7", Some(m3)), None, "Tor, LAN Block: blackholed");

    // ---- The tunnel dies ----------------------------------------------------
    must("link del gate-t1");
    assert_eq!(route_get("1.1.1.1", Some(m1)), None, "dead tunnel: blackholed, nothing falls through");
    // The kernel already dropped the tunnel's route; nothing else to do.
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    assert_eq!(reconcile(&mut nl, &want).unwrap(), vec![]);
    // It comes back (a new interface, so a new index).
    must("link add gate-t1 type veth peer name gate-t1p");
    must("link set gate-t1 up");
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    let ops = reconcile(&mut nl, &want).unwrap();
    assert_eq!(ops.len(), 2, "its default route, in the route's table and its DNS table: {ops:?}");
    assert_eq!(route_get("1.1.1.1", Some(m1)).as_deref(), Some("gate-t1"));

    // ---- IPv6 through the tunnel (7.7) --------------------------------------
    // (Until here gate-t1 had only a link-local IPv6 address: blackholed.)
    must("addr add fd00:9::2/128 dev gate-t1 nodad noprefixroute");
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    let ops = reconcile(&mut nl, &want).unwrap();
    assert_eq!(ops.len(), 5, "two default routes, and the last resort's address, route and rule: {ops:?}");
    assert_eq!(reconcile(&mut nl, &want).unwrap(), vec![], "read back as asked for");
    assert_eq!(route_get("2001:db8::1", Some(m1)).as_deref(), Some("gate-t1"), "route 1, IPv6: its tunnel");
    assert_eq!(route_get("2001:db8::1", Some(m2)), None, "route 2, tunnel down: blackholed");
    assert_eq!(route_get("2001:db8::1", Some(m3)), None, "Tor: blackholed");
    assert_eq!(route_get("2001:db8::1", None).as_deref(), Some("up0"), "unmarked, with IPv6 on the network: main table");
    // No IPv6 on the network: the last resort, which leads nowhere. Not out
    // of any interface, nor to a server on this machine, with no nftables
    // rules here to stop it.
    must("-6 route del default via 2001:db8:50::1 dev up0");
    assert_eq!(route_get("2001:db8::1", None).as_deref(), Some("lo"), "unmarked, without: the last resort");
    let tcp = std::net::TcpListener::bind("[::]:0").unwrap();
    let udp = std::net::UdpSocket::bind("[::]:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    let to = |port| std::net::SocketAddr::new("2001:db8::1".parse().unwrap(), port);
    let sent = || -> u64 { ["up0", "gate-t1"].iter().map(|i| must(&format!("-s -j link show dev {i}")).split("\"tx\":{\"bytes\":").nth(1).unwrap().split(',').next().unwrap().parse::<u64>().unwrap()).sum() };
    let client = std::net::UdpSocket::bind("[::]:0").unwrap();
    let before = sent();
    client.connect(to(udp.local_addr().unwrap().port())).expect("the lookup succeeds");
    assert_eq!(client.local_addr().unwrap().ip(), std::net::IpAddr::from(LAST_RESORT_SOURCE));
    // What its packets are sized for: a tunnel, not `lo`'s 64 KB.
    let (mut mtu, mut len) = (0i32, 4u32);
    let r = unsafe { nix::libc::getsockopt(std::os::fd::AsRawFd::as_raw_fd(&client), nix::libc::IPPROTO_IPV6, nix::libc::IPV6_MTU, (&raw mut mtu).cast(), &mut len) };
    assert_eq!((r, mtu), (0, 1280));
    for _ in 0..10 {
        let _ = client.send(&[0; 1000]);
    }
    let e = std::net::TcpStream::connect_timeout(&to(tcp.local_addr().unwrap().port()), std::time::Duration::from_secs(3)).unwrap_err();
    assert_ne!(e.kind(), std::io::ErrorKind::TimedOut, "an error, not silence: {e}");
    assert!(tcp.accept().is_err() && udp.recv(&mut [0; 10]).is_err(), "nothing reached this machine's servers");
    assert!(sent() - before < 5000, "nothing left");
    // The address goes (the tunnel reconnected with another config): all of it goes.
    must("addr del fd00:9::2/128 dev gate-t1");
    must("-6 route add default via 2001:db8:50::1 dev up0");
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    assert_eq!(reconcile(&mut nl, &want).unwrap().len(), 5);
    assert_eq!(route_get("2001:db8::1", Some(m1)), None, "blackholed again");
    assert!(!must("-6 addr show dev lo").contains("fd47:"), "no address left on lo");
    // IPv6 switched off on lo only: no last resort, and no error.
    must("addr add fd00:9::2/128 dev gate-t1 nodad noprefixroute");
    std::fs::write("/proc/sys/net/ipv6/conf/lo/disable_ipv6", "1").unwrap();
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    assert!(!want.last_resort_source);
    reconcile(&mut nl, &want).unwrap();
    assert_eq!(route_get("2001:db8::1", Some(m1)).as_deref(), Some("gate-t1"));
    std::fs::write("/proc/sys/net/ipv6/conf/lo/disable_ipv6", "0").unwrap();
    let want = desired(&specs(LanMode::Allow), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    reconcile(&mut nl, &want).unwrap();

    // ---- Local network: Allow → Block, in place -----------------------------
    let want = desired(&specs(LanMode::Block), &lan, iface_up, &V6Links::read(&mut nl).unwrap());
    let ops = reconcile(&mut nl, &want).unwrap();
    assert_eq!(ops.len(), 3, "one replacement per LAN entry: {ops:?}");
    assert_eq!(route_get("192.168.50.7", Some(m1)), None, "LAN Block: blackholed");
    assert_eq!(route_get("1.1.1.1", Some(m1)).as_deref(), Some("gate-t1"), "the tunnel is unaffected");
    // DNS to a server on the LAN (the router) still routes into the tunnel
    // under Block, so the DNS redirect gets to rewrite it (5.6).
    for proto in ["udp", "tcp"] {
        let got = must(&format!("route get 192.168.50.1 mark {m1:#x} ipproto {proto} dport 53"));
        assert!(got.contains("dev gate-t1"), "a {proto} lookup to the router under Block: {got}");
        let other = Command::new("ip").args(["route", "get", "192.168.50.1", "mark", &format!("{m1:#x}"), "ipproto", proto, "dport", "80"]).output().unwrap();
        assert!(!other.status.success() || !String::from_utf8_lossy(&other.stdout).contains("dev"), "other ports stay blackholed");
    }

    // ---- Teardown leaves other software's routing as it was -----------------
    reconcile(&mut nl, &State::default()).unwrap();
    assert_eq!(read(&mut nl).unwrap(), State::default());
    assert_eq!(must("rule show"), foreign_rules);
    assert!(must("route show table 100").contains("blackhole default"));
    assert!(must("route show table 0x47620001").contains("10.0.0.0/8"));
    assert_eq!(route_get("1.1.1.1", Some(m1)).as_deref(), Some("up0"), "no Gate rule left: main table");

    // ---- 8.0d: told the kernel has no IPv6, reading never asks for IPv6 ----
    // (such a kernel refuses), so it sees none of Gate's IPv6 rules or routes.
    must("-6 rule add fwmark 0x47610042 table 0x47610042 priority 9000 proto 71");
    must("-6 route add blackhole ::/0 table 0x47610042 metric 4000 proto 71");
    let with = gated::routing::read_for(&mut nl, true).unwrap();
    let without = gated::routing::read_for(&mut nl, false).unwrap();
    assert!(with.rules.iter().any(|r| r.v6) && with.routes.iter().any(|r| r.dst.is_v6()), "with IPv6: seen\n{with:?}");
    assert!(!without.rules.iter().any(|r| r.v6) && !without.routes.iter().any(|r| r.dst.is_v6()), "without IPv6: not asked for\n{without:?}");
    reconcile(&mut nl, &State::default()).unwrap();
    assert_eq!(read(&mut nl).unwrap(), State::default(), "and removed again");
}
