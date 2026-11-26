//! Roadmap 6.4: forgetting connections an earlier gated pinned. In an
//! unprivileged network namespace: two UDP flows get conntrack marks (one
//! of Gate's, one of other software's); `forget_gate_marks` must make the
//! first start over unpinned and leave the second alone.
//!
//! Skips (passes) without unprivileged namespaces, unless
//! `GATE_REQUIRE_SANDBOX=1`.

use std::net::UdpSocket;
use std::process::Command;

const INNER: &str = "GATE_CONNTRACK_SANDBOX";

fn require() -> bool {
    std::env::var_os("GATE_REQUIRE_SANDBOX").is_some()
}

#[test]
fn sandbox_conntrack() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    let out = Command::new("unshare").arg("-rn").arg(std::env::current_exe().unwrap()).args(["--exact", "in_sandbox", "--nocapture"]).env(INNER, "1").output();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require() => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !require() && text.starts_with("unshare:") {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("all checks passed"), "{text}");
}

fn sh(cmd: &str, args: &[&str]) -> String {
    let out = Command::new(cmd).args(args).output().unwrap();
    assert!(out.status.success(), "{cmd} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn count(name: &str) -> u64 {
    let out = sh("nft", &["list", "counter", "inet", "t", name]);
    out.split("packets ").nth(1).and_then(|r| r.split_whitespace().next()).and_then(|n| n.parse().ok()).unwrap()
}

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    sh("ip", &["link", "set", "lo", "up"]);
    sh("ip", &["link", "add", "d0", "type", "dummy"]);
    sh("ip", &["link", "set", "d0", "up"]);
    sh("ip", &["addr", "add", "192.0.2.2/24", "dev", "d0"]);
    sh("ip", &["route", "add", "default", "dev", "d0"]);
    // Each flow's packets: counted as pinned when their entry already has
    // the mark, then given it (as Gate's mark_out pins a new connection).
    let rules = "table inet t {
  counter gate_pinned {}
  counter other_pinned {}
  chain out {
    type filter hook output priority 0; policy accept;
    udp dport 9 ct mark 0x47610001 counter name gate_pinned
    udp dport 10 ct mark 0x00001234 counter name other_pinned
    udp dport 9 ct mark set 0x47610001
    udp dport 10 ct mark set 0x00001234
  }
}
";
    let path = std::env::temp_dir().join(format!("ct-{}.nft", std::process::id()));
    std::fs::write(&path, rules).unwrap();
    sh("nft", &["-f", path.to_str().unwrap()]);
    let _ = std::fs::remove_file(&path);
    let gate = UdpSocket::bind("0.0.0.0:0").unwrap();
    let other = UdpSocket::bind("0.0.0.0:0").unwrap();
    let send = || {
        gate.send_to(b"g", "203.0.113.5:9").unwrap();
        other.send_to(b"o", "203.0.113.5:10").unwrap();
    };
    send(); // new entries, marked
    send(); // pinned
    assert_eq!((count("gate_pinned"), count("other_pinned")), (1, 1), "both flows pinned");

    gated::conntrack::forget_gate_marks().expect("forget");
    send();
    assert_eq!(count("gate_pinned"), 1, "Gate's flow started over: its next packet wasn't pinned");
    assert_eq!(count("other_pinned"), 2, "other software's marks are left alone");
    send();
    assert_eq!(count("gate_pinned"), 2, "and it's pinned again from then on");
    // Nothing to forget is fine too.
    sh("nft", &["delete", "table", "inet", "t"]);
    gated::conntrack::forget(0x4761_0000, 0xffff_0000).expect("nothing matching is no error");
    println!("conntrack sandbox: all checks passed");
}
