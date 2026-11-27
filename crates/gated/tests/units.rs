//! Roadmap 8.1: the systemd units say what the boot lock and its ways out
//! rely on. A unit that drifts (back to 2.7's mock without `--enforce`, a
//! start limit, a lock ordered after the network, a lost `gate.off`) would
//! still install and start, so nothing else would notice.

use std::process::Command;

fn unit(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../../packaging/systemd/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The values of `key=` in a unit, comments skipped.
fn values(text: &str, key: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.strip_prefix(&format!("{key}=")))
        .map(str::to_string)
        .collect()
}

fn words(text: &str, key: &str) -> Vec<String> {
    values(text, key).iter().flat_map(|v| v.split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect()
}

#[test]
fn gated_enforces_and_never_gives_up() {
    let u = unit("gated.service");
    assert_eq!(values(&u, "ExecStart"), ["/usr/local/bin/gated --enforce"]);
    assert_eq!(values(&u, "StartLimitIntervalSec"), ["0"], "systemd's default gives up after 5 starts");
    assert_eq!(values(&u, "Restart"), ["always"]);
    assert_eq!(values(&u, "RestartMaxDelaySec"), ["60"]);
    assert_eq!(values(&u, "ConditionKernelCommandLine"), ["!gate.off"]);
    assert!(words(&u, "After").contains(&"gate-lock.service".to_string()));
    let caps = words(&u, "CapabilityBoundingSet");
    for c in ["CAP_NET_ADMIN", "CAP_SETUID", "CAP_SETGID", "CAP_CHOWN", "CAP_FOWNER", "CAP_DAC_OVERRIDE", "CAP_KILL"] {
        assert!(caps.contains(&c.to_string()), "{c} missing: {caps:?}");
    }
    for c in ["CAP_SYS_ADMIN", "CAP_SYS_MODULE", "CAP_SYS_PTRACE"] {
        assert!(!caps.contains(&c.to_string()), "{c} isn't needed");
    }
    let families = words(&u, "RestrictAddressFamilies");
    for f in ["AF_UNIX", "AF_NETLINK", "AF_INET", "AF_INET6"] {
        assert!(families.contains(&f.to_string()), "{f} missing");
    }
    assert_eq!(values(&u, "DeviceAllow"), ["/dev/net/tun rw"]);
    assert_eq!(values(&u, "ReadWritePaths"), ["/proc/sys/net"]);
    assert_eq!(values(&u, "ProtectHome"), ["read-only"]);
    assert_ne!(values(&u, "ProtectProc"), ["invisible"], "gated reads every user's /proc/<pid>");
    assert_eq!(words(&u, "StateDirectory"), ["gate", "gate-tor"]);
}

#[test]
fn the_lock_comes_before_the_network() {
    let u = unit("gate-lock.service");
    assert_eq!(values(&u, "ExecStart"), ["/usr/local/bin/gated --boot-lock"]);
    assert_eq!(values(&u, "DefaultDependencies"), ["no"]);
    let before = words(&u, "Before");
    assert!(before.contains(&"network-pre.target".to_string()) && before.contains(&"gated.service".to_string()), "{before:?}");
    assert_eq!(words(&u, "Wants"), ["network-pre.target"], "or network-pre.target may not be in the boot at all");
    assert_eq!(values(&u, "ConditionKernelCommandLine"), ["!gate.off"]);
    assert_eq!(values(&u, "Type"), ["oneshot"]);
    assert_eq!(values(&u, "RemainAfterExit"), ["yes"]);
    assert_eq!(values(&u, "WantedBy"), ["sysinit.target"]);
}

#[test]
fn systemd_accepts_both() {
    let dir = format!("{}/../../packaging/systemd", env!("CARGO_MANIFEST_DIR"));
    let out = match Command::new("systemd-analyze").args(["verify", &format!("{dir}/gated.service"), &format!("{dir}/gate-lock.service")]).output() {
        Ok(o) => o,
        Err(e) => return eprintln!("SKIPPED: no systemd-analyze ({e})"),
    };
    let err = String::from_utf8_lossy(&out.stderr);
    // A binary not installed yet is fine; anything about the units' own lines isn't.
    let real: Vec<&str> = err.lines().filter(|l| !l.contains("/usr/local/bin/gated") && !l.trim().is_empty()).collect();
    assert!(real.is_empty(), "{err}");
}
