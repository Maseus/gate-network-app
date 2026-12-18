//! Roadmap 6.6: `gate run` for real, on the session's own systemd user
//! manager (no root, no namespace). The command must land in its own
//! `gate-<name>-<n>.scope`, keep its exit status, its working directory and
//! its environment, and gated's watcher must see it as the app `cli:<name>`.
//!
//! Skips (passes) without a systemd user manager (CI), unless
//! `GATE_REQUIRE_SANDBOX=1`.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const GATE: &str = env!("CARGO_BIN_EXE_gate");

fn user_manager() -> bool {
    Command::new("systemctl").args(["--user", "is-system-running"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.code().is_some_and(|c| c <= 1))
}

fn skip() -> bool {
    if user_manager() {
        return false;
    }
    assert!(std::env::var_os("GATE_REQUIRE_SANDBOX").is_none(), "no systemd user manager");
    eprintln!("SKIPPED: no systemd user manager");
    true
}

#[test]
fn runs_in_a_scope_of_its_own() {
    if skip() {
        return;
    }
    let out = Command::new(GATE).args(["run", "sh", "-c", "cat /proc/self/cgroup; pwd; echo \"$GATE_TEST_VAR\"; exit 7"]).env("GATE_TEST_VAR", "kept").current_dir("/tmp").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut lines = text.lines();
    let cgroup = lines.next().unwrap_or_default();
    let unit = cgroup.rsplit('/').next().unwrap();
    assert!(cgroup.contains("/app.slice/") && unit.starts_with("gate-sh-") && unit.ends_with(".scope"), "{cgroup}");
    assert_eq!(gate_core::units::classify(unit, gate_core::units::Place::UserApps), gate_core::units::Unit::App { app_id: "cli:sh".into(), kind: gate_core::model::AppKind::Cli });
    assert_eq!(lines.next(), Some("/tmp"), "working directory kept");
    assert_eq!(lines.next(), Some("kept"), "environment kept");
    assert_eq!(out.status.code(), Some(7), "exit status kept");
    // Collected afterwards: nothing left in the user manager. Older systemd
    // (Ubuntu 24.04's 255) removes a finished scope a moment later, so wait.
    let gone = || {
        let left = Command::new("systemctl").args(["--user", "list-units", "--all", "--no-legend", unit]).output().unwrap();
        String::from_utf8_lossy(&left.stdout).trim().is_empty()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !gone() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(gone(), "the scope is gone");
}

#[test]
fn gated_sees_it_as_its_own_app() {
    if skip() {
        return;
    }
    let mut child = Command::new(GATE).args(["run", "sleep", "5"]).spawn().unwrap();
    let mut tree = gated::watch::Tree::kernel();
    let deadline = Instant::now() + Duration::from_secs(5);
    let found = loop {
        tree.scan();
        if let Some((path, s)) = tree.units().iter().find(|(p, _)| p.contains("/gate-sleep-")) {
            break Some((path.clone(), s.app_id.clone()));
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let _ = child.kill();
    let _ = child.wait();
    let (path, app) = found.expect("the scope appears in the tree");
    assert_eq!(app, "cli:sleep", "{path}");
    assert_eq!(gated::ruleset::cgroup_level(&path), Some(5), "an app-level cgroup, so it gets its own map entry");
}

#[test]
fn a_missing_command_is_reported() {
    if skip() {
        return;
    }
    let out = Command::new(GATE).args(["run", "/nonexistent/gate-test-command"]).output().unwrap();
    assert_ne!(out.status.code(), Some(0));
    let no_args = Command::new(GATE).output().unwrap();
    assert_eq!(no_args.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&no_args.stderr).starts_with("usage: gate run"));
}
