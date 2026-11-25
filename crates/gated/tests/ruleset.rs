//! Roadmap 3.1: the ruleset generator.
//!
//! - **Golden files** in `tests/golden/`: the generated script must match
//!   byte for byte. After an intended change, regenerate them with
//!   `GATE_BLESS=1 cargo test -p gated --test ruleset` and review the diff.
//! - **Sandbox:** the kernel must accept every golden file. Each one is loaded
//!   twice (first load, then a replace) in an unprivileged user, network and
//!   mount namespace, with a tmpfs over `/sys/fs/cgroup` holding empty
//!   directories for the files' cgroup paths, so nothing on the host is touched.
//!   If namespaces aren't available the test says so and passes, unless
//!   `GATE_REQUIRE_SANDBOX=1`.

use gate_core::model::{AppKind, LanMode, Policy};
use gate_core::sample::sample_engine;
use gated::ruleset::*;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const USER: &str = "user.slice/user-1000.slice/user@1000.service/app.slice";

fn golden_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

/// Plausible cgroups for the sample's running apps (decision 1's unit names).
fn sample_cgroups() -> HashMap<String, Vec<String>> {
    let e = sample_engine();
    e.apps
        .iter()
        .filter(|a| a.running)
        .map(|a| {
            let paths = match a.kind {
                // Two windows, two units.
                AppKind::Desktop if a.app_id == "org.mozilla.firefox" => vec![
                    format!("{USER}/app-{}@0a1b.service", a.app_id),
                    format!("{USER}/app-{}@9f8e.service", a.app_id),
                ],
                AppKind::Desktop => vec![format!("{USER}/app-{}@1c2d.service", a.app_id)],
                AppKind::Flatpak => vec![format!("{USER}/app-flatpak-{}-4821.scope", a.app_id)],
                AppKind::Cli => vec![format!("{USER}/gate-{}-1.scope", a.app_id.trim_start_matches("cli:"))],
                AppKind::Service if a.app_id == "docker.service" => vec![format!("system.slice/{}", a.app_id)],
                AppKind::Service => vec![format!("{USER}/{}", a.app_id)],
            };
            (a.id.clone(), paths)
        })
        .collect()
}

fn sample_slots() -> HashMap<String, Slot> {
    (1..=5).map(|n| (format!("r{n}"), Slot(n))).collect()
}

/// Every case, as (golden file name, rules).
fn cases() -> Vec<(&'static str, Rules)> {
    let sample = user_rules(&sample_engine(), &sample_slots(), &sample_cgroups());

    // Paused: only the locked apps stay blocked (decision 2).
    let mut paused = sample_engine();
    paused.on = false;
    let paused = user_rules(&paused, &sample_slots(), &sample_cgroups());

    // DNS and LAN edge cases, by hand.
    let r = |slot, dns, lan| RouteRules { slot: Slot(slot), dns, lan };
    let edges = Rules {
        routes: vec![
            r(0x10, Dns::Server("[2001:db8::53]:53".parse().unwrap()), LanMode::Allow),
            r(0x11, Dns::Blocked, LanMode::Block),
            r(0x12, Dns::Server("127.0.0.1:9053".parse().unwrap()), LanMode::Block),
            r(0xfffe, Dns::System, LanMode::Allow),
        ],
        apps: vec![
            AppRules { cgroup: format!("{USER}/app-google\\x2dchrome@1.service"), target: Target::Route(Slot(0x10)) },
            AppRules { cgroup: "system.slice/cups.service".into(), target: Target::Route(Slot(0x11)) },
            AppRules { cgroup: format!("{USER}/gate-torsocks-2.scope"), target: Target::Route(Slot(0x12)) },
        ],
    };

    // Two users together: their routes and apps sit side by side.
    let mut two = Rules::default();
    two.extend(user_rules(&sample_engine(), &sample_slots(), &sample_cgroups()));
    let mut other = sample_engine();
    other.policy = Policy::Direct;
    let slots2: HashMap<_, _> = (1..=5).map(|n| (format!("r{n}"), Slot(0x100 + n))).collect();
    let cg2: HashMap<_, _> = sample_cgroups()
        .into_iter()
        .map(|(k, v)| (k, v.into_iter().map(|p| p.replace("1000", "1001")).filter(|p| !p.starts_with("system.slice")).collect()))
        .collect();
    two.extend(user_rules(&other, &slots2, &cg2));

    vec![("empty", Rules::default()), ("sample", sample), ("paused", paused), ("edges", edges), ("two-users", two)]
}

#[test]
fn golden_files() {
    let bless = std::env::var_os("GATE_BLESS").is_some();
    let mut failed = vec![];
    for (name, rules) in cases() {
        let got = ruleset(&rules).unwrap_or_else(|e| panic!("{name}: {e}"));
        let path = golden_dir().join(format!("{name}.nft"));
        if bless {
            std::fs::create_dir_all(golden_dir()).unwrap();
            std::fs::write(&path, &got).unwrap();
            continue;
        }
        let want = std::fs::read_to_string(&path).unwrap_or_default();
        if got != want {
            let new = path.with_extension("nft.new");
            std::fs::write(&new, &got).unwrap();
            failed.push(format!("{name}: differs from {} (got: {})", path.display(), new.display()));
        }
    }
    assert!(failed.is_empty(), "{}\nIf the change is intended: GATE_BLESS=1 cargo test -p gated --test ruleset", failed.join("\n"));
}

#[test]
fn same_input_same_script() {
    // HashMaps iterate in random order; the script must not.
    for (name, rules) in cases() {
        let mut shuffled = rules.clone();
        shuffled.routes.reverse();
        shuffled.apps.reverse();
        assert_eq!(ruleset(&rules), ruleset(&shuffled), "{name}");
    }
}

/// Checks the sample's decisions in the rules themselves, not just the text.
#[test]
fn sample_rules_follow_the_engine() {
    let rules = user_rules(&sample_engine(), &sample_slots(), &sample_cgroups());
    let target = |path_part: &str| -> Vec<Target> {
        rules.apps.iter().filter(|a| a.cgroup.contains(path_part)).map(|a| a.target).collect()
    };
    // Firefox: Browsers group → ProtonVPN (r3), both windows.
    assert_eq!(target("org.mozilla.firefox"), vec![Target::Route(Slot(3)); 2]);
    // Slack is on Work OpenVPN (r4, Down), which falls back to Home WireGuard (r2).
    assert_eq!(target("com.slack.Slack"), vec![Target::Route(Slot(2))]);
    // Spotify and Docker are unrouted under Block.
    assert_eq!(target("com.spotify.Client"), vec![Target::Block]);
    assert_eq!(target("docker.service"), vec![Target::Block]);
    // Apps that aren't running have no cgroup, so no element.
    assert!(target("org.signal.Signal").is_empty());

    let route = |n| rules.routes.iter().find(|r| r.slot == Slot(n)).unwrap();
    assert_eq!(route(1).dns, Dns::System);
    assert_eq!(route(2).dns, Dns::Server("10.64.0.1:53".parse().unwrap()));
    assert_eq!(route(4).dns, Dns::Server("10.20.0.53:53".parse().unwrap()));
    assert_eq!(route(5).lan, LanMode::Block);

    // A route without a slot isn't enforced; its apps are blocked, not leaked.
    let mut slots = sample_slots();
    slots.remove("r3");
    let rules = user_rules(&sample_engine(), &slots, &sample_cgroups());
    assert!(rules.routes.iter().all(|r| r.slot != Slot(3)));
    let ff: Vec<_> = rules.apps.iter().filter(|a| a.cgroup.contains("firefox")).map(|a| a.target).collect();
    assert_eq!(ff, vec![Target::Block; 2]);
}

#[test]
fn paused_blocks_only_locked_apps() {
    let mut e = sample_engine();
    e.on = false;
    let rules = user_rules(&e, &sample_slots(), &sample_cgroups());
    let locked: Vec<String> = e.apps.iter().filter(|a| a.locked && a.running).map(|a| a.id.clone()).collect();
    let cg = sample_cgroups();
    let want: usize = locked.iter().map(|id| cg[id].len()).sum();
    assert_eq!(rules.apps.len(), want);
    assert!(rules.apps.iter().all(|a| a.target == Target::Block));
}

// ---- Sandbox ---------------------------------------------------------------

/// Loads `script` twice in a fresh namespace; returns `None` when namespaces
/// aren't available, else nft's result and `nft list table` output.
fn sandbox_load(script: &str, cgroups: &[&str]) -> Option<Result<String, String>> {
    // Paths are passed as arguments, never pasted into the shell text.
    let sh = r#"
        set -e
        mount -t tmpfs none /sys/fs/cgroup
        for p in "$@"; do mkdir -p "/sys/fs/cgroup/$p"; done
        script=$(cat)
        printf '%s\n' "$script" | nft -f -
        printf '%s\n' "$script" | nft -f -
        nft list table inet gate
    "#;
    let mut child = match Command::new("unshare")
        .args(["-rnm", "sh", "-c", sh, "sh"])
        .args(cgroups)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(_) => return None,
    };
    child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    if !out.status.success() && (err.contains("unshare:") || err.contains("mount:")) {
        return None;
    }
    Some(if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(err) })
}

/// The quoted cgroup paths in a script's map elements.
fn cgroups_in(script: &str) -> Vec<&str> {
    script.lines().filter_map(|l| l.trim().strip_prefix('"')?.split('"').next()).collect()
}

#[test]
fn sandbox_loads_every_golden_file() {
    let require = std::env::var_os("GATE_REQUIRE_SANDBOX").is_some();
    for (name, _) in cases() {
        let script = std::fs::read_to_string(golden_dir().join(format!("{name}.nft"))).unwrap();
        let paths = cgroups_in(&script);
        match sandbox_load(&script, &paths) {
            None if require => panic!("GATE_REQUIRE_SANDBOX is set but unshare -rnm isn't available"),
            None => {
                eprintln!("SKIPPED: no unprivileged namespaces here, so the kernel didn't check the rulesets");
                return;
            }
            Some(Err(e)) => panic!("{name}.nft: the kernel rejected it:\n{e}"),
            Some(Ok(listing)) => {
                // Every element made it in (nft lists them comma-separated).
                for p in &paths {
                    assert!(listing.contains(p), "{name}.nft: {p} missing from the loaded map");
                }
            }
        }
    }
}

#[test]
fn sandbox_rejects_a_vanished_cgroup() {
    // Why the caller must pass only live cgroups (module docs).
    let rules = Rules {
        routes: vec![],
        apps: vec![AppRules { cgroup: "system.slice/gone.service".into(), target: Target::Block }],
    };
    let script = ruleset(&rules).unwrap();
    if let Some(r) = sandbox_load(&script, &[]) {
        assert!(r.is_err(), "nft accepted a cgroup that doesn't exist");
    }
}

/// Real packets through the parts the spikes didn't cover: a blocked flow
/// isn't pinned, and a flow pinned to a deleted route is dropped rather than
/// following the main table. Uses the test's own cgroup, so it needs to run
/// inside an app unit (any terminal in a desktop session is one).
#[test]
fn sandbox_blocked_and_stale_flows() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = own.trim().strip_prefix("0::/").unwrap_or("").to_string();
    if cgroup_level(&own) != Some(5) {
        eprintln!("SKIPPED: not running in an app cgroup ({own:?})");
        return;
    }
    let r = |n| RouteRules { slot: Slot(n), dns: Dns::System, lan: LanMode::Allow };
    let app = |target| vec![AppRules { cgroup: own.clone(), target }];
    let blocked = ruleset(&Rules { routes: vec![r(1), r(2)], apps: app(Target::Block) }).unwrap();
    let on_r2 = ruleset(&Rules { routes: vec![r(1), r(2)], apps: app(Target::Route(Slot(2))) }).unwrap();
    let r2_gone = ruleset(&Rules { routes: vec![r(1)], apps: app(Target::Route(Slot(1))) }).unwrap();

    // One UDP flow keeps sending while the rulesets change under it.
    let sh = r#"
        set -e
        ip link set lo up; ip link add d0 type dummy; ip addr add 10.9.0.1/24 dev d0; ip link set d0 up
        # An independent count of what actually leaves, outside Gate's table.
        nft add table inet probe
        nft add counter inet probe out
        nft add chain inet probe post '{ type filter hook postrouting priority 100; }'
        nft add rule inet probe post oifname d0 counter name out
        c() {
          # A route's counter goes with the route: print 0 for a missing one.
          for n in blocked stale tx_0001 tx_0002; do v=$(nft list counter inet gate $n 2>/dev/null | awk '/packets/{print $2}'); printf '%s ' "${v:-0}"; done
          nft list counter inet probe out | awk '/packets/{print $2}'
        }
        # Reset right after each load, so a window counts only its own ruleset.
        load() { printf '%s\n' "$1" | nft -f -; nft reset counter inet probe out >/dev/null; }
        load "$A"
        python3 -I -c 'import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.9.0.1",40000))
while True:
    try: s.sendto(b"x",("10.9.0.2",9))
    except OSError: pass
    time.sleep(0.05)' & P=$!
        sleep 0.5; c
        load "$B"; sleep 0.5; c
        load "$C"; sleep 0.5; c
        kill $P; wait $P 2>/dev/null || true
        nft reset counter inet probe out >/dev/null
        python3 -I -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"x",("10.9.0.3",9))'; c
    "#;
    let out = match Command::new("unshare").args(["-rn", "sh", "-c", sh]).env("A", blocked).env("B", on_r2).env("C", r2_gone).output() {
        Ok(o) => o,
        Err(_) if std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() => return eprintln!("SKIPPED: no unshare"),
        Err(e) => panic!("{e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && err.contains("unshare:") && std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() {
        return eprintln!("SKIPPED: {err}");
    }
    assert!(out.status.success(), "{err}");
    // Packet counts per step: [blocked, stale, tx r1, tx r2, left d0]. Gate's
    // counters restart with each ruleset, since it replaces the table.
    let rows: Vec<Vec<u64>> =
        stdout.lines().map(|l| l.split_whitespace().map(|n| n.parse().unwrap()).collect()).collect();
    let [a, b, c, d] = rows.as_slice() else { panic!("unexpected output:\n{stdout}\n{err}") };
    assert!(a[0] > 0 && a[1..] == [0, 0, 0, 0], "blocked app: nothing may leave: {a:?}");
    // Gate's counters and the probe are read a moment apart while the flow
    // keeps sending, so they may differ by a packet.
    assert!(b[3] > 0 && b[4] > 0 && b[4].abs_diff(b[3]) <= 1 && b[..3] == [0, 0, 0], "same flow once it has a route: {b:?}");
    assert!(c[1] > 0 && c[0] == 0 && c[2] == 0 && c[4] == 0, "flow pinned to a deleted route must be dropped: {c:?}");
    assert!(d[2] == 1 && d[4] == 1, "a new flow takes the new route: {d:?}");
}
