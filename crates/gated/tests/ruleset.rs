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
                AppKind::Desktop if a.app_id == "firefox" => vec![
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
    let r = |slot, dns, lan| RouteRules { slot: Slot(slot), dns, lan, tor: None, direct: false };
    let edges = Rules {
        routes: vec![
            r(0x10, Dns::Server("[2001:db8::53]:53".parse().unwrap()), LanMode::Allow),
            r(0x11, Dns::Blocked, LanMode::Block),
            // A Tor route whose tor is up (7.4).
            RouteRules { slot: Slot(0x12), dns: Dns::Server("127.0.0.1:9053".parse().unwrap()), lan: LanMode::Block, tor: Some(TorPorts { trans: 9040, dns: 9053 }), direct: false },
            r(0xfffe, Dns::System, LanMode::Allow),
        ],
        apps: vec![
            AppRules { cgroup: format!("{USER}/app-google\\x2dchrome@1.service"), target: Target::Route(Slot(0x10)) },
            AppRules { cgroup: "system.slice/cups.service".into(), target: Target::Route(Slot(0x11)) },
            AppRules { cgroup: format!("{USER}/gate-torsocks-2.scope"), target: Target::Route(Slot(0x12)) },
            AppRules { cgroup: "system.slice/tor-only.service".into(), target: Target::Route(Slot(0x12)) },
        ],
        tor_uid: Some(43),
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
    assert_eq!(target("app-firefox@"), vec![Target::Route(Slot(3)); 2]);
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
        tor_uid: None,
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
    let r = |n| RouteRules { slot: Slot(n), dns: Dns::System, lan: LanMode::Allow, tor: None, direct: false };
    let app = |target| vec![AppRules { cgroup: own.clone(), target }];
    let blocked = ruleset(&Rules { routes: vec![r(1), r(2)], apps: app(Target::Block), tor_uid: None }).unwrap();
    let on_r2 = ruleset(&Rules { routes: vec![r(1), r(2)], apps: app(Target::Route(Slot(2))), tor_uid: None }).unwrap();
    let r2_gone = ruleset(&Rules { routes: vec![r(1)], apps: app(Target::Route(Slot(1))), tor_uid: None }).unwrap();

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

/// Roadmap 7.4: a Tor route's redirect, with real packets. Listeners stand
/// in for tor's TransPort and DNSPort; the route's table holds what
/// routing.rs gives a Tor route (its blackhole and a local network under
/// Allow). An independent counter on the uplink says what really left.
/// Uses the test's own cgroup, like the test above.
#[test]
fn sandbox_tor_redirect() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = own.trim().strip_prefix("0::/").unwrap_or("").to_string();
    if cgroup_level(&own) != Some(5) {
        eprintln!("SKIPPED: not running in an app cgroup ({own:?})");
        return;
    }
    let tor = |up: bool| RouteRules {
        slot: Slot(5),
        dns: if up { Dns::Server("127.0.0.1:9998".parse().unwrap()) } else { Dns::Blocked },
        lan: LanMode::Allow,
        tor: up.then_some(TorPorts { trans: 9999, dns: 9998 }),
        direct: false,
    };
    let on_tor = vec![AppRules { cgroup: own.clone(), target: Target::Route(Slot(5)) }];
    let up = Rules { routes: vec![tor(true)], apps: on_tor.clone(), tor_uid: None };
    let unrouted = Rules { routes: vec![tor(true)], apps: vec![], tor_uid: None };
    let down = Rules { routes: vec![tor(false)], apps: on_tor, tor_uid: None };
    let script = |r: &Rules| ruleset(r).unwrap();

    let sh = r#"
        set -e
        ip link set lo up
        ip link add isp0 type veth peer name isp1; ip addr add 192.0.2.2/24 dev isp0; ip link set isp0 up; ip link set isp1 up
        ip route add default via 192.0.2.1
        # So packets really leave (a gateway that never answers ARP makes TCP give up silently).
        ip neigh add 192.0.2.1 lladdr 02:00:00:00:00:01 dev isp0
        ip link add lan0 type dummy; ip addr add 172.16.5.2/24 dev lan0; ip link set lan0 up
        # What routing.rs gives slot 5: its table and its DNS table, blackholed, the local network under Allow.
        ip route add blackhole default table 0x47610005 metric 4000
        ip route add 172.16.5.0/24 dev lan0 table 0x47610005 metric 10
        ip route add blackhole default table 0x47630005 metric 4000
        ip rule add fwmark 0x47610005 table 0x47610005 priority 9000
        ip rule add fwmark 0x47610005 ipproto udp dport 53 table 0x47630005 priority 8999
        # The independent count: IPv4 out the uplink, and to the local network.
        nft add table inet probe
        nft add counter inet probe up
        nft add counter inet probe lan
        nft add chain inet probe post '{ type filter hook postrouting priority 100; }'
        nft add rule inet probe post oifname isp0 meta nfproto ipv4 counter name up
        nft add rule inet probe post oifname lan0 meta nfproto ipv4 counter name lan
        load() { printf '%s\n' "$1" | nft -f -; nft reset counters table inet probe >/dev/null; }
        probe() { echo "$1 $(nft list counter inet probe up | awk '/packets/{print $2}') $(nft list counter inet probe lan | awk '/packets/{print $2}')"; }
        # Stand-ins for tor: say what they got and where it was going (SO_ORIGINAL_DST, what tor reads).
        python3 -I -c '
import socket, struct, sys, threading
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.1", 9999)); t.listen(16)
d = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); d.bind(("127.0.0.1", 9998))
def dns():
    while True:
        m, a = d.recvfrom(512); print("DNSPORT", m.decode(), flush=True); d.sendto(b"ok", a)
threading.Thread(target=dns, daemon=True).start()
while True:
    c, _ = t.accept()
    port, ip = struct.unpack("!2xH4s8x", c.getsockopt(socket.SOL_IP, 80, 16))
    print("TRANSPORT", socket.inet_ntoa(ip), port, flush=True); c.sendall(b"hello from tor"); c.close()
' & TOR=$!
        sleep 0.3
        tcp() { python3 -I -c '
import socket, sys
h, p = sys.argv[1].rsplit(":", 1); fam = socket.AF_INET6 if ":" in h else socket.AF_INET
s = socket.socket(fam); s.settimeout(1)
try: s.connect((h.strip("[]"), int(p))); print("TCP", sys.argv[1], "ok", s.recv(64).decode() or "-")
except Exception as e: print("TCP", sys.argv[1], type(e).__name__)' "$1"; }
        udp() { python3 -I -c '
import socket, sys
h, p = sys.argv[1].split(":"); s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
try:
    s.sendto(sys.argv[2].encode(), (h, int(p))); print("UDP", sys.argv[1], "sent", s.recv(64).decode())
except Exception as e: print("UDP", sys.argv[1], type(e).__name__)' "$1" "$2"; }

        echo "@@ up"; load "$UP"
        tcp 198.51.100.7:80; tcp 10.192.0.5:80; udp 192.168.1.1:53 lookup-1
        # Read before anything goes to the local network, which counts under the route's own mark.
        echo "COUNTERS $(nft list counter inet gate tx_0005 | awk '/packets/{print $2}') $(nft list counter inet gate rx_0005 | awk '/packets/{print $2}')"
        tcp 10.1.2.3:80; tcp 172.16.5.9:22; tcp [2001:db8::7]:80; udp 198.51.100.7:9 other
        sleep 0.3; probe UP

        echo "@@ old"
        old() { # a connection opened while the app is unrouted, retransmitting once it's on Tor
          load "$UNROUTED"
          python3 -I -c '
import socket, time
s = socket.socket(); s.setblocking(False)
try: s.connect(("198.51.100.8", 81))
except BlockingIOError: pass
time.sleep(6)' & O=$!
          sleep 1.5; probe BEFORE
          load "$1"; sleep 4; probe AFTER
          kill $O 2>/dev/null || true; wait $O 2>/dev/null || true
        }
        echo "@@ old-control"; old "$UNROUTED"
        echo "@@ old-tor"; old "$UP"

        echo "@@ maps-only"  # the app starts after the table is in: only the maps are refilled (apps.rs, 4.4)
        load "$UNROUTED"; printf '%s\n' "$ELEMENTS" | nft -f -; tcp 198.51.100.11:443; sleep 0.3; probe MAPS

        echo "@@ tor-not-up"; load "$DOWN"
        tcp 198.51.100.9:80; udp 192.168.1.1:53 lookup-2; sleep 0.3; probe NOTUP

        echo "@@ tor-died"; load "$UP"; kill $TOR; wait $TOR 2>/dev/null || true; sleep 0.2
        tcp 198.51.100.10:80; udp 192.168.1.1:53 lookup-3; sleep 0.3; probe DIED
    "#;
    let out = Command::new("unshare")
        .args(["-rn", "sh", "-c", sh])
        .env("UP", script(&up))
        .env("UNROUTED", script(&unrouted))
        .env("DOWN", script(&down))
        .env("ELEMENTS", elements(&up).unwrap())
        .output();
    let out = match out {
        Ok(o) => o,
        Err(_) if std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() => return eprintln!("SKIPPED: no unshare"),
        Err(e) => panic!("{e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && err.contains("unshare:") && std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() {
        return eprintln!("SKIPPED: {err}");
    }
    assert!(out.status.success(), "{stdout}\n{err}");
    let section = |name: &str| -> String {
        let start = stdout.find(&format!("@@ {name}\n")).unwrap_or_else(|| panic!("no {name} in\n{stdout}"));
        let rest = &stdout[start + name.len() + 4..];
        rest[..rest.find("@@ ").unwrap_or(rest.len())].to_string()
    };
    let has = |sec: &str, line: &str| section(sec).lines().any(|l| l.trim() == line);
    let probe = |sec: &str, key: &str| -> (u64, u64) {
        let l = section(sec).lines().find(|l| l.starts_with(key)).map(str::to_string).unwrap_or_else(|| panic!("no {key} in {sec}:\n{stdout}"));
        let n: Vec<u64> = l.split_whitespace().skip(1).map(|n| n.parse().unwrap()).collect();
        (n[0], n[1])
    };
    let ctx = format!("\n--- output ---\n{stdout}\n{err}");

    // Tor up: TCP to the internet and to .onion addresses reaches tor, with its destination.
    assert!(has("up", "TCP 198.51.100.7:80 ok hello from tor") && has("up", "TRANSPORT 198.51.100.7 80"), "internet TCP to tor{ctx}");
    assert!(has("up", "TCP 10.192.0.5:80 ok hello from tor") && has("up", "TRANSPORT 10.192.0.5 80"), ".onion addresses to tor{ctx}");
    assert!(has("up", "TCP 10.1.2.3:80 TimeoutError"), "a private address that isn't local: the blackhole{ctx}");
    assert!(!section("up").contains("TRANSPORT 172.16.5.9"), "the local network isn't sent to tor{ctx}");
    assert!(has("up", "TCP [2001:db8::7]:80 OSError"), "IPv6: the blackhole{ctx}");
    assert!(has("up", "UDP 192.168.1.1:53 sent ok") && has("up", "DNSPORT lookup-1"), "lookups to tor's DNSPort{ctx}");
    assert!(has("up", "UDP 198.51.100.7:9 OSError"), "other UDP: the blackhole{ctx}");
    let (up, lan) = probe("up", "UP");
    assert_eq!(up, 0, "nothing left the uplink{ctx}");
    assert!(lan >= 1, "the local network (Allow) is reached directly{ctx}");
    let c: Vec<u64> = section("up").lines().find(|l| l.starts_with("COUNTERS")).unwrap().split_whitespace().skip(1).map(|n| n.parse().unwrap()).collect();
    assert!(c[0] > 0 && c[1] > 0, "the route's tx/rx count what went to tor: {c:?}{ctx}");

    // A connection from before the move: the control run sees it leave, so a 0 means something.
    assert!(probe("old-control", "BEFORE").0 > 0 && probe("old-control", "AFTER").0 > 0, "the control must see retransmits{ctx}");
    assert!(probe("old-tor", "BEFORE").0 > 0, "{ctx}");
    assert_eq!(probe("old-tor", "AFTER").0, 0, "an unredirected connection's retransmits must not leave once the app is on Tor{ctx}");

    // Maps refilled on their own, as when an app starts.
    assert!(has("maps-only", "TCP 198.51.100.11:443 ok hello from tor") && probe("maps-only", "MAPS").0 == 0, "{ctx}");

    // tor not up yet: nothing redirected, nothing leaves.
    assert!(has("tor-not-up", "TCP 198.51.100.9:80 TimeoutError") && !section("tor-not-up").contains("TRANSPORT"), "{ctx}");
    assert!(!section("tor-not-up").contains("DNSPORT lookup-2") && probe("tor-not-up", "NOTUP").0 == 0, "{ctx}");

    // tor died: connections are refused, lookups go nowhere, nothing leaves (decision 13).
    assert!(has("tor-died", "TCP 198.51.100.10:80 ConnectionRefusedError"), "{ctx}");
    assert!(!section("tor-died").contains("UDP 192.168.1.1:53 sent ok") && probe("tor-died", "DIED").0 == 0, "{ctx}");
}

/// Roadmap 7.4: tor's own connections are never sent to tor, whatever
/// cgroup it's in (it runs as its own user; `meta skuid`). Needs a sandbox
/// that maps subordinate uids too (`unshare --map-auto`), so a second user
/// exists: a process as `tor`'s uid in this test's own cgroup, which is on
/// a Tor route. With the exemption it goes out the uplink; without it (the
/// control run) it's redirected like the app.
#[test]
fn sandbox_tor_own_connections_go_out() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = own.trim().strip_prefix("0::/").unwrap_or("").to_string();
    if cgroup_level(&own) != Some(5) {
        return eprintln!("SKIPPED: not running in an app cgroup ({own:?})");
    }
    let Ok(Some(tor)) = nix::unistd::User::from_name("tor") else { return eprintln!("SKIPPED: no tor user") };
    let uid = tor.uid.as_raw();
    let rules = |tor_uid| Rules {
        routes: vec![RouteRules { slot: Slot(5), dns: Dns::Server("127.0.0.1:9998".parse().unwrap()), lan: LanMode::Block, tor: Some(TorPorts { trans: 9999, dns: 9998 }), direct: false }],
        apps: vec![AppRules { cgroup: own.clone(), target: Target::Route(Slot(5)) }],
        tor_uid,
    };
    let sh = r#"
        set -e
        ip link set lo up
        ip link add isp0 type veth peer name isp1; ip addr add 192.0.2.2/24 dev isp0; ip link set isp0 up; ip link set isp1 up
        ip route add default via 192.0.2.1
        ip neigh add 192.0.2.1 lladdr 02:00:00:00:00:01 dev isp0
        ip route add blackhole default table 0x47610005 metric 4000
        ip rule add fwmark 0x47610005 table 0x47610005 priority 9000
        nft add table inet probe
        nft add chain inet probe post '{ type filter hook postrouting priority 100; }'
        # One destination and one counter per case: a late retransmit can't land in another's count.
        n=0
        for d in 198.51.100.11 198.51.100.12 198.51.100.13 198.51.100.14; do
          n=$((n+1)); nft add counter inet probe up$n; nft add rule inet probe post oifname isp0 ip daddr $d counter name up$n
        done
        python3 -I -c '
import socket
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.1", 9999)); t.listen(16)
while True:
    c, _ = t.accept(); print("REDIRECTED", flush=True); c.close()' & L=$!
        sleep 0.3
        # As uid $TORUID (setuid after fork: same cgroup), then as the app itself.
        conn() { python3 -I -c '
import os, socket, sys
if sys.argv[1] != "0":
    os.setgroups([]); os.setgid(int(sys.argv[1])); os.setuid(int(sys.argv[1]))
s = socket.socket(); s.settimeout(1)
try: s.connect((sys.argv[2], 80))
except Exception: pass' "$1" "$2"; }
        up() { nft list counter inet probe "up$1" | awk '/packets/{print $2}'; }
        printf '%s\n' "$WITH" | nft -f -
        echo "@@ exempt tor"; conn "$TORUID" 198.51.100.11; sleep 0.2; echo "UP $(up 1)"
        echo "@@ exempt app"; conn 0 198.51.100.12; sleep 0.2; echo "UP $(up 2)"
        printf '%s\n' "$WITHOUT" | nft -f -
        echo "@@ control tor"; conn "$TORUID" 198.51.100.13; sleep 0.2; echo "UP $(up 3)"
        echo "@@ control app"; conn 0 198.51.100.14; sleep 0.2; echo "UP $(up 4)"
        kill $L
    "#;
    let out = Command::new("unshare")
        .args(["--map-auto", "--map-root-user", "-n", "sh", "-c", sh])
        .env("WITH", ruleset(&rules(Some(uid))).unwrap())
        .env("WITHOUT", ruleset(&rules(None)).unwrap())
        .env("TORUID", uid.to_string())
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => return eprintln!("SKIPPED: no unshare ({e})"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    // No subordinate ids for this user: newuidmap refuses.
    if !out.status.success() && err.starts_with("unshare:") {
        return eprintln!("SKIPPED: {err}");
    }
    assert!(out.status.success(), "{stdout}\n{err}");
    let part = |name: &str| {
        let s = stdout.find(&format!("@@ {name}\n")).unwrap_or_else(|| panic!("no {name}:\n{stdout}"));
        let rest = &stdout[s + name.len() + 4..];
        rest[..rest.find("@@ ").unwrap_or(rest.len())].to_string()
    };
    let up = |name: &str| part(name).lines().find_map(|l| l.strip_prefix("UP ")?.parse::<u64>().ok()).unwrap();
    let ctx = format!("\n{stdout}\n{err}");
    assert!(up("exempt tor") > 0 && !part("exempt tor").contains("REDIRECTED"), "tor's own connection goes out the uplink{ctx}");
    assert!(part("exempt app").contains("REDIRECTED") && up("exempt app") == 0, "the app itself still goes to tor{ctx}");
    assert!(part("control tor").contains("REDIRECTED") && up("control tor") == 0, "control: without the exemption tor's uid is redirected too{ctx}");
}

/// Roadmap 8.0c, with real packets (the test's own cgroup as the app; a
/// second namespace as the internet and as a tunnel's far end, the tunnel
/// a veth named like Gate's, `gate-0001`):
///
/// - An incoming connection to the app, which is blocked, is answered,
///   and keeps working once Gate is paused: replies are never marked, so
///   no block mark is pinned on it.
/// - A connection the app opened while unrouted ends when the app is put
///   on a route: nothing more of it leaves, directly or through the
///   tunnel. A new one goes through the tunnel.
#[test]
fn sandbox_replies_and_moved_connections() {
    let own = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let own = own.trim().strip_prefix("0::/").unwrap_or("").to_string();
    if cgroup_level(&own) != Some(5) {
        return eprintln!("SKIPPED: not running in an app cgroup ({own:?})");
    }
    let route = RouteRules { slot: Slot(1), dns: Dns::Blocked, lan: LanMode::Block, tor: None, direct: false };
    let rules = |target: Option<Target>| Rules { routes: vec![route.clone()], apps: target.map(|t| vec![AppRules { cgroup: own.clone(), target: t }]).unwrap_or_default(), tor_uid: None };
    let sh = r#"
        set -e
        ip link set lo up
        # Background helpers don't keep the test's output open, and all go on exit.
        SRV= APP= ASK=
        trap 'kill $NS $SRV $APP $ASK 2>/dev/null || true' EXIT
        unshare -n sleep 60 >/dev/null 2>&1 & NS=$!
        sleep 0.3
        # The internet: isp0 here (192.0.2.2), eth0 there (192.0.2.1).
        ip link add isp0 type veth peer name eth0 netns $NS
        ip addr add 192.0.2.2/24 dev isp0; ip link set isp0 up
        ip route add default via 192.0.2.1
        # The tunnel: gate-0001 here (10.9.0.2), tun0 there (10.9.0.1). Slot 1's table sends to it.
        ip link add gate-0001 type veth peer name tun0 netns $NS
        ip addr add 10.9.0.2/32 dev gate-0001 noprefixroute; ip link set gate-0001 up
        # Loose reverse-path checking, as Gate sets on its tunnels (tunnel.rs): answers come in
        # from addresses the main table sends elsewhere.
        echo 2 > /proc/sys/net/ipv4/conf/gate-0001/rp_filter
        ip route add default dev gate-0001 table 0x47610001 metric 10
        ip route add blackhole default table 0x47610001 metric 4000
        ip rule add fwmark 0x47610001 table 0x47610001 priority 9000
        there() { nsenter -t $NS -n "$@"; }
        there sh -c 'ip link set lo up; ip addr add 192.0.2.1/24 dev eth0; ip link set eth0 up; ip addr add 10.9.0.1/24 dev tun0; ip link set tun0 up'
        # The far side: an echo server that says which way a connection came in.
        nsenter -t $NS -n python3 -I -c '
import socket, threading
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("0.0.0.0", 7)); s.listen(8)
def serve(c, a):
    for line in c.makefile("rb"):
        c.sendall(("from %s: %s" % (a[0], line.decode())).encode())
while True:
    c, a = s.accept(); threading.Thread(target=serve, args=(c, a), daemon=True).start()' >/dev/null 2>&1 &
        SRV=$!
        # Independent counts of what leaves here, by way out.
        nft add table inet probe
        nft add counter inet probe up; nft add counter inet probe tun
        nft add chain inet probe post '{ type filter hook postrouting priority 300; }'
        nft add rule inet probe post oifname isp0 tcp dport 7 counter name up
        nft add rule inet probe post oifname gate-0001 tcp dport 7 counter name tun
        n() { nft list counter inet probe $1 | awk '/packets/{print $2}'; }
        load() { printf '%s\n' "$1" | nft -f -; }
        sleep 0.3

        echo "@@ inbound"
        # The app listens; the far side connects in. The app is blocked.
        python3 -I -c '
import socket, sys, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("192.0.2.2", 8)); s.listen(1); s.settimeout(8)
c, _ = s.accept(); f = c.makefile("rwb", buffering=0)
for line in f:
    f.write(b"app got " + line)' >/dev/null 2>&1 &
        APP=$!
        load "$BLOCKED"
        sleep 0.3
        nsenter -t $NS -n python3 -I -c '
import socket, sys, time
c = socket.create_connection(("192.0.2.2", 8), timeout=2); c.settimeout(2); f = c.makefile("rwb", buffering=0)
def ask(word):
    try: f.write(word + b"\n"); print("INBOUND", word.decode(), (f.readline().decode().strip() or "no answer"), flush=True)
    except Exception as e: print("INBOUND", word.decode(), type(e).__name__, flush=True)
ask(b"blocked")
open("/tmp/gate-pause-'$$'", "w").close()
while not __import__("os").path.exists("/tmp/gate-paused-'$$'"): time.sleep(0.05)
ask(b"paused")' &
        ASK=$!
        while [ ! -e /tmp/gate-pause-$$ ]; do sleep 0.05; done
        load "$PAUSED"; touch /tmp/gate-paused-$$
        wait $ASK || true
        kill $APP 2>/dev/null || true
        rm -f /tmp/gate-pause-$$ /tmp/gate-paused-$$

        echo "@@ moved"
        load "$PAUSED"
        nft reset counters table inet probe >/dev/null
        python3 -I -c '
import socket, os, time
old = socket.create_connection(("192.0.2.1", 7), timeout=2); old.settimeout(2); fo = old.makefile("rwb", buffering=0)
def ask(f, word):
    try: f.write(word + b"\n"); return f.readline().decode().strip() or "no answer"
    except Exception as e: return type(e).__name__
print("OLD before", ask(fo, b"one"), flush=True)
open("/tmp/gate-move-'$$'", "w").close()
while not os.path.exists("/tmp/gate-moved-'$$'"): time.sleep(0.05)
print("OLD after", ask(fo, b"two"), flush=True)
new = socket.create_connection(("192.0.2.1", 7), timeout=2); new.settimeout(2)
print("NEW", ask(new.makefile("rwb", buffering=0), b"three"), flush=True)' &
        P=$!
        while [ ! -e /tmp/gate-move-$$ ]; do sleep 0.05; done
        UP_BEFORE=$(n up); TUN_BEFORE=$(n tun)
        load "$ON_ROUTE"; touch /tmp/gate-moved-$$
        wait $P || true
        echo "COUNTS up_before=$UP_BEFORE up_after=$(n up) tun=$(n tun) moved=$(nft list counter inet gate moved | awk '/packets/{print $2}')"
        rm -f /tmp/gate-move-$$ /tmp/gate-moved-$$
    "#;
    let out = Command::new("unshare")
        .args(["-rn", "sh", "-c", sh])
        .env("BLOCKED", ruleset(&rules(Some(Target::Block))).unwrap())
        .env("PAUSED", ruleset(&rules(None)).unwrap())
        .env("ON_ROUTE", ruleset(&rules(Some(Target::Route(Slot(1))))).unwrap())
        .output();
    let out = match out {
        Ok(o) => o,
        Err(_) if std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() => return eprintln!("SKIPPED: no unshare"),
        Err(e) => panic!("{e}"),
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() && err.contains("unshare:") && std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() {
        return eprintln!("SKIPPED: {err}");
    }
    assert!(out.status.success(), "{stdout}\n{err}");
    let ctx = format!("\n{stdout}\n{err}");
    let has = |l: &str| stdout.lines().any(|x| x.trim() == l);
    // Incoming, while blocked, and after a pause: answered both times.
    assert!(has("INBOUND blocked app got blocked"), "a blocked app answers an incoming connection{ctx}");
    assert!(has("INBOUND paused app got paused"), "and nothing pinned a block on it{ctx}");
    // Moved: the old direct connection ends; the new one takes the tunnel.
    assert!(has("OLD before from 192.0.2.2: one"), "the old connection went out directly{ctx}");
    assert!(stdout.lines().any(|l| l.starts_with("OLD after ") && !l.contains("from ")), "the old connection must end once the app is on a route{ctx}");
    assert!(has("NEW from 10.9.0.2: three"), "a new connection goes through the tunnel{ctx}");
    let counts = stdout.lines().find(|l| l.starts_with("COUNTS ")).unwrap_or_else(|| panic!("no counts{ctx}"));
    let get = |k: &str| counts.split_whitespace().find_map(|w| w.strip_prefix(&format!("{k}="))?.parse::<u64>().ok()).unwrap();
    assert_eq!(get("up_after"), get("up_before"), "nothing more of the old connection out directly{ctx}");
    assert!(get("moved") > 0, "the old connection's packets counted as ended{ctx}");
}
