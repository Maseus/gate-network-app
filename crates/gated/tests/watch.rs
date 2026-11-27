//! Roadmap 4.4 and 4.5: gated notices apps starting and stopping in the
//! cgroup tree, lists them (decision 15) and updates the nft maps in place. Runs the real gated in an unprivileged
//! user, network and mount namespace, with a tmpfs over /sys/fs/cgroup:
//! there, making a directory is what systemd does when an app starts.
//! (Traffic can't be matched to these fake cgroups; fake_tunnels.rs covers
//! traffic, with a real one.) Skips without namespaces unless
//! `GATE_REQUIRE_SANDBOX=1`.

use std::process::Command;

const SCRIPT: &str = r#"
set -eu
PID=
trap 'st=$?; kill -9 $PID 2>/dev/null || true; exit $st' EXIT
fail() { echo "FAIL: $*"; echo "--- gated log"; cat "$D/log"; exit 1; }
mount -t tmpfs none /sys/fs/cgroup
APPS=/sys/fs/cgroup/user.slice/user-0.slice/user@0.service/app.slice
mkdir -p "$APPS"
ip link set lo up
export GATE_SOCKET="$D/gated.sock"
# Fake tunnels, not the mock: the mock changes routes at random, and a
# route change replaces the table anyway.
"$GATED" --enforce --fake-tunnels --state-dir "$D/state" >>"$D/log" 2>&1 &
PID=$!
for _ in $(seq 50); do [ -S "$GATE_SOCKET" ] && break; sleep 0.1; done
"$GATECTL" status >/dev/null     # uid 0 (us, here): the sample
# A new user starts on Allow direct (8.0a); these checks are about Block.
"$GATECTL" send '{"cmd":"setPolicy","policy":"block"}' >/dev/null
map() { nft list map inet gate app_l5 2>/dev/null | tr -d '\n\t' ; }
has() { map | grep -q "$1"; }
# How many elements the map holds. Counted, not searched for: an element
# whose cgroup is gone lists as a bare cgroup id, not its old path.
count() { nft -j list map inet gate app_l5 | python3 -I -c 'import json,sys
m=[o["map"] for o in json.load(sys.stdin)["nftables"] if "map" in o][0]; print(len(m.get("elem",[])))'; }
wait_has() { for _ in $(seq 30); do has "$1" && return; sleep 0.1; done; fail "not in the map within 3 s: $1"; }
wait_gone() { for _ in $(seq 30); do has "$1" || return 0; sleep 0.1; done; fail "still in the map after 3 s: $1"; }
for _ in $(seq 30); do nft list table inet gate >/dev/null 2>&1 && break; sleep 0.1; done
has 'app-firefox' && fail "firefox in the map before it started"
# The user's apps, as `appId running routeId background transient` lines.
apps() { "$GATECTL" json | python3 -I -c 'import json,sys
for a in json.load(sys.stdin)["apps"]: print(a["appId"], a["running"], a["routeId"], a["background"], a["transient"])'; }
[ -z "$(apps)" ] || fail "the first run lists apps before any ran: $(apps)"

# Firefox starts: its unit's cgroup appears. A newly seen app is unrouted
# (decision 15): under Block, the block mark. (Its desktop file can't be
# used here: the real root's files show as uid 65534 in this namespace.)
t0=$(date +%s%N)
mkdir "$APPS/app-firefox@1c2d.service"
for _ in $(seq 300); do has 'app-firefox@1c2d' && break; sleep 0.01; done
# The start-up race (decision 1): until here the app's traffic is unmarked.
# Under Block, 6.1 makes that fail closed; this only measures the window.
echo "element after $(( ($(date +%s%N) - t0) / 1000000 )) ms"
wait_has '"user.slice/user-0.slice/user@0.service/app.slice/app-firefox@1c2d.service" : 0x4761ffff'
grep -q 'uid 0: firefox started (app-firefox@1c2d.service)' "$D/log" || fail "no 'started' log line"
apps | grep -q '^firefox True None' || fail "firefox isn't listed as running and unrouted: $(apps)"
echo "start: ok"

# Another app: only the maps change, the table and its counters stay. Put
# something in a counter first: packets with a Gate mark no route has
# (SO_MARK, we're root here) land in `stale`. A replaced table restarts at 0.
stale() { nft list counter inet gate stale | grep -o 'packets [0-9]*' | cut -d' ' -f2; }
python3 -I -c 'import socket
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,36,0x4761abcd)
for _ in range(3):
    try: s.sendto(b"x",("127.0.0.1",9))
    except OSError: pass'
[ "$(stale)" = 3 ] || fail "expected 3 stale packets, got $(stale)"
mkdir "$APPS/app-org.mozilla.Thunderbird@77.service"   # on Home WireGuard (r2), already up
wait_has 'app-org.mozilla.Thunderbird@77.service" : 0x4761ffff'
[ "$(stale)" = 3 ] || fail "the table was replaced for an app starting (stale counter now $(stale))"
echo "in place: ok"

# A second Firefox window (KDE: another unit), then the first one closes.
mkdir "$APPS/app-firefox@9f8e.service"
wait_has 'app-firefox@9f8e.service'
rmdir "$APPS/app-firefox@1c2d.service"
wait_gone 'app-firefox@1c2d.service'
has 'app-firefox@9f8e.service' || fail "the other window's element went too"
[ "$(stale)" = 3 ] || fail "the table was replaced for a window closing (stale counter now $(stale))"
[ "$(count)" = 2 ] || fail "expected 2 elements (Firefox's other window, Thunderbird), the map has $(count)"
grep -q 'uid 0: firefox stopped (app-firefox@1c2d.service)' "$D/log" || fail "no 'stopped' log line"
echo "stop: ok"

# A gate run tool joins its group's route: yt-dlp is in Downloaders -> r3.
mkdir "$APPS/gate-yt\x2ddlp-1.scope"
wait_has 'gate-yt\\x2ddlp-1.scope" : 0x47610003'
echo "group: ok"

# A scope nothing names: listed while it runs, then gone (not saved).
mkdir "$APPS/run-r0b1c2d3.scope"
wait_has 'run-r0b1c2d3.scope'
apps | grep -q '^run-r0b1c2d3.scope True None True True' || fail "the scope isn't listed as transient background: $(apps)"
rmdir "$APPS/run-r0b1c2d3.scope"
wait_gone 'run-r0b1c2d3.scope'
for _ in $(seq 20); do apps | grep -q '^run-r0b1c2d3' || break; sleep 0.1; done
apps | grep -q '^run-r0b1c2d3' && fail "the stopped scope is still listed"
grep -q run-r0b1c2d3 "$D/state/0/state.json" && fail "the transient scope was saved"
echo "transient: ok"

# Units Gate ignores get no element; Firefox, still listed, isn't running.
mkdir "$APPS/dbus.socket"
rmdir "$APPS/app-firefox@9f8e.service"
wait_gone 'app-firefox@9f8e.service'
sleep 1.2
has 'dbus.socket' && fail "a socket unit got an element"
apps | grep -q '^firefox False' || fail "firefox should be listed, not running: $(apps)"
[ "$(count)" = 2 ] || fail "expected 2 elements (Thunderbird, yt-dlp), the map has $(count)"
echo "ignored: ok"
"#;

#[test]
fn sandbox_watch() {
    let dir = std::env::temp_dir().join(format!("gate-watch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("unshare")
        .args(["-rnm", "sh", "-c", SCRIPT])
        .env("D", &dir)
        .env("GATED", env!("CARGO_BIN_EXE_gated"))
        .env("GATECTL", env!("CARGO_BIN_EXE_gatectl"))
        .output();
    let require = std::env::var_os("GATE_REQUIRE_SANDBOX").is_some();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    if !out.status.success() && text.starts_with("unshare:") && !require {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("ignored: ok"), "{text}");
    if let Some(line) = text.lines().find(|l| l.starts_with("element after")) {
        eprintln!("start-up window: {line}");
    }
}
