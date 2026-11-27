//! Roadmap 8.1: the boot lock, `gated --boot-lock`, with real packets, in a
//! user and network namespace that maps subordinate uids too (`unshare
//! --map-auto`), so there are login users (1000, 60000) and system ones
//! (999, 60001, root) to send as.
//!
//! - Locked: login users' packets don't leave, IPv4 or IPv6; system users'
//!   do; login users still reach the machine itself, but not its DNS.
//! - Run again, or while gated's rules are in: changes nothing.
//! - gated, starting with no users at all, replaces the lock (and says so),
//!   so login users go out again. `--remove-rules` removes a lock.
//!
//! Without subordinate uids (or namespaces) the test says so and passes,
//! unless `GATE_REQUIRE_SANDBOX=1`.

use std::process::Command;

const SCRIPT: &str = r#"
set -eu
PID=
trap 'st=$?; kill -9 $PID 2>/dev/null || true; kill $(jobs -p) 2>/dev/null || true; exit $st' EXIT
fail() { echo "FAIL: $*"; echo "--- gated log"; cat "$D/log" 2>/dev/null || true; exit 1; }
ip link set lo up
export GATE_SOCKET="$D/gated.sock"

# The "internet": a veth with pinned neighbours, so packets really leave.
ip link add isp0 type veth peer name isp1
ip addr add 192.0.2.2/24 dev isp0; ip -6 addr add 2001:db8::2/64 dev isp0 nodad
ip link set isp0 up; ip link set isp1 up
ip route add default via 192.0.2.1; ip -6 route add default via 2001:db8::1
ip neigh add 192.0.2.1 lladdr 02:00:00:00:00:01 dev isp0
ip -6 neigh add 2001:db8::1 lladdr 02:00:00:00:00:01 dev isp0
# One destination per case, counted as it leaves.
nft add table inet probe
nft add chain inet probe post '{ type filter hook postrouting priority 100; }'
for n in $(seq 12); do
  nft add counter inet probe out$n
  nft add rule inet probe post oifname isp0 ip daddr 198.51.100.$n counter name out$n
  nft add counter inet probe out6_$n
  nft add rule inet probe post oifname isp0 ip6 daddr 2001:db8:1::$n counter name out6_$n
done
out() { nft list counter inet probe "out$1" | awk '/packets/{print $2}'; }
out6() { nft list counter inet probe "out6_$1" | awk '/packets/{print $2}'; }
# A UDP packet (TCP for "tcp") as uid $1 to $2 port $3.
send() { python3 -I -c '
import os, socket, sys
uid = int(sys.argv[1])
if uid:
    os.setgroups([]); os.setgid(uid); os.setuid(uid)
fam = socket.AF_INET6 if ":" in sys.argv[2] else socket.AF_INET
if sys.argv[4] == "tcp":
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(0.5)
    try: s.connect((sys.argv[2], int(sys.argv[3])))
    except OSError: pass
else:
    s = socket.socket(fam, socket.SOCK_DGRAM)
    try: s.sendto(b"x", (sys.argv[2], int(sys.argv[3])))
    except OSError: pass' "$1" "$2" "$3" "${4:-udp}"; sleep 0.1; }
# Local listeners: what a login user may still reach (the machine), and its DNS stub.
listen() { python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((sys.argv[1], int(sys.argv[2])))
while True:
    d, a = s.recvfrom(100); print("GOT", sys.argv[1], sys.argv[2], flush=True)' "$1" "$2" >>"$D/heard" & }
listen 127.0.0.1 5000; listen 192.0.2.2 5001; listen 127.0.0.53 53
python3 -I -c '
import socket
t = socket.socket(); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); t.bind(("127.0.0.53", 53)); t.listen(8)
while True:
    c, _ = t.accept(); print("GOT tcp 127.0.0.53 53", flush=True); c.close()' >>"$D/heard" &
sleep 0.3
heard() { grep -c "GOT $1 $2" "$D/heard" || true; }
table() { nft list table inet gate 2>/dev/null | grep -v packets; }

# ---- Locked ----
"$GATED" --boot-lock >>"$D/log" 2>&1 || fail "--boot-lock failed"
grep -q 'boot lock in' "$D/log" || fail "no 'boot lock in' message"
send 1000 198.51.100.1 9;    [ "$(out 1)" = 0 ] || fail "uid 1000 got out under the lock"
send 60000 198.51.100.2 9;   [ "$(out 2)" = 0 ] || fail "uid 60000 got out under the lock"
send 1000 198.51.100.3 443 tcp; [ "$(out 3)" = 0 ] || fail "uid 1000's TCP got out under the lock"
send 1000 2001:db8:1::1 9;   [ "$(out6 1)" = 0 ] || fail "uid 1000 got out over IPv6 under the lock"
send 1000 198.51.100.4 53;   [ "$(out 4)" = 0 ] || fail "uid 1000's DNS got out under the lock"
send 999 198.51.100.5 9;     [ "$(out 5)" -gt 0 ] || fail "uid 999 (a system user) was held"
send 60001 198.51.100.6 9;   [ "$(out 6)" -gt 0 ] || fail "uid 60001 (systemd's dynamic users) was held"
send 0 198.51.100.7 9;       [ "$(out 7)" -gt 0 ] || fail "root was held"
send 999 2001:db8:1::2 9;    [ "$(out6 2)" -gt 0 ] || fail "uid 999 was held over IPv6"
send 1000 127.0.0.1 5000;  send 1000 192.0.2.2 5001; send 1000 127.0.0.53 53
sleep 0.2
[ "$(heard 127.0.0.1 5000)" = 1 ] || fail "uid 1000 can't reach 127.0.0.1 under the lock"
[ "$(heard 192.0.2.2 5001)" = 1 ] || fail "uid 1000 can't reach the machine's own address under the lock"
[ "$(heard 127.0.0.53 53)" = 0 ] || fail "uid 1000's lookup reached the local DNS stub under the lock"
send 1000 127.0.0.53 53 tcp; sleep 0.2
[ "$(heard tcp 127.0.0.53)" = 0 ] || fail "uid 1000's lookup over TCP reached the local DNS stub under the lock"
send 999 127.0.0.53 53; send 999 127.0.0.53 53 tcp; sleep 0.2
[ "$(heard 127.0.0.53 53)" = 1 ] && [ "$(heard tcp 127.0.0.53)" = 1 ] || fail "a system user's lookups didn't reach the stub (the check can't see it)"
echo "locked: ok"

# ---- Again: nothing changes ----
before=$(table)
"$GATED" --boot-lock >>"$D/log" 2>&1 || fail "a second --boot-lock failed"
grep -q 'already in the kernel' "$D/log" || fail "a second --boot-lock didn't say the table is there"
[ "$(table)" = "$before" ] || fail "a second --boot-lock changed the table"
echo "again: ok"

# ---- gated replaces it ----
"$GATED" --enforce --state-dir "$D/state" >>"$D/log" 2>&1 &
PID=$!
for _ in $(seq 50); do grep -q 'the boot lock is gone' "$D/log" && break; sleep 0.1; done
grep -q 'the boot lock is in' "$D/log" || fail "gated didn't notice the boot lock"
grep -q 'the boot lock is gone' "$D/log" || fail "gated didn't say the boot lock is gone"
nft list chain inet gate boot_lock >/dev/null 2>&1 && fail "the boot lock's chain is still there"
nft list chain inet gate mark_out >/dev/null 2>&1 || fail "gated's rules aren't in"
send 1000 198.51.100.8 9; [ "$(out 8)" -gt 0 ] || fail "uid 1000 still held with gated's rules in (no users: nothing managed)"
echo "replaced: ok"

# ---- Not over gated's rules ----
before=$(table)
"$GATED" --boot-lock >>"$D/log" 2>&1 || fail "--boot-lock over gated's rules failed"
[ "$(table)" = "$before" ] || fail "--boot-lock changed gated's rules"
send 1000 198.51.100.9 9; [ "$(out 9)" -gt 0 ] || fail "--boot-lock over gated's rules held uid 1000"
echo "not over gated: ok"

# ---- --remove-rules removes a lock ----
kill -9 $PID; wait $PID 2>/dev/null || true; PID=
"$GATED" --remove-rules >>"$D/log" 2>&1
"$GATED" --boot-lock >>"$D/log" 2>&1
send 1000 198.51.100.10 9; [ "$(out 10)" = 0 ] || fail "the second lock didn't hold"
"$GATED" --remove-rules >>"$D/log" 2>&1 || fail "--remove-rules failed on a lock"
nft list table inet gate >/dev/null 2>&1 && fail "the lock is still there after --remove-rules"
send 1000 198.51.100.11 9; [ "$(out 11)" -gt 0 ] || fail "uid 1000 still held after --remove-rules"
echo "removed: ok"
"#;

#[test]
fn sandbox_boot_lock() {
    let dir = std::env::temp_dir().join(format!("gate-bootlock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("unshare")
        .args(["--map-auto", "--map-root-user", "-n", "bash", "-c", SCRIPT])
        .env("D", &dir)
        .env("GATED", env!("CARGO_BIN_EXE_gated"))
        .output();
    let require = std::env::var_os("GATE_REQUIRE_SANDBOX").is_some();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    // No subordinate ids for this user: newuidmap refuses.
    if !out.status.success() && text.starts_with("unshare:") && !require {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("removed: ok"), "{text}");
}
