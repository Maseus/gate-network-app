//! Roadmap 3.3: the real gated binary enforcing, in an unprivileged user and
//! network namespace (`unshare -rn`), where it is root over a throwaway
//! kernel network stack: apply, change, re-apply, kill -9, restart, remove.
//!
//! Inside the namespace every caller is uid 0, so "the user" is uid 0.
//! Without unprivileged namespaces the test says so and passes, unless
//! `GATE_REQUIRE_SANDBOX=1`.

use std::process::Command;

const SCRIPT: &str = r#"
set -eu
PID=
# Whatever happens, don't leave a gated behind.
# Keeps the script's own exit status; `|| true` because set -e applies here too.
trap 'st=$?; kill -9 $PID 2>/dev/null || true; exit $st' EXIT
fail() { echo "FAIL: $*"; echo "--- gated log"; cat "$D/log"; exit 1; }
ip link set lo up
export GATE_SOCKET="$D/gated.sock"

start() {
  "$GATED" --enforce --state-dir "$D/state" >>"$D/log" 2>&1 &
  PID=$!
  for _ in $(seq 50); do [ -S "$GATE_SOCKET" ] && return; sleep 0.1; done
  fail "gated didn't start"
}
marks() { nft list set inet gate live_marks 2>/dev/null | tr -d '\n\t ' | sed -n 's/.*elements={\([^}]*\)}.*/\1/p'; }
# `ip rule show` lists IPv4 only.
allrules() { ip rule show; ip -6 rule show; }
rules() { allrules | grep -c 'proto 71' || true; }
# Waits until marks() equals $1 (the enforcer runs within a second).
wait_marks() { for _ in $(seq 40); do [ "$(marks)" = "$1" ] && return; sleep 0.1; done; fail "live marks are '$(marks)', expected '$1'"; }

# ---- First start: nothing saved, nothing enforced until a user shows up ----
start
[ -z "$(marks)" ] || fail "rules before any user exists"
"$GATECTL" status >/dev/null      # uid 0 connects: a new user's start (only Direct, decision 18) is created and saved
wait_marks "0x47610001"
[ "$(rules)" = 0 ] || fail "expected no rules for Direct alone, got $(rules)"
for n in A B C D; do "$GATECTL" send "{\"cmd\":\"addRoute\",\"kind\":\"wg\",\"name\":\"$n\"}" >/dev/null; done
wait_marks "0x47610001,0x47610002,0x47610003,0x47610004,0x47610005"
# Per route with a table and family: one rule for its traffic, two (UDP, TCP to port 53) for its DNS table.
[ "$(rules)" = 24 ] || fail "expected 24 rules (4 routes with tables x 2 families x 3), got $(rules)"
echo "apply: ok"

# ---- Changes ----
"$GATECTL" send '{"cmd":"addRoute","kind":"wg","name":"New"}' >/dev/null
wait_marks "0x47610001,0x47610002,0x47610003,0x47610004,0x47610005,0x47610006"
[ "$(rules)" = 30 ] || fail "expected 30 rules after adding a route, got $(rules)"
"$GATECTL" send '{"cmd":"deleteRoute","id":"r-new3"}' >/dev/null   # the fourth route, slot 4
wait_marks "0x47610001,0x47610002,0x47610003,0x47610005,0x47610006"
[ "$(rules)" = 24 ] || fail "expected 24 rules after deleting r-new3, got $(rules)"
ip route show table 0x47610004 | grep -q . && fail "r-new3's table is still there"
# A new route doesn't get r-new3's freed slot.
"$GATECTL" send '{"cmd":"addRoute","kind":"wg","name":"Newer"}' >/dev/null
wait_marks "0x47610001,0x47610002,0x47610003,0x47610005,0x47610006,0x47610007"
echo "change: ok"

# ---- kill -9: everything stays ----
before_nft=$(nft list table inet gate)
before_rules=$(allrules)
before_routes=$(ip route show table all | grep 'proto 71' | sort)
kill -9 "$PID"; wait "$PID" 2>/dev/null || true
[ "$(nft list table inet gate)" = "$before_nft" ] || fail "the nft table changed when gated died"
[ "$(allrules)" = "$before_rules" ] || fail "rules changed when gated died"
echo "kill -9: ok"

# ---- Restart, with no client: saved users are enforced, same slots ----
rm -f "$GATE_SOCKET"
start
sleep 1.5
[ "$(marks)" = "0x47610001,0x47610002,0x47610003,0x47610005,0x47610006,0x47610007" ] || fail "slots changed across the restart: $(marks)"
[ "$(allrules)" = "$before_rules" ] || fail "rules differ after the restart"
[ "$(ip route show table all | grep 'proto 71' | sort)" = "$before_routes" ] || fail "routes differ after the restart"
# The table was replaced (counters restart), but says the same.
strip() { grep -v -e 'packets' ; }
[ "$(nft list table inet gate | strip)" = "$(echo "$before_nft" | strip)" ] || fail "the nft table differs after the restart"
echo "restart: ok"

# ---- SIGTERM leaves the rules too ----
kill -TERM "$PID"; wait "$PID" 2>/dev/null || true
[ "$(allrules)" = "$before_rules" ] || fail "SIGTERM removed rules"
[ -n "$(marks)" ] || fail "SIGTERM removed the nft table"
echo "sigterm: ok"

# ---- Explicit removal ----
"$GATED" --remove-rules >>"$D/log" 2>&1
nft list table inet gate >/dev/null 2>&1 && fail "the nft table is still there"
[ "$(rules)" = 0 ] || fail "$(rules) rules left after --remove-rules"
[ -z "$(ip route show table all | grep 'proto 71')" ] || fail "routes left after --remove-rules"
ip rule show | grep -q 'lookup main' || fail "the main rule is gone"
echo "remove: ok"
"#;

#[test]
fn sandbox_enforce_lifecycle() {
    let dir = std::env::temp_dir().join(format!("gate-enforce-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new("unshare")
        .args(["-rn", "sh", "-c", SCRIPT])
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
    assert!(out.status.success() && text.contains("remove: ok"), "{text}");
}
