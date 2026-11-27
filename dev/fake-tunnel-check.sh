#!/usr/bin/env bash
# Roadmap 3.4, the manual check: gated enforcing on this machine, with fake
# tunnels, for one test "app" (a transient scope in your session). The
# automated test (crates/gated/tests/fake_tunnels.rs) covers the same flow in
# a sandbox; this adds what only the real machine has: your session's
# cgroups, your firewall (ufw) alongside Gate's table, and the real internet
# for unrouted traffic.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/fake-tunnel-check.sh
#
# What it changes while it runs, all removed on exit (even on failure or
# Ctrl-C): an nftables table `inet gate`, ip rules at priority 9000 with
# routing tables 0x4761xxxx, gate-* interfaces and their namespaces, and a
# scope `gate-check-app` in your session. Your apps aren't affected: only
# processes in that scope are routed. The installed gated service (if any)
# keeps running; this one uses its own socket and state under a temp dir.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-check.XXXX)
export GATE_SOCKET=$TMP/gated.sock
SCOPE=gate-check-app
CG=user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice/$SCOPE.scope
SITE=example.com
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill -9 "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  for l in $(ip -o link | grep -o 'gate-[0-9a-f]\{4\}' | sort -u); do run ip link del "$l"; done
  # Everything left in the test scope (its sleep); the scope then goes away.
  [[ -f /sys/fs/cgroup/$CG/cgroup.procs ]] && xargs -r kill < "/sys/fs/cgroup/$CG/cgroup.procs" 2>/dev/null
  rm -rf "$TMP"
  nft list table inet gate >/dev/null 2>&1 && echo "  WARNING: the inet gate table is still there"
  grep -q 'proto 71' <<<"$(ip rule show)" && echo "  WARNING: Gate ip rules are still there"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

# Runs a command inside the test app's scope.
in_app() { sh -c 'echo $$ > "/sys/fs/cgroup/$0/cgroup.procs" && exec "$@"' "$CG" "$@"; }
# What answers an HTTP request: the fake far end's name, "internet", or "-" for nothing.
who() {
  local body; body=$("$@" curl -s -m 5 "http://$SITE/" 2>/dev/null) || { echo -; return; }
  case $body in gate-*) echo "${body%% *}" ;; *) echo internet ;; esac
}
status() { "$GATECTL" status | awk -v r="$1" '$1 == r { for (i=2;i<=NF;i++) if ($i ~ /^(up|down|off|connecting)$/) { print $i; exit } }'; }
# Retries a check (a command, re-run each time) every 0.5 s, up to $1 times.
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
app_gets() { [ "$(who in_app)" = "$1" ]; }
route_is() { [ "$(status "$1")" = "$2" ]; }
no_tunnels() { ! grep -q 'gate-[0-9a-f]\{4\}' <<<"$(ip -o link)"; }

say "Setting up"
run runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus \
  systemd-run --user --scope --quiet --unit=$SCOPE sleep infinity &
disown  # no "Terminated" notice when cleanup ends it
wait_until 20 test -d "/sys/fs/cgroup/$CG" || { bad "the test scope didn't appear at $CG"; exit 1; }
[[ $(who) == internet ]] || { bad "this machine can't reach http://$SITE/ by itself; nothing to compare with"; exit 1; }
# Started directly (not through run), so $! is gated itself.
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --fake-tunnels --app-cgroup cli:curl=$CG --state-dir $TMP/state &"
"$GATED" --enforce --fake-tunnels --app-cgroup "cli:curl=$CG" --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
"$GATECTL" status >/dev/null
wait_until 20 route_is r2 up || { bad "Home WireGuard (r2) didn't come up"; exit 1; }
sleep 1.5
R2=gate-$(printf %04x "$(sed -n 's/.*"0\/r2": *\([0-9]*\).*/\1/p' "$TMP/state/slots.json")")
echo "  r2's fake tunnel is $R2"

say "1. The test app is unrouted, under Block"
[[ $(who in_app) == - ]] && ok "it can't reach $SITE" || bad "it reached $SITE ($(who in_app))"
[[ $(who) == internet ]] && ok "the rest of the machine still can" || bad "the rest of the machine lost the internet"

say "2. Allow direct"
"$GATECTL" send '{"cmd":"setPolicy","policy":"direct"}' >/dev/null
wait_until 10 app_gets internet && ok "the app reaches the real $SITE" || bad "the app can't get out directly"
"$GATECTL" send '{"cmd":"setPolicy","policy":"block"}' >/dev/null

say "3. The app on Home WireGuard (r2, a fake tunnel)"
"$GATECTL" send '{"cmd":"moveApp","appId":"a8","routeId":"r2"}' >/dev/null
if wait_until 10 app_gets "$R2"; then
  ok "its lookup for $SITE and its HTTP request both went through $R2"
else
  bad "it got '$(who in_app)', expected $R2"
fi
[[ $(who) == internet ]] && ok "the rest of the machine still gets the real $SITE" || bad "other traffic was affected"

say "4. gated is killed (kill -9)"
run kill -9 "$GPID"; wait "$GPID" 2>/dev/null; GPID=
wait_until 20 no_tunnels && ok "the fake tunnels went away with it" || bad "fake tunnels are still up"
[[ $(who in_app) == - ]] && ok "the app is still blocked: nothing fell back to the real internet" || bad "the app got out: $(who in_app)"
[[ $(who) == internet ]] && ok "the rest of the machine is unaffected" || bad "the rest of the machine lost the internet"
nft list table inet gate >/dev/null 2>&1 && ok "Gate's table stayed in place (decision 2)" || bad "Gate's table disappeared"

[[ $fail -eq 0 ]]
