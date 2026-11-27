#!/usr/bin/env bash
# Roadmap 5.3, the manual check: route health with a real WireGuard tunnel
# (your .conf, e.g. Proton's). One test "app" (a transient scope in your
# session) is put on the route; the script then blocks the tunnel's server
# with a firewall rule and checks the route goes Down, the app is blocked
# (never direct), and everything comes back once the rule is gone.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/health-check.sh ~/Downloads/your-config.conf
#
# Your other apps aren't affected: the policy is Allow direct, and only the
# test scope is on the route. While it runs: its own gated (temp state and
# socket), Gate's nftables table and rules, a gate-* interface, a scope
# `gate-check-app`, and for a while a table `inet gate_check_block` that
# drops UDP to the server. All removed on exit, even on failure or Ctrl-C.
# The config is read as you and kept root-only in the temp state. Nothing
# printed contains a key.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
CONF=${1:?usage: sudo dev/health-check.sh PATH/TO/CONFIG.conf}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$CONF" || { echo "$CONF isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-health.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
SCOPE=gate-check-app
CG=user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice/$SCOPE.scope
SITE=https://example.com/
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  nft delete table inet gate_check_block 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  [[ -f /sys/fs/cgroup/$CG/cgroup.procs ]] && xargs -r kill < "/sys/fs/cgroup/$CG/cgroup.procs" 2>/dev/null
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  nft list table inet gate_check_block >/dev/null 2>&1 && bad "the block table is still there"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
route() { as_user "$GATECTL" json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); print(r.get(sys.argv[2]) if r.get(sys.argv[2]) is not None else "")' "$ID" "$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
route_is() { [[ $(route status) == "$1" ]]; }
# Runs a command inside the test app's scope.
in_app() { sh -c 'echo $$ > "/sys/fs/cgroup/$0/cgroup.procs" && exec "$@"' "$CG" "$@"; }
# Whether the test app can fetch the site now.
app_reaches() { in_app curl -s -m 5 -o /dev/null "$SITE"; }
# Bytes the tunnel has received from its server.
rx() { "$GATED" --wg-show "$IFACE" 2>/dev/null | python3 -I -c '
import re, sys
m = re.search(r"transfer: ([\d.]+) (B|KiB|MiB) received", sys.stdin.read())
print(int(float(m[1]) * {"B": 1, "KiB": 1024, "MiB": 1 << 20}[m[2]]) if m else 0)'; }

say "Setting up"
run runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus \
  systemd-run --user --scope --quiet --unit=$SCOPE sleep infinity 2>/dev/null &
disown  # and no "Terminated" from runuser when cleanup ends the scope
wait_until 20 test -d "/sys/fs/cgroup/$CG" || { bad "the test scope didn't appear at $CG"; exit 1; }
curl -s -m 5 -o /dev/null "$SITE" || { bad "this machine can't reach $SITE by itself; nothing to compare with"; exit 1; }
# Your Gate: Allow direct, and the test app (cli:curl, mapped to the scope), unrouted.
mkdir -p "$TMP/state/$USER_ID"
cat > "$TMP/state/$USER_ID/state.json" <<'EOF'
{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],
 "apps":[{"id":"a1","appId":"cli:curl","name":"curl","kind":"cli"}]}
EOF
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --app-cgroup cli:curl=$CG --state-dir $TMP/state &"
"$GATED" --enforce --app-cgroup "cli:curl=$CG" --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }

REPLY=$(as_user python3 -I -c '
import json, os, sys
path = sys.argv[1]
print(json.dumps({"cmd": "addRoute", "kind": "wg", "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$CONF" | as_user "$GATECTL" send - 2>&1)
ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $ID ]] || { bad "import refused: $REPLY"; exit 1; }
as_user "$GATECTL" send "{\"cmd\":\"setConnectMode\",\"id\":\"$ID\",\"mode\":\"always\"}" >/dev/null
as_user "$GATECTL" send "{\"cmd\":\"moveApp\",\"appId\":\"a1\",\"routeId\":\"$ID\"}" >/dev/null
wait_until 30 route_is up || { bad "the route didn't come up: $(route error)"; exit 1; }
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")
ENDPOINT=$("$GATED" --wg-show "$IFACE" | sed -n 's/^  endpoint: //p')
echo "  route $ID is up on $IFACE, server $ENDPOINT"

say "1. Healthy: the app goes through the tunnel; latency is measured"
before=$(rx)
if wait_until 10 app_reaches; then
  after=$(rx)
  (( after > before + 1000 )) && ok "the app reaches $SITE, through the tunnel (it received $((after - before)) bytes)" \
    || bad "the app reached $SITE but the tunnel barely received anything ($((after - before)) bytes): direct?"
else
  bad "the app can't reach $SITE through the tunnel"
fi
first=$(route latency)
sleep 12
[[ -n $(route latency) ]] && ok "latency measured through the tunnel: $first ms, then $(route latency) ms (the card shows it)" \
  || bad "no latency (did the probe to the tunnel's DNS server $(route tunnelDns) get answers?)"
route_is up && ok "still up after 12 s: the health check sees it working" || bad "the route went $(route status): $(route error)"

say "2. The server is blocked by a firewall rule"
HOST=${ENDPOINT%:*} PORT=${ENDPOINT##*:}
run nft add table inet gate_check_block
run nft add chain inet gate_check_block out '{ type filter hook output priority 0 ; }'
run nft add rule inet gate_check_block out ip daddr "$HOST" udp dport "$PORT" drop
start=$(date +%s)
if wait_until 60 route_is failed; then
  ok "Down after $(( $(date +%s) - start )) s: \"$(route error)\""
else
  bad "the route is still $(route status) after 30 s"
fi
[[ $(route errorKind) == network && -n $(route retryAt) ]] && ok "a network error: it retries on its own (decision 3)" || bad "errorKind $(route errorKind), retryAt '$(route retryAt)'"
if app_reaches; then
  bad "the app still got out while its route was Down: LEAK (direct?)"
else
  ok "the app is blocked (no fallback): it didn't go direct"
fi
curl -s -m 5 -o /dev/null "$SITE" && ok "the rest of the machine is unaffected" || bad "the rest of the machine lost the internet"

say "3. The rule is removed: back on its own"
run nft delete table inet gate_check_block
start=$(date +%s)
if wait_until 120 route_is up; then
  ok "back up after $(( $(date +%s) - start )) s (the next retry; backoff 2, 4, 8 s, ...)"
else
  bad "still $(route status) after 60 s: $(route error)"
fi
# New connections use it after the 10 s switch-back window (decision 3).
before=$(rx)
if wait_until 40 app_reaches; then
  after=$(rx)
  (( after > before + 1000 )) && ok "the app reaches $SITE through the tunnel again" || bad "the app got out, but not through the tunnel"
else
  bad "the app can't get out after the route came back"
fi

[[ $fail -eq 0 ]]
