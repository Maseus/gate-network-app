#!/usr/bin/env bash
# Roadmap 6.4, the manual check: crash safety (decision 2). gated is killed
# with kill -9 while a test "app" is on a real WireGuard route (your .conf)
# and the policy is Block. Nothing may leak while it's dead; a restart must
# reconcile; the app shows Gate's service as down meanwhile.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/crash-check.sh ~/Downloads/your-config.conf
#
# Your session keeps working: the apps gated lists at the start go on a
# Direct route (as in unrouted-check.sh); one test scope goes on the
# tunnel. A leak watch (inet gate_crashwatch) counts the test app's packets
# that leave other than through the tunnel, all the way through.
# Everything is removed on exit, even on failure or Ctrl-C.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
CONF=${1:?usage: sudo dev/crash-check.sh PATH/TO/CONFIG.conf}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$CONF" || { echo "$CONF isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-crash.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
SCOPE=gate-check-app
CG=user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice/$SCOPE.scope
SITE=https://example.com/
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
pause() { printf '\n  \033[1m%s\033[0m ' "$*"; read -r _; }

cleanup() {
  say "Cleaning up"
  nft delete table inet gate_crashwatch 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  [[ -f /sys/fs/cgroup/$CG/cgroup.procs ]] && xargs -r kill < "/sys/fs/cgroup/$CG/cgroup.procs" 2>/dev/null
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  curl -s -m 5 -o /dev/null "$SITE" && ok "your session reaches the internet again" || bad "the internet doesn't work after cleanup"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
user_env() { runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
send() { as_user "$GATECTL" send "$1" >/dev/null; }
answering() { as_user "$GATECTL" status >/dev/null 2>&1; }
route() { answering || { echo ""; return; }; as_user "$GATECTL" json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$ID" "$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
route_is() { [[ $(route status) == "$1" ]]; }
in_app() { sh -c 'echo $$ > "/sys/fs/cgroup/$0/cgroup.procs" && exec "$@"' "$CG" "$@"; }
app_reaches() { in_app curl -s -m 5 -o /dev/null "$SITE"; }
rx() { "$GATED" --wg-show "$IFACE" 2>/dev/null | python3 -I -c '
import re, sys
m = re.search(r"transfer: ([\d.]+) (B|KiB|MiB) received", sys.stdin.read())
print(int(float(m[1]) * {"B": 1, "KiB": 1024, "MiB": 1 << 20}[m[2]]) if m else 0)'; }
# Whether the test app gets through the tunnel; up to three tries (5 s
# each), with a dot per try, and why not if it doesn't.
through_tunnel() {
  local b i err code
  b=$(rx)
  for i in 1 2 3; do
    printf '  .'
    if app_reaches; then
      printf '\n'
      (( $(rx) > b + 1000 )) && return 0
      info "  it got out, but the tunnel received only $(( $(rx) - b )) bytes meanwhile"
      return 1
    fi
  done
  printf '\n'
  err=$(in_app curl -sS -m 5 -o /dev/null "$SITE" 2>&1); code=$?
  info "  curl from the test app: exit $code: $err"
  info "  a lookup from the test app: $(in_app getent ahostsv4 example.com 2>&1 | head -1 || true)"
  info "  a direct-to-IP request: $(in_app curl -s -m 5 -o /dev/null -w '%{http_code}' http://1.1.1.1/ 2>&1)"
  info "  tunnel: $("$GATED" --wg-show "$IFACE" 2>/dev/null | grep -E 'handshake|transfer' | tr -s ' ' | tr '\n' ';')"
  if answering; then
    info "  route: $(route status) $(route error) | gated sends the test app to: $(as_user "$GATECTL" json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["effective"].get("a1"))')"
  fi
  where_traffic_goes
  return 1
}

# What the kernel actually does with the routes' marks (once per run).
DUMPED=
where_traffic_goes() {
  [[ -n $DUMPED ]] && return; DUMPED=1
  info "  -- where traffic goes (kernel) --"
  info "  routes' slots: $(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["slots"])' "$TMP/state/slots.json")"
  nft list counters table inet gate 2>/dev/null | awk '/counter (tx|rx)_/ { name=$2 } /packets/ && name { print "    " name ": " $0; name="" }' | tr -s ' \t' ' '
  info "  app map, by mark:"
  nft list map inet gate app_l5 2>/dev/null | grep -o ': 0x[0-9a-f]*' | sort | uniq -c | sed 's/^/    /'
  info "  the test app's entry: $(nft list map inet gate app_l5 2>/dev/null | grep -o "\"[^\"]*$SCOPE[^\"]*\" : 0x[0-9a-f]*" || echo none)"
  info "  catch-all: $(nft list map inet gate app_l2 2>/dev/null | grep -o '"user.slice/user-[0-9]*.slice" : 0x[0-9a-f]*' || echo none)"
  info "  Gate's ip rules:"; ip rule | grep 'proto 71' | sed 's/^/    /'
  local mark; mark=$(nft list map inet gate app_l5 2>/dev/null | grep -o "$SCOPE[^\"]*\" : 0x[0-9a-f]*" | grep -o '0x[0-9a-f]*$')
  if [[ -n $mark ]]; then
    info "  kernel's choice for the test app's mark $mark:"
    info "    to 1.1.1.1:      $(ip route get 1.1.1.1 mark "$mark" 2>&1 | head -1)"
    info "    to its DNS (udp 53 to $(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf)): $(ip route get "$(awk '/^nameserver/ {print $2; exit}' /etc/resolv.conf)" mark "$mark" ipproto udp dport 53 2>&1 | head -1)"
  fi
  info "  Gate's drops: $(nft list counter inet gate blocked 2>/dev/null | grep -o 'packets [0-9]*') blocked, $(nft list counter inet gate stale 2>/dev/null | grep -o 'packets [0-9]*') stale-mark"
}
leaked() { nft list counter inet gate_crashwatch leaked | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
start_gated() {
  printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --app-cgroup cli:curl=$CG --state-dir $TMP/state &"
  "$GATED" --enforce --app-cgroup "cli:curl=$CG" --state-dir "$TMP/state" 2>>"$TMP/gated.log" &
  GPID=$!
  wait_until 20 answering
}
# A brand-new scope that floods 198.51.100.1 from its first moment; prints
# how many of its packets left (none, under Block).
new_scope_out() {
  nft delete table inet gate_racewatch 2>/dev/null
  nft -f - <<EOF
table inet gate_racewatch {
  counter out {}
  chain post {
    type filter hook postrouting priority 0; policy accept;
    ip daddr 198.51.100.1 udp dport 9 counter name out
  }
}
EOF
  user_env systemd-run --user --scope --quiet --unit="gate-race-$1-$$" python3 -I -c '
import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 0.4
while time.time() < end:
    try: s.sendto(b"gate crash check", ("198.51.100.1", 9))
    except OSError: pass' 2>/dev/null
  nft list counter inet gate_racewatch out | sed -n 's/.*packets \([0-9]*\).*/\1/p'
  nft delete table inet gate_racewatch 2>/dev/null
}

say "Setting up"
run runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus \
  systemd-run --user --scope --quiet --unit=$SCOPE sleep infinity 2>/dev/null &
disown
wait_until 20 test -d "/sys/fs/cgroup/$CG" || { bad "the test scope didn't appear at $CG"; exit 1; }
mkdir -p "$TMP/state/$USER_ID"
cat > "$TMP/state/$USER_ID/state.json" <<'EOF'
{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],
 "apps":[{"id":"a1","appId":"cli:curl","name":"test app","kind":"cli"}]}
EOF
start_gated || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2
REPLY=$(as_user python3 -I -c '
import json, os, sys
path = sys.argv[1]
print(json.dumps({"cmd": "addRoute", "kind": "wg", "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$CONF" | as_user "$GATECTL" send - 2>&1)
ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $ID ]] || { bad "import refused: $REPLY"; exit 1; }
REPLY=$(as_user "$GATECTL" send '{"cmd":"addRoute","kind":"direct","name":"Everything running now"}' 2>&1)
DIRECT=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
for r in "$ID" "$DIRECT"; do send "{\"cmd\":\"setConnectMode\",\"id\":\"$r\",\"mode\":\"always\"}"; send "{\"cmd\":\"connect\",\"id\":\"$r\"}"; done
for a in $(as_user "$GATECTL" json | python3 -I -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["apps"] if a["id"] != "a1"))'); do
  send "{\"cmd\":\"moveApp\",\"appId\":\"$a\",\"routeId\":\"$DIRECT\"}"
done
send "{\"cmd\":\"moveApp\",\"appId\":\"a1\",\"routeId\":\"$ID\"}"
send '{"cmd":"setPolicy","policy":"block"}'
wait_until 30 route_is up || { bad "the route didn't come up: $(route error)"; exit 1; }
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")
# The leak watch: the test app's packets by where they really leave (5.4's method).
nft -f - <<EOF
table inet gate_crashwatch {
  counter leaked {}
  chain tag {
    type filter hook output priority 300; policy accept;
    socket cgroupv2 level 5 "$CG" ct label set 103
  }
  chain count {
    type filter hook postrouting priority 300; policy accept;
    ct label 103 meta mark 0x47620000 return
    ct label 103 oifname != { "lo", "$IFACE" } counter name leaked
  }
}
EOF
info "route $ID up on $IFACE; the test app is on it; your session is on the Direct route; policy Block"

say "1. Before: everything as it should be"
through_tunnel && ok "the test app goes through the tunnel" || bad "the test app doesn't go through the tunnel"
n=$(new_scope_out before); (( n == 0 )) && ok "a new scope is blocked" || bad "a new scope got $n packets out"
cat <<EOF

  Optional: watch it in the app. In another terminal, from $ROOT:

      GATE_SOCKET=$GATE_SOCKET npm run tauri dev
EOF
pause "Press Enter to kill gated (kill -9)."

say "2. gated is killed"
RULES=$(ip rule | grep -c 'proto 71')
TABLE=$(nft list table inet gate | wc -l)
OLD_INDEX=$(cat /sys/class/net/"$IFACE"/ifindex)
run kill -9 "$GPID"; wait "$GPID" 2>/dev/null; GPID=
answering && bad "gated still answers" || ok "gated is gone"
[[ $(ip rule | grep -c 'proto 71') == "$RULES" ]] && ok "its $RULES ip rules stay" || bad "ip rules changed"
[[ $(nft list table inet gate 2>/dev/null | wc -l) == "$TABLE" ]] && ok "its nft table stays" || bad "the nft table changed"
through_tunnel && ok "the test app still goes through the tunnel (the kernel's)" || info "the test app gets nothing (also fine: never direct)"
n=$(new_scope_out dead); (( n == 0 )) && ok "a new scope is still blocked" || bad "a new scope got $n packets out with gated dead"
curl -s -m 5 -o /dev/null "$SITE" && ok "your session still works (its marks are in the kernel)" || bad "your session lost the internet"
info "The app should now say Gate's service isn't running (or reconnecting)."
pause "Press Enter to start gated again."

say "3. gated restarts"
start_gated && ok "gated is back (it replaced the stale socket)" || { bad "gated didn't start: $(tail -3 "$TMP/gated.log")"; exit 1; }
grep -q "removed leftover tunnels" "$TMP/gated.log" && ok "the leftover tunnel was removed; a fresh one is built" || info "no leftover tunnel to remove"
wait_until 40 route_is up && ok "the route is up again" || bad "the route is $(route status): $(route error)"
[[ $(cat /sys/class/net/"$IFACE"/ifindex 2>/dev/null) != "$OLD_INDEX" ]] && ok "on a new interface" || bad "the old interface is still in use"
wait_until 20 through_tunnel && ok "the test app goes through the tunnel again" || bad "the test app doesn't get through the tunnel"
[[ $(ip rule | grep -c 'proto 71') == "$RULES" ]] && ok "the same $RULES rules: reconciled, nothing doubled" || bad "rules: $(ip rule | grep -c 'proto 71') (was $RULES)"
n=$(new_scope_out after); (( n == 0 )) && ok "a new scope is blocked" || bad "a new scope got $n packets out"
info "The app should have reconnected on its own."
pause "Press Enter to finish."

say "4. The whole time"
n=$(leaked); (( n == 0 )) && ok "the test app leaked nothing: 0 packets left other than through the tunnel" || bad "the test app leaked $n packets"
[[ $fail -eq 0 ]]
