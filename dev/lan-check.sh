#!/usr/bin/env bash
# Roadmap 5.6, the manual check: the Local network setting (decision 10)
# with a real WireGuard route (your .conf). One test "app" (a transient
# scope in your session) is put on the route; it pings your router under
# Allow (directly, outside the tunnel) and under Block (nothing), sends
# mDNS under each, and you can switch Wi-Fi networks to see the route's
# local networks follow.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/lan-check.sh ~/Downloads/your-config.conf
#
# Your other apps aren't affected: the policy is Allow direct and only the
# test scope is on the route. While it runs: its own gated (temp state and
# socket), Gate's nftables table and rules, a gate-* interface, a scope
# `gate-check-app`, and a table `inet gate_lanwatch` counting the test
# app's multicast. All removed on exit, even on failure or Ctrl-C.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
CONF=${1:?usage: sudo dev/lan-check.sh PATH/TO/CONFIG.conf}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$CONF" || { echo "$CONF isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-lan.XXXX)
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

cleanup() {
  say "Cleaning up"
  nft delete table inet gate_lanwatch 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  [[ -f /sys/fs/cgroup/$CG/cgroup.procs ]] && xargs -r kill < "/sys/fs/cgroup/$CG/cgroup.procs" 2>/dev/null
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
route() { as_user "$GATECTL" json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$ID" "$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
route_is() { [[ $(route status) == "$1" ]]; }
in_app() { sh -c 'echo $$ > "/sys/fs/cgroup/$0/cgroup.procs" && exec "$@"' "$CG" "$@"; }
router() { ip -4 route show default | awk '{ for (i=1;i<NF;i++) if ($i == "via") { print $(i+1); exit } }'; }
uplink() { ip -4 route show default | awk '{ for (i=1;i<NF;i++) if ($i == "dev") { print $(i+1); exit } }'; }
app_pings() { in_app ping -c 2 -W 2 -q "$1" >/dev/null 2>&1; }
app_reaches() { in_app curl -s -m 5 -o /dev/null "$SITE"; }
# Whether the app reaches the internet through the tunnel (retrying like
# health-check.sh); on failure, says what happened.
through_tunnel() {
  local before after err code
  before=$(rx)
  if wait_until 10 app_reaches; then
    after=$(rx)
    (( after > before + 1000 )) && return 0
    info "  the app reached $SITE, but the tunnel only received $((after - before)) bytes meanwhile"
  else
    err=$(in_app curl -sS -m 5 -o /dev/null -w '%{http_code}' "$SITE" 2>&1); code=$?
    info "  curl from the app: exit $code: $err"
    info "  a lookup from the app: $(in_app getent ahostsv4 example.com 2>&1 | head -1 || echo failed)"
  fi
  info "  route: $(route status) $(route error) | tunnel: $("$GATED" --wg-show "$IFACE" 2>/dev/null | grep -E 'handshake|transfer' | tr -s ' ' | tr '\n' ';')"
  return 1
}
rx() { "$GATED" --wg-show "$IFACE" 2>/dev/null | python3 -I -c '
import re, sys
m = re.search(r"transfer: ([\d.]+) (B|KiB|MiB) received", sys.stdin.read())
print(int(float(m[1]) * {"B": 1, "KiB": 1024, "MiB": 1 << 20}[m[2]]) if m else 0)'; }
# The route's table: its local-network entries (Allow: "<net> dev <uplink>", Block: "blackhole <net>").
lan_entries() { ip -4 route show table "$TABLE" | grep -v '^default\|^blackhole default'; }
# mDNS packets the test app sent out of the uplink since the last call.
mdns_out() {
  nft delete table inet gate_lanwatch 2>/dev/null
  nft -f - <<EOF
table inet gate_lanwatch {
  counter mdns {}
  chain tag {
    type filter hook output priority 300; policy accept;
    socket cgroupv2 level 5 "$CG" ct label set 102
  }
  chain count {
    type filter hook postrouting priority 300; policy accept;
    ct label 102 oifname "$(uplink)" ip daddr 224.0.0.251 udp dport 5353 counter name mdns
  }
}
EOF
  in_app python3 -I -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b"gate lan check", ("224.0.0.251", 5353)) for _ in range(3)]' 2>/dev/null
  sleep 0.3
  nft list counter inet gate_lanwatch mdns | sed -n 's/.*packets \([0-9]*\).*/\1/p'
}

say "Setting up"
ROUTER=$(router)
[[ -n $ROUTER ]] || { bad "no default route: nothing to check against"; exit 1; }
info "your router: $ROUTER on $(uplink)"
run runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus \
  systemd-run --user --scope --quiet --unit=$SCOPE sleep infinity 2>/dev/null &
disown
wait_until 20 test -d "/sys/fs/cgroup/$CG" || { bad "the test scope didn't appear at $CG"; exit 1; }
ping -c 1 -W 2 -q "$ROUTER" >/dev/null 2>&1 || { bad "your router ($ROUTER) doesn't answer ping even without Gate; nothing to compare with"; exit 1; }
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
SLOT=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")
IFACE=$(printf 'gate-%04x' "$SLOT")
TABLE=$(( 0x47610000 | SLOT ))
info "route $ID is up on $IFACE; its table is $TABLE"

say "1. Local network: Allow (the default)"
[[ $(route lan) == allow ]] && ok "the route's setting is Allow" || bad "the route's setting is $(route lan)"
lan_entries | sed 's/^/    /'
grep -q "dev $(uplink)" <<<"$(lan_entries)" && ok "the route's table sends your local network to $(uplink)" || bad "no local network entries in the route's table"
app_pings "$ROUTER" && ok "the app reaches your router ($ROUTER) directly" || bad "the app can't reach your router under Allow"
through_tunnel && ok "the internet still goes through the tunnel" || bad "the internet didn't go through the tunnel"
n=$(mdns_out); (( n > 0 )) && ok "mDNS goes out on $(uplink) ($n packets): casting/discovery works" || bad "no mDNS out under Allow"

say "2. Local network: Block"
as_user "$GATECTL" send "{\"cmd\":\"setLan\",\"id\":\"$ID\",\"lan\":\"block\"}" >/dev/null
wait_until 10 sh -c "ip -4 route show table $TABLE | grep -q '^blackhole [0-9]'" && ok "the route's table now drops your local network" || bad "no blackhole entries after Block"
lan_entries | sed 's/^/    /'
app_pings "$ROUTER" && bad "the app still reaches your router under Block" || ok "the app can't reach your router"
through_tunnel && ok "the internet still goes through the tunnel" || bad "the internet didn't go through the tunnel under Block"
n=$(mdns_out); (( n == 0 )) && ok "no mDNS out (multicast is dropped by nft, decision 10)" || bad "$n mDNS packets went out under Block"
ping -c 1 -W 2 -q "$ROUTER" >/dev/null 2>&1 && ok "the rest of the machine still reaches the router" || bad "the rest of the machine lost the router"

say "3. Another network (optional)"
as_user "$GATECTL" send "{\"cmd\":\"setLan\",\"id\":\"$ID\",\"lan\":\"allow\"}" >/dev/null
info "Back to Allow. If you can, switch to another Wi-Fi network or a phone"
info "hotspot now (the tunnel reconnects on its own), wait for it to connect,"
printf '\n  \033[1mthen press Enter (or just press Enter to skip).\033[0m '
read -r _
NEW_ROUTER=$(router)
if [[ $NEW_ROUTER == "$ROUTER" ]]; then
  info "Same router as before: skipped."
else
  info "new router: $NEW_ROUTER on $(uplink)"
  wait_until 20 sh -c "ip -4 route show table $TABLE | grep -q \"dev $(uplink)\"" || true
  lan_entries | sed 's/^/    /'
  main_nets=$(ip -4 route show table main scope link | awk '{print $1}' | sort)
  have=$(lan_entries | awk '{print $1}' | sort)
  missing=$(comm -23 <(echo "$main_nets") <(echo "$have"))
  [[ -z $missing ]] && ok "the route's table follows the new network" || bad "not in the route's table: $missing"
  wait_until 60 route_is up && ok "the route is up again on the new network" || bad "the route is $(route status): $(route error)"
  wait_until 20 app_pings "$NEW_ROUTER" && ok "the app reaches the new router ($NEW_ROUTER) directly" || bad "the app can't reach the new router"
fi
[[ $fail -eq 0 ]]
