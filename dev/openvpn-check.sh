#!/usr/bin/env bash
# Roadmap 7.2, the manual check: bring a real OpenVPN tunnel up and down
# from your own .ovpn profile (e.g. one downloaded from Proton), the way
# Gate will. It runs its own gated (temp state and socket; the installed
# service isn't touched).
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/openvpn-check.sh ~/Downloads/your-profile.ovpn
#
# It asks for the profile's username and password in this terminal (for
# Proton: the OpenVPN credentials from your account page, not your Proton
# login). They're read without echo and sent to gated on stdin, never on a
# command line; gated keeps them root-only in the temp state, which is
# deleted at the end.
#
# Safe for your session: no app is put on the route and the policy is Allow
# direct, so all your traffic keeps going the usual way. Nothing printed
# here contains a key, the username or the password (both are read
# without echo), so the output is safe to paste.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
PROFILE=${1:?usage: sudo dev/openvpn-check.sh PATH/TO/PROFILE.ovpn}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
command -v openvpn >/dev/null || { echo "openvpn isn't installed" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$PROFILE" || { echo "$PROFILE isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-ov.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

gate_openvpns() { pgrep -f -- '--dev gate-' || true; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  for p in $(gate_openvpns); do kill "$p" 2>/dev/null; done
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  [[ -z $(gate_openvpns) ]] && ok "no openvpn left running" || bad "an openvpn is still running"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
json()    { as_user "$GATECTL" json; }
route_field() { json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }
status()  { route_field "$1" status; }
main_routes() { ip -4 route show table main; ip -6 route show table main; }
dns_state() {
  sha256sum /etc/resolv.conf 2>/dev/null
  command -v resolvectl >/dev/null && resolvectl dns 2>/dev/null
}
wait_status() { # id, seconds: until up or failed
  for _ in $(seq $(( $2 * 2 ))); do s=$(status "$1"); [[ $s == up || $s == failed ]] && break; sleep 0.5; done
}
send_creds() { # id, username, password: as JSON on stdin, never on a command line
  printf '%s\n%s\n%s\n' "$1" "$2" "$3" | as_user python3 -I -c '
import json, sys
id, user, pw = sys.stdin.read().split("\n")[:3]
print(json.dumps({"cmd": "setCredentials", "id": id, "credentials": {"username": user, "password": pw}}))
' | as_user "$GATECTL" send - 2>&1
}

say "Setting up"
BEFORE=$(main_routes)
DNS_BEFORE=$(dns_state)
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
for _ in $(seq 20); do [[ -S $GATE_SOCKET ]] && break; sleep 0.5; done
[[ -S $GATE_SOCKET ]] || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }

say "Importing $(basename "$PROFILE") (as $USER_NAME, like the app)"
REPLY=$(as_user python3 -I -c '
import json, os, sys
path = sys.argv[1]
print(json.dumps({"cmd": "addRoute", "kind": "ovpn", "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$PROFILE" | as_user "$GATECTL" send - 2>&1)
ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
if [[ -z $ID ]]; then
  bad "import refused: $REPLY"
  exit 1
fi
ok "imported as route $ID (server $(route_field "$ID" server))"
[[ $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf") == "600 root" ]] && ok "stored root-only (0600)" || bad "stored with $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf")"

say "Connecting before any username and password are stored"
as_user "$GATECTL" send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
wait_status "$ID" 10
if [[ $(status "$ID") == failed && $(route_field "$ID" errorKind) == auth ]]; then
  ok "Down, as a sign-in error: \"$(route_field "$ID" error)\""
else
  bad "expected an auth error, got $(status "$ID") / $(route_field "$ID" errorKind): $(route_field "$ID" error)"
fi
[[ -z $(route_field "$ID" retryAt) ]] && ok "no automatic retry for a sign-in error (decision 3)" || bad "it schedules a retry"

say "A wrong password, once (optional)"
read -r -p "  Try one deliberately wrong password to check it's reported as a sign-in error? [y/N] " WRONG </dev/tty
if [[ $WRONG == [yY]* ]]; then
  read -r -s -p "  Username (not shown; it's checked with a wrong password): " U </dev/tty; echo
  send_creds "$ID" "$U" "gate-check-deliberately-wrong" >/dev/null
  sleep 1
  wait_status "$ID" 40
  if [[ $(status "$ID") == failed && $(route_field "$ID" errorKind) == auth ]]; then
    ok "refused as a sign-in error: \"$(route_field "$ID" error)\""
  else
    bad "expected an auth error, got $(status "$ID") / $(route_field "$ID" errorKind): $(route_field "$ID" error)"
  fi
  [[ -z $(route_field "$ID" retryAt) ]] && ok "no automatic retry (so bad logins can't pile up)" || bad "it schedules a retry"
  [[ -z $(gate_openvpns) ]] && ok "openvpn stopped" || bad "openvpn is still running"
else
  info "skipped"
fi

say "Your username and password"
echo "  For Proton: the OpenVPN / IKEv2 username and password from account.proton.me (not your Proton login)."
read -r -s -p "  Username (not shown): " U </dev/tty; echo
read -r -s -p "  Password (not shown): " P </dev/tty; echo
OUT=$(send_creds "$ID" "$U" "$P")
unset P
[[ $OUT == ok* ]] && ok "stored" || bad "refused: $OUT"
[[ $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.auth") == "600 root" ]] && ok "kept root-only (0600)" || bad "kept with $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.auth")"
grep -qF "$U" <<<"$(json)" && bad "the username shows up in snapshots" || ok "never sent back to the app"

say "Connecting (it retries by itself after a sign-in error, once new ones are stored)"
sleep 1
wait_status "$ID" 40
if [[ $(status "$ID") == up ]]; then
  ok "route up ($(route_field "$ID" latency) ms)"
else
  bad "route not up: $(route_field "$ID" errorKind): $(route_field "$ID" error)"
  grep -v 'connected (gatectl)\|disconnected$\|started (' "$TMP/gated.log" | tail -5 | sed 's/^/    /'
  exit 1
fi
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")

say "The tunnel ($IFACE)"
ip -d -o link show dev "$IFACE" | grep -o ' mtu [0-9]*' | sed 's/^ //' | tr '\n' ' ' | sed 's/^/    /'; echo
ip -o addr show dev "$IFACE" | awk '{ print "    address: " $4 }'
grep -q 'inet .*/32 .*noprefixroute' <<<"$(ip -o addr show dev "$IFACE")" && ok "an address with no prefix route" || bad "unexpected addresses on $IFACE"
OVPN_PID=$(gate_openvpns | head -1)
if [[ -n $OVPN_PID ]]; then
  CMD=$(tr '\0' ' ' </proc/"$OVPN_PID"/cmdline)
  for opt in "--route-nopull" "--ifconfig-noexec" "--dns-updown disable" "--script-security 0" "--mark 1197604864"; do
    grep -qF -- "$opt" <<<"$CMD" && ok "openvpn runs with $opt" || bad "openvpn runs without $opt"
  done
  # -a: openvpn's UDP socket (nobind) isn't a connected one.
  if grep -q "pid=$OVPN_PID" <<<"$(ss -uanp 2>/dev/null)" || grep -q "pid=$OVPN_PID" <<<"$(ss -tanp 2>/dev/null)"; then
    ok "openvpn has its socket to the server"
  else
    info "couldn't see openvpn's socket in ss"
  fi
else
  bad "no openvpn process found"
fi
# (8.4: the profile moved into a directory per tunnel, openvpn's own.)
PROFILE_GOT=$TMP/ovpn/$IFACE/profile.ovpn
if [[ ! -f $PROFILE_GOT ]]; then
  bad "no profile at $PROFILE_GOT to look at"
elif grep -q '^up\|^script-security\|^route \|^redirect-gateway' "$PROFILE_GOT"; then
  bad "the profile openvpn got still has scripts or routes"
else
  ok "the profile openvpn got has no scripts, routes or DNS options"
fi
if [[ -n ${OVPN_PID:-} ]]; then
  want_user=$(getent passwd openvpn >/dev/null && echo openvpn || echo nobody)
  [[ $(ps -o user= -p "$OVPN_PID") == "$want_user" ]] && ok "openvpn runs as $want_user (8.4)" || bad "openvpn runs as $(ps -o user= -p "$OVPN_PID"), not $want_user"
  [[ $(awk '/^CapEff/{print $2}' /proc/"$OVPN_PID"/status) == 0000000000001000 ]] && ok "openvpn holds CAP_NET_ADMIN alone" \
    || bad "openvpn's capabilities: $(capsh --decode="$(awk '/^CapEff/{print $2}' /proc/"$OVPN_PID"/status)")"
fi
[[ $(cat /proc/sys/net/ipv4/conf/"$IFACE"/rp_filter) == 2 && $(cat /proc/sys/net/ipv4/conf/"$IFACE"/route_localnet) == 1 ]] \
  && ok "rp_filter=2, route_localnet=1 on $IFACE" || bad "sysctls on $IFACE are wrong"
grep -q '^default .*table' <<<"$(ip -4 route show table all dev "$IFACE")" && ok "the route's own table sends to $IFACE" || bad "no default route to $IFACE in Gate's table"
[[ $(main_routes) == "$BEFORE" ]] && ok "your main routing table is unchanged (the server's pushed routes were ignored)" || { bad "the main routing table changed:"; diff <(echo "$BEFORE") <(main_routes) | sed 's/^/    /'; }
[[ $(dns_state) == "$DNS_BEFORE" ]] && ok "your system DNS is unchanged (resolv.conf and resolved)" || { bad "your system DNS changed:"; diff <(echo "$DNS_BEFORE") <(dns_state) | sed 's/^/    /'; }
DNS=$(route_field "$ID" tunnelDns)
if [[ -n $DNS ]]; then
  ok "the DNS server the VPN pushed was learned: $DNS"
  if ping -I "$IFACE" -c 3 -W 2 -q "$DNS" >/dev/null 2>&1; then
    ok "ping through the tunnel to $DNS answers"
  else
    info "ping through the tunnel to $DNS got no answer (some servers don't answer ping)"
  fi
else
  bad "no pushed DNS server learned (the route's lookups would be blocked)"
fi
sleep 6
L=$(route_field "$ID" latency)
[[ $(status "$ID") == up && -n $L ]] && ok "still up after the first health checks ($L ms through the tunnel)" || bad "route is $(status "$ID"): $(route_field "$ID" error)"

say "Disconnecting"
as_user "$GATECTL" send "{\"cmd\":\"disconnect\",\"id\":\"$ID\"}" >/dev/null
for _ in $(seq 10); do ip link show "$IFACE" >/dev/null 2>&1 || break; sleep 0.5; done
ip link show "$IFACE" >/dev/null 2>&1 && bad "$IFACE is still there" || ok "$IFACE removed"
[[ -z $(gate_openvpns) ]] && ok "openvpn stopped" || bad "openvpn is still running"
[[ $(status "$ID") == idle ]] && ok "route off" || bad "route is $(status "$ID")"
[[ $(main_routes) == "$BEFORE" ]] && ok "main routing table still unchanged" || bad "the main routing table changed"

say "gated killed (kill -9) while the tunnel is up: openvpn must go with it"
as_user "$GATECTL" send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
wait_status "$ID" 40
if [[ $(status "$ID") == up ]]; then
  run kill -9 "$GPID"
  wait "$GPID" 2>/dev/null
  GPID=
  for _ in $(seq 10); do [[ -z $(gate_openvpns) ]] && break; sleep 0.5; done
  [[ -z $(gate_openvpns) ]] && ok "openvpn ended with gated" || bad "openvpn outlived gated"
  ip link show "$IFACE" >/dev/null 2>&1 && bad "$IFACE outlived gated" || ok "$IFACE went with it"
else
  bad "couldn't reconnect for this step: $(route_field "$ID" error)"
fi
[[ $fail -eq 0 ]]
