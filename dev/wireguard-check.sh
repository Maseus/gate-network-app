#!/usr/bin/env bash
# Roadmap 5.2, the manual check: bring a real WireGuard tunnel up and down
# from your own .conf (e.g. one downloaded from Proton), the way Gate will.
# It runs its own gated (temp state and socket; the installed service isn't
# touched).
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/wireguard-check.sh ~/Downloads/your-config.conf
#
# Safe for your session: no app is put on the route and the policy is Allow
# direct, so all your traffic keeps going the usual way. The tunnel only
# carries this script's ping. The config is read as you (gated is sent its
# contents, as from the app), kept root-only in the temp state, and deleted
# with it at the end. Nothing printed here contains a key, so the output is
# safe to paste.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
CONF=${1:?usage: sudo dev/wireguard-check.sh PATH/TO/CONFIG.conf}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
runuser -u "$USER_NAME" -- test -r "$CONF" || { echo "$CONF isn't readable by $USER_NAME" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-wg.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
json()    { as_user "$GATECTL" json; }
status()  { json | python3 -I -c 'import json,sys; print(next((r["status"] for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]), "?"))' "$1"; }
route_field() { json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); print(r.get(sys.argv[2]) or "")' "$1" "$2"; }
main_routes() { ip -4 route show table main; ip -6 route show table main; }

say "Setting up"
BEFORE=$(main_routes)
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
for _ in $(seq 20); do [[ -S $GATE_SOCKET ]] && break; sleep 0.5; done
[[ -S $GATE_SOCKET ]] || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }

say "Importing $(basename "$CONF") (as $USER_NAME, like the app)"
# Read as you, sent on stdin: root never opens your file, and the key isn't in the process list.
REPLY=$(as_user python3 -I -c '
import json, os, sys
path = sys.argv[1]
print(json.dumps({"cmd": "addRoute", "kind": "wg", "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$CONF" | as_user "$GATECTL" send - 2>&1)
ID=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
if [[ -z $ID ]]; then
  bad "import refused: $REPLY"
  exit 1
fi
ok "imported as route $ID (server $(route_field "$ID" server), DNS $(route_field "$ID" tunnelDns))"
[[ $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf") == "600 root" ]] && ok "stored root-only (0600)" || bad "stored with $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf")"

say "Connecting"
as_user "$GATECTL" send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
for _ in $(seq 30); do s=$(status "$ID"); [[ $s == up || $s == failed ]] && break; sleep 0.5; done
if [[ $(status "$ID") == up ]]; then
  ok "route up: the server answered the handshake ($(route_field "$ID" latency) ms)"
else
  bad "route not up: $(route_field "$ID" error)"
  grep -v 'connected (gatectl)\|disconnected$\|started (' "$TMP/gated.log" | tail -5 | sed 's/^/    /'
  exit 1
fi
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")

say "The tunnel ($IFACE)"
# The kernel's view, minus key lines.
SHOW=$("$GATED" --wg-show "$IFACE")
grep -v 'public key:\|^peer:' <<<"$SHOW" | sed 's/^/    /'
ip -o addr show dev "$IFACE" | awk '{ print "    address: " $4 }'
grep -q 'latest handshake: [0-9]* s ago' <<<"$SHOW" && ok "the kernel has a handshake with the server" || bad "no handshake in the kernel's view"
[[ $(cat /proc/sys/net/ipv4/conf/"$IFACE"/rp_filter) == 2 && $(cat /proc/sys/net/ipv4/conf/"$IFACE"/route_localnet) == 1 ]] \
  && ok "rp_filter=2, route_localnet=1 on $IFACE" || bad "sysctls on $IFACE are wrong"
grep -q '^default .*table' <<<"$(ip -4 route show table all dev "$IFACE")" && ok "the route's own table sends to $IFACE" || bad "no default route to $IFACE in Gate's table"
[[ $(main_routes) == "$BEFORE" ]] && ok "your main routing table is unchanged (nothing else goes through the tunnel)" || { bad "the main routing table changed:"; diff <(echo "$BEFORE") <(main_routes) | sed 's/^/    /'; }
DNS=$(route_field "$ID" tunnelDns)
if [[ -n $DNS ]]; then
  if ping -I "$IFACE" -c 3 -W 2 -q "$DNS" >/dev/null 2>&1; then
    ok "ping through the tunnel to its DNS server $DNS answers"
  else
    info "ping through the tunnel to $DNS got no answer (some servers don't answer ping; the handshake above is what counts)"
  fi
fi

say "Disconnecting"
as_user "$GATECTL" send "{\"cmd\":\"disconnect\",\"id\":\"$ID\"}" >/dev/null
for _ in $(seq 10); do ip link show "$IFACE" >/dev/null 2>&1 || break; sleep 0.5; done
ip link show "$IFACE" >/dev/null 2>&1 && bad "$IFACE is still there" || ok "$IFACE removed"
[[ $(status "$ID") == idle ]] && ok "route off" || bad "route is $(status "$ID")"
[[ $(main_routes) == "$BEFORE" ]] && ok "main routing table still unchanged" || bad "the main routing table changed"
[[ $fail -eq 0 ]]
