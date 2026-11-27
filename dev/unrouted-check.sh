#!/usr/bin/env bash
# Roadmap 6.1, the manual check: the unrouted policy on your real session.
# Under Block, everything in your session that isn't routed is blocked:
# apps gated doesn't list, the login scope, and any app's first moments
# before gated has seen it (the start-up race, ~25 ms, 4.5). System
# services never are. Under Allow direct, unrouted traffic goes out.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/unrouted-check.sh
#
# Your session keeps working: before switching to Block, every app gated
# lists right then (your terminal, Firefox, the desktop's services, ...)
# goes on a Direct route, which sends traffic out as usual. An app you
# *start* during the check is blocked until it ends: that's the point.
# Test packets go to 198.51.100.1 (a documentation address: nowhere).
# While it runs: its own gated (temp state and socket), Gate's nftables
# table and rules, a table `inet gate_racewatch` counting test packets,
# and short-lived test scopes. All removed on exit, even on failure or
# Ctrl-C, and your session is back to normal.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-unrouted.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
SESSION=/sys/fs/cgroup/user.slice/user-$USER_ID.slice
TARGET=198.51.100.1
UPLINK=$(ip -4 route show default | awk '{ for (i=1;i<NF;i++) if ($i == "dev") { print $(i+1); exit } }')
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  nft delete table inet gate_racewatch 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  curl -s -m 5 -o /dev/null https://example.com/ && ok "your session reaches the internet again" || bad "the internet doesn't work after cleanup"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
user_env() { runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
snap() { as_user "$GATECTL" json; }
send() { as_user "$GATECTL" send "$1" >/dev/null; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }

# Counts test packets that leave the uplink, from now on.
watch_start() {
  nft delete table inet gate_racewatch 2>/dev/null
  nft -f - <<EOF
table inet gate_racewatch {
  counter out {}
  chain post {
    type filter hook postrouting priority 0; policy accept;
    oifname "$UPLINK" ip daddr $TARGET udp dport 9 counter name out
  }
}
EOF
}
watch_count() { nft list counter inet gate_racewatch out | sed -n 's/.*packets \([0-9]*\).*/\1/p'; }
# Sends to the target for 0.4 s from the first instruction, then tries a lookup.
FLOOD='import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + 0.4
while time.time() < end:
    try: s.sendto(b"gate unrouted check", ("198.51.100.1", 9))
    except OSError: pass
try:
    socket.setdefaulttimeout(2); socket.getaddrinfo("example.com", 443); print("dns:answered")
except OSError: print("dns:none")'
# A brand-new scope in your session that floods from its first moment.
new_scope() { user_env systemd-run --user --scope --quiet --unit="gate-race-$1-$$" python3 -I -c "$FLOOD" 2>/dev/null; }

say "Setting up"
info "uplink: $UPLINK"
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2  # the first scan of your session
REPLY=$(as_user "$GATECTL" send '{"cmd":"addRoute","kind":"direct","name":"Everything running now"}' 2>&1)
DIRECT=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $DIRECT ]] || { bad "couldn't add the Direct route: $REPLY"; exit 1; }
send "{\"cmd\":\"setConnectMode\",\"id\":\"$DIRECT\",\"mode\":\"always\"}"
send "{\"cmd\":\"connect\",\"id\":\"$DIRECT\"}"
IDS=$(snap | python3 -I -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["apps"]))')
for a in $IDS; do send "{\"cmd\":\"moveApp\",\"appId\":\"$a\",\"routeId\":\"$DIRECT\"}"; done
N=$(wc -w <<<"$IDS")
BG=$(snap | python3 -I -c 'import json,sys; a=json.load(sys.stdin)["apps"]; print(sum(1 for x in a if x["appId"].startswith("plasma-") or x["appId"] in ("pipewire.service","wireplumber.service")))')
info "$N apps on the Direct route, $BG of them the desktop's own services (session.slice/background.slice, now listed: 6.1)"
(( BG > 0 )) && ok "the desktop's services are listed, so they're routable" || bad "no desktop services listed (plasma-*, pipewire)"

say "1. Block"
send '{"cmd":"setPolicy","policy":"block"}'
sleep 1
curl -s -m 5 -o /dev/null https://example.com/ && ok "your terminal still works (it's on the Direct route)" || bad "your terminal lost the internet"
watch_start
out=$(new_scope block)
n=$(watch_count)
(( n == 0 )) && ok "a new scope sent nothing out, not even in its first moments (start-up race closed)" || bad "a new scope got $n packets out under Block"
[[ $out == dns:none ]] && ok "it got no DNS (decision 9)" || bad "its lookup: $out"
grep -q "gate-race-block-$$" <<<"$(snap)" && info "gated listed it (as a transient app) while it ran" || true
# The login session's scope: not an app, nothing to route; blocked under Block.
LOGIN=$(ls -d "$SESSION"/session-*.scope 2>/dev/null | head -1)
if [[ -n $LOGIN ]]; then
  watch_start
  sh -c "echo \$\$ > $LOGIN/cgroup.procs && exec python3 -I -c '$FLOOD'" >/dev/null 2>&1
  n=$(watch_count)
  (( n == 0 )) && ok "the login session ($(basename "$LOGIN")) is blocked too" || bad "$n packets left from $(basename "$LOGIN")"
fi
# A system service: never under the policy.
watch_start
systemd-run --scope --quiet --unit="gate-race-system-$$" python3 -I -c "$FLOOD" >/dev/null 2>&1
n=$(watch_count)
(( n > 0 )) && ok "a system service still gets out ($n packets): Block is only for your session" || bad "a system service was blocked"

say "2. Allow direct"
send '{"cmd":"setPolicy","policy":"direct"}'
sleep 1
watch_start
out=$(new_scope direct)
n=$(watch_count)
(( n > 0 )) && ok "a new scope goes out directly ($n packets)" || bad "a new scope got nothing out under Allow direct"
[[ $out == dns:answered ]] && ok "it gets your normal DNS" || bad "its lookup: $out"
[[ $fail -eq 0 ]]
