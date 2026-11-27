#!/usr/bin/env bash
# Roadmap 7.4, the manual check: a Tor route with the real Tor network.
# `gate run curl` (an app of its own, roadmap 6.6) goes on the Tor route;
# everything else, this terminal included, stays on Allow direct. It runs
# its own gated (temp state and socket; the installed service and your
# system tor.service aren't touched).
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/tor-check.sh
#
# Needs the internet: it asks check.torproject.org whether a request came
# through Tor (once through the Tor route, once directly), and loads the
# Tor Project's .onion site. Nothing printed is private beyond your public
# IP address's absence: only Tor exit addresses are shown.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
GATE=$ROOT/target/debug/gate
[[ -x $GATED && -x $GATECTL && -x $GATE ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
command -v tor >/dev/null || { echo "tor isn't installed (sudo pacman -S tor)" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-tor.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
API=https://check.torproject.org/api/ip
ONION=http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

gate_tors() { pgrep -f -- "-f $TMP/tor/" || true; }
TOR_SERVICE_BEFORE=$(systemctl is-active tor 2>/dev/null)

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  for p in $(gate_tors); do kill "$p" 2>/dev/null; done
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  [[ -z $(gate_tors) ]] && ok "no tor of Gate's left running" || bad "a tor of Gate's is still running"
  [[ $(systemctl is-active tor 2>/dev/null) == "$TOR_SERVICE_BEFORE" ]] && ok "your system tor.service is as it was ($TOR_SERVICE_BEFORE)" || bad "tor.service changed"
  curl -s -m 10 -o /dev/null https://example.com/ && ok "your session reaches the internet as usual" || bad "the internet doesn't work after cleanup"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
send() { as_user "$GATECTL" send "$1"; }
json() { as_user "$GATECTL" json; }
route_field() { json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }
app_id_of() { json | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] == sys.argv[1]), ""))' "$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
# Conditions for wait_until: functions, so they're checked again on every try.
has_app() { [[ -n $(app_id_of "$1") ]]; }
no_tors() { [[ -z $(gate_tors) ]]; }
is_up() { [[ $(route_field "$TOR" status) == up && $(route_field "$TOR" settling) != True ]]; }
main_routes() { ip -4 route show table main; ip -6 route show table main; }
dns_state() { sha256sum /etc/resolv.conf 2>/dev/null; command -v resolvectl >/dev/null && resolvectl dns 2>/dev/null; }
# check.torproject.org's verdict for a request: "true <ip>", "false", or "" if it failed.
istor() { python3 -I -c 'import json,sys
try: d=json.load(sys.stdin); print(("true " + d["IP"]) if d.get("IsTor") else "false")
except Exception: print("")'; }
# One request to check.torproject.org from gate run curl: "true <ip>", or why not (curl's own error and timings).
tor_attempt() {
  local out err rc
  err=$(mktemp)
  out=$(as_user "$GATE" run curl -sS -m 45 -w '\nTIMES lookup %{time_namelookup}s connect %{time_connect}s total %{time_total}s http %{http_code}' "$API" 2>"$err"); rc=$?
  local v; v=$(sed '/^TIMES /d' <<<"$out" | istor)
  local body; body=$(sed '/^TIMES /d' <<<"$out" | tr -s '\n\t ' ' ' | cut -c1-80)
  if [[ $v == true* ]]; then echo "$v"; else echo "curl exit $rc: $(tr '\n' ' ' <"$err")$(grep '^TIMES' <<<"$out" | sed 's/^TIMES/ |/')${v:+ | verdict $v}${body:+ | body: $body}"; fi
  rm -f "$err"
}
# How long a lookup alone takes through the route (python3 is on it too): DNS through Tor goes out via an exit.
lookup_probe() {
  as_user "$GATE" run python3 -I -c '
import socket, sys, time
t = time.time()
try: a = socket.getaddrinfo(sys.argv[1], 443, socket.AF_INET, socket.SOCK_STREAM); print("resolved in %.1f s (%s)" % (time.time() - t, a[0][4][0]))
except Exception as e: print("failed after %.1f s: %s" % (time.time() - t, e))' check.torproject.org 2>&1
}
# Up to 3 tries: PASS if the first works, PASS with a NOTE on what failed first, FAIL with every reason.
tor_request() {
  local what=$1 v tries=() n
  for n in 1 2 3; do
    v=$(tor_attempt)
    if [[ $v == true* ]]; then
      ok "$what: check.torproject.org says it came through Tor (exit ${v#true }$( ((n > 1)) && echo ", try $n"))"
      for f in "${tries[@]}"; do info "an earlier try failed: $f"; done
      return
    fi
    tries+=("$v")
    ((n == 1)) && info "lookup through the route: $(lookup_probe)"
  done
  bad "$what: no answer in 3 tries"
  for f in "${tries[@]}"; do info "$f"; done
}
direct()  { as_user curl -s -m 30 "$API" 2>/dev/null | istor; }

say "Setting up"
BEFORE=$(main_routes)
DNS_BEFORE=$(dns_state)
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
REPLY=$(send '{"cmd":"addRoute","kind":"tor","name":"Tor"}' 2>&1)
TOR=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $TOR ]] || { bad "couldn't add the Tor route: $REPLY"; exit 1; }
send "{\"cmd\":\"setConnectMode\",\"id\":\"$TOR\",\"mode\":\"always\"}" >/dev/null
ok "Tor route $TOR added; policy Allow direct, so everything else goes out as usual"

say "Connecting (tor bootstraps; the first time can take a minute)"
send "{\"cmd\":\"connect\",\"id\":\"$TOR\"}" >/dev/null
T0=$(date +%s)
wait_until 200 bash -c "[[ \$(GATE_SOCKET=$GATE_SOCKET runuser -u $USER_NAME -- $GATECTL json | python3 -I -c 'import json,sys; print(next(r[\"status\"] for r in json.load(sys.stdin)[\"routes\"] if r[\"id\"] == \"$TOR\"))') =~ ^(up|failed)$ ]]"
if [[ $(route_field "$TOR" status) == up ]]; then
  ok "up after $(( $(date +%s) - T0 )) s; tor's DNSPort: $(route_field "$TOR" tunnelDns)"
else
  bad "not up: $(route_field "$TOR" errorKind): $(route_field "$TOR" error)"
  tail -5 "$TMP/gated.log" | sed 's/^/    /'
  exit 1
fi
TOR_PID=$(gate_tors | head -1)
[[ $(ps -o user= -p "$TOR_PID" 2>/dev/null) == tor ]] && ok "tor runs as the tor user, not root" || bad "tor runs as $(ps -o user= -p "$TOR_PID")"
grep -q "meta skuid $(id -u tor) return" <<<"$(nft list chain inet gate mark_out)" && ok "tor's own connections are exempt from marking (by its uid)" || bad "no exemption for tor's uid in the ruleset"
[[ $(main_routes) == "$BEFORE" ]] && ok "your main routing table is unchanged" || bad "the main routing table changed"
[[ $(dns_state) == "$DNS_BEFORE" ]] && ok "your system DNS is unchanged" || bad "your system DNS changed"

say "gate run curl on the Tor route"
as_user "$GATE" run curl -s -m 5 -o /dev/null https://example.com/ 2>/dev/null
wait_until 20 has_app cli:curl || { bad "cli:curl never showed up as an app"; exit 1; }
send "{\"cmd\":\"moveApp\",\"appId\":\"$(app_id_of cli:curl)\",\"routeId\":\"$TOR\"}" >/dev/null
# python3 too, for the lookup probe (and the UDP and .onion steps below).
as_user "$GATE" run python3 -I -c 'pass' >/dev/null 2>&1
wait_until 20 has_app cli:python3
send "{\"cmd\":\"moveApp\",\"appId\":\"$(app_id_of cli:python3)\",\"routeId\":\"$TOR\"}" >/dev/null
sleep 1
tor_request "gate run curl"
D=$(direct)
[[ $D == false ]] && ok "check.torproject.org: plain curl in this terminal did not (nothing else affected)" || bad "plain curl: '${D:-no answer}' (expected false)"
N=$(nft list counter inet gate "tx_$(python3 -I -c 'import json,sys; print("%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$TOR")" | awk '/bytes/{print $4}')
[[ ${N:-0} -gt 0 ]] && ok "the route counts its traffic ($N bytes sent to tor)" || bad "the route's counter is 0"

say "UDP from a Tor app is blocked (Tor carries TCP only)"
OUT=$(as_user "$GATE" run python3 -I -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try:
    s.sendto(b"x", ("9.9.9.9", 123)); print("sent")
except OSError as e:
    print("refused:", e.strerror)' 2>&1)
[[ $OUT == refused:* ]] && ok "UDP to the internet refused ($OUT)" || bad "UDP from a Tor app: $OUT"

say ".onion names through the route"
V=$(as_user "$GATE" run python3 -I -c '
import sys, urllib.request
try: print(urllib.request.urlopen(sys.argv[1], timeout=90).status)
except Exception as e: print(type(e).__name__, e)' "$ONION" 2>&1)
# (curl refuses .onion names on principle, RFC 7686; an ordinary program resolves them, and tor answers.)
[[ $V =~ ^[23][0-9][0-9]$ ]] && ok "the Tor Project's .onion site loads through the route (HTTP $V, from python3)" || bad "the .onion site didn't load: $V"

say "tor killed: the route's apps fail instead of going direct, then it comes back"
run kill -9 "$TOR_PID"
wait_until 30 bash -c "[[ \$(GATE_SOCKET=$GATE_SOCKET runuser -u $USER_NAME -- $GATECTL json | python3 -I -c 'import json,sys; print(next(r[\"status\"] for r in json.load(sys.stdin)[\"routes\"] if r[\"id\"] == \"$TOR\"))') != up ]]"
[[ $(route_field "$TOR" status) != up ]] && ok "the route dropped ($(route_field "$TOR" error))" || bad "the route still shows up"
V=$(as_user "$GATE" run curl -s -m 10 "$API" 2>/dev/null | istor)
[[ -z $V ]] && ok "gate run curl fails while tor is down (nothing goes direct)" || { [[ $V == false ]] && bad "gate run curl went out directly while tor was down" || ok "gate run curl still came through Tor ($V)"; }
wait_until 240 is_up && ok "the route reconnected on its own (decision 3)" || bad "the route didn't come back: $(route_field "$TOR" error)"
tor_request "after reconnecting"

say "Disconnecting"
send "{\"cmd\":\"disconnect\",\"id\":\"$TOR\"}" >/dev/null
wait_until 10 no_tors && ok "tor stopped" || bad "tor is still running"
V=$(as_user "$GATE" run curl -s -m 10 "$API" 2>/dev/null | istor)
[[ -z $V ]] && ok "gate run curl is blocked while its route is off (its fallback is Block)" || bad "gate run curl got out: '$V'"

say "gated killed (kill -9) while tor runs: tor must go with it"
send "{\"cmd\":\"connect\",\"id\":\"$TOR\"}" >/dev/null
if wait_until 200 is_up; then
  run kill -9 "$GPID"
  wait "$GPID" 2>/dev/null
  GPID=
  wait_until 20 no_tors && ok "tor ended with gated" || bad "tor outlived gated"
else
  bad "couldn't reconnect for this step: $(route_field "$TOR" error)"
fi
[[ $fail -eq 0 ]]
