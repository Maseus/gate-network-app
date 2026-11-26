#!/usr/bin/env bash
# Roadmap 6.6, the manual check: `gate run` gives a command its own route,
# apart from the terminal's (decision 1). Runs its own gated under Block
# with your session's apps (your terminal too) on a Direct route, then:
# `gate run curl` is its own, unrouted, blocked app while plain curl works;
# once cli:curl is routed, every `gate run curl` gets that route, from its
# first packet (gate waits for gated's rule; a bare scope races it).
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/gate-run-check.sh
#
# No VPN config needed. Everything is removed on exit, even on failure or
# Ctrl-C.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
GATE=$ROOT/target/debug/gate
[[ -x $GATED && -x $GATECTL && -x $GATE ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-run.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
SITE=https://example.com/
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  curl -s -m 5 -o /dev/null "$SITE" && ok "your session reaches the internet again" || bad "the internet doesn't work after cleanup"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
send() { as_user "$GATECTL" send "$1" >/dev/null; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
app_id_of() { as_user "$GATECTL" json | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] == sys.argv[1]), ""))' "$1"; }
listed() { [[ -n $(app_id_of cli:curl) ]]; }
# curl as its own app; true if it got the page.
gate_curl() { as_user "$GATE" run curl -s -m 5 -o /dev/null "$SITE"; }

say "Setting up"
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2
REPLY=$(as_user "$GATECTL" send '{"cmd":"addRoute","kind":"direct","name":"Everything running now"}' 2>&1)
DIRECT=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $DIRECT ]] || { bad "couldn't add the Direct route: $REPLY"; exit 1; }
send "{\"cmd\":\"setConnectMode\",\"id\":\"$DIRECT\",\"mode\":\"always\"}"
send "{\"cmd\":\"connect\",\"id\":\"$DIRECT\"}"
for a in $(as_user "$GATECTL" json | python3 -I -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["apps"]))'); do
  send "{\"cmd\":\"moveApp\",\"appId\":\"$a\",\"routeId\":\"$DIRECT\"}"
done
send '{"cmd":"setPolicy","policy":"block"}'
sleep 1
info "policy Block; your apps (this terminal too) on the Direct route"

say "1. gate run curl is its own app"
curl -s -m 5 -o /dev/null "$SITE" && ok "plain curl in this terminal works (the terminal's route)" || bad "plain curl doesn't work"
gate_curl && bad "gate run curl got out: it should be a new, unrouted app (blocked under Block)" || ok "gate run curl is blocked: a separate app, not routed yet"
wait_until 10 listed && ok "Gate lists it as \"cli:curl\"" || bad "Gate doesn't list cli:curl"

say "2. Route it, once"
send "{\"cmd\":\"moveApp\",\"appId\":\"$(app_id_of cli:curl)\",\"routeId\":\"$DIRECT\"}"
sleep 1
n=0
for i in 1 2 3 4 5; do gate_curl && n=$((n+1)); done
(( n == 5 )) && ok "gate run curl works, 5 of 5 runs, each from its first packet (gate waits for the rule)" \
  || bad "gate run curl worked $n of 5 runs"
# The same without gate's wait: a bare scope races gated's rule.
m=0
for i in 1 2 3 4 5; do as_user systemd-run --user --scope --quiet --collect --unit="gate-curl-$$$i.scope" curl -s -m 5 -o /dev/null "$SITE" 2>/dev/null && m=$((m+1)); done
info "for comparison, a bare scope (no waiting): $m of 5 worked (its first lookup can be blocked before the rule exists)"
[[ $fail -eq 0 ]]
