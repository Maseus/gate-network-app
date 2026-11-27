#!/usr/bin/env bash
# Roadmap 4.4, the manual check: gated notices your real apps starting and
# stopping (cgroup tree + inotify) and keeps their nftables elements up to
# date in place. You open and close Firefox when asked.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/app-watch-check.sh
#
# It runs its own gated (temp state and socket; the installed service isn't
# touched) with your user's Gate starting from the sample. The sample knows
# two of your apps by their real ids: Firefox, which this moves to the Direct
# route first, and Syncthing, already on Direct. Direct traffic goes the
# usual way, so nothing changes for you. Everything is removed on exit.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-watch.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
APPS=user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
# Elements of the app map: "path mark" per line; a gone cgroup shows as a number.
elements() {
  nft -j list map inet gate app_l5 | python3 -I -c 'import json,sys
m=[o["map"] for o in json.load(sys.stdin)["nftables"] if "map" in o][0]
for k,v in m.get("elem",[]): print(k, hex(v))'
}
firefox_elements() { elements | grep -c '/app-firefox[@-]' || true; }
stale_elements() { elements | grep -vc '^user\.slice/' || true; }
wait_for() { local secs=$1; shift; for _ in $(seq $((secs * 2))); do "$@" && return 0; sleep 0.5; done; return 1; }
firefox_on() { [ "$(firefox_elements)" -gt 0 ]; }
firefox_off() { [ "$(firefox_elements)" -eq 0 ]; }

say "Setting up"
# Mock tunnels: nothing here needs a tunnel, so none are created.
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_for 10 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
as_user "$GATECTL" status >/dev/null                      # your Gate, from the sample
as_user "$GATECTL" send '{"cmd":"moveApp","appId":"a1","routeId":"r1"}' >/dev/null   # Firefox: Direct
sleep 2
echo "  What gated found running in your session:"
grep -o "uid $USER_ID: .* started (.*)" "$TMP/gated.log" | sed 's/^/    /'
grep -q "uid $USER_ID: kitty started (kitty-" "$TMP/gated.log" && ok "kitty's window scopes count as kitty (decision 1's addendum)"

if firefox_on; then
  say "Firefox is open: close it (all windows) to start"
  wait_for 120 firefox_off || { bad "Firefox still has elements after 2 minutes"; exit 1; }
  ok "noticed Firefox closing"
fi

say "1. Open Firefox now, from the app launcher (not from a terminal). Waiting up to 2 minutes"
if wait_for 120 firefox_on; then
  ok "Firefox appeared: $(elements | grep '/app-firefox[@-]' | head -1)"
  grep -q ' 0x47610001$' <<<"$(elements | grep '/app-firefox[@-]')" && ok "on the Direct route's mark" || bad "not on Direct's mark"
  grep -q "uid $USER_ID: firefox started" "$TMP/gated.log" && ok "logged as started" || bad "no 'started' log line"
else
  bad "Firefox didn't appear in 2 minutes"
fi

say "2. Close Firefox now (all windows). Waiting up to 2 minutes"
if wait_for 120 firefox_off; then
  ok "Firefox's elements are gone"
  [ "$(stale_elements)" -eq 0 ] && ok "no stale elements left in the map" || bad "$(stale_elements) stale elements in the map"
  grep -q "uid $USER_ID: firefox stopped" "$TMP/gated.log" && ok "logged as stopped" || bad "no 'stopped' log line"
else
  bad "Firefox's elements are still there after 2 minutes"
fi

[[ $fail -eq 0 ]]
