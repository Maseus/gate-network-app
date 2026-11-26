#!/usr/bin/env bash
# Roadmap 6.2, the manual check: a blocked app's attempts show as "tried …
# ago" in the app, and the status bar flashes. Runs its own gated under
# Block for your session; your apps go on a Direct route first (as in
# unrouted-check.sh), except one test "app" (a transient scope) that stays
# blocked and tries to connect every few seconds while you watch the UI.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/attempts-check.sh
#
# Test packets go to 198.51.100.1 (a documentation address: nowhere).
# Everything is removed on exit, even on failure or Ctrl-C.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-attempts.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
SCOPE=gate-check-app
CG=user.slice/user-$USER_ID.slice/user@$USER_ID.service/app.slice/$SCOPE.scope
pass=0 fail=0 GPID= TRIER=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }

cleanup() {
  say "Cleaning up"
  [[ -n $TRIER ]] && kill "$TRIER" 2>/dev/null
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  [[ -f /sys/fs/cgroup/$CG/cgroup.procs ]] && xargs -r kill < "/sys/fs/cgroup/$CG/cgroup.procs" 2>/dev/null
  rm -rf "$TMP"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" "$@"; }
send() { as_user "$GATECTL" send "$1" >/dev/null; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
in_app() { sh -c 'echo $$ > "/sys/fs/cgroup/$0/cgroup.procs" && exec "$@"' "$CG" "$@"; }
tried() { as_user "$GATECTL" json | python3 -I -c 'import json,sys; a=next((a for a in json.load(sys.stdin)["apps"] if a["appId"] == "cli:curl"), {}); print(a.get("triedAt") or "")'; }
attempt() { in_app python3 -I -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
try: s.sendto(b"gate attempts check", ("198.51.100.1", 9))
except OSError: pass' 2>/dev/null; }

say "Setting up"
run runuser -u "$USER_NAME" -- env XDG_RUNTIME_DIR=/run/user/$USER_ID \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus \
  systemd-run --user --scope --quiet --unit=$SCOPE sleep infinity 2>/dev/null &
disown
wait_until 20 test -d "/sys/fs/cgroup/$CG" || { bad "the test scope didn't appear at $CG"; exit 1; }
mkdir -p "$TMP/state/$USER_ID"
cat > "$TMP/state/$USER_ID/state.json" <<'EOT'
{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],
 "apps":[{"id":"a1","appId":"cli:curl","name":"test app","kind":"cli"}]}
EOT
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --app-cgroup cli:curl=$CG --state-dir $TMP/state &"
"$GATED" --enforce --app-cgroup "cli:curl=$CG" --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2
REPLY=$(as_user "$GATECTL" send '{"cmd":"addRoute","kind":"direct","name":"Everything running now"}' 2>&1)
DIRECT=$(sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$REPLY")
[[ -n $DIRECT ]] || { bad "couldn't add the Direct route: $REPLY"; exit 1; }
send "{\"cmd\":\"setConnectMode\",\"id\":\"$DIRECT\",\"mode\":\"always\"}"
send "{\"cmd\":\"connect\",\"id\":\"$DIRECT\"}"
for a in $(as_user "$GATECTL" json | python3 -I -c 'import json,sys; print(" ".join(a["id"] for a in json.load(sys.stdin)["apps"] if a["id"] != "a1"))'); do
  send "{\"cmd\":\"moveApp\",\"appId\":\"$a\",\"routeId\":\"$DIRECT\"}"
done
send '{"cmd":"setPolicy","policy":"block"}'
sleep 1
curl -s -m 5 -o /dev/null https://example.com/ && ok "your session still works (on the Direct route)" || bad "your session lost the internet"

say "1. The blocked test app tries"
[[ -z $(tried) ]] && ok "no attempt yet: no \"tried\" time" || info "it already has a \"tried\" time: $(tried)"
attempt
# A function, so the check runs again on every try ("$(tried)" as an
# argument would be worked out once, before the waiting).
has_tried() { [[ -n $(tried) ]]; }
if ! wait_until 10 has_tried; then
  bad "no \"tried\" time after an attempt"
  info "what gated has for the test app:"
  as_user "$GATECTL" json | python3 -I -c '
import json, sys
s = json.load(sys.stdin)
a = next((a for a in s["apps"] if a["appId"] == "cli:curl"), None)
print("    app:", None if a is None else {k: a[k] for k in ("id", "running", "routeId", "triedAt")})
print("    policy:", s["policy"], "| on:", s["on"])
if a: print("    where it goes:", s["effective"].get(a["id"]))'
  info "its cgroup in the kernel's app map (0x4761ffff = blocked):"
  nft list map inet gate app_l5 2>&1 | grep -o "\"[^\"]*$SCOPE[^\"]*\" : 0x[0-9a-f]*" | sed 's/^/    /' || info "    (not in the map)"
  info "the attempts set:"
  nft list set inet gate tried_l5 2>&1 | grep -E "elements|counter packets|typeof" | sed 's/^/    /'
  info "the kernel's blocked counter: $(nft list counter inet gate blocked 2>&1 | grep -o 'packets [0-9]*')"
  attempt
  info "after one more attempt: $(nft list counter inet gate blocked 2>&1 | grep -o 'packets [0-9]*')"
  info "gated's log:"
  grep -v 'connected (gatectl)\|disconnected$\| started (\| stopped (' "$TMP/gated.log" | tail -5 | sed 's/^/    /'
  exit 1
fi
ok "its attempt shows up (triedAt $(tried))"
first=$(tried); sleep 3
[[ $(tried) == "$first" ]] && ok "no new attempt, no new time" || bad "the time moved without an attempt"
sleep 1  # triedAt has 1 s resolution
attempt
later() { local t; t=$(tried); [[ -n $t ]] && (( t > first )); }
wait_until 10 later && ok "a new attempt moves it forward" || bad "the time didn't move after a new attempt"

say "2. Look at it in the app"
( while sleep 4; do attempt; done ) &
TRIER=$!
cat <<EOT
  In another terminal, from $ROOT:

      GATE_SOCKET=$GATE_SOCKET npm run tauri dev

  The test app ("test app") tries to connect every 4 seconds. Check:
   - It sits on the "No route" card, with a note "tried …" that keeps
     going back to the latest attempt.
   - When it tries, the line to "No route" pulses and a "blocked attempt"
     pill shows for a moment.
   - Your other apps are on "Everything running now" and have no note.

  Press Enter here when you're done.
EOT
read -r _
[[ $fail -eq 0 ]]
