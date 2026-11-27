#!/usr/bin/env bash
# Roadmap 7.6, the manual check: a Proton route added the way a user adds
# one, in the app, from a WireGuard config downloaded from Proton.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/proton-check.sh
#
# It runs its own gated (temp state and socket; the installed service isn't
# touched) and walks you through the app in a second terminal. Your config
# is read by the app, as you, and sent to gated as contents (decision 11);
# the temp state holding it is deleted at the end. Safe for your session:
# the policy is Allow direct, and only `gate run curl` goes on the route.
# Nothing printed contains a key, so the output is safe to paste.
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
grep -q ': gate-' <<<"$(ip -o link)" && { echo "gate-* interfaces already exist; not touching them" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-proton.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
pass=0 fail=0 GPID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
# A question about what you see in the app: y is a PASS, anything else a FAIL.
ask() { local a; read -r -p "  $1 [y/n] " a </dev/tty; [[ $a == [yY]* ]] && ok "$2" || bad "$2 (you said no)"; }

cleanup() {
  say "Cleaning up"
  [[ -n $GPID ]] && kill "$GPID" 2>/dev/null && wait "$GPID" 2>/dev/null
  run "$GATED" --remove-rules
  rm -rf "$TMP"
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there" || ok "no gate-* interface left"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}
trap cleanup EXIT

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
send() { as_user "$GATECTL" send "$1"; }
json() { as_user "$GATECTL" json; }
route_field() { json | python3 -I -c 'import json,sys; r=next(r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]); v=r.get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }
app_id_of() { json | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] == sys.argv[1]), ""))' "$1"; }
proton_route() { json | python3 -I -c 'import json,sys; print(next((r["id"] for r in json.load(sys.stdin)["routes"] if r["type"] == "proton"), ""))'; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
main_routes() { ip -4 route show table main; ip -6 route show table main; }

# Conditions for wait_until: functions, so they're checked again on every try
# (`wait_until N test "$(f)" = x` would run f once, before the first try).
is() { [[ $(route_field "$1" "$2") == "$3" ]]; }
has_app() { [[ -n $(app_id_of "$1") ]]; }

say "Setting up"
BEFORE=$(main_routes)
mkdir -p "$TMP/state/$USER_ID"
# No routes, so the one you add is the only Proton route.
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
wait_until 20 test -S "$GATE_SOCKET" || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
ok "gated is up; policy Allow direct, so everything goes out as usual"

say "1. Add the route in the app"
cat <<EOT
  In another terminal, from $ROOT:

      GATE_SOCKET=$GATE_SOCKET npm run tauri dev

  Then:
   a. New route. Choose the WireGuard type (not Proton) and Browse to your
      Proton .conf.
   b. Under the preview: "This is one of Proton's configs. Use the Proton
      type ...". Click "Use the Proton type".
   c. Leave the name empty, look at its placeholder and the preview, and
      press Add route.

  Add it only once, as Proton. Waiting for the route (up to 10 minutes) ...
EOT
# Say so if a route arrives as WireGuard instead (added before switching the type).
warned=
for _ in $(seq 1200); do
  [[ -n $(proton_route) ]] && break
  WG=$(json | python3 -I -c 'import json,sys; print(next((r["name"] for r in json.load(sys.stdin)["routes"] if r["type"] == "wg"), ""))')
  if [[ -n $WG && -z $warned ]]; then
    info "a WireGuard route \"$WG\" arrived, not a Proton one: delete it in the app, then add the file again and click \"Use the Proton type\" before Add route"
    warned=1
  fi
  sleep 0.5
done
[[ -n $(proton_route) ]] || { bad "no Proton route was added"; exit 1; }
ID=$(proton_route)
ok "a Proton route arrived: $ID"
ask "Did the preview say \"This is one of Proton's configs\" while the type was WireGuard?" "the dialog recognised a Proton file under WireGuard"
ask "With the Proton type: did the preview start with the server (e.g. NL-FREE#79), with a line like \"VPN Accelerator on · Port forwarding off\", and the name's placeholder \"Proton <server>\"?" "the preview showed Proton's server and options"
NAME=$(route_field "$ID" name); SERVER=$(route_field "$ID" server)
if [[ $SERVER =~ ^[A-Z]{2}(-[A-Z0-9]{2,8})*#[0-9]+$ ]]; then ok "the route's server is Proton's name for it: $SERVER"; else bad "the route's server is '$SERVER', not a Proton server name"; fi
[[ $NAME == "Proton $SERVER" ]] && ok "named \"$NAME\"" || info "named \"$NAME\" (you typed a name, or it isn't Proton's server name)"
[[ $(route_field "$ID" tunnelDns) == 10.2.0.1 ]] && ok "its DNS is Proton's resolver, 10.2.0.1" || bad "its DNS is '$(route_field "$ID" tunnelDns)'"
[[ $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf") == "600 root" ]] && ok "the config is stored root-only (0600)" || bad "stored with $(stat -c '%a %U' "$TMP/state/$USER_ID/wg/$ID.conf")"

say "2. Connect it and use it"
echo "  Press Connect on the route in the app (or wait: this does it after 20 s)."
wait_until 40 is "$ID" status up || send "{\"cmd\":\"connect\",\"id\":\"$ID\"}" >/dev/null
wait_until 30 is "$ID" status up && ok "up ($(route_field "$ID" latency) ms)" || { bad "not up: $(route_field "$ID" error)"; exit 1; }
as_user "$GATE" run curl -s -m 5 -o /dev/null https://example.com/ 2>/dev/null
wait_until 20 has_app cli:curl || { bad "cli:curl never showed up as an app"; exit 1; }
send "{\"cmd\":\"moveApp\",\"appId\":\"$(app_id_of cli:curl)\",\"routeId\":\"$ID\"}" >/dev/null
sleep 1
IFACE=$(python3 -I -c 'import json,sys; print("gate-%04x" % json.load(open(sys.argv[1]))["slots"][sys.argv[2]])' "$TMP/state/slots.json" "$USER_ID/$ID")
tx_bytes() { nft list counter inet gate "tx_${IFACE#gate-}" | awk '/bytes/{print $4}'; }
R0=$(tx_bytes)
CODE=$(as_user "$GATE" run curl -s -m 20 -o /dev/null -w '%{http_code}' https://example.com/ 2>/dev/null)
R1=$(tx_bytes)
[[ $CODE == 200 ]] && ok "gate run curl got https://example.com/ through the route (HTTP 200)" || bad "gate run curl: HTTP '$CODE'"
(( ${R1:-0} > ${R0:-0} )) && ok "the route counted it ($(( R1 - R0 )) bytes out through $IFACE)" || bad "the route's counter didn't move"
[[ $(main_routes) == "$BEFORE" ]] && ok "your main routing table is unchanged" || bad "the main routing table changed"
ask "Does the route's card show \"$SERVER · <n> ms\" and the panel's Server stat say $SERVER?" "the card and panel show Proton's server"

say "3. NetShield and DNS"
cat <<EOT
  In the route's panel, set DNS to "Custom server" and enter 9.9.9.9
  (only gate run curl is on this route, so nothing else is affected).
EOT
wait_until 600 is "$ID" dns custom && ok "DNS set to custom ($(route_field "$ID" dnsServer))" || bad "DNS wasn't changed to custom"
ask "Under DNS, does the hint now say NetShield and Proton's own DNS protection don't apply with a custom server?" "the panel explains what a custom server costs on Proton"
echo "  Now set DNS back to \"Tunnel's own (10.2.0.1)\"."
wait_until 600 is "$ID" dns tunnel && ok "back to Proton's resolver" || bad "DNS wasn't set back"

say "4. A file that isn't Proton's, as Proton (not added)"
cat <<EOT
  New route, Proton type, Browse to $ROOT/dev/sample-configs/ipv4-only.conf
  (a fake config with example keys). Don't add it: Cancel afterwards.
EOT
ask "Does the preview say \"This doesn't look like one of Proton's configs ... It still works, as a WireGuard tunnel\"?" "a non-Proton file is called out under the Proton type"
[[ -z $(json | python3 -I -c 'import json,sys; print(" ".join(r["id"] for r in json.load(sys.stdin)["routes"] if r["id"] != sys.argv[1]))' "$ID") ]] && ok "nothing else was added" || info "another route was added (fine; it goes with the temp state)"

say "Done in the app"
echo "  You can close the app now (Ctrl-C in its terminal)."
[[ $fail -eq 0 ]]
