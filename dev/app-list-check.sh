#!/usr/bin/env bash
# Roadmap 4.5, the manual check: your real apps in Gate's app list (decision
# 15), with names from their desktop files and plumbing under "Background
# apps". It runs its own gated (temp state and socket; the installed service
# isn't touched) and you look at it in the app.
#
#   cargo build -p gated                  # first, as yourself (not root)
#   sudo dev/app-list-check.sh
#
# Your Gate here starts with no routes and the Allow direct policy, so every
# app is unrouted and goes the usual way: none of your traffic is touched.
# (Under Block, every app in your session would be blocked until routed.)
# Don't route apps onto the routes you could add: those are mock tunnels,
# and an app on one is blocked (fail closed). Everything is removed on exit.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
[[ -x $GATED && -x $GATECTL ]] || { echo "build first, as yourself: cargo build -p gated" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-list.XXXX)
chmod 755 "$TMP"
export GATE_SOCKET=$TMP/gated.sock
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

as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET="$GATE_SOCKET" LANG="${LANG:-}" "$@"; }
# The app list: one line per app, `appId|name|running|background`.
apps() {
  as_user "$GATECTL" json | python3 -I -c 'import json,sys
for a in sorted(json.load(sys.stdin)["apps"], key=lambda a: (a["background"], a["name"].lower())):
    print("|".join([a["appId"], a["name"], "running" if a["running"] else "stopped", "background" if a["background"] else "shown"]))'
}
field() { apps | awk -F'|' -v id="$1" -v f="$2" '$1 == id { print $f }'; }

say "Setting up"
# Your Gate: no routes, Allow direct (see the top).
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
for _ in $(seq 20); do [[ -S $GATE_SOCKET ]] && break; sleep 0.5; done
[[ -S $GATE_SOCKET ]] || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2
grep -q '"user\.slice' <<<"$(nft list map inet gate app_l5 2>/dev/null)" && bad "apps got nft elements under Allow direct" || ok "no app has an nft element: your traffic is untouched"

say "What your Gate lists"
apps | awk -F'|' '{ printf "    %-40s %-28s %-8s %s\n", $1, $2, $3, $4 }'
[[ $(field kitty 2) == kitty && $(field kitty 4) == shown ]] && ok "kitty: shown, named from its desktop file" || bad "kitty: '$(field kitty 2)' $(field kitty 4)"
if [[ -n $(field steam 1) ]]; then
  [[ $(field steam 2) == Steam ]] && ok "steam: named \"Steam\" from its desktop file" || bad "steam is named '$(field steam 2)'"
fi
if [[ -n $(field org.kde.kdeconnect.daemon 1) ]]; then
  [[ $(field org.kde.kdeconnect.daemon 4) == background ]] && ok "KDE Connect's daemon (NoDisplay) is a background app" || bad "KDE Connect's daemon isn't background"
fi
[[ $(field syncthing.service 4) == background || -z $(field syncthing.service 1) ]] && ok "user services are background" || bad "syncthing.service isn't background"
grep -q '^kitty-' <<<"$(apps)" && bad "a kitty window scope is listed on its own" || ok "kitty's window scopes are part of kitty, not listed apart"

say "Now look at it in the app"
cat <<EOF
  In another terminal, from $ROOT:

      GATE_SOCKET=$GATE_SOCKET npm run tauri dev

  Check:
   - The No route card lists your apps by name (kitty, Steam, ...).
   - "Background apps (N)" in the toolbar shows the daemons and services;
     searching finds them even while they're hidden.
   - Open an app that isn't running (from the launcher): it appears, or
     stops showing "not running". Close it: "not running" again.

  Press Enter here when you're done (this stops the test gated).
EOF
read -r _
[[ $fail -eq 0 ]]
