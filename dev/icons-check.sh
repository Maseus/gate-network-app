#!/usr/bin/env bash
# Roadmap 4.6, the manual check: real app icons from your icon theme. Like
# dev/app-list-check.sh it runs its own gated (temp state and socket; the
# installed service isn't touched), shows each app's Icon= and the file your
# theme gives for it, then you look at it in the app.
#
#   cargo build -p gated && cargo build -p gate-core --example icons   # as yourself
#   sudo dev/icons-check.sh
#
# Your Gate here starts with no routes and the Allow direct policy, so every
# app is unrouted and goes the usual way: none of your traffic is touched.
# Everything is removed on exit.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=$ROOT/target/debug/gated
GATECTL=$ROOT/target/debug/gatectl
ICONS=$ROOT/target/debug/examples/icons
[[ -x $GATED && -x $GATECTL && -x $ICONS ]] || { echo "build first, as yourself: cargo build -p gated && cargo build -p gate-core --example icons" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 && { echo "an inet gate table already exists (is an enforcing gated running?); not touching it" >&2; exit 1; }

TMP=$(mktemp -d /tmp/gate-icons.XXXX)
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

# The icon lookup runs as you, with your session's theme settings and data dirs.
USER_HOME=$(getent passwd "$USER_NAME" | cut -d: -f6)
as_user() {
  runuser -u "$USER_NAME" -- env HOME="$USER_HOME" GATE_SOCKET="$GATE_SOCKET" LANG="${LANG:-}" \
    XDG_DATA_DIRS="${XDG_DATA_DIRS:-$USER_HOME/.local/share/flatpak/exports/share:/var/lib/flatpak/exports/share:/usr/local/share:/usr/share}" "$@"
}
# One line per app: `appId|name|icon` (icon "-" when there's none).
apps() {
  as_user "$GATECTL" json | python3 -I -c 'import json,sys
for a in sorted(json.load(sys.stdin)["apps"], key=lambda a: (a["background"], a["name"].lower())):
    print("|".join([a["appId"], a["name"], a.get("icon") or "-"]))'
}
field() { apps | awk -F'|' -v id="$1" -v f="$2" '$1 == id { print $f }'; }
# Where your theme finds an icon name: a path, or "(none: initial)".
where() { as_user "$ICONS" "$1" | awk 'NR == 2 { $1 = ""; sub(/^ +/, ""); print }'; }

say "Setting up"
mkdir -p "$TMP/state/$USER_ID"
echo '{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}' > "$TMP/state/$USER_ID/state.json"
printf '  \033[2m$ %s\033[0m\n' "$GATED --enforce --state-dir $TMP/state &"
"$GATED" --enforce --state-dir "$TMP/state" 2>"$TMP/gated.log" &
GPID=$!
for _ in $(seq 20); do [[ -S $GATE_SOCKET ]] && break; sleep 0.5; done
[[ -S $GATE_SOCKET ]] || { bad "gated didn't start: $(cat "$TMP/gated.log")"; exit 1; }
sleep 2
grep -q '"user\.slice' <<<"$(nft list map inet gate app_l5 2>/dev/null)" && bad "apps got nft elements under Allow direct" || ok "no app has an nft element: your traffic is untouched"

say "Your icon theme"
as_user "$ICONS" kitty | awk 'NR == 1' | sed 's/^/    /'

say "Each app's icon"
while IFS='|' read -r id name icon; do
  [[ $icon == - ]] && file="(no Icon=: initial)" || file=$(where "$icon")
  printf '    %-34s %-22s %s\n' "$id" "$icon" "$file"
done < <(apps)

[[ $(field kitty 3) == kitty ]] && ok "gated sends kitty's Icon= (kitty)" || bad "kitty's icon is '$(field kitty 3)'"
f=$(where kitty)
[[ -f $f ]] && ok "your theme has a file for kitty: $f" || bad "no file for kitty: $f"
if [[ -n $(field org.kde.kdeconnect.daemon 1) ]]; then
  [[ $(field org.kde.kdeconnect.daemon 3) != - ]] && ok "a background app keeps its icon (KDE Connect: $(field org.kde.kdeconnect.daemon 3))" || bad "KDE Connect's daemon has no icon"
fi
if [[ -n $(field syncthing.service 1) ]]; then
  [[ $(field syncthing.service 3) == - ]] && ok "a service without a desktop file has no icon (initial)" || bad "syncthing.service has icon '$(field syncthing.service 3)'"
fi

say "Now look at it in the app"
cat <<EOF
  In another terminal, from $ROOT:

      GATE_SOCKET=$GATE_SOCKET npm run tauri dev

  Check:
   - kitty's row shows the kitty icon instead of a "K". Click it: the
     details panel shows the icon too.
   - "Background apps" on: KDE Connect etc. have icons; apps without
     one (syncthing, dconf, ...) still show their initial.
   - Open an app from the launcher (Firefox, Steam, ...): it appears
     with its icon. Close it: the icon stays, dimmed like the row.
   - Icons look sharp, not blurry, and dragging a row by its icon still
     moves the app.

  Press Enter here when you're done (this stops the test gated).
EOF
read -r _
[[ $fail -eq 0 ]]
