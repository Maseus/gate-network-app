#!/usr/bin/env bash
# Roadmap 8.2, the manual check: the tray icon, the close button, and start
# at login (decision 17). Run as yourself, not with sudo, in two parts with a
# re-login in between:
#
#   npx tauri build --no-bundle      # first: target/release/gate-app
#   dev/tray-check.sh
#   (log out and back in, or reboot)
#   dev/tray-check.sh after-login
#
# The first part runs the app three times:
#   1. on the built-in mock (GATE_MOCK=1), so turning Gate off and on from
#      the tray never touches your real gated: the icon's three looks, the
#      menu, the close button and its one-time notification, left-click,
#      a second launch;
#   2. pointed at a socket nobody listens on: the "service down" look;
#   3. on your real gated, read only, where you switch on Start at login.
# after-login: the app came up at login hidden in the tray, showing gated's
#   real state; then you switch Start at login off again.
#
# The tray is read and clicked the way the desktop does it, over D-Bus
# (StatusNotifierItem and its dbusmenu). Your saved map layout is put back
# after the mock runs. The app is never left running except the login one.
set -uo pipefail
[[ $EUID -ne 0 ]] || { echo "run as yourself, not with sudo: the tray lives in your session" >&2; exit 1; }
MODE=${1:-run}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP=$ROOT/target/release/gate-app
GATECTL=/usr/local/bin/gatectl
CONF=${XDG_CONFIG_HOME:-$HOME/.config}
APPCONF=$CONF/app.gate.desktop
MARKER=$APPCONF/tray-notice-shown
AUTOSTART=$CONF/autostart/app.gate.desktop
NOSOCK=${XDG_RUNTIME_DIR:?no XDG_RUNTIME_DIR: run this from your desktop session}/gate-tray-check-nobody.sock
TMP=$(mktemp -d)
pass=0 fail=0 APP_PID=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
# A question about what you see: y is a PASS, s skips, anything else a FAIL.
ask() {
  local a
  read -r -p "  $1 [y/n/s(kip)] " a </dev/tty
  case $a in [yY]*) ok "$2" ;; [sS]*) info "skipped: $2" ;; *) bad "$2 (you said no)" ;; esac
}
do_this() { read -r -p "  $* Then press Enter. " _ </dev/tty; }
is() { [[ $1 == "$2" ]]; }
contains() { [[ $1 == *"$2"* ]]; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }

# ---- The tray over D-Bus ----------------------------------------------------
BUS=(busctl --user)
WATCHER=(org.kde.StatusNotifierWatcher /StatusNotifierWatcher org.kde.StatusNotifierWatcher)
items() { "${BUS[@]}" get-property "${WATCHER[@]}" RegisteredStatusNotifierItems; }
# The app's item: org.kde.StatusNotifierItem-<pid>-<n>.
item() { grep -o "org.kde.StatusNotifierItem-$APP_PID-[0-9]*" <<<"$(items)" | head -1; }
registered() { [[ -n $(item) ]]; }
unregistered() { [[ -z $(item) ]]; }
prop() { "${BUS[@]}" --json=short get-property "$(item)" /StatusNotifierItem org.kde.StatusNotifierItem "$1"; }
py() { python3 -I -c "$1" "${@:2}"; }
title() { prop Title | py 'import json,sys; print(json.load(sys.stdin)["data"])'; }
tooltip() { prop ToolTip | py 'import json,sys; print(json.load(sys.stdin)["data"][3])'; }
# The colour at the icon's centre (the dot): normal, paused, warn or other.
look() {
  prop IconPixmap | py '
import json, sys
w, h, b = json.load(sys.stdin)["data"][0]
i = ((h // 2) * w + w // 2) * 4
rgb = tuple(b[i + 1:i + 4])  # ARGB
print({(110, 224, 120): "normal", (148, 154, 149): "paused", (234, 181, 50): "warn"}.get(rgb, "other %s" % (rgb,)))'
}
# The menu as "id<TAB>label<TAB>enabled<TAB>checked" lines.
menu() {
  "${BUS[@]}" --json=short call "$(item)" /MenuBar com.canonical.dbusmenu GetLayout iias -- 0 -1 0 | py '
import json, sys
def walk(n):
    i, p, kids = n
    p = {k: v["data"] for k, v in p.items()}
    if "label" in p:
        print("%d\t%s\t%s\t%s" % (i, p["label"], p.get("enabled", True), p.get("toggle-state", "")))
    for k in kids:
        walk(k["data"])
walk(json.load(sys.stdin)["data"][1])'
}
menu_field() { awk -F'\t' -v l="$1" -v f="$2" '$2 == l { print $f }' <<<"$(menu)"; }
click() {
  local id; id=$(menu_field "$1" 1)
  [[ -n $id ]] || { bad "no menu item \"$1\""; return 1; }
  "${BUS[@]}" call "$(item)" /MenuBar com.canonical.dbusmenu Event isvu -- "$id" clicked s "" 0
}
title_is() { [[ $(title) == "$1" ]]; }
look_is() { [[ $(look) == "$1" ]]; }
checked_is() { [[ $(menu_field "Gate on" 4) == "$1" ]]; }

# The app's windows on screen, asked of KWin (Wayland has no other way): a
# KWin script prints them to the journal. Empty if none; "?" if KWin can't
# be asked (then only your eyes count).
windows() {
  command -v qdbus6 >/dev/null || { echo "?"; return; }
  local since id
  [[ -f $TMP/kwin-windows.js ]] || cat >"$TMP/kwin-windows.js" <<'JS'
workspace.windowList().forEach(function (w) { print("GATECHECK-WIN " + w.pid + " " + w.caption); });
JS
  since=$(date '+%Y-%m-%d %H:%M:%S')
  id=$(qdbus6 org.kde.KWin /Scripting org.kde.kwin.Scripting.loadScript "$TMP/kwin-windows.js" "gate-tray-check-$RANDOM") || { echo "?"; return; }
  qdbus6 org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script.run >/dev/null 2>&1
  sleep 0.5
  qdbus6 org.kde.KWin "/Scripting/Script$id" org.kde.kwin.Script.stop >/dev/null 2>&1
  grep "^GATECHECK-WIN $APP_PID " <<<"$(journalctl --user --since "$since" -q --no-pager -o cat)" | cut -d' ' -f3-
}
window_shown() { local w; w=$(windows); [[ -n $w && $w != "?" ]]; }
window_hidden() { [[ -z $(windows) ]]; }
# What the app says showed its window (it logs a reason each time).
why_shown() { grep 'gate: showing the window' "$TMP/app.log" | sed 's/^/    app log: /'; }

# ---- Running the app ----------------------------------------------------------
# A zombie (exited, not yet reaped) counts as gone.
alive() { [[ -n $APP_PID && -e /proc/$APP_PID ]] && [[ $(awk '{print $3}' /proc/"$APP_PID"/stat 2>/dev/null) != Z ]]; }
gone() { ! alive; }
# start_app [--hidden] [VAR=value…]
start_app() {
  local args=()
  [[ ${1:-} == --hidden ]] && { args=(--hidden); shift; }
  env "$@" setsid "$APP" "${args[@]}" >"$TMP/app.log" 2>&1 &
  APP_PID=$!
  # setsid execs in place here (a background job isn't a group leader), so
  # $! is the app; check rather than assume.
  is "$(cat /proc/$APP_PID/comm 2>/dev/null)" gate-app || { sleep 1; APP_PID=$(pgrep -u "$UID" -n -x gate-app); }
  if wait_until 60 registered; then ok "the app is in the tray (pid $APP_PID)"; else bad "the app never showed up in the tray (log: $TMP/app.log)"; tail -5 "$TMP/app.log"; return 1; fi
}
quit_app() {
  alive || return 0
  click "Quit the app (the service keeps running)"
  check "Quit in the tray menu ends the app" wait_until 20 gone
  check "and takes its icon out of the tray" wait_until 20 unregistered
  alive && kill "$APP_PID" 2>/dev/null
  APP_PID=
}

LAYOUT_SAVED=
cleanup() {
  [[ -n $APP_PID ]] && kill "$APP_PID" 2>/dev/null
  if [[ -n $LAYOUT_SAVED ]]; then
    if [[ -f $TMP/layout.json ]]; then cp "$TMP/layout.json" "$APPCONF/layout.json"; else rm -f "$APPCONF/layout.json"; fi
  fi
  rm -f "$NOSOCK"
  rm -rf "$TMP"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

finish() {
  printf '\n\033[1m%d passed, %d failed\033[0m\n' "$pass" "$fail"
  ((fail == 0))
}

# ---- Before anything ----------------------------------------------------------------
[[ -x $APP ]] || { echo "No $APP: run  npx tauri build --no-bundle  first." >&2; exit 1; }
newest_src=$(find "$ROOT/src-tauri/src" "$ROOT/src" -type f -newer "$APP" | head -1)
[[ -z $newest_src ]] || { echo "$APP is older than $newest_src: run  npx tauri build --no-bundle  again." >&2; exit 1; }
host() { [[ $("${BUS[@]}" call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus NameHasOwner s org.kde.StatusNotifierWatcher) == "b true" ]]; }
host || { echo "No tray host on this session's bus (org.kde.StatusNotifierWatcher): run this inside your Plasma session." >&2; exit 1; }
gated_on() { "$GATECTL" json | py 'import json,sys; print(str(json.load(sys.stdin)["on"]).lower())'; }

if [[ $MODE == after-login ]]; then
  say "After logging in"
  APP_PID=$(pgrep -u "$UID" -x gate-app | head -1)
  if [[ -z $APP_PID ]]; then
    bad "the Gate app isn't running: start at login didn't start it"
    [[ -f $AUTOSTART ]] && info "the entry is there: $(grep '^Exec=' "$AUTOSTART")" || info "and there's no $AUTOSTART"
    finish; exit
  fi
  check "the app started at login, with --hidden" grep -qx -- --hidden < <(tr '\0' '\n' </proc/"$APP_PID"/cmdline)
  check "it's this build ($APP)" is "$(readlink /proc/"$APP_PID"/exe)" "$APP"
  check "it's in the tray" registered
  want=$([[ $(gated_on) == true ]] && echo "Gate is on" || echo "Gate is paused")
  check "the tray shows gated's real state ($want)" title_is "$want"
  check "the tray's Gate on matches gated" checked_is "$([[ $(gated_on) == true ]] && echo 1 || echo 0)"
  ask "When you logged in, did Gate's icon appear in the tray WITHOUT a Gate window opening?" "a login start stays in the tray"
  say "Switching start at login off again"
  do_this "Left-click Gate's tray icon, and in the window's toolbar uncheck \"Start at login\"."
  no_entry() { [[ ! -f $AUTOSTART ]]; }
  check "the autostart entry is gone" wait_until 20 no_entry
  info "The app keeps running; quit it from its tray menu whenever you like."
  finish; exit
fi

[[ $MODE == run ]] || { echo "usage: $0 [after-login]" >&2; exit 2; }
if pgrep -u "$UID" -x gate-app >/dev/null; then
  echo "The Gate app is already running (pid $(pgrep -u "$UID" -x gate-app | tr '\n' ' ')): quit it first (its tray menu, or close npm run tauri dev)." >&2
  exit 1
fi
if [[ -f $AUTOSTART ]]; then
  echo "Start at login is already on ($AUTOSTART). Switch it off in the window, or remove that file, then run this again." >&2
  exit 1
fi
mkdir -p "$APPCONF"
[[ -f $APPCONF/layout.json ]] && cp "$APPCONF/layout.json" "$TMP/layout.json"
LAYOUT_SAVED=1
rm -f "$MARKER" # so the one-time notification shows again

say "1. The mock (GATE_MOCK=1): nothing reaches your real gated"
start_app GATE_MOCK=1 || { finish; exit; }
check "the item is Gate's" is "$("${BUS[@]}" get-property "$(item)" /StatusNotifierItem org.kde.StatusNotifierItem Id)" 's "gate"'
info "menu: $(menu | cut -f2 | paste -sd '|')"
check "the menu has the status, Gate on, Open Gate and Quit" is "$(menu | cut -f2 | paste -sd '|')" "Gate is on|Work OpenVPN is down|Gate on|Open Gate|Quit the app (the service keeps running)"
check "the status line is greyed out (not clickable)" is "$(menu_field "Gate is on" 3)" False
check "Gate on is checked" checked_is 1
# The mock's sample has one route that always fails at start.
check "a route down: the icon is amber (\"$(tooltip)\")" look_is warn
ask "Look at Gate's icon in your panel: is its ring and dot AMBER (yellow-orange)?" "the warning look"
ask "Did the Gate window open, showing the mock's sample routes?" "a normal start shows the window"

say "The close button"
check "the window is on screen (KWin)" window_shown
do_this "Close the Gate window with its X (title bar)."
check "the window is gone from the screen (KWin)" wait_until 10 window_hidden
check "the app keeps running" alive
check "and stays in the tray" registered
have_marker() { [[ -f $MARKER ]]; }
check "the one-time notice was sent" wait_until 10 have_marker
ask "Did a notification say \"Gate is still in the tray\"?" "the first close says where Gate went"
do_this "Left-click Gate's tray icon."
check "the window is back (KWin)" wait_until 10 window_shown
ask "Did the window come back?" "left-click opens the window"
do_this "Left-click the icon again."
check "the window is gone again (KWin)" wait_until 10 window_hidden
ask "Did the window hide?" "left-click again hides it"
do_this "Open the window once more (left-click) and close it with its X again."
ask "No notification this time?" "the notice comes only once"

say "A second launch"
second=$(date +%s)
GATE_MOCK=1 timeout 15 "$APP"; rc=$?
check "a second launch hands over and exits (exit $rc, $(( $(date +%s) - second )) s)" is "$rc" 0
gate_icons() { grep -o 'org.kde.StatusNotifierItem-[0-9]*-[0-9]*' <<<"$(items)" | while read -r n; do "${BUS[@]}" get-property "$n" /StatusNotifierItem org.kde.StatusNotifierItem Id 2>/dev/null; done | grep -c '"gate"'; }
check "still one Gate icon" is "$(gate_icons)" 1
ask "Did the hidden window come back to the front?" "a second launch shows the running app"

say "Gate on/off from the tray (the mock's switch)"
click "Gate on"
check "paused: the tray says so" wait_until 10 title_is "Gate is paused"
check "Gate on is unchecked" checked_is 0
check "the icon is grey" look_is paused
ask "Is Gate's icon GREY now, and does the window say \"Gate is paused\"?" "the paused look"
click "Gate on"
check "on again" wait_until 10 title_is "Gate is on"
check "Gate on is checked again" checked_is 1
# Turned back on, the mock brings its routes up; its sample work VPN fails
# 60% of tries on purpose and retries with backoff, so give it a minute.
info "waiting for the mock's routes to come up (up to a minute; its work VPN is flaky on purpose)"
if wait_until 120 look_is normal; then
  ok "every route up: the icon is green"
  ask "Is the icon GREEN now? Hover it: does the tooltip say \"Gate is on\" and \"$(tooltip)\"?" "the normal look and the tooltip"
else
  info "not every route came up: \"$(tooltip)\""
  check "then the icon is amber, matching the tooltip" look_is warn
  ask "The mock didn't get all routes up, so no green this time. Is the icon AMBER, and does hovering it say \"$(tooltip)\"?" "the tooltip matches the icon"
fi
quit_app

say "2. The service down"
rm -f "$NOSOCK"
start_app --hidden GATE_SOCKET="$NOSOCK" || { finish; exit; }
check "the tray says it can't reach the service" wait_until 10 title_is "Can't reach the Gate service"
not_running() { contains "$(tooltip)" "isn't running"; }
check "and says why" wait_until 10 not_running
info "it says: $(tooltip)"
check "the icon is amber" look_is warn
check "Gate on can't be used" is "$(menu_field "Gate on" 3)" False
sleep 2 # give a stray window time to appear
if [[ $(windows) == "?" ]]; then
  info "can't ask KWin about windows (no qdbus6): only your answer counts"
elif window_hidden; then
  ok "no window on screen (KWin)"
else
  bad "a Gate window is on screen (KWin): $(windows)"
  info "what the app says showed it:"; why_shown; [[ -n $(why_shown) ]] || info "    nothing: not the app's own show_window"
fi
ask "Started with --hidden: did NO Gate window appear this time?" "--hidden stays in the tray"
quit_app

say "3. Your real gated (read only)"
if ! [[ -x $GATECTL ]] || ! "$GATECTL" json >/dev/null 2>&1; then
  bad "can't read gated's state with $GATECTL: is the Gate service running?"
else
  start_app --hidden || { finish; exit; }
  want=$([[ $(gated_on) == true ]] && echo "Gate is on" || echo "Gate is paused")
  check "the tray shows gated's state ($want)" wait_until 10 title_is "$want"
  info "it says: $(title) / $(tooltip)"
  check "Gate on matches gated" checked_is "$([[ $(gated_on) == true ]] && echo 1 || echo 0)"
  check "and can be used" is "$(menu_field "Gate on" 3)" True
  do_this "Left-click Gate's tray icon, and in the window's toolbar check \"Start at login\"."
  has_entry() { [[ -f $AUTOSTART ]]; }
  if wait_until 20 has_entry; then
    ok "the autostart entry is written"
    check "it starts this build hidden: $(grep '^Exec=' "$AUTOSTART")" grep -qxF "Exec=\"$APP\" --hidden" "$AUTOSTART"
  else
    bad "no $AUTOSTART after checking Start at login"
  fi
  quit_app
fi

# The layout goes back in cleanup; nothing else of the mock's is saved.
finish
if ((fail == 0)) && [[ -f $AUTOSTART ]]; then
  cat <<EOF

  Now log out and back in (or reboot), and run:
    dev/tray-check.sh after-login
EOF
fi
