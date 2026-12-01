#!/usr/bin/env bash
# Roadmap 8.3, the manual check: the first-run experience (decision 18) on a
# user Gate has never seen. Needs the installed gated to be this build:
#
#   cargo build --release -p gated && sudo packaging/dev-install.sh --enable
#   npx tauri build --no-bundle      # target/release/gate-app
#   sudo dev/first-run-check.sh
#
# It creates a throwaway account, gatetest (you choose its password), whose
# login opens this build's Gate window. You log in as gatetest in a second
# session (Plasma: Switch User), go through the first run there, come back
# here, answer a few questions, and the script removes the account and
# everything Gate kept for it. Your own account and settings are never
# touched; gated is restarted once at the end (its rules stay in meanwhile).
#
# Checked by the script: a new user starts on Allow direct with only a Direct
# route and nothing blocked (a new app reaches the internet), the welcome
# card is saved as seen, "Keep these online" put the running apps on Direct
# before Block, and under Block an app started later is blocked.
#
#   sudo dev/first-run-check.sh cleanup    # only the removal, after an abort
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo: it creates and removes a user" >&2; exit 1; }
MODE=${1:-run}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
APP=$ROOT/target/release/gate-app
GATED=/usr/local/bin/gated
GATECTL=/usr/local/bin/gatectl
STATE=/var/lib/gate
TORDATA=/var/lib/gate-tor
U=gatetest
pass=0 fail=0 CREATED=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
# A question about what you saw: y is a PASS, s skips, anything else a FAIL.
ask() {
  local a
  read -r -p "  $1 [y/n/s(kip)] " a </dev/tty
  case $a in [yY]*) ok "$2" ;; [sS]*) info "skipped: $2" ;; *) bad "$2 (you said no)" ;; esac
}
do_this() { read -r -p "  $* Then press Enter. " _ </dev/tty; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 1; done; return 1; }
py() { python3 -I -c "$1" "${@:2}"; }

uid_of() { id -u "$U" 2>/dev/null; }
user_exists() { id "$U" >/dev/null 2>&1; }
state_file() { echo "$STATE/$(uid_of)/state.json"; }
has_state() { [[ -s $(state_file) ]]; }
# A field of gatetest's saved state, by a Python expression over `s`.
saved() { py 'import json,sys; s=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$(state_file)" "$1"; }
# The same over gated's live snapshot, asked as gatetest.
live() { runuser -u "$U" -- "$GATECTL" json | py 'import json,sys; s=json.load(sys.stdin); print(eval(sys.argv[1]))' "$1"; }
logged_in() { loginctl show-user "$U" -p State --value 2>/dev/null | grep -qx -e active -e online; }
manager_up() { systemctl --machine="$U@" --user show-environment >/dev/null 2>&1; }
# A new app in gatetest's session (a fresh transient unit, so a cgroup
# Gate has never seen): its HTTP status from the internet, or 000.
new_app_fetch() {
  systemd-run --machine="$U@" --user --quiet --wait --pipe --collect \
    curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com 2>/dev/null || true
}
reaches() { local c; c=$(new_app_fetch); [[ $c =~ ^[23] ]]; }
blocked() { local c; c=$(new_app_fetch); [[ $c == 000 || -z $c ]]; }

# ---- Removing everything of gatetest's ----------------------------------------
cleanup() {
  say "Removing $U and what Gate kept for it"
  local uid; uid=$(uid_of)
  if ! user_exists; then info "no user $U"; fi
  if user_exists && logged_in; then
    info "$U is still logged in; ending its session"
    loginctl terminate-user "$U" 2>/dev/null
    wait_until 20 bash -c "! loginctl show-user $U >/dev/null 2>&1" || info "its session is slow to end"
  fi
  if user_exists; then
    pkill -KILL -u "$U" 2>/dev/null; sleep 1
    userdel -r "$U" 2>/dev/null; userdel -r "$U" 2>/dev/null
    check "the user $U is gone" bash -c "! id $U >/dev/null 2>&1"
    check "its home folder is gone" test ! -e "/home/$U"
  fi
  if [[ -n $uid && ( -e $STATE/$uid || -e $TORDATA/$uid ) ]]; then
    # gated saves every user it knows on stop, so remove the files with it stopped.
    systemctl stop gated
    rm -rf -- "${STATE:?}/$uid" "${TORDATA:?}/$uid"
    systemctl start gated
    check "Gate's saved state for uid $uid is gone" test ! -e "$STATE/$uid"
    check "and its Tor data" test ! -e "$TORDATA/$uid"
    check "gated is running again" wait_until 15 systemctl is-active -q gated
    check "and enforcing (its table is in)" wait_until 15 nft list table inet gate
  fi
}

finish() {
  [[ -n $CREATED ]] && cleanup
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
  [[ $fail -eq 0 ]]
}

if [[ $MODE == cleanup ]]; then
  CREATED=1
  finish
  exit
fi

# ---- Before anything --------------------------------------------------------
say "Before starting"
[[ -x $APP ]] || { echo "no $APP: run 'npx tauri build --no-bundle' first" >&2; exit 1; }
[[ $APP -nt $ROOT/src/components/WelcomeDialog.tsx ]] || { echo "$APP is older than the welcome card: rebuild it (npx tauri build --no-bundle)" >&2; exit 1; }
cmp -s "$ROOT/target/release/gated" "$GATED" \
  || { echo "the installed gated isn't this build: cargo build --release -p gated && sudo packaging/dev-install.sh --enable" >&2; exit 1; }
cmp -s "$ROOT/target/release/gatectl" "$GATECTL" || { echo "the installed gatectl isn't this build: reinstall (see above)" >&2; exit 1; }
systemctl is-active -q gated || { echo "gated isn't running" >&2; exit 1; }
nft list table inet gate >/dev/null 2>&1 || { echo "gated isn't enforcing (no Gate table)" >&2; exit 1; }
ok "the installed gated and gatectl are this build, running and enforcing"
command -v tor >/dev/null && info "tor is installed: the Tor route in step 2 can really connect" || info "tor isn't installed: use a Direct route in step 2"
if user_exists; then
  echo "  a user $U already exists (an earlier run?)."
  read -r -p "  Remove it and everything of it, then start? [y/N] " a </dev/tty
  [[ $a == [yY]* ]] || exit 1
  CREATED=1 cleanup; CREATED=
fi

# ---- The throwaway user --------------------------------------------------------
say "Creating the throwaway user $U"
useradd -m -s /bin/bash -c "Gate first-run check" "$U" || { echo "useradd failed" >&2; exit 1; }
CREATED=1
trap 'echo; echo "  interrupted: cleaning up"; finish; exit 1' INT TERM
echo "  Choose a password for $U (you'll type it at the login screen):"
until passwd "$U" </dev/tty; do echo "  again:"; done
# This build of the app, started (not hidden) when gatetest logs in.
install -Dm755 -o "$U" -g "$U" "$APP" "/home/$U/.local/bin/gate-app"
install -d -o "$U" -g "$U" "/home/$U/.config" "/home/$U/.config/autostart"
cat >"/home/$U/.config/autostart/gate-first-run-check.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Gate (first-run check)
Exec=/home/$U/.local/bin/gate-app
EOF
chown "$U:$U" "/home/$U/.config/autostart/gate-first-run-check.desktop"
check "$U exists, with Gate opening at its login" test -x "/home/$U/.local/bin/gate-app"
check "Gate has never seen $U (no saved state)" test ! -e "$STATE/$(uid_of)"

# ---- Logging in -------------------------------------------------------------
say "Log in as $U"
echo "  Switch user (application launcher → Leave → Switch User) and log in as $U."
echo "  Gate's window opens by itself, with the welcome card. Don't click anything"
echo "  in it yet: come back to this session (Switch User again, pick yourself),"
echo "  leaving $U logged in."
do_this "When you're back here,"
check "$U is logged in" logged_in
check "Gate saved $U's first state" wait_until 30 has_state
if has_state; then
  check "it starts on (Gate is on)" test "$(saved 's["on"]')" = True
  check "on Allow direct" test "$(saved 's["policy"]')" = direct
  check "with the welcome card not seen yet" test "$(saved 's["welcomed"]')" = False
  check "with only a Direct route (no made-up routes)" test "$(saved '[r["type"] for r in s["routes"]]')" = "['direct']"
  check "and no group on a route" test "$(saved 'all(g["routeId"] == "" for g in s["groups"])')" = True
  check "nothing of $U's is blocked: every app goes out directly" \
    test "$(live 'all(e["dest"]["kind"] == "direct" for e in s["effective"].values())')" = True
fi
check "$U's session manager answers" wait_until 10 manager_up
check "an app $U starts reaches the internet (control for the Block check)" reaches

# ---- The first run --------------------------------------------------------------
say "The first run, as $U"
cat <<EOF
  Switch to $U again and, in Gate's window:
    1. Read the welcome card.
    2. Click "Add a route…", choose Tor (or Direct), and Add. The card shows
       the route connecting, then Connected (or why it couldn't).
    3. Click Done.
    4. Start Firefox (or any app) and leave it open.
    5. Click the "No route" card; in its panel choose Block. A dialog lists
       the running apps that would lose the network. Click "Keep these online".
    6. Click "Getting started" in the toolbar: the welcome card is back. Close it.
  Then come back here, again leaving $U logged in.
EOF
do_this "When you're back here,"
check "the welcome card is saved as seen" test "$(saved 's["welcomed"]')" = True
check "a route was added (besides Direct)" test "$(saved 'len(s["routes"]) > 1')" = True
check "unrouted apps are now blocked (Block)" test "$(saved 's["policy"]')" = block
direct_id=$(saved '[r["id"] for r in s["routes"] if r["type"] == "direct"][0]')
check "apps were moved to the Direct route before Block (Keep these online)" \
  test "$(saved "sum(a.get('routeId') == '$direct_id' for a in s['apps']) > 0")" = True
echo "    on Direct: $(saved "', '.join(a['name'] for a in s['apps'] if a.get('routeId') == '$direct_id')")"
if [[ $(saved "any('firefox' in a['appId'].lower() for a in s['apps'])") == True ]]; then
  check "Firefox, running at Block, is on the Direct route" \
    test "$(saved "any('firefox' in a['appId'].lower() and a.get('routeId') == '$direct_id' for a in s['apps'])")" = True
else
  info "Firefox wasn't seen in $U's session; the check above covers the app you started"
fi
check "an app $U starts now is blocked" wait_until 5 blocked

say "What you saw"
ask "At $U's login, did Gate's window open with the welcome card?" "the welcome card at first start"
ask "After adding the route, did the card show it connecting, then Connected (or a clear reason)?" "the new route is tested on the card"
ask "Did choosing Block list the running apps (Firefox among them) before blocking anything?" "Block lists what would lose the network"
ask "After \"Keep these online\", did Firefox still load pages?" "kept apps stay online"
ask "Did \"Getting started\" bring the welcome card back?" "the card can be reopened"

say "Done with $U"
do_this "Log out of $U (or just switch back here: the script ends its session)."
finish
