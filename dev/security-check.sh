#!/usr/bin/env bash
# Roadmap 8.4, the check on the installed system (docs/security.md): file
# permissions, gated's privileges, and the 8.4 fixes against the real gated.
#
#   cargo build --release -p gated && sudo packaging/dev-install.sh --enable
#   sudo dev/security-check.sh
#
# Nothing to click. It reads permissions, asks gated as `nobody` (refused),
# holds a few connections as you for a moment (your Gate app may show
# "reconnecting" if it happens to reconnect just then), and makes one empty
# cgroup with an odd name in your own app.slice, removed again on exit.
# Your settings are never changed.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo: it reads gated's private files" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=/usr/local/bin/gated
GATECTL=/usr/local/bin/gatectl
STATE=/var/lib/gate
TORDATA=/var/lib/gate-tor
TOR_USER=$(for u in tor debian-tor toranon; do id -un "$u" 2>/dev/null && break; done)
U=${SUDO_USER:?run with sudo from your own account}
UID_=$(id -u "$U")
SLICE=/sys/fs/cgroup/user.slice/user-$UID_.slice/user@$UID_.service/app.slice
ODD="$SLICE/gate-security-check\"x;y.scope"
HELD=()
ROOT_HAD_STATE=$([[ -e /var/lib/gate/0 ]] && echo 1)
pass=0 fail=0

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
check() { local what=$1; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }

cleanup() {
  for p in "${HELD[@]}"; do kill "$p" 2>/dev/null; done
  [[ -d $ODD ]] && rmdir "$ODD" 2>/dev/null
  # The root check (section 4) makes gated keep settings for uid 0. If this
  # run made them, remove them; gated saves every user on stop, so with it
  # stopped (its rules stay in meanwhile).
  if [[ -z $ROOT_HAD_STATE && -e $STATE/0 ]]; then
    systemctl stop gated && rm -rf -- "${STATE:?}/0" && systemctl start gated
    [[ -e $STATE/0 ]] && echo "  NOTE couldn't remove $STATE/0 (root's settings from this check)"
  fi
}
trap cleanup EXIT

# `stat` as "mode owner".
perm() { stat -c '%a %U' "$1" 2>/dev/null; }
is_perm() { [[ $(perm "$1") == "$2" ]]; }

say "Before starting"
cmp -s "$ROOT/target/release/gated" "$GATED" \
  || { echo "the installed gated isn't this build: cargo build --release -p gated && sudo packaging/dev-install.sh --enable" >&2; exit 1; }
cmp -s "$ROOT/target/release/gatectl" "$GATECTL" || { echo "the installed gatectl isn't this build: reinstall (see above)" >&2; exit 1; }
PID=$(systemctl show -P MainPID gated)
[[ $PID -gt 0 ]] || { echo "gated isn't running" >&2; exit 1; }
ok "the installed gated is this build, running as pid $PID"

say "1. Files (docs/security.md, table in section 4)"
check "$STATE is 0700 root" is_perm "$STATE" "700 root"
# systemd makes it 0700 at each start; gated opens it to 0711 (pass through,
# not list) when a Tor route connects, so tor reaches its own directory.
tor_dir_ok() { [[ $(perm "$TORDATA") == "700 root" || $(perm "$TORDATA") == "711 root" ]]; }
check "$TORDATA is 0700 root, or 0711 once a Tor route has connected ($(perm "$TORDATA"))" tor_dir_ok
check "/run/gate is 0755 root" is_perm /run/gate "755 root"
check "the socket is 0666 root (any local user, decision 11)" is_perm /run/gate/gated.sock "666 root"
[[ -e $STATE/slots.json ]] && check "slots.json is 0600" is_perm "$STATE/slots.json" "600 root"
for d in "$STATE"/[0-9]*; do
  [[ -d $d ]] || continue
  check "$d is 0700 root" is_perm "$d" "700 root"
  [[ -e $d/state.json ]] && check "  its state.json is 0600" is_perm "$d/state.json" "600 root"
  [[ -d $d/wg ]] && check "  its wg/ (configs, keys) is 0700" is_perm "$d/wg" "700 root"
done
open_files=$(find "$STATE" -perm /077 ! -type d -printf '%m %p\n')
check "no file under $STATE that group or others may open${open_files:+: $open_files}" test -z "$open_files"
not_root=$(find "$STATE" ! -user root -printf '%u %p\n')
check "everything under $STATE is root's${not_root:+: $not_root}" test -z "$not_root"
for d in "$TORDATA"/*/*; do
  [[ -d $d ]] && check "tor data $d is 0700 $TOR_USER" is_perm "$d" "700 $TOR_USER"
done

say "2. gated's privileges (section 5)"
caps=$(capsh --decode="$(awk '/^CapEff/{print $2}' /proc/"$PID"/status)" | cut -d= -f2)
want=cap_chown,cap_dac_override,cap_fowner,cap_kill,cap_setgid,cap_setuid,cap_net_admin
check "its effective capabilities are exactly the unit's seven ($caps)" test "$caps" = "$want"
check "no new privileges (NoNewPrivs: 1)" grep -q '^NoNewPrivs:[[:space:]]*1' /proc/"$PID"/status
score=$(systemd-analyze security gated.service 2>/dev/null | sed -n 's/.*Overall exposure level for gated.service: \([0-9.]*\).*/\1/p')
check "systemd-analyze security: ${score:-?} (3.2 when written; at most 3.5)" awk -v s="${score:-99}" 'BEGIN { exit !(s <= 3.5) }'
for p in $(pgrep -P "$PID" -x tor); do
  check "tor (pid $p) runs as the tor user" test "$(ps -o user:32= -p "$p")" = "$TOR_USER"
done
ovpn_user=$(getent passwd openvpn >/dev/null && echo openvpn || echo nobody)
ovpns=$(pgrep -P "$PID" -x openvpn)
[[ -n $ovpns ]] || info "no OpenVPN route connected: connect one in Gate and run this again to check openvpn's privileges"
for p in $ovpns; do
  check "openvpn (pid $p) runs as $ovpn_user" test "$(ps -o user= -p "$p")" = "$ovpn_user"
  check "  with CAP_NET_ADMIN alone" test "$(awk '/^CapEff/{print $2}' /proc/"$p"/status)" = 0000000000001000
done
check "/run/gate/ovpn (if there) is 0711 root" bash -c '[[ ! -e /run/gate/ovpn || $(stat -c "%a %U" /run/gate/ovpn) == "711 root" ]]'

say "3. Who gated serves (8.4)"
out=$(runuser -u nobody -- "$GATECTL" status 2>&1)
check "nobody (a system account) is refused: ${out#*gated.sock: }" grep -q "login users only" <<<"$out"
# (A `>/dev/null` after `check` would swallow its PASS/FAIL line too.)
user_served() { runuser -u "$U" -- "$GATECTL" status >/dev/null 2>&1; }
check "you ($U) are served" user_served

say "4. One user can't hold every connection (8.4)"
for _ in $(seq 8); do
  # setpriv execs gatectl itself, so $! is the process holding the connection.
  setpriv --reuid="$U" --regid="$(id -g "$U")" --init-groups "$GATECTL" watch >/dev/null 2>&1 &
  HELD+=($!)
done
sleep 1
out=$(runuser -u "$U" -- "$GATECTL" status 2>&1)
check "with 8 of yours open, one more is refused: ${out#*gated.sock: }" grep -q "too many connections from you" <<<"$out"
root_served() { "$GATECTL" status >/dev/null 2>&1; }
check "root (another uid) still gets in" root_served
for p in "${HELD[@]}"; do kill "$p" 2>/dev/null; done
HELD=()
served() { runuser -u "$U" -- "$GATECTL" status >/dev/null 2>&1; }
check "closed again, you're served again" wait_until 10 served

say "5. A cgroup name the ruleset can't hold (8.4)"
since=$(date '+%F %T')
if runuser -u "$U" -- mkdir "$ODD"; then
  logged() { grep -q 'ignoring the cgroup.*gate-security-check' <<<"$(journalctl -u gated --since "$since" --no-pager -q)"; }
  check "gated leaves it out, and says so" wait_until 10 logged
  sleep 2
  refused=$(journalctl -u gated --since "$since" --no-pager -q | grep -c "not a cgroup path" || true)
  check "and its rules still apply (no refused ruleset since)" test "$refused" = 0
  table_in() { nft list table inet gate >/dev/null 2>&1; }
  check "Gate's table is in" table_in
  rmdir "$ODD"
else
  bad "couldn't make the test cgroup in $SLICE"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[[ $fail -eq 0 ]]
