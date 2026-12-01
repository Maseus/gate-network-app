#!/usr/bin/env bash
# Roadmap 8.1, the manual check: gated installed as a service that enforces
# for real, the boot lock, and the ways out. Three runs, with reboots in
# between:
#
#   cargo build --release -p gated                       # first, as yourself
#   sudo dev/boot-check.sh install [--wg CONF] [--ovpn PROFILE]
#   (reboot)
#   sudo dev/boot-check.sh after
#   (reboot once with gate.off: it says how)
#   sudo dev/boot-check.sh off
#
# install: installs and enables both units (packaging/dev-install.sh
#   --enable, which asks about old saved settings first); checks real
#   tunnels work inside the service's sandbox (a Tor route always; your
#   WireGuard config and OpenVPN profile if given, read by you and sent as
#   contents; the OpenVPN sign-in is asked without echo and sent on stdin);
#   loads the boot lock without rebooting (your session is offline for a
#   few seconds); and makes gated fail on purpose to see systemd keep
#   retrying and `gated --remove-rules` get the network back. Test routes
#   are deleted again. It leaves Gate installed and enabled: that's what the
#   reboot checks. `sudo packaging/dev-install.sh uninstall` removes it.
# after: this boot's order: the lock in before the network, gated replacing it.
# off: a boot with gate.off: neither unit ran, nothing is blocked.
#
# Nothing printed contains a key or a password.
set -uo pipefail
[[ $EUID -eq 0 ]] || { echo "run with sudo" >&2; exit 1; }
# A kernel updated since this boot has no modules on disk any more, so the
# ones Gate needs can't load: every check would fail for that reason alone
# (the first run, 2026-12-01).
[[ -d /usr/lib/modules/$(uname -r) ]] || {
  echo "The running kernel ($(uname -r)) was updated since this boot: its modules are gone from /usr/lib/modules," >&2
  echo "so the ones Gate's rules need can't load. Reboot first, then run this again." >&2
  exit 1
}
USER_NAME=${SUDO_USER:?run via sudo from your normal user}
USER_ID=${SUDO_UID:?}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GATED=/usr/local/bin/gated
GATECTL=/usr/local/bin/gatectl
GATE=$ROOT/target/release/gate
SOCK=/run/gate/gated.sock
DROPIN=/run/systemd/system/gated.service.d/zz-boot-check.conf
pass=0 fail=0

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
run()  { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
# A question about what you see: y is a PASS, s skips, anything else a FAIL.
ask() {
  local a
  read -r -p "  $1 [y/n/s(kip)] " a </dev/tty
  case $a in [yY]*) ok "$2" ;; [sS]*) info "skipped: $2" ;; *) bad "$2 (you said no)" ;; esac
}
as_user() { runuser -u "$USER_NAME" -- env GATE_SOCKET=$SOCK XDG_RUNTIME_DIR=/run/user/$USER_ID DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$USER_ID/bus "$@"; }
send() { as_user "$GATECTL" send "$1"; }
json() { as_user "$GATECTL" json; }
route_field() { json | python3 -I -c 'import json,sys; r=next((r for r in json.load(sys.stdin)["routes"] if r["id"] == sys.argv[1]), {}); v=r.get(sys.argv[2]); print("" if v is None else v)' "$1" "$2"; }
app_id_of() { json | python3 -I -c 'import json,sys; print(next((a["id"] for a in json.load(sys.stdin)["apps"] if a["appId"] == sys.argv[1]), ""))' "$1"; }
added_id() { sed -n 's/^ok {"kind":"id","value":"\(.*\)"}$/\1/p' <<<"$1"; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" && return 0; sleep 0.5; done; return 1; }
# Conditions for wait_until: functions, so they're checked again on every try.
settled() { [[ $(route_field "$1" status) =~ ^(up|failed)$ ]]; }
has_app() { [[ -n $(app_id_of "$1") ]]; }
socket_up() { systemctl is-active --quiet gated && [[ -S $SOCK ]]; }
locked() { nft list chain inet gate boot_lock >/dev/null 2>&1; }
rules_in() { nft list chain inet gate mark_out >/dev/null 2>&1; }
lock_gone_logged() { grep -q 'the boot lock is gone' <<<"$(journalctl -u gated --since "@$1" --no-pager -q 2>/dev/null)"; }
# Whether a plain request gets out: as you (your session's uid), or as root.
user_online() { as_user curl -s -m 6 -o /dev/null https://example.com/; }
root_online() { curl -s -m 6 -o /dev/null https://example.com/; }
mono() { systemctl show -p "$2" --value "$1"; }

# ---- install -----------------------------------------------------------------------

TEST_ROUTES=()
install_cleanup() {
  say "Cleaning up"
  if [[ -e $DROPIN ]]; then
    rm -f "$DROPIN"; rmdir "$(dirname "$DROPIN")" 2>/dev/null
    systemctl daemon-reload; systemctl reset-failed gated 2>/dev/null
  fi
  # Never leave the session blocked: gated back, or else no rules.
  if ! socket_up; then run systemctl restart gated; wait_until 20 socket_up; fi
  if locked && ! wait_until 20 rules_in; then
    info "the lock is still in and gated isn't replacing it: removing Gate's rules"
    run "$GATED" --remove-rules
  fi
  for r in "${TEST_ROUTES[@]}"; do send "{\"cmd\":\"deleteRoute\",\"id\":\"$r\"}" >/dev/null 2>&1; done
  sleep 1
  grep -q ': gate-' <<<"$(ip -o link)" && bad "a gate-* interface is still there after deleting the test routes" || ok "no tunnel left from the test routes"
  printf '\n%d passed, %d failed\n' "$pass" "$fail"
}

# A route through to the end: connected, cli:curl moved onto it, a request.
# $1 name, $2 route id, $3 seconds to come up, $4 the check (a function of the id).
try_route() {
  local name=$1 id=$2 secs=$3 check=$4
  send "{\"cmd\":\"connect\",\"id\":\"$id\"}" >/dev/null
  wait_until $((secs * 2)) settled "$id"
  if [[ $(route_field "$id" status) != up ]]; then
    bad "$name: not up: $(route_field "$id" errorKind): $(route_field "$id" error)"
    journalctl -u gated -n 8 --no-pager -q | sed 's/^/    /'
    return 1
  fi
  ok "$name: up inside the service's sandbox"
  send "{\"cmd\":\"moveApp\",\"appId\":\"$(app_id_of cli:curl)\",\"routeId\":\"$id\"}" >/dev/null
  sleep 1
  "$check" "$id"
}
tor_works() {
  local v
  for _ in 1 2 3; do
    v=$(as_user "$GATE" run curl -s -m 45 https://check.torproject.org/api/ip 2>/dev/null | python3 -I -c 'import json,sys
try: print("true" if json.load(sys.stdin).get("IsTor") else "false")
except Exception: print("")')
    [[ $v == true ]] && break
  done
  [[ $v == true ]] && ok "Tor: check.torproject.org says the request came through Tor" || bad "Tor: check.torproject.org said '${v:-nothing}'"
  local p; p=$(pgrep -x tor -u tor | head -1)
  [[ -n $p ]] && ok "Tor: tor runs as the tor user (setuid inside the sandbox)" || bad "Tor: no tor process of the tor user"
}
http_works() {
  local code; code=$(as_user "$GATE" run curl -s -m 20 -o /dev/null -w '%{http_code}' https://example.com/ 2>/dev/null)
  [[ $code == 200 ]] && ok "$(route_field "$1" name): gate run curl got through (HTTP 200)" || bad "$(route_field "$1" name): gate run curl got HTTP '$code'"
}
add_from_file() { # kind, path: read by you, sent as contents
  as_user python3 -I -c '
import json, os, sys
kind, path = sys.argv[1], sys.argv[2]
print(json.dumps({"cmd": "addRoute", "kind": kind, "name": "", "config": {"fileName": os.path.basename(path), "text": open(path).read()}}))
' "$1" "$2" | as_user "$GATECTL" send - 2>&1
}
send_creds() { # id, username, password: as JSON on stdin, never on a command line
  printf '%s\n%s\n%s\n' "$1" "$2" "$3" | as_user python3 -I -c '
import json, sys
id, user, pw = sys.stdin.read().split("\n")[:3]
print(json.dumps({"cmd": "setCredentials", "id": id, "credentials": {"username": user, "password": pw}}))
' | as_user "$GATECTL" send - 2>&1
}

phase_install() {
  local WG= OVPN=
  while [[ $# -gt 0 ]]; do
    case $1 in
      --wg) WG=${2:?--wg needs a file}; shift 2 ;;
      --ovpn) OVPN=${2:?--ovpn needs a file}; shift 2 ;;
      *) echo "unknown argument $1" >&2; exit 1 ;;
    esac
  done
  for f in $WG $OVPN; do as_user test -r "$f" || { echo "$f: you can't read it" >&2; exit 1; }; done
  [[ -x $ROOT/target/release/gated && -x $GATE ]] || { echo "build first, as yourself: cargo build --release -p gated" >&2; exit 1; }
  grep -q -- '--boot-lock' <<<"$("$ROOT/target/release/gated" --help 2>&1)" || { echo "target/release/gated is old; rebuild: cargo build --release -p gated" >&2; exit 1; }
  trap install_cleanup EXIT

  say "1. Installing, enforcing, at boot"
  local t0; t0=$(date +%s)
  run "$ROOT/packaging/dev-install.sh" --enable || { bad "the install failed"; exit 1; }
  [[ $(systemctl is-enabled gate-lock) == enabled ]] && ok "gate-lock.service is enabled" || bad "gate-lock.service is $(systemctl is-enabled gate-lock)"
  [[ $(systemctl is-enabled gated) == enabled ]] && ok "gated.service is enabled" || bad "gated.service is $(systemctl is-enabled gated)"
  grep -q 'enforcing, real tunnels' <<<"$(journalctl -u gated --since "@$t0" --no-pager -q)" && ok "gated runs enforcing, with real tunnels" || bad "gated doesn't say it's enforcing"
  rules_in && ! locked && ok "Gate's rules are in (no boot lock: this boot didn't have one)" || bad "Gate's rules aren't in"
  [[ $(mono gated StartLimitIntervalUSec) == 0 ]] && ok "no start limit: systemd never gives up on gated" || bad "start limit $(mono gated StartLimitIntervalUSec)"
  [[ $(mono gated Restart) == always ]] && ok "Restart=always, at most every $(mono gated RestartMaxDelayUSec)" || bad "Restart=$(mono gated Restart)"
  local policy; policy=$(json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["policy"])')
  [[ $policy == direct ]] && ok "your policy is Allow direct: everything not on a route goes out as usual" || info "your policy is $policy: apps without a route are blocked"
  user_online && ok "your session is online" || bad "your session can't reach https://example.com/"

  say "2. Real tunnels inside the service's sandbox"
  as_user "$GATE" run curl -s -m 5 -o /dev/null https://example.com/ 2>/dev/null
  wait_until 20 has_app cli:curl || { bad "cli:curl never showed up as an app"; exit 1; }
  local r id
  r=$(send '{"cmd":"addRoute","kind":"tor","name":"Boot check Tor"}' 2>&1); id=$(added_id "$r")
  if [[ -n $id ]]; then
    TEST_ROUTES+=("$id")
    echo "  Tor bootstraps (up to a minute or two) ..."
    try_route "Tor" "$id" 150 tor_works
  else
    bad "couldn't add a Tor route: $r"
  fi
  if [[ -n $WG ]]; then
    r=$(add_from_file wg "$WG"); id=$(added_id "$r")
    if [[ -n $id ]]; then TEST_ROUTES+=("$id"); try_route "WireGuard" "$id" 30 http_works; else bad "WireGuard import refused: $r"; fi
  else
    info "no --wg CONF: WireGuard not tried under the service"
  fi
  if [[ -n $OVPN ]]; then
    r=$(add_from_file ovpn "$OVPN"); id=$(added_id "$r")
    if [[ -n $id ]]; then
      TEST_ROUTES+=("$id")
      local U P
      read -r -s -p "  OpenVPN username (not shown): " U </dev/tty; echo
      read -r -s -p "  OpenVPN password (not shown): " P </dev/tty; echo
      [[ $(send_creds "$id" "$U" "$P") == ok* ]] && ok "OpenVPN: sign-in stored" || bad "OpenVPN: sign-in refused"
      unset U P
      try_route "OpenVPN" "$id" 40 http_works
    else
      bad "OpenVPN import refused: $r"
    fi
  else
    info "no --ovpn PROFILE: OpenVPN (and /dev/net/tun) not tried under the service"
  fi
  for id in "${TEST_ROUTES[@]}"; do send "{\"cmd\":\"deleteRoute\",\"id\":\"$id\"}" >/dev/null; done
  TEST_ROUTES=()
  sleep 1

  say "3. The boot lock, without rebooting"
  cat <<EOT
  This loads the boot lock as at boot, with gated stopped: your session
  (browser, this terminal's downloads, everything of yours) is offline
  until gated is started again, about 5-10 seconds.
EOT
  read -r -p "  Go ahead? [y/N] " a </dev/tty
  if [[ $a == [yY]* ]]; then
    run systemctl stop gated
    run "$GATED" --remove-rules
    run systemctl restart gate-lock
    locked && ok "the boot lock is in" || bad "the boot lock isn't in"
    # It must load even when no module can (bootlock.rs): fib, ct, socket are modules.
    if locked; then
      grep -qwE 'fib|ct|socket' <<<"$(nft list chain inet gate boot_lock)" \
        && bad "the lock uses an expression that needs a module of its own" \
        || ok "the lock uses only what's built into nf_tables"
    fi
    user_online && bad "your session got out under the lock" || ok "your session is blocked under the lock"
    root_online && ok "the machine itself is online (root isn't blocked)" || bad "root can't get out either: the check can't tell"
    local t1; t1=$(date +%s)
    run systemctl start gated
    if wait_until 30 lock_gone_logged "$t1"; then
      ok "gated replaced the lock: $(journalctl -u gated --since "@$t1" --no-pager -q -o cat | grep -m1 'boot lock is in' | sed 's/^gated: //')"
    else
      bad "gated didn't say the lock is gone"
    fi
    ! locked && rules_in && ok "Gate's own rules are in, the lock is gone" || bad "the lock is still there"
    wait_until 10 user_online && ok "your session is online again" || bad "your session is still offline"
  else
    info "skipped the boot lock without rebooting (the reboot checks it anyway)"
  fi

  say "4. When gated can't run"
  cat <<EOT
  gated is made to fail on purpose (a temporary drop-in in /run, gone at
  the end or on any reboot). Gate's rules stay in (fail closed). With your
  policy on Allow direct, that doesn't block you; under Block it would.
  If the Gate window is open, look at it now: npm run tauri dev, from
  $ROOT, with no GATE_SOCKET.
EOT
  mkdir -p "$(dirname "$DROPIN")"
  printf '[Service]\nExecStart=\nExecStart=/bin/false\n' >"$DROPIN"
  run systemctl daemon-reload
  run systemctl restart gated
  echo "  Watching it for 75 s (systemd's default would give up after 5 tries in 10 s) ..."
  local n0 n last
  n0=$(mono gated NRestarts); last=$n0
  for i in $(seq 75); do
    sleep 1
    n=$(mono gated NRestarts)
    [[ $n != "$last" ]] && printf '    restart %s after %s s\n' "$((n - n0))" "$i"
    last=$n
  done
  n=$(mono gated NRestarts)
  (( n - n0 > 5 )) && ok "still retrying after $((n - n0)) restarts, further apart each time" || bad "only $((n - n0)) restarts in 75 s"
  [[ $(systemctl is-failed gated) != failed ]] && ok "the unit never ended up failed" || bad "the unit is failed: systemd gave up"
  rules_in && ok "Gate's rules stayed in while gated was down" || bad "Gate's rules went away"
  ask "Did the Gate window say \"Gate service isn't running\" and show sudo gated --remove-rules?" "the window shows the way out"
  run "$GATED" --remove-rules
  ! nft list table inet gate >/dev/null 2>&1 && ok "gated --remove-rules took them out while the service was failing" || bad "Gate's table is still there"
  user_online && ok "your session is online" || bad "your session is offline"
  rm -f "$DROPIN"; rmdir "$(dirname "$DROPIN")" 2>/dev/null
  run systemctl daemon-reload
  run systemctl restart gated
  wait_until 20 socket_up && wait_until 10 rules_in && ok "gated runs again and its rules are back" || bad "gated didn't come back"

  say "Next: reboot"
  cat <<EOT
  Gate is installed and enabled. Reboot, log in, and run:

      sudo dev/boot-check.sh after

  If after the reboot your session has no network and you want it back
  first: sudo gated --remove-rules (docs/recovery.md).
EOT
}

# ---- after ---------------------------------------------------------------------------

phase_after() {
  trap 'printf "\n%d passed, %d failed\n" "$pass" "$fail"' EXIT
  say "This boot's order"
  grep -qw gate.off /proc/cmdline && { echo "this boot has gate.off: use 'off'"; exit 1; }
  [[ $(mono gate-lock Result) == success && $(mono gate-lock ActiveState) == active ]] && ok "gate-lock.service ran" || bad "gate-lock.service: $(mono gate-lock ActiveState), $(mono gate-lock Result)"
  local lockmsg; lockmsg=$(journalctl -b -u gate-lock --no-pager -q -o cat)
  grep -q 'boot lock in' <<<"$lockmsg" && ok "it loaded the lock" || bad "it didn't load the lock: $lockmsg"
  local lock net nm user
  lock=$(mono gate-lock ActiveEnterTimestampMonotonic)
  net=$(mono network-pre.target ActiveEnterTimestampMonotonic)
  (( lock > 0 && net >= lock )) && ok "the lock was in at $(( lock / 1000 )) ms, before network-pre.target ($(( net / 1000 )) ms)" || bad "network-pre.target ($net) wasn't after the lock ($lock)"
  for svc in NetworkManager systemd-networkd iwd wpa_supplicant dhcpcd; do
    nm=$(mono "$svc" ExecMainStartTimestampMonotonic 2>/dev/null)
    [[ -n $nm && $nm != 0 ]] || continue
    (( nm > lock )) && ok "$svc started after the lock ($(( nm / 1000 )) ms)" || bad "$svc started before the lock ($(( nm / 1000 )) ms)"
  done
  user=$(mono "user@$USER_ID.service" ExecMainStartTimestampMonotonic)
  (( user > lock )) && ok "your session started after the lock ($(( user / 1000 )) ms)" || bad "your session started before the lock"
  local glog; glog=$(journalctl -b -u gated --no-pager -q -o short-monotonic)
  local inmsg gone
  inmsg=$(grep -m1 'the boot lock is in' <<<"$glog")
  gone=$(grep -m1 'the boot lock is gone' <<<"$glog" | sed -n 's/^\[ *\([0-9]*\)\.\([0-9]\{3\}\).*/\1\2/p')
  [[ -n $inmsg ]] && ok "gated found the lock: ${inmsg#*gated: }" || bad "gated didn't find the lock in"
  if [[ -n $gone ]]; then
    ok "gated replaced it at $gone ms"
    (( gone * 1000 < user )) && info "before you logged in ($(( user / 1000 )) ms): your session never saw the lock" || info "$(( gone - user / 1000 )) ms after your session started"
  else
    bad "gated didn't say it replaced the lock"
  fi
  ! locked && rules_in && ok "Gate's own rules are in now" || bad "the lock is still in"
  user_online && ok "your session is online" || bad "your session is offline"

  say "Next: one boot with gate.off"
  cat <<EOT
  Reboot with gate.off on the kernel command line, once:

      systemctl reboot --boot-loader-menu=30

  In the boot menu, choose Arch Linux and press e, go to the end of the
  line, add a space and gate.off, and press Enter (docs/recovery.md, step
  3). Log in and run:

      sudo dev/boot-check.sh off
EOT
}

# ---- off -----------------------------------------------------------------------------

phase_off() {
  trap 'printf "\n%d passed, %d failed\n" "$pass" "$fail"' EXIT
  say "A boot with gate.off"
  grep -qw gate.off /proc/cmdline && ok "this boot has gate.off" || { bad "this boot has no gate.off on its command line: $(cat /proc/cmdline | sed 's/root=[^ ]*//; s/rd.luks[^ ]*//')"; exit 1; }
  for u in gate-lock gated; do
    [[ $(mono $u ConditionResult) == no && $(mono $u ActiveState) == inactive ]] && ok "$u.service didn't run (its condition said no)" || bad "$u.service: $(mono $u ActiveState), condition $(mono $u ConditionResult)"
  done
  ! nft list table inet gate >/dev/null 2>&1 && ok "no Gate table in the kernel" || bad "there's a Gate table"
  ! grep -qi 'fwmark 0x4761' <<<"$(ip rule show; ip -6 rule show)" && ok "no Gate routing rules" || bad "Gate routing rules are there"
  user_online && ok "your session is online" || bad "your session is offline"
  echo "  Open the Gate window (npm run tauri dev, from $ROOT, no GATE_SOCKET)."
  ask "Does it say \"Gate is off for this boot\"?" "the window explains gate.off"
  say "Done"
  echo "  Reboot normally (no gate.off) and Gate is back; sudo dev/boot-check.sh after shows it."
}

case ${1:-} in
  install) shift; phase_install "$@" ;;
  after) phase_after ;;
  off) phase_off ;;
  *) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;;
esac
[[ $fail -eq 0 ]]
