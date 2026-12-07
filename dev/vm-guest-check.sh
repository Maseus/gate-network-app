#!/usr/bin/env bash
# Roadmap 8.5: the checks inside a throwaway VM, one phase at a time.
# dev/vm-check.sh copies this in and runs it; it isn't meant for a machine
# you use (phases change the bootloader and remove packages).
#
#   sudo vm-guest-check.sh installed       the package is in, nothing started
#   sudo vm-guest-check.sh enable          turn Gate on, as its message says
#   vm-guest-check.sh routing              as the login user: an app is seen,
#                                          Allow direct passes, Block blocks
#   sudo vm-guest-check.sh rebooted        after a reboot: the boot lock, then gated
#   sudo vm-guest-check.sh set-ipv6-off    adds ipv6.disable=1 to the kernel's command line
#   sudo vm-guest-check.sh ipv6-off        after that boot: the ruleset loaded (8.0d)
#   sudo vm-guest-check.sh kernel-current  exits 1 if the running kernel's modules are gone
#   sudo vm-guest-check.sh removed         the package is gone: nothing of Gate's left
#
# Prints PASS/FAIL/NOTE lines; exits non-zero if anything failed.
set -uo pipefail
PHASE=${1:?phase}
pass=0 fail=0
ok()   { echo "  PASS $*"; pass=$((pass+1)); }
bad()  { echo "  FAIL $*"; fail=$((fail+1)); }
info() { echo "  NOTE $*"; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then ok "$what"; else bad "$what"; fi; }
wait_until() { local n=$1; shift; for _ in $(seq "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1; }
finish() { echo "  ($PHASE: $pass passed, $fail failed)"; [[ $fail -eq 0 ]]; exit $?; }

table_in() { nft list table inet gate; }
no_table() { ! grep -qx 'table inet gate' <<<"$(nft list tables inet 2>/dev/null)"; }
socket_up() { [[ -S /run/gate/gated.sock ]] && systemctl is-active --quiet gated; }
# An HTTP status from the internet, or 000.
fetch() { curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com 2>/dev/null || true; }
reaches() { [[ $1 =~ ^[23] ]]; }

case $PHASE in
installed)
  for f in /usr/bin/gate-app /usr/bin/gated /usr/bin/gatectl /usr/bin/gate \
           /usr/lib/systemd/system/gated.service /usr/lib/systemd/system/gate-lock.service \
           /usr/share/polkit-1/actions/app.gate.policy /usr/share/applications/gate-app.desktop \
           /usr/share/doc/gate/recovery.md /usr/lib/gate/package-hook; do
    check "installed: $f" test -e "$f"
  done
  check "gated isn't enabled (decision 21)" bash -c '[[ $(systemctl is-enabled gated) == disabled ]]'
  check "the boot lock isn't enabled" bash -c '[[ $(systemctl is-enabled gate-lock) == disabled ]]'
  check "gated isn't running" bash -c '! systemctl is-active --quiet gated'
  check "no Gate rules in the kernel" no_table
  missing=$(ldd /usr/bin/gate-app /usr/bin/gated | grep 'not found' || true)
  check "every library the app and gated need is there${missing:+: $missing}" test -z "$missing"
  check "gated runs (--help)" /usr/bin/gated --help
  if command -v pkaction >/dev/null; then
    check "polkit knows the app's action (app.gate.dns-fix)" pkaction --action-id app.gate.dns-fix
  else
    bad "no pkaction: polkit isn't installed"
  fi
  if command -v desktop-file-validate >/dev/null; then
    check "the desktop entry is valid" desktop-file-validate /usr/share/applications/gate-app.desktop
  fi
  check "the network works before Gate is on" reaches "$(fetch)"
  ;;
enable)
  check "systemctl enable --now gated gate-lock" systemctl enable --now gated gate-lock
  check "gated is up, its socket there" wait_until 30 socket_up
  check "Gate's rules are in" wait_until 20 table_in
  ;;
routing)
  [[ $EUID -ne 0 ]] || { bad "routing runs as the login user, not root"; finish; }
  json() { gatectl json 2>/dev/null; }
  check "gatectl reaches gated as $(id -un) (uid $(id -u))" gatectl status
  check "policy Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  code=$(gate run curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com || true)
  check "under Allow direct, an app reaches the internet ($code)" reaches "$code"
  seen() { grep -q '"cli:curl"' <<<"$(json)"; }
  check "gated saw it as an app (cli:curl)" wait_until 10 seen
  check "policy Block" gatectl send '{"cmd":"setPolicy","policy":"block"}'
  sleep 2
  code=$(gate run curl -s -o /dev/null -m 8 -w '%{http_code}' https://example.com || true)
  check "under Block, an app with no route has no network ($code)" test "${code:-000}" = 000
  code=$(fetch)
  check "nor this login session ($code; this SSH connection itself still works)" test "${code:-000}" = 000
  check "back to Allow direct" gatectl send '{"cmd":"setPolicy","policy":"direct"}'
  sleep 2
  code=$(gate run curl -s -o /dev/null -m 10 -w '%{http_code}' https://example.com || true)
  check "and the app reaches the internet again ($code)" reaches "$code"
  ;;
rebooted)
  check "gate-lock ran this boot" bash -c '[[ $(systemctl show -P ActiveState gate-lock) == active ]]'
  check "gated is up" wait_until 30 socket_up
  check "Gate's rules are in" table_in
  no_lock() { ! grep -q boot_lock <<<"$(nft list table inet gate)"; }
  check "gated replaced the boot lock" wait_until 20 no_lock
  lock_first() {
    local l g
    l=$(journalctl -b -o short-monotonic -u gate-lock -q | head -1 | sed 's/^\[ *\([0-9.]*\)\].*/\1/')
    g=$(journalctl -b -o short-monotonic -u gated -q | head -1 | sed 's/^\[ *\([0-9.]*\)\].*/\1/')
    [[ -n $l && -n $g ]] && awk -v l="$l" -v g="$g" 'BEGIN { exit !(l <= g) }'
  }
  check "the lock was in before gated started" lock_first
  ;;
set-ipv6-off)
  if command -v grubby >/dev/null; then
    check "grubby: ipv6.disable=1 on every kernel" grubby --update-kernel=ALL --args=ipv6.disable=1
  elif command -v update-grub >/dev/null; then
    mkdir -p /etc/default/grub.d
    echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ipv6.disable=1"' >/etc/default/grub.d/99-gate-vm-check.cfg
    check "update-grub with ipv6.disable=1" update-grub
  elif [[ -f /etc/default/grub ]] && command -v grub-mkconfig >/dev/null; then
    echo 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX ipv6.disable=1"' >>/etc/default/grub
    check "grub-mkconfig with ipv6.disable=1" grub-mkconfig -o /boot/grub/grub.cfg
  else
    bad "no bootloader tool found to add ipv6.disable=1"
  fi
  ;;
ipv6-off)
  check "booted with ipv6.disable=1" grep -qw ipv6.disable=1 /proc/cmdline
  check "the kernel has no IPv6 (/proc/sys/net/ipv6 absent)" test ! -e /proc/sys/net/ipv6
  check "gated is up" wait_until 30 socket_up
  check "Gate's rules loaded (its inet table, with ip6 rules in it)" table_in
  refused=$(journalctl -b -u gated -u gate-lock -q --no-pager | grep -iE 'error|refus|can.t|fail' | head -5 || true)
  check "no errors from gated or the boot lock this boot${refused:+: $refused}" test -z "$refused"
  ;;
kernel-current)
  [[ -d /usr/lib/modules/$(uname -r) ]] && ok "the running kernel's modules are there" || { info "the running kernel's modules are gone (updated): reboot first"; exit 1; }
  ;;
removed)
  for f in /usr/bin/gated /usr/bin/gatectl /usr/bin/gate /usr/bin/gate-app /usr/lib/systemd/system/gated.service \
           /usr/lib/systemd/system/gate-lock.service /usr/share/polkit-1/actions/app.gate.policy /usr/lib/gate; do
    check "gone: $f" test ! -e "$f"
  done
  check "gated isn't running" bash -c '! systemctl is-active --quiet gated'
  check "no Gate table in the kernel" no_table
  no_rules() { ! grep -qi 'fwmark 0x4761' <<<"$(ip -4 rule show; ip -6 rule show 2>/dev/null)"; }
  check "no routing rules with Gate's marks" no_rules
  no_links() { ! grep -q '^gate-' <<<"$(ip -o link show | awk -F': ' '{print $2}')"; }
  check "no gate- interfaces" no_links
  check "nsswitch.conf has no Gate backup left" test ! -e /etc/nsswitch.conf.gate-backup
  check "the network works (as root)" reaches "$(fetch)"
  if [[ -d /var/lib/gate ]]; then info "saved settings kept in /var/lib/gate"; else info "no /var/lib/gate (purged)"; fi
  ;;
*)
  echo "unknown phase $PHASE" >&2
  exit 2
  ;;
esac
finish
