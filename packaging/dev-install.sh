#!/usr/bin/env bash
# Installs (or removes) a development build of gated as a system service.
#
#   cargo build --release -p gated            # first, as yourself (not root)
#   sudo packaging/dev-install.sh             # install and start, enforcing (not at boot)
#   sudo packaging/dev-install.sh --enable    # ...and at every boot, with the boot lock
#   sudo packaging/dev-install.sh uninstall   # stop and remove; keeps settings
#   sudo packaging/dev-install.sh uninstall --purge   # ...and delete Gate's saved state
#
# Installs:
#   /usr/local/bin/gated, /usr/local/bin/gatectl
#   /etc/systemd/system/gated.service      gated, enforcing (roadmap 8.1)
#   /etc/systemd/system/gate-lock.service  the boot lock (enabled with --enable)
#   /usr/local/share/doc/gate/recovery.md  the way out if Gate blocks too much
#   /usr/share/polkit-1/actions/app.gate.policy  the app's password prompt
#                                          for decision 16's DNS fix
# systemd then creates /run/gate (socket), /var/lib/gate (settings) and
# /var/lib/gate-tor (Tor routes' data).
#
# gated enforces for real: before starting it, the settings saved for each
# user are shown, and if any of them would block a session (Block policy,
# or routes from an older install), you're asked whether to keep them
# (Enter) or start fresh (they're moved aside, not deleted). Keeping is the
# default since the installed gated enforces for real (8.4): fresh was the
# default while settings could still come from the 2.7 mock.
#
# Uninstalling removes everything of Gate's from the system, not just the
# files: its firewall table, routing rules and tunnels (`gated
# --remove-rules`; stopping gated leaves them in place on purpose, decision
# 2) and decision 16's change to /etc/nsswitch.conf. It uses the installed
# gated for that, or this repository's build if that one is gone. Then it
# looks: it says "Removed" only if nothing of Gate's is left, and lists
# what is otherwise (roadmap 8.0e).
#
# It never builds anything: building as root would leave root-owned files in
# target/. Every step is printed before it runs.

set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BIN=${GATE_BIN:-/usr/local/bin}
UNIT=${GATE_UNIT:-/etc/systemd/system/gated.service}
LOCK_UNIT=${GATE_LOCK_UNIT:-/etc/systemd/system/gate-lock.service}
DOC=${GATE_DOC:-/usr/local/share/doc/gate}
# polkit reads actions only from /usr/share (decision 21: the app's DNS fix).
POLKIT=${GATE_POLKIT:-/usr/share/polkit-1/actions/app.gate.policy}
STATE=${GATE_STATE:-/var/lib/gate}
TOR_STATE=${GATE_TOR_STATE:-/var/lib/gate-tor}
NSS_BACKUP=${GATE_NSS_BACKUP:-/etc/nsswitch.conf.gate-backup}

run() { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
say() { printf '\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*" >&2; }

# Installs a unit (or the polkit policy) with the package's paths rewritten
# to this install's.
install_unit() {
  printf '  \033[2m$ %s\033[0m\n' "sed (paths: $BIN, $DOC) $1 > $2"
  mkdir -p "$(dirname "$2")"
  sed -e "s|/usr/bin/gated|$BIN/gated|g" -e "s|/usr/share/doc/gate|$DOC|g" "$1" >"$2.tmp"
  chmod 644 "$2.tmp"
  mv "$2.tmp" "$2"
}

install_gated() {
  local enable=$1
  for b in gated gatectl; do
    [[ -x $ROOT/target/release/$b ]] || {
      echo "target/release/$b is missing; first run, as yourself: cargo build --release -p gated" >&2
      exit 1
    }
  done
  grep -q -- '--boot-lock' <<<"$("$ROOT/target/release/gated" --help 2>&1)" || {
    echo "target/release/gated is an old build (no --boot-lock); rebuild, as yourself: cargo build --release -p gated" >&2
    exit 1
  }
  say "Checking the unit files"
  # Warnings about /usr/bin/gated not existing are expected: a dev install puts it in $BIN.
  systemd-analyze verify "$ROOT/packaging/systemd/gated.service" "$ROOT/packaging/systemd/gate-lock.service" || true

  say "Checking saved settings"
  # A running gated saves when it stops: stopped first, so what's read here
  # is final, and settings moved aside aren't written back by it.
  if systemctl is-active --quiet gated 2>/dev/null; then
    run systemctl stop gated
  fi
  check_saved_settings

  say "Installing"
  run install -Dm755 "$ROOT/target/release/gated" "$BIN/gated"
  run install -Dm755 "$ROOT/target/release/gatectl" "$BIN/gatectl"
  # The units name the package's paths (/usr/bin, /usr/share/doc, decision
  # 21); a dev install puts them under $BIN and $DOC instead.
  install_unit "$ROOT/packaging/systemd/gated.service" "$UNIT"
  install_unit "$ROOT/packaging/systemd/gate-lock.service" "$LOCK_UNIT"
  run install -Dm644 "$ROOT/docs/recovery.md" "$DOC/recovery.md"
  install_unit "$ROOT/packaging/polkit/app.gate.policy" "$POLKIT"
  run systemctl daemon-reload

  say "Starting"
  if [[ $enable == yes ]]; then
    run systemctl enable gate-lock gated
  elif systemctl is-enabled --quiet gate-lock 2>/dev/null; then
    # Installed without --enable: no boot lock from an earlier --enable either.
    run systemctl disable gate-lock
  fi
  # restart, not start, so reinstalling picks up the new binary.
  run systemctl restart gated
  local up=
  for _ in $(seq 50); do
    systemctl is-active --quiet gated && [[ -S /run/gate/gated.sock ]] && { up=1; break; }
    sleep 0.1
  done
  if [[ -n $up ]]; then
    say "gated is running and enforcing; socket /run/gate/gated.sock"
    run sudo -u "${SUDO_USER:-nobody}" "$BIN/gatectl" status || true
    if [[ $enable == yes ]]; then
      echo "Starts at every boot, with the boot lock. If Gate ever blocks too much: $DOC/recovery.md"
    else
      echo "(not enabled at boot, no boot lock; reinstall with --enable for that)"
    fi
  else
    echo "gated didn't come up. Logs:" >&2
    journalctl -u gated -n 30 --no-pager >&2
    exit 1
  fi
}

# What each user's saved settings would enforce, one line per user:
# "<uid> <policy> <on|off> <routes>". A file gated can't read counts as
# nothing saved (gated starts that user afresh, on Allow direct, 8.0a).
saved_settings() {
  local f
  for f in "$STATE"/*/state.json; do
    [[ -f $f ]] || continue
    python3 -I - "$f" <<'PY' 2>/dev/null || true
import json, os, sys
p = sys.argv[1]
s = json.load(open(p))
uid = os.path.basename(os.path.dirname(p))
names = ", ".join(r.get("name", "?") for r in s.get("routes", []))
print(uid, s.get("policy", "block"), "on" if s.get("on", True) else "off", len(s.get("routes", [])), names)
PY
  done
}

# Before an enforcing gated starts: settings that would block someone's
# session are shown, and kept or moved aside on the answer. The earlier
# install (2.7) only pretended, so its settings (Block by default then, and
# sample routes with no tunnels behind them) were never enforced.
check_saved_settings() {
  local lines risky=
  lines=$(saved_settings)
  if [[ -z $lines ]]; then
    echo "  none: every user starts on Allow direct"
    return 0
  fi
  while read -r uid policy on n names; do
    printf '  uid %s: policy %s, Gate %s, %s route(s)%s\n' "$uid" "$policy" "$on" "$n" "${names:+ ($names)}"
    [[ $on == on && ( $policy == block || $n -gt 0 ) ]] && risky=1
  done <<<"$lines"
  [[ -n $risky ]] || return 0
  warn "gated will now enforce these for real. Under Block, every app without a"
  warn "working route loses its network, this terminal included; routes from an"
  warn "older install may have no tunnel behind them."
  local a=${GATE_SAVED:-}
  if [[ -z $a ]]; then
    # Only an answer typed on a terminal counts: no terminal (it can be
    # there and still not open) or end of input decides nothing.
    if { exec 3</dev/tty; } 2>/dev/null && read -r -u 3 -p "  Keep them (k), or move them aside and start fresh (f)? [k] " a; then
      a=${a:-k}
    else
      warn "No answer (no terminal to ask on): set GATE_SAVED=keep or GATE_SAVED=fresh."
      exit 1
    fi
  fi
  case $a in
    k|keep) echo "  keeping them" ;;
    f|fresh)
      local aside
      aside="$STATE.before-$(date +%Y%m%d-%H%M%S)"
      run mv "$STATE" "$aside"
      echo "  moved to $aside; every user starts on Allow direct"
      ;;
    *) warn "not an answer: $a"; exit 1 ;;
  esac
}

# A gated that can clean up: the installed one, else this repository's
# newest build. Only one that knows --remove-rules and --dns-fix: an old
# build (an install from before roadmap 3.x, a stale target/release) doesn't,
# and running it would remove nothing.
cleanup_gated() {
  local g candidates=("$BIN/gated")
  # The repository's builds, newest first.
  while IFS= read -r g; do candidates+=("$g"); done < <(ls -t "$ROOT/target/release/gated" "$ROOT/target/debug/gated" 2>/dev/null || true)
  for g in "${candidates[@]}"; do
    if [[ -x $g ]] && grep -q -- '--remove-rules' <<<"$("$g" --help 2>&1)" && grep -q -- '--dns-fix' <<<"$("$g" --help 2>&1)"; then
      echo "$g"
      return 0
    fi
  done
  for g in "${candidates[@]}"; do
    [[ -x $g ]] && warn "$g is too old to remove Gate's rules (no --remove-rules)."
  done
  return 1
}

# What's left of Gate on this machine, one line each; nothing if it's all gone.
leftovers() {
  nft list tables inet 2>/dev/null | grep -qx 'table inet gate' && echo "Gate's nftables table (inet gate)"
  local fam
  for fam in -4 -6; do
    # Gate's marks are 0x4761xxxx (ruleset.rs); its rules sit at priorities 8999 and 9000.
    grep -qi 'fwmark 0x4761' <<<"$(ip $fam rule show 2>/dev/null)" && echo "routing rules with Gate's marks (ip $fam rule)"
  done
  local links
  links=$(ip -o link show 2>/dev/null | awk -F': ' '{print $2}' | sed 's/@.*//' | grep '^gate-' | tr '\n' ' ' || true)
  [[ -n $links ]] && echo "Gate's tunnel interfaces: ${links% }"
  [[ -e $NSS_BACKUP ]] && echo "decision 16's change to /etc/nsswitch.conf (backup at $NSS_BACKUP)"
  return 0
}

# Takes Gate out of the kernel and puts nsswitch.conf back, with `gated`
# (or says why it can't). Returns non-zero if any of it failed.
remove_from_system() {
  local g ok=0
  if ! g=$(cleanup_gated); then
    warn "No gated binary that can remove Gate's rules (none installed or built here, or only old ones)."
    warn "Build one as yourself (cargo build -p gated), then run this again."
    return 1
  fi
  run "$g" --remove-rules || { warn "gated couldn't remove everything (see above)"; ok=1; }
  run "$g" --dns-fix undo || { warn "couldn't put /etc/nsswitch.conf back (see above)"; ok=1; }
  return $ok
}

uninstall_gated() {
  local purge=$1 removal=0
  say "Removing"
  if systemctl list-unit-files gated.service >/dev/null 2>&1; then
    run systemctl disable --now gated || true
  fi
  if systemctl list-unit-files gate-lock.service >/dev/null 2>&1; then
    run systemctl disable --now gate-lock || true
  fi
  # Before the binary goes: it's what removes Gate's rules.
  remove_from_system || removal=1
  run rm -f "$UNIT" "$LOCK_UNIT" "$BIN/gated" "$BIN/gatectl" "$POLKIT"
  run rm -rf "$DOC"
  run systemctl daemon-reload
  if [[ $purge == yes ]]; then
    run rm -rf "$STATE" "$TOR_STATE"
  fi
  say "Checking"
  local left
  left=$(leftovers)
  if [[ -n $left ]]; then
    warn "Not everything of Gate's is gone. Still there:"
    sed 's/^/  - /' <<<"$left" >&2
    warn "With a gated binary (cargo build -p gated): sudo target/debug/gated --remove-rules; sudo target/debug/gated --dns-fix undo"
    exit 1
  fi
  if [[ $removal -ne 0 ]]; then
    warn "Nothing of Gate's is left in the kernel or nsswitch.conf, but a step above failed: check its message."
    exit 1
  fi
  if [[ $purge == yes ]]; then
    say "Removed, including all saved settings ($STATE, $TOR_STATE)"
  else
    say "Removed. Saved settings are kept in $STATE (use --purge to delete them)"
  fi
}

main() {
  if [[ ${1:-} == -h || ${1:-} == --help ]]; then sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0; fi
  [[ $EUID -eq 0 ]] || { echo "run with sudo (or --help)" >&2; exit 1; }
  # Plain if/else on purpose: `a && b || c` would run c when b fails.
  case "${1:-install}" in
    install|--enable)
      if [[ ${1:-} == --enable || ${2:-} == --enable ]]; then install_gated yes; else install_gated no; fi ;;
    uninstall)
      if [[ ${2:-} == --purge ]]; then uninstall_gated yes; else uninstall_gated no; fi ;;
    *) echo "unknown option ${1}; see --help" >&2; exit 1 ;;
  esac
}

# Sourced (by its test), it only defines the functions.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
  main "$@"
fi
