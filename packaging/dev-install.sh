#!/usr/bin/env bash
# Installs (or removes) a development build of gated as a system service.
#
#   cargo build --release -p gated            # first, as yourself (not root)
#   sudo packaging/dev-install.sh             # install and start (not at boot)
#   sudo packaging/dev-install.sh --enable    # ...and start at every boot
#   sudo packaging/dev-install.sh uninstall   # stop and remove; keeps settings
#   sudo packaging/dev-install.sh uninstall --purge   # ...and delete Gate's saved state
#
# Installs:
#   /usr/local/bin/gated, /usr/local/bin/gatectl
#   /etc/systemd/system/gated.service
# systemd then creates /run/gate (socket) and /var/lib/gate (settings).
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
STATE=${GATE_STATE:-/var/lib/gate}
TOR_STATE=${GATE_TOR_STATE:-/var/lib/gate-tor}
NSS_BACKUP=${GATE_NSS_BACKUP:-/etc/nsswitch.conf.gate-backup}

run() { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
say() { printf '\033[1m%s\033[0m\n' "$*"; }
warn() { printf '\033[33m%s\033[0m\n' "$*" >&2; }

install_gated() {
  local enable=$1
  for b in gated gatectl; do
    [[ -x $ROOT/target/release/$b ]] || {
      echo "target/release/$b is missing; first run, as yourself: cargo build --release -p gated" >&2
      exit 1
    }
  done
  say "Checking the unit file"
  # Warnings about /usr/local/bin/gated not existing yet are expected on a first install.
  systemd-analyze verify "$ROOT/packaging/systemd/gated.service" || true

  say "Installing"
  run install -Dm755 "$ROOT/target/release/gated" "$BIN/gated"
  run install -Dm755 "$ROOT/target/release/gatectl" "$BIN/gatectl"
  run install -Dm644 "$ROOT/packaging/systemd/gated.service" "$UNIT"
  run systemctl daemon-reload

  say "Starting"
  if [[ $enable == yes ]]; then
    run systemctl enable --now gated
  else
    # restart, not start, so reinstalling picks up the new binary.
    run systemctl restart gated
  fi
  sleep 0.5
  if systemctl is-active --quiet gated && [[ -S /run/gate/gated.sock ]]; then
    say "gated is running; socket /run/gate/gated.sock"
    run sudo -u "${SUDO_USER:-nobody}" "$BIN/gatectl" status || true
    [[ $enable == yes ]] || echo "(not enabled at boot; reinstall with --enable for that)"
  else
    echo "gated didn't come up. Logs:" >&2
    journalctl -u gated -n 30 --no-pager >&2
    exit 1
  fi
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
  # Before the binary goes: it's what removes Gate's rules.
  remove_from_system || removal=1
  run rm -f "$UNIT" "$BIN/gated" "$BIN/gatectl"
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
  if [[ ${1:-} == -h || ${1:-} == --help ]]; then sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0; fi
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
