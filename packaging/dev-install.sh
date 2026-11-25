#!/usr/bin/env bash
# Installs (or removes) a development build of gated as a system service.
#
#   cargo build --release -p gated            # first, as yourself (not root)
#   sudo packaging/dev-install.sh             # install and start (not at boot)
#   sudo packaging/dev-install.sh --enable    # ...and start at every boot
#   sudo packaging/dev-install.sh uninstall   # stop and remove; keeps settings
#   sudo packaging/dev-install.sh uninstall --purge   # ...and delete /var/lib/gate
#
# Installs:
#   /usr/local/bin/gated, /usr/local/bin/gatectl
#   /etc/systemd/system/gated.service
# systemd then creates /run/gate (socket) and /var/lib/gate (settings).
#
# It never builds anything: building as root would leave root-owned files in
# target/. Every step is printed before it runs.

set -euo pipefail

if [[ ${1:-} == -h || ${1:-} == --help ]]; then sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0; fi
[[ $EUID -eq 0 ]] || { echo "run with sudo (or --help)" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=/usr/local/bin
UNIT=/etc/systemd/system/gated.service

run() { printf '  \033[2m$ %s\033[0m\n' "$*"; "$@"; }
say() { printf '\033[1m%s\033[0m\n' "$*"; }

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

uninstall_gated() {
  local purge=$1
  say "Removing"
  if systemctl list-unit-files gated.service >/dev/null 2>&1; then
    run systemctl disable --now gated || true
  fi
  # Stopping gated leaves its firewall rules in place on purpose (decision 2).
  if [[ -x $BIN/gated ]]; then
    run "$BIN/gated" --remove-rules || true
  fi
  run rm -f "$UNIT" "$BIN/gated" "$BIN/gatectl"
  run systemctl daemon-reload
  if [[ $purge == yes ]]; then
    run rm -rf /var/lib/gate
    say "Removed, including all saved settings"
  else
    say "Removed. Saved settings are kept in /var/lib/gate (use --purge to delete them)"
  fi
}

# Plain if/else on purpose: `a && b || c` would run c when b fails.
case "${1:-install}" in
  install|--enable)
    if [[ ${1:-} == --enable || ${2:-} == --enable ]]; then install_gated yes; else install_gated no; fi ;;
  uninstall)
    if [[ ${2:-} == --purge ]]; then uninstall_gated yes; else uninstall_gated no; fi ;;
  *) echo "unknown option ${1}; see --help" >&2; exit 1 ;;
esac
