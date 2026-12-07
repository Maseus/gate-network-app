#!/usr/bin/env bash
# Builds Gate's .deb (roadmap 8.5, decision 21) on Debian, from this
# repository: release builds, the staged files, and dpkg's maintainer
# scripts around packaging/scripts/package-hook.
#
#   packaging/debian/build-deb.sh [OUTDIR]     # gate_<version>_amd64.deb
#
# Needs: cargo (rustup's), nodejs, npm, git, build-essential, pkg-config,
# libwebkit2gtk-4.1-dev. Installing the .deb starts nothing.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT=$(realpath "${1:-$ROOT/target/packages}")
cd "$ROOT"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
if git rev-parse --git-dir >/dev/null 2>&1; then
  version="$version+r$(git rev-list --count HEAD).g$(git rev-parse --short HEAD)"
fi

npm ci --no-audit --no-fund
npx tauri build --no-bundle
cargo build --release --locked -p gated

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
packaging/stage.sh "$W/root"
mkdir -p "$W/root/DEBIAN"
size=$(du -sk "$W/root/usr" | cut -f1)

cat >"$W/root/DEBIAN/control" <<CONTROL
Package: gate
Version: $version
Architecture: amd64
Maintainer: Gate <gate@example.invalid>
Installed-Size: $size
Depends: libc6, libgcc-s1, libwebkit2gtk-4.1-0, libjavascriptcoregtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libsoup-3.0-0, nftables, systemd, pkexec | policykit-1
Suggests: openvpn, tor
Section: net
Priority: optional
Description: Per-app traffic router
 Choose, per app, which way its traffic leaves this computer: directly,
 through WireGuard, OpenVPN or Proton, or through Tor. Fails closed: an
 app whose route is down has no network rather than a leak.
 .
 Installing starts nothing: see /usr/share/doc/gate/recovery.md and the
 message shown at install.
CONTROL

# Maintainer scripts: dpkg passes what's happening as $1.
cat >"$W/root/DEBIAN/postinst" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  # $2 is the version upgraded from; empty on a first install.
  if [ -z "${2:-}" ]; then
    /usr/lib/gate/package-hook installed
  else
    /usr/lib/gate/package-hook upgraded
  fi
fi
SCRIPT
cat >"$W/root/DEBIAN/prerm" <<'SCRIPT'
#!/bin/sh
set -e
case "$1" in
  # A failure here stops the removal: better than a blocked machine.
  remove|deconfigure) /usr/lib/gate/package-hook removing ;;
  upgrade|failed-upgrade) ;;
esac
SCRIPT
cat >"$W/root/DEBIAN/postrm" <<'SCRIPT'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -rf /var/lib/gate /var/lib/gate-tor
fi
SCRIPT
chmod 755 "$W/root/DEBIAN/postinst" "$W/root/DEBIAN/prerm" "$W/root/DEBIAN/postrm"

mkdir -p "$OUT"
deb="$OUT/gate_${version}_amd64.deb"
dpkg-deb --root-owner-group --build "$W/root" "$deb"
echo "$deb"
