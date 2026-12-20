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
# The release itself (its tag) is plainly 0.1.0; anything else says which commit.
if git rev-parse --git-dir >/dev/null 2>&1 && ! git describe --exact-match --tags --match "v$version" HEAD >/dev/null 2>&1; then
  version="$version+r$(git rev-list --count HEAD).g$(git rev-parse --short HEAD)"
fi

npm ci --no-audit --no-fund
npx tauri build --no-bundle
cargo build --release --locked -p gated
node packaging/third-party-licenses.mjs target/release/THIRD-PARTY-LICENSES.txt

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
packaging/stage.sh "$W/root"
mkdir -p "$W/root/DEBIAN"
# Debian keeps the license in /usr/share/doc/<package>/copyright, and the
# GPL's text in /usr/share/common-licenses (base-files).
cat >"$W/root/usr/share/doc/gate/copyright" <<'COPYRIGHT'
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: gate

Files: *
Copyright: 2026 Maseus
License: GPL-3.0-or-later
 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, either version 3 of the License, or
 (at your option) any later version.
 .
 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 GNU General Public License for more details.
 .
 On Debian systems, the complete text of the GNU General Public License
 version 3 can be found in /usr/share/common-licenses/GPL-3.
Comment: The licenses of the libraries compiled into Gate are in
 /usr/share/licenses/gate/THIRD-PARTY-LICENSES.txt.
COPYRIGHT
size=$(du -sk "$W/root/usr" | cut -f1)

cat >"$W/root/DEBIAN/control" <<CONTROL
Package: gate
Version: $version
Architecture: amd64
Maintainer: Maseus <maseusx@pm.me>
Installed-Size: $size
Depends: libc6, libgcc-s1, libwebkit2gtk-4.1-0, libjavascriptcoregtk-4.1-0, libgtk-3-0t64 | libgtk-3-0, libsoup-3.0-0, nftables, systemd, pkexec | policykit-1
Suggests: openvpn, tor
Section: net
Homepage: https://github.com/Maseus/gate-network-app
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
