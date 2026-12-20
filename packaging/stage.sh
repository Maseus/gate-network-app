#!/usr/bin/env bash
# Lays out Gate's files under DESTDIR as a package installs them (decision
# 21), from release builds already made. Every package format uses it:
# Arch's PKGBUILD, packaging/debian/build-deb.sh, packaging/rpm/gate.spec.
#
#   npx tauri build --no-bundle && cargo build --release -p gated
#   node packaging/third-party-licenses.mjs target/release/THIRD-PARTY-LICENSES.txt
#   packaging/stage.sh DESTDIR
#
# Set TARGET_DIR if the builds aren't in ./target.
set -euo pipefail
DEST=${1:?usage: stage.sh DESTDIR}
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
T=${TARGET_DIR:-$ROOT/target}/release

for b in gate-app gated gatectl gate THIRD-PARTY-LICENSES.txt; do
  [[ -s $T/$b ]] || { echo "stage.sh: $T/$b is missing: build first (see the top of this file)" >&2; exit 1; }
done

install -Dm755 -t "$DEST/usr/bin" "$T/gate-app" "$T/gated" "$T/gatectl" "$T/gate"
install -Dm644 -t "$DEST/usr/lib/systemd/system" "$ROOT/packaging/systemd/gated.service" "$ROOT/packaging/systemd/gate-lock.service"
install -Dm644 "$ROOT/packaging/polkit/app.gate.policy" "$DEST/usr/share/polkit-1/actions/app.gate.policy"
install -Dm755 "$ROOT/packaging/scripts/package-hook" "$DEST/usr/lib/gate/package-hook"
install -Dm644 "$ROOT/packaging/gate-app.desktop" "$DEST/usr/share/applications/gate-app.desktop"
install -Dm644 "$ROOT/src-tauri/icons/32x32.png" "$DEST/usr/share/icons/hicolor/32x32/apps/gate-app.png"
install -Dm644 "$ROOT/src-tauri/icons/128x128.png" "$DEST/usr/share/icons/hicolor/128x128/apps/gate-app.png"
install -Dm644 "$ROOT/src-tauri/icons/icon.png" "$DEST/usr/share/icons/hicolor/512x512/apps/gate-app.png"
install -Dm644 -t "$DEST/usr/share/licenses/gate" "$ROOT/LICENSE" "$T/THIRD-PARTY-LICENSES.txt"
install -Dm644 -t "$DEST/usr/share/doc/gate" "$ROOT/docs/recovery.md" "$ROOT/docs/troubleshooting.md" "$ROOT/docs/leak-checklist.md" "$ROOT/docs/security.md"
