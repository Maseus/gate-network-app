#!/usr/bin/env bash
# Builds Gate's .rpm (roadmap 8.5, decision 21) on Fedora, from this
# repository.
#
#   packaging/rpm/build-rpm.sh [OUTDIR]     # gate-<version>-<release>.<dist>.x86_64.rpm
#
# Needs: cargo (rustup's), nodejs, npm, git, gcc, pkg-config,
# webkit2gtk4.1-devel, rpm-build. Installing the .rpm starts nothing.
set -euo pipefail
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
OUT=$(realpath "${1:-$ROOT/target/packages}")
cd "$ROOT"

version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
release=1
# The release itself (its tag) is plainly 0.1.0; anything else says which commit.
if git rev-parse --git-dir >/dev/null 2>&1 && ! git describe --exact-match --tags --match "v$version" HEAD >/dev/null 2>&1; then
  release="1.r$(git rev-list --count HEAD).g$(git rev-parse --short HEAD)"
fi

npm ci --no-audit --no-fund
npx tauri build --no-bundle
cargo build --release --locked -p gated
node packaging/third-party-licenses.mjs target/release/THIRD-PARTY-LICENSES.txt

top=$(mktemp -d)
trap 'rm -rf "$top"' EXIT
rpmbuild -bb packaging/rpm/gate.spec \
  --define "_topdir $top" \
  --define "gate_root $ROOT" \
  --define "gate_version $version" \
  --define "gate_release $release"
mkdir -p "$OUT"
find "$top/RPMS" -name '*.rpm' -exec cp -t "$OUT" {} +
ls "$OUT"/gate-*.rpm
