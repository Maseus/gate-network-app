#!/usr/bin/env bash
# Roadmap 8.5, the check: Gate's package installed on a clean VM (decision
# 21). Runs as yourself, no sudo: QEMU with KVM, user networking, the
# official cloud image of each distribution, over SSH.
#
#   dev/vm-check.sh arch       # builds the package here (makepkg), tests it in an Arch VM
#   dev/vm-check.sh debian     # builds the .deb in one Debian VM, tests it in a fresh one
#   dev/vm-check.sh fedora     # the same with the .rpm on Fedora
#   dev/vm-check.sh DISTRO --package FILE   # test a package already built
#   dev/vm-check.sh DISTRO --keep           # leave the test VM running at the end
#
# Needs qemu (`sudo pacman -S qemu-base`), openssh, curl, python3, git,
# and /dev/kvm. Packages build from what's committed (a git bundle of HEAD).
#
# In the test VM, step by step (dev/vm-guest-check.sh): the package
# installs and starts nothing; turned on as its message says, a login
# user's app is seen and routed (Allow direct passes, Block blocks); with
# the distribution's openvpn added, an app's traffic and DNS go through
# an OpenVPN route (to a server inside the VM), and nowhere when it drops;
# the same with its tor, through the Tor network;
# after a reboot the boot lock came first and gated replaced it; after a boot
# with ipv6.disable=1 the ruleset still loads and Block still blocks
# (8.0d's open point); removing the package leaves nothing of Gate's and
# the network works. The GUI isn't shown (headless): the app's libraries
# are checked to be there.
#
# Images are cached in ~/.cache/gate-vm (Arch ~0.6 GB, Debian ~0.4 GB,
# Fedora ~0.5 GB) and checked against the distribution's published sums.
# Each VM runs on a throwaway overlay, deleted at the end.
set -uo pipefail
DISTRO=${1:-}
shift || true
KEEP= PACKAGE=
while [[ $# -gt 0 ]]; do
  case $1 in
    --keep) KEEP=1 ;;
    --package) PACKAGE=$(realpath "${2:?--package needs a file}"); shift ;;
    *) echo "unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
ROOT=$(cd "$(dirname "$0")/.." && pwd)
CACHE=${XDG_CACHE_HOME:-$HOME/.cache}/gate-vm
pass=0 fail=0
VM_PID= HTTP_PID= W=

say()  { printf '\n\033[1m== %s\033[0m\n' "$*"; }
ok()   { printf '  \033[32mPASS\033[0m %s\n' "$*"; pass=$((pass+1)); }
bad()  { printf '  \033[31mFAIL\033[0m %s\n' "$*"; fail=$((fail+1)); }
info() { printf '  \033[33mNOTE\033[0m %s\n' "$*"; }
die()  { printf '\033[31m%s\033[0m\n' "$*" >&2; exit 1; }

case $DISTRO in
  arch|debian|fedora) ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
for tool in qemu-system-x86_64 qemu-img ssh ssh-keygen curl python3 git; do
  command -v "$tool" >/dev/null || die "missing $tool: sudo pacman -S qemu-base openssh (and curl python git)"
done
[[ -r /dev/kvm && -w /dev/kvm ]] || die "no access to /dev/kvm"
[[ -z $(git -C "$ROOT" status --porcelain --untracked-files=no) ]] || info "uncommitted changes aren't in the package: it builds from HEAD"

# ---- Images -----------------------------------------------------------------

# Prints the cached image's path, downloading and checking it first if needed.
image() {
  mkdir -p "$CACHE"
  local url sums name sumfile algo
  case $DISTRO in
    arch)
      url=https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2
      sums=$url.SHA256 algo=sha256 ;;
    debian)
      url=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2
      sums=https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS algo=sha512 ;;
    fedora)
      # The newest release that has a cloud image.
      local v base listing
      for v in 46 45 44 43 42; do
        base=https://download.fedoraproject.org/pub/fedora/linux/releases/$v/Cloud/x86_64/images
        listing=$(curl -fsSL "$base/" 2>/dev/null) || continue
        name=$(grep -o 'Fedora-Cloud-Base-Generic-[0-9][^"]*\.x86_64\.qcow2' <<<"$listing" | head -1)
        sumfile=$(grep -o 'Fedora-Cloud-[0-9][^"]*-x86_64-CHECKSUM' <<<"$listing" | head -1)
        [[ -n $name && -n $sumfile ]] && { url=$base/$name; sums=$base/$sumfile; break; }
      done
      [[ -n ${url:-} ]] || die "couldn't find a Fedora cloud image"
      algo=sha256 ;;
  esac
  name=${url##*/}
  local file=$CACHE/$name
  if [[ ! -f $file ]]; then
    echo "  downloading $url" >&2
    curl -fL --progress-bar -o "$file.part" "$url" >&2 || die "download failed: $url"
    local want got
    want=$(curl -fsSL "$sums" | grep -F "$name" | grep -oE '[0-9a-f]{64,128}' | head -1)
    got=$(${algo}sum "$file.part" | cut -d' ' -f1)
    [[ -n $want && $want == "$got" ]] || { rm -f "$file.part"; die "$name: checksum doesn't match the published one"; }
    mv "$file.part" "$file"
    echo "  checked against $sums" >&2
  fi
  echo "$file"
}

# ---- VMs ----------------------------------------------------------------------

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# vm_start NAME: boots a throwaway VM on an overlay of the image.
vm_start() {
  local name=$1 base
  base=$(image) || exit 1
  W=$(mktemp -d "$CACHE/run-$name-XXXX")
  ssh-keygen -q -t ed25519 -N '' -f "$W/key"
  qemu-img create -q -f qcow2 -b "$base" -F qcow2 "$W/disk.qcow2" 40G
  # cloud-init's NoCloud data, served over HTTP to 10.0.2.2 (the host, in
  # QEMU's user network): a sudo user with this run's key.
  mkdir "$W/seed"
  printf 'instance-id: gate-%s\nlocal-hostname: gate-%s\n' "$name" "$DISTRO" >"$W/seed/meta-data"
  cat >"$W/seed/user-data" <<EOF
#cloud-config
users:
  - name: gate
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    lock_passwd: true
    ssh_authorized_keys:
      - $(cat "$W/key.pub")
ssh_pwauth: false
EOF
  : >"$W/seed/vendor-data"
  local http ssh_port
  http=$(free_port)
  python3 -m http.server --bind 127.0.0.1 --directory "$W/seed" "$http" >"$W/http.log" 2>&1 &
  HTTP_PID=$!
  ssh_port=$(free_port)
  echo "$ssh_port" >"$W/ssh_port"
  qemu-system-x86_64 -machine q35,accel=kvm -cpu host -m 6144 -smp 4 \
    -drive "file=$W/disk.qcow2,if=virtio,format=qcow2" \
    -nic "user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:$ssh_port-:22" \
    -smbios "type=1,serial=ds=nocloud;s=http://10.0.2.2:$http/" \
    -display none -serial "file:$W/console.log" \
    -daemonize -pidfile "$W/qemu.pid" || die "qemu didn't start"
  VM_PID=$(cat "$W/qemu.pid")
  wait_ssh 300 || { tail -20 "$W/console.log" >&2; die "the $DISTRO VM didn't come up over SSH"; }
  # First-boot work (cloud-init, Arch's keyring) holds the package manager.
  vm 'cloud-init status --wait >/dev/null 2>&1; sudo systemctl is-system-running --wait >/dev/null 2>&1' || true
}

SSH_OPTS=(-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=10)
vm() { ssh "${SSH_OPTS[@]}" -i "$W/key" -p "$(cat "$W/ssh_port")" gate@127.0.0.1 "$@"; }
# vm_put FILE DEST: copies a file in.
vm_put() { vm "cat > '$2'" <"$1"; }
wait_ssh() { local n=$1; for _ in $(seq "$n"); do vm true 2>/dev/null && return 0; sleep 1; done; return 1; }

# Reboots the VM and waits for it to be back.
vm_reboot() {
  vm 'sudo systemctl reboot' 2>/dev/null || true
  local gone=
  for _ in $(seq 60); do vm true 2>/dev/null || { gone=1; break; }; sleep 1; done
  [[ -n $gone ]] || die "the VM didn't go down for its reboot"
  wait_ssh 300 || die "the VM didn't come back after a reboot"
  # One login can get through while the VM is still starting: on
  # 2026-12-18 Debian's sshd then reset the next connections, and three
  # phases ran into that. So wait for the boot to finish (ssh's own
  # failures are exit 255; "degraded" is fine, the phases check Gate's
  # units), then for SSH to answer several times in a row.
  local rc=255
  for _ in $(seq 60); do
    vm 'systemctl is-system-running --wait >/dev/null' 2>/dev/null; rc=$?
    [[ $rc != 255 ]] && break
    sleep 2
  done
  [[ $rc != 255 ]] || die "the VM's SSH didn't settle after a reboot"
  wait_ssh_steady 3 60 || die "the VM's SSH didn't settle after a reboot"
}

# wait_ssh_steady N SECONDS: SSH answers N times in a row, a second apart.
wait_ssh_steady() {
  local want=$1 limit=$2 run=0
  for _ in $(seq "$limit"); do
    if vm true 2>/dev/null; then run=$((run + 1)); [[ $run -ge $want ]] && return 0; else run=0; fi
    sleep 1
  done
  return 1
}

vm_stop() {
  [[ -n $VM_PID ]] || return 0
  vm 'sudo systemctl poweroff' >/dev/null 2>&1 || true
  for _ in $(seq 60); do kill -0 "$VM_PID" 2>/dev/null || break; sleep 1; done
  kill "$VM_PID" 2>/dev/null || true
  VM_PID=
  [[ -n $HTTP_PID ]] && kill "$HTTP_PID" 2>/dev/null
  HTTP_PID=
  rm -rf "$W"
}

cleanup() {
  if [[ -n $KEEP && -n $VM_PID ]]; then
    [[ -n $HTTP_PID ]] && kill "$HTTP_PID" 2>/dev/null
    echo "Left running (--keep): ssh -i $W/key -p $(cat "$W/ssh_port") gate@127.0.0.1; stop with: kill $VM_PID; rm -rf $W"
    return
  fi
  vm_stop
}
trap cleanup EXIT

# Runs a guest phase; its PASS/FAIL lines count here.
phase() {
  local out
  out=$(vm "$@" 2>&1)
  printf '%s\n' "$out" | grep -E '^  (PASS|FAIL|NOTE|\()' | sed -e 's/^  PASS/  \x1b[32mPASS\x1b[0m/' -e 's/^  FAIL/  \x1b[31mFAIL\x1b[0m/' -e 's/^  NOTE/  \x1b[33mNOTE\x1b[0m/'
  pass=$((pass + $(grep -c '^  PASS' <<<"$out")))
  fail=$((fail + $(grep -c '^  FAIL' <<<"$out")))
  if ! grep -qE '^  (PASS|FAIL)' <<<"$out"; then
    bad "no result from: $*"
    printf '%s\n' "$out" | tail -15 | sed 's/^/    /'
  fi
}

# ---- Building -------------------------------------------------------------------

build_package() {
  local out=$CACHE/packages
  mkdir -p "$out"
  if [[ $DISTRO == arch ]]; then
    say "Building the Arch package here (makepkg, from HEAD)"
    (cd "$ROOT/packaging/arch" && makepkg -fC --noconfirm --needed >"$CACHE/makepkg.log" 2>&1) \
      || { tail -30 "$CACHE/makepkg.log"; die "makepkg failed (log: $CACHE/makepkg.log)"; }
    # -C: without it makepkg builds from the checkout a past run left, on
    # the branch that was current then (2026-12-18).
    # makepkg writes pkgver()'s answer back into the PKGBUILD; put it back.
    sed -i "s/^pkgver=.*/pkgver=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)/" "$ROOT/packaging/arch/PKGBUILD"
    PACKAGE=$(ls -t "$ROOT"/packaging/arch/gate-*.pkg.tar.zst | head -1)
    ok "built $(basename "$PACKAGE")"
    return
  fi
  say "Building the $DISTRO package in a build VM (from HEAD)"
  vm_start build
  git -C "$ROOT" bundle create -q "$W/gate.bundle" HEAD "$(git -C "$ROOT" branch --show-current)"
  vm_put "$W/gate.bundle" gate.bundle
  local deps builder
  case $DISTRO in
    debian)
      deps='sudo apt-get update -q && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q build-essential pkg-config curl git nodejs npm libwebkit2gtk-4.1-dev'
      builder=packaging/debian/build-deb.sh ;;
    fedora)
      deps='sudo dnf install -y -q gcc gcc-c++ pkg-config curl git nodejs npm webkit2gtk4.1-devel rpm-build'
      builder=packaging/rpm/build-rpm.sh ;;
  esac
  echo "  installing build tools (a few minutes)"
  vm "$deps" >"$CACHE/build-$DISTRO.log" 2>&1 || { tail -20 "$CACHE/build-$DISTRO.log"; die "installing build tools failed"; }
  vm 'curl --proto =https --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal' >>"$CACHE/build-$DISTRO.log" 2>&1 || die "rustup failed (log: $CACHE/build-$DISTRO.log)"
  echo "  building (10-20 minutes)"
  vm "git clone -q gate.bundle gate && cd gate && . ~/.cargo/env && $builder ~/out" >>"$CACHE/build-$DISTRO.log" 2>&1 \
    || { tail -30 "$CACHE/build-$DISTRO.log"; die "the build failed (log: $CACHE/build-$DISTRO.log)"; }
  local name
  name=$(vm 'cd ~/out && ls gate[-_]*.deb gate-*.rpm 2>/dev/null | head -1')
  [[ -n $name ]] || die "no package in the build VM's ~/out"
  vm "cat ~/out/$name" >"$out/$name"
  PACKAGE=$out/$name
  ok "built $name"
  vm_stop
}

# ---- Testing ----------------------------------------------------------------------

test_package() {
  say "A fresh $DISTRO VM"
  vm_start test
  vm_put "$ROOT/dev/vm-guest-check.sh" check.sh
  vm 'chmod +x check.sh'
  local pkg=pkg-${PACKAGE##*/} install remove add_openvpn add_tor
  vm_put "$PACKAGE" "$pkg"
  case $DISTRO in
    arch)
      install="sudo pacman -Syu --noconfirm && sudo pacman -U --noconfirm ./$pkg"
      add_openvpn='sudo pacman -S --noconfirm --needed openvpn openssl'
      add_tor='sudo pacman -S --noconfirm --needed tor'
      remove='sudo pacman -R --noconfirm gate' ;;
    debian)
      install="sudo apt-get update -q && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q ./$pkg curl"
      add_openvpn='sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q openvpn openssl'
      add_tor='sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q tor'
      remove='sudo DEBIAN_FRONTEND=noninteractive apt-get remove -y -q gate' ;;
    fedora)
      install="sudo dnf install -y -q ./$pkg"
      add_openvpn='sudo dnf install -y -q openvpn openssl'
      add_tor='sudo dnf install -y -q tor'
      remove='sudo dnf remove -y -q gate' ;;
  esac

  say "1. Installing ${PACKAGE##*/}"
  local log
  log=$(vm "$install" 2>&1) && ok "installed with its dependencies" || { bad "the install failed"; tail -20 <<<"$log" | sed 's/^/    /'; return; }
  grep -q 'systemctl enable --now gated gate-lock' <<<"$log" && ok "the install says how to turn Gate on" || bad "no turn-on message at install"
  # An update may have replaced the running kernel's modules (Arch): Gate
  # needs nftables' modules, so boot into the new kernel first.
  vm 'sudo ./check.sh kernel-current' >/dev/null 2>&1 || { info "rebooting into the updated kernel"; vm_reboot; }
  phase sudo ./check.sh installed

  say "2. Turning it on"
  phase sudo ./check.sh enable
  say "3. A login user's apps (uid 1000, over SSH)"
  phase ./check.sh routing

  # Only now, with gated already running: as someone adding their first
  # OpenVPN route later would.
  say "4. An OpenVPN route, with $DISTRO's openvpn"
  log=$(vm "$add_openvpn" 2>&1) && ok "installed openvpn" || { bad "installing openvpn failed"; tail -10 <<<"$log" | sed 's/^/    /'; }
  phase ./check.sh openvpn

  say "5. A Tor route, with $DISTRO's tor"
  log=$(vm "$add_tor" 2>&1) && ok "installed tor" || { bad "installing tor failed"; tail -10 <<<"$log" | sed 's/^/    /'; }
  phase ./check.sh tor

  say "6. Reboot: the boot lock, then gated"
  vm_reboot
  phase sudo ./check.sh rebooted
  phase ./check.sh routing

  say "7. A boot with ipv6.disable=1 (8.0d)"
  phase sudo ./check.sh set-ipv6-off
  vm_reboot
  phase sudo ./check.sh ipv6-off
  phase ./check.sh routing
  phase ./check.sh openvpn

  say "8. Removing the package"
  log=$(vm "$remove" 2>&1) && ok "removed" || { bad "the removal failed"; tail -20 <<<"$log" | sed 's/^/    /'; }
  phase sudo ./check.sh removed
  if [[ $DISTRO == debian ]]; then
    vm 'sudo DEBIAN_FRONTEND=noninteractive apt-get purge -y -q gate' >/dev/null 2>&1
    vm 'test ! -e /var/lib/gate' && ok "purge deleted the saved settings" || bad "purge left /var/lib/gate"
  fi
}

if [[ -z $PACKAGE ]]; then
  build_package
  head=$(git -C "$ROOT" rev-parse --short HEAD)
  [[ $PACKAGE == *"g$head"* ]] || die "$(basename "$PACKAGE") isn't built from HEAD ($head)"
fi
[[ -f $PACKAGE ]] || die "no package: $PACKAGE"
test_package
printf '\n%s: %d passed, %d failed\n' "$DISTRO" "$pass" "$fail"
[[ $fail -eq 0 ]]
