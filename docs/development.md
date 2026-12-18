# Developing Gate

For people working on Gate's code. Users want the [README](../README.md).
The design spec is [`Gate — design handoff.md`](../Gate%20—%20design%20handoff.md),
the decisions that override it are in [`decisions.md`](decisions.md), and
the step-by-step plan with each step's check is [`roadmap.md`](roadmap.md).

Gate is two programs: `gated`, a root system service that owns the kernel
rules and the tunnels (decision 2), and `gate-app`, the unprivileged
Tauri 2 window that talks to it over `/run/gate/gated.sock`. Linux only.

## Setup (Arch)

```sh
sudo pacman -S --needed rustup nodejs npm webkit2gtk-4.1 base-devel \
  curl wget file openssl librsvg nftables
rustup default stable
npm install
```

The tray speaks StatusNotifierItem itself, so no appindicator library is
needed (decision 17).

## Run

```sh
npm run tauri dev               # app with hot reload; connects to gated (below)
GATE_MOCK=1 npm run tauri dev   # app on its built-in mock, no gated needed
npm run typecheck               # frontend types
cargo test --workspace          # engine, protocol and gated tests
npx tauri build --no-bundle     # target/release/gate-app (frontend built in)
cargo build --release -p gated  # gated, gatectl, gate
```

Packages are built with the native tools, not Tauri's bundler: see
[Packages](#packages).

Until `gated` is reachable the window shows "Gate service isn't running"
and keeps retrying. In development, run `gated` as yourself on a socket in
your runtime directory (no sudo, mock backend, nothing enforced), with the
same `GATE_SOCKET` for the app:

```sh
export GATE_SOCKET=$XDG_RUNTIME_DIR/gated-dev.sock
export GATE_STATE_DIR=$HOME/.local/state/gate-dev   # settings survive restarts
cargo run -p gated                                   # in one terminal
cargo run -q -p gated --bin gatectl status           # routes and apps
cargo run -q -p gated --bin gatectl watch            # live snapshots
cargo run -q -p gated --bin gatectl json             # the full snapshot as JSON
cargo run -q -p gated --bin gatectl send '{"cmd":"disconnect","id":"r2"}'
```

Unix socket paths must be short: a scratch directory deep in `/tmp` may
be too long.

### Install gated from the repository

```sh
cargo build --release -p gated
sudo packaging/dev-install.sh            # /usr/local/bin + /etc/systemd/system, starts it
sudo packaging/dev-install.sh --enable   # same, and at every boot with the boot lock
sudo packaging/dev-install.sh uninstall [--purge]
```

The installer stops a running gated first and asks whether to keep each
user's saved settings or move them aside (Enter keeps them). The units in
the repository name `/usr/bin`; `dev-install.sh` rewrites them for
`/usr/local`. The app finds either. Uninstall takes Gate out of the kernel
and puts `nsswitch.conf` back, and says what's left if anything is (8.0e).

### Enforcing

`gated --enforce` (what the installed unit runs) keeps an nftables table
(`inet gate`) and a policy-routing table per route in line with every
user's settings. Rules stay in place when gated stops or crashes (fail
closed); `gated --remove-rules` takes them out. With `--enforce`, the app
list is the machine's: apps appear as their cgroups do (decisions 12, 15).

- `--fake-tunnels` gives every tunnel route a fake far end (a network
  namespace behind a veth pair that answers HTTP and DNS with its own
  name). `--app-cgroup APP_ID=PATH` maps an app to a cgroup by hand.
- `gated --wg-show gate-0001` shows a tunnel like `wg show`, without
  private keys.
- `cargo run -p gate-core --example icons` shows which icons the theme
  lookup finds.

## Tests and checks

The tests run without sudo, in unprivileged namespaces (`unshare -rn`,
`--map-auto` for a second user); `GATE_REQUIRE_SANDBOX=1` makes them fail
rather than skip where those aren't available. After a test passes, break
the code it guards on purpose and confirm it fails.

What a sandbox can't show is checked on the real machine by scripts in
`dev/`, each safe for your session, cleaning up after itself and printing
PASS/FAIL: `boot-check.sh`, `wireguard-check.sh`, `openvpn-check.sh`,
`tor-check.sh`, `proton-check.sh`, `leak-check.sh`
([leak checklist](leak-checklist.md)), `security-check.sh`,
`tray-check.sh`, `first-run-check.sh` and others. Most need sudo; the
roadmap step that added each says how to run it.

## Packages

One `gate` package per distribution (decision 21), from what's committed:

```sh
cd packaging/arch && makepkg                 # Arch
packaging/debian/build-deb.sh [OUTDIR]       # on Debian
packaging/rpm/build-rpm.sh [OUTDIR]          # on Fedora
```

Each builds on its own distribution (an Arch build needs a newer glibc
than Debian or Fedora has). `packaging/stage.sh` lays out the files every
format ships; `packaging/scripts/package-hook` does what install, upgrade
and removal must. `dev/vm-check.sh arch|debian|fedora` builds and tests a
package on a throwaway QEMU VM, as yourself (no sudo): install, turn on,
route an app, reboot through the boot lock, boot once with
`ipv6.disable=1`, remove, nothing left.

## Layout

| Path | What |
| --- | --- |
| `crates/gate-core/src/model.rs` | Data model (Route, App, Group, Snapshot), shared with the UI as JSON |
| `crates/gate-core/src/engine.rs` | Routing rules: group precedence, fallbacks, loop prevention, retry backoff, switch-back window, on-demand connect (`plan`) |
| `crates/gate-core/src/driver.rs` | `Driver` trait, the seam to the OS; `MockDriver` for the mock |
| `crates/gate-core/src/service.rs` | One user's running Gate: engine + driver + subscribers; protocol commands and the 1 s tick |
| `crates/gate-core/src/state.rs` | What gated saves per user (versioned, atomic, `0600`); damaged or newer files moved aside |
| `crates/gate-core/src/wgconf.rs`, `ovpnconf.rs` | WireGuard and OpenVPN config parsers (allow-lists; scripts never run, keys never printed) |
| `crates/gate-core/src/units.rs`, `desktop.rs`, `icons.rs` | systemd unit → app (decision 1), desktop entries, icon themes |
| `crates/gate-core/src/protocol.rs`, `client.rs` | App ↔ gated protocol: length-prefixed JSON frames, handshake, snapshot push |
| `crates/gated/src/lib.rs` | The service: per-user services behind the socket, `SO_PEERCRED` scoping, limits (decision 19) |
| `crates/gated/src/ruleset.rs` | nftables ruleset generator. Golden files in `tests/golden/` |
| `crates/gated/src/routing.rs`, `netlink.rs` | Per-route routing tables and `ip rule`s over netlink |
| `crates/gated/src/enforce.rs` | Applies both for all users, in a fail-closed order |
| `crates/gated/src/bootlock.rs` | The boot lock (`gated --boot-lock`, 8.1) |
| `crates/gated/src/tunnel.rs`, `genl.rs` | WireGuard tunnels over netlink |
| `crates/gated/src/ovpn.rs`, `tor.rs`, `spawn.rs` | OpenVPN and Tor routes: the processes gated starts, and how (decisions 13, 20) |
| `crates/gated/src/sysdns.rs` | The systemd-resolved bypass check and its fix (decision 16) |
| `crates/gated/src/watch.rs`, `apps.rs` | Which apps run (cgroup tree, inotify); desktop files read as their user |
| `crates/gated/src/stats.rs` | Throughput and data today from nft counters |
| `src-tauri/src/backend.rs` | Where commands go: gated over its socket, or the mock (`GATE_MOCK=1`) |
| `src-tauri/src/tray.rs`, `autostart.rs` | Tray (decision 17), start at login |
| `src/App.tsx`, `src/components/` | The window: status bar, route map, detail panel, dialogs |
| `packaging/` | Units, polkit policy, desktop file, package builds, dev installer |
| `dev/` | Manual check scripts and the VM check |
| `spikes/` | The early experiments; `FINDINGS.md` in each has the rules learned |

The backend owns all route and app state and pushes a full snapshot after
every change and once per second. The frontend owns only view state
(positions, selection, search); the layout is saved to
`~/.config/app.gate.desktop/layout.json`.
