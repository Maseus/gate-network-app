# Gate

Desktop connection manager that sends each app's traffic down a route of its
choice (direct, WireGuard, OpenVPN, Proton, Tor). Design spec:
[`Gate — design handoff.md`](./Gate%20—%20design%20handoff.md).

**Status:** phase 1. The real route-map UI runs against a **mocked network
backend**, and implements every decision in [`docs/decisions.md`](docs/decisions.md)
(app identity, Always protected, retry with backoff and a 10 s switch-back,
connect on demand, groups, zoom/pan, per-route DNS and local-network settings).
No traffic is actually routed yet. Linux only.

## Setup (Arch)

```sh
sudo pacman -S --needed rustup nodejs npm webkit2gtk-4.1 base-devel \
  curl wget file openssl appmenu-gtk-module libappindicator-gtk3 librsvg
rustup default stable
npm install
```

## Run

```sh
npm run tauri dev        # app with hot reload; connects to gated (below)
GATE_MOCK=1 npm run tauri dev   # app on its built-in mock, no gated needed
npm run typecheck        # frontend types
cargo test --workspace   # engine, protocol and gated tests
npm run tauri build      # .deb / .rpm / AppImage
npx tauri build --no-bundle      # just target/release/gate-app (frontend built in)
```

The app is a client of `gated`, the privileged helper, which serves a mocked
Gate for now. Until `gated` is reachable the window shows "Gate service isn't
running" and keeps retrying. In development, run `gated` as yourself on a
socket in your runtime directory (no sudo), with the same `GATE_SOCKET` for
the app:

```sh
export GATE_SOCKET=$XDG_RUNTIME_DIR/gated-dev.sock
export GATE_STATE_DIR=$HOME/.local/state/gate-dev   # settings survive restarts
cargo run -p gated                                   # in one terminal
cargo run -q -p gated --bin gatectl status           # routes and apps
cargo run -q -p gated --bin gatectl watch            # live snapshots
cargo run -q -p gated --bin gatectl json             # the full snapshot as JSON
cargo run -q -p gated --bin gatectl send '{"cmd":"disconnect","id":"r2"}'
```

### Install gated as a system service (development)

```sh
cargo build --release -p gated          # as yourself
sudo packaging/dev-install.sh           # installs to /usr/local/bin + /etc/systemd/system, starts it
sudo packaging/dev-install.sh --enable  # same, and start at boot
sudo packaging/dev-install.sh uninstall [--purge]
```

Once it's running, the app and `gatectl` find it at `/run/gate/gated.sock`
with no environment variables. Settings live in `/var/lib/gate/<uid>/`
(root-only). Settings from a `GATE_STATE_DIR` dev run are not copied over.
The unit (`packaging/systemd/gated.service`) runs without any capabilities
for now; later phases add only what they need.

### Enforcing (kernel rules)

`gated --enforce` keeps an nftables table (`inet gate`) and per-route routing
tables in line with every user's settings. It needs `CAP_NET_ADMIN`, so the
installed unit doesn't pass it yet. Rules stay in place when gated stops or
crashes (fail closed, decision 2). `gated --remove-rules` takes them out, and
uninstall runs it. The tests exercise all of this without sudo, in
unprivileged namespaces (`GATE_REQUIRE_SANDBOX=1` makes them fail rather
than skip where those aren't available).

With `--enforce`, the app list is the machine's: apps appear as their cgroups do (inotify), named from their desktop files, with daemons and services under "Background apps" (decision 15). `sudo dev/app-watch-check.sh` and `sudo dev/app-list-check.sh` check this on your session. Icons come from your icon theme (KDE's or GTK's setting, then what it inherits, then hicolor); `cargo run -p gate-core --example icons` shows what it finds, and `sudo dev/icons-check.sh` checks them in the app.

With `--enforce`, WireGuard and Proton routes are real tunnels: kernel
WireGuard, configured over netlink from the imported `.conf` (no
wireguard-tools needed). A route is Up once the server has answered the
handshake; after that a probe through the tunnel every 5 s gives the
latency, and 15 s without a sign of life takes it Down (it retries).
Each route's Local network setting (Allow/Block) follows the networks the
machine is on as you change Wi-Fi.

`gate run CMD…` runs a command as its own app (`cli:<name>`) instead of
as part of the terminal, so it can have a route of its own; the choice
sticks for every later run. `alias curl='gate run curl'` makes it automatic. `gated --wg-show gate-0001` shows a tunnel like `wg show` does,
without private keys. `sudo dev/wireguard-check.sh PATH/TO.conf` brings
your own config up and down without routing any app through it.

For tests, `--fake-tunnels` gives every tunnel route a fake far end
instead: a network namespace behind a veth pair that answers HTTP and DNS
with its own name, and dies with gated. `--app-cgroup APP_ID=PATH` maps an
app to a cgroup by hand. `sudo dev/fake-tunnel-check.sh` runs the whole
thing on this machine for one test scope, and cleans up after.

## Layout

| Path | What |
| --- | --- |
| `crates/gate-core/src/model.rs` | Data model (Route, App, Layout, Snapshot), shared with the UI as JSON |
| `crates/gate-core/src/engine.rs` | Routing rules: group precedence, fallbacks, loop prevention, retry backoff, switch-back window, on-demand connect/disconnect (`plan`). Unit-tested |
| `crates/gate-core/src/driver.rs` | `Driver` trait, the seam to the OS. `MockDriver` fakes connects (the work VPN is flaky on purpose), throughput, blocked attempts, apps starting and stopping |
| `crates/gate-core/src/sample.rs` | Sample data |
| `crates/gate-core/src/service.rs` | One user's running Gate: engine + driver + subscribers; handles protocol commands and the 1 s tick. Used by gated and, for now, in-process by the app |
| `crates/gate-core/src/state.rs` | What gated saves per user (settings only, versioned) and the atomic, `0600` state file; damaged or newer files are moved aside. Imported configs (`<uid>/wg/<route>.conf`, root-only, removed with their route) |
| `crates/gate-core/src/wgconf.rs` | WireGuard `.conf` parser (wg-quick format): errors name the line, scripts are ignored, keys never printed |
| `crates/gate-core/src/icons.rs` | Icon theme lookup (freedesktop spec) for app icons, run by the app as the user |
| `crates/gate-core/src/units.rs` | systemd unit name → app (decision 1 and its addendum): desktop apps, Flatpaks, services, `gate run`, terminal scopes, D-Bus services |
| `crates/gate-core/src/desktop.rs` | Desktop entry parsing: name (by locale), icon, categories |
| `crates/gate-core/src/client.rs` | Blocking client for gated's socket (handshake, request/reply by id, snapshot callback) |
| `crates/gate-core/src/protocol.rs` | App ↔ gated protocol: length-prefixed JSON frames, handshake, commands, replies, snapshot push |
| `packaging/` | systemd unit for gated and the dev install script |
| `crates/gated/` | The privileged helper (decision 2): per-user services behind a Unix socket, `SO_PEERCRED` scoping (decision 11). Mock backend for now. Also `gatectl` |
| `crates/gated/src/ruleset.rs` | nftables ruleset generator: cgroup → mark maps, DNS redirect, LAN/multicast and stale-mark drops, counters. Golden files in `tests/golden/` |
| `crates/gated/src/routing.rs` | Per-route routing tables and `ip rule`s, reconciled over netlink (`netlink.rs`) |
| `crates/gated/src/enforce.rs` | Applies both for all users, in a fail-closed order; stable route slots in `slots.json` |
| `crates/gated/src/stats.rs` | Throughput and data today from the per-route nft counters, kept across table replacements |
| `crates/gated/src/apps.rs` | Finds a user's desktop files safely as root (validated ids, owner checks, no FIFOs, size cap) |
| `crates/gated/src/watch.rs` | Which apps run, from the cgroup tree: listing, inotify, terminal scopes resolved through `/proc` |
| `crates/gated/src/tunnel.rs` | Real tunnels (5.2): builds `gate-<slot>` from the imported config, waits for the handshake, tears it down; removes leftovers |
| `crates/gated/src/genl.rs` | WireGuard's generic netlink interface (set/get device), hand-rolled; keys only go to the kernel |
| `crates/gated/src/fake.rs` | Fake tunnels for tests (`--fake-tunnels`): far ends in their own network namespaces |
| `src-tauri/src/lib.rs` | Tauri commands (each becomes a protocol command, sent off the UI thread), layout file |
| `src-tauri/src/backend.rs` | Where commands go: gated over its socket (reconnects on its own), or the in-process mock (`GATE_MOCK=1`) |
| `src-tauri/src/tray.rs` | Tray icon (decision 17): state and icon look from the snapshot, menu with Gate on, hide on close, one-time notice |
| `src-tauri/src/autostart.rs` | Start at login: the XDG autostart entry (`--hidden`), the user's over a system one |
| `src/components/ServiceDown.tsx` | Shown until the app has heard from gated |
| `src/App.tsx` | Status bar, toolbar, UI state, layout persistence |
| `src/components/RouteMap.tsx` | The map: zoom/pan view, nodes, lines, pills, dragging, app and group drag and drop |
| `src/components/DetailPanel.tsx` | Route / Blocked detail panel: Connect setting, fallback, groups, per-app route and lock |
| `src/components/GroupsDialog.tsx` | Group order, assignment, and manual group membership |
| `src/components/AddRouteDialog.tsx` | New route; WireGuard and Proton import a `.conf` (checked locally first, then sent as contents). `dev/sample-configs/` has fake ones to try |
| `src/useFocusTrap.ts` | Focus trap for the modal dialogs |
| `src/logic.ts` | Geometry, tidy, fit/zoom maths, status text, formatting |

The backend owns all route/app state and pushes a full `gate:snapshot` event
after every change and once per second. The frontend owns only view state
(positions, selection, search). The layout is saved to
`~/.config/app.gate.desktop/layout.json`.

## Roadmap

The step-by-step plan is in [`docs/roadmap.md`](docs/roadmap.md).

## Next: the real driver

Replace `MockDriver` with the client side of a privileged `gated` helper
(decision 2): nftables cgroup marks, a policy-routing table per route with a
blackhole default, and the tunnels themselves. `spikes/netroute/FINDINGS.md`
and `spikes/dnslan/FINDINGS.md` have the rules learned from the two spikes.
