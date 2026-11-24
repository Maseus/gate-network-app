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
npm run tauri dev        # app with hot reload
npm run typecheck        # frontend types
cargo test --workspace   # routing-rule tests
cargo run -p gated       # the privileged helper (a stub until roadmap 2.4)
npm run tauri build      # .deb / .rpm / AppImage
```

## Layout

| Path | What |
| --- | --- |
| `crates/gate-core/src/model.rs` | Data model (Route, App, Layout, Snapshot), shared with the UI as JSON |
| `crates/gate-core/src/engine.rs` | Routing rules: group precedence, fallbacks, loop prevention, retry backoff, switch-back window, on-demand connect/disconnect (`plan`). Unit-tested |
| `crates/gate-core/src/driver.rs` | `Driver` trait, the seam to the OS. `MockDriver` fakes connects (the work VPN is flaky on purpose), throughput, blocked attempts, apps starting and stopping |
| `crates/gate-core/src/sample.rs` | Sample data |
| `crates/gate-core/src/protocol.rs` | App ↔ gated protocol: length-prefixed JSON frames, handshake, commands, replies, snapshot push |
| `crates/gated/` | The privileged helper (decision 2); a stub until roadmap 2.4 |
| `src-tauri/src/lib.rs` | Tauri commands, 1 s ticker that runs the engine's plan, layout file |
| `src/App.tsx` | Status bar, toolbar, UI state, layout persistence |
| `src/components/RouteMap.tsx` | The map: zoom/pan view, nodes, lines, pills, dragging, app and group drag and drop |
| `src/components/DetailPanel.tsx` | Route / Blocked detail panel: Connect setting, fallback, groups, per-app route and lock |
| `src/components/GroupsDialog.tsx` | Group order, assignment, and manual group membership |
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
