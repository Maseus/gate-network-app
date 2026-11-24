# Gate — roadmap

From the phase 1 UI (mock backend) to a real, shippable per-app router, in small steps.

**How to work through it**

- One step at a time. Each step ends with something runnable or a passing test, and a commit. Tick the box in that commit.
- The app stays usable at every step. `MockDriver` remains available (a dev flag) until the real backend fully replaces it.
- **Verify** says how a step is checked. *Sandbox* means an unprivileged `unshare -rn` namespace, which can load real nftables rulesets, so no sudo is needed. *Manual* means you run something, usually with sudo.
- New design questions are decided before the step that needs them and recorded in `docs/decisions.md`, as for 1–10. They're marked ◆ below.
- Rules from the spikes (`spikes/netroute/FINDINGS.md`, `spikes/dnslan/FINDINGS.md`) are requirements, not suggestions.

Done so far: phase 1 UI, decisions 1–10, the netroute spike (15/15) and the DNS/LAN spike (32/32).

---

## Phase 2 — `gated` skeleton (no networking yet)

Goal: the privileged helper exists, runs the engine, and the UI talks to it. Still mocked underneath.

- [ ] **2.1 Cargo workspace.** Split `src-tauri` into crates: `gate-core` (model, engine, protocol; no Tauri), `gated` (daemon binary), and the app. *Verify:* `cargo test` passes and the app runs unchanged.
- [ ] **2.2 IPC protocol.** Request/response messages plus a snapshot stream, as length-prefixed JSON over a Unix socket, with a protocol version in the handshake. *Verify:* round-trip unit tests for every message.
- [ ] ◆ **2.3 Decide: who may talk to `gated`.** Socket path and permissions, peer checks with `SO_PEERCRED`, and which commands an unprivileged user may send.
- [ ] **2.4 `gated` serves the mock.** Move `MockDriver`, the ticker and the sample data into `gated`. It listens on the socket and applies 2.3. *Verify:* run it as your user on a dev socket path; a small CLI (`gatectl snapshot`) prints the state.
- [ ] **2.5 The app becomes a client.** A `RemoteDriver` in the app connects to `gated`, forwards commands and relays snapshots. It reconnects when `gated` restarts, and the UI shows "Gate service not running". *Verify:* manual. Kill and restart `gated` while the app is open.
- [ ] **2.6 Persistence.** `gated` saves routes, groups, assignments and settings to `/var/lib/gate/state.json` (dev: a local path) and loads them at start. Sample data is used only on first run. *Verify:* unit tests for load/save/migration; restart keeps your edits.
- [ ] **2.7 systemd unit (dev install).** `gated.service`, a `just`/script recipe to install it locally, and the socket in `/run/gate/`. *Verify:* manual. `systemctl start gated`, then the app connects.

## Phase 3 — kernel enforcement, on fake tunnels

Goal: `gated` owns the real nftables ruleset and routing tables, proven against veth fake tunnels like the spikes. No VPN yet.

- [ ] **3.1 Ruleset generator.** A pure function from state to nft script: the `inet gate` table, app→mark map, marking chain (DNS before the local return), DNS DNAT/drop, the multicast/broadcast drop for LAN Block, the 127/8 guard, and counters. *Verify:* golden-file tests, plus the sandbox loads every generated ruleset.
- [ ] **3.2 Route tables.** Per route: one table, `ip rule fwmark`, `default via <iface>` plus a `blackhole` default, an IPv6 blackhole, and LAN entries. Uses rtnetlink (no shelling out to `ip`). *Verify:* sandbox with veth pairs.
- [ ] **3.3 Apply and reconcile.** Atomic apply (one `nft -f` transaction). On start, adopt or replace an existing `gate` table rather than failing. **Never remove rules on an unexpected exit**, only on explicit pause, quit or uninstall (decision 2). *Verify:* sandbox: apply, change, re-apply, kill -9, restart.
- [ ] **3.4 Fake-tunnel driver.** A test driver whose "tunnels" are veth + namespace, as in the spikes, so phases 3–5 can be exercised end to end without a VPN. *Verify:* manual with sudo; the spikes' checks rewritten as an integration test.
- [ ] **3.5 Statistics.** Real throughput and "data today" from per-route nft counters, replacing the mock's random rates. *Verify:* the integration test transfers known bytes.

## Phase 4 — real app detection

Goal: Gate sees the apps you actually run, identified as in decision 1.

- [ ] ◆ **4.1 Decide: how a system service watches the user's session.** `gated` is a system service, but app units live in your *user* systemd manager. Options: a small per-user agent that reports to `gated`, the UI doing detection, or `gated` joining each user's bus. This needs care because a lying reporter could misroute apps.
- [ ] **4.2 Unit name → app ID.** A pure parser for the decision 1 table (KDE `app-…@uuid.service`, GNOME scopes, Flatpak, services, `gate-…` scopes). *Verify:* unit tests from real unit names collected on your machine.
- [ ] **4.3 Desktop file lookup.** Name, icon and freedesktop `Categories` from the desktop file ID, which feed category groups. *Verify:* unit tests with fixture desktop files.
- [ ] **4.4 Watch units over D-Bus.** `UnitNew` / `UnitRemoved` plus an initial listing (zbus). On every start, re-add the map element with `destroy` + `add`, and rebuild the map atomically to drop stale elements (netroute rules 1–2). *Verify:* manual. Open and close Firefox and watch it appear.
- [ ] **4.5 Real app list.** Replace the mock app list. Real running/stopped state. Newly seen apps appear unrouted (or routed by their group). *Verify:* manual, plus checking the start-up race fails closed under Block.
- [ ] **4.6 Icons in the UI.** App initials become real icons. *Verify:* manual.

## Phase 5 — the first real tunnel: WireGuard

Goal: route a real app through a real WireGuard tunnel, with no leaks. **The first time Gate actually protects traffic.**

- [ ] **5.1 Import a `.conf`.** Parse `[Interface]`/`[Peer]`, `DNS=` and `AllowedIPs`. Store keys root-only under `/var/lib/gate/`. The add-route dialog's Browse button works. *Verify:* parser unit tests, including malformed files.
- [ ] **5.2 Bring the interface up and down.** Kernel WireGuard over netlink. Interface `gate-<id>`, address, peer. **No routes in the main table**, only in the route's own table. `rp_filter=2` and `route_localnet=1` on it (spike rules). *Verify:* manual. The interface comes up and `wg show` has a handshake.
- [ ] **5.3 Health and status.** Handshake age plus a probe through the tunnel give Up/Down and latency. Feeds the engine's retry with backoff, switch-back window and on-demand logic (decisions 3–4). *Verify:* manual. Block the endpoint with a firewall rule; the card goes Down and the apps are blocked or use their fallback.
- [ ] **5.4 End-to-end leak check.** Route Firefox through it. Use a leak checklist: IP check sites, DNS leak test, WebRTC, IPv6, killing the tunnel mid-download. Write it as `docs/leak-checklist.md` for reuse. *Verify:* manual, checklist all green.
- [ ] **5.5 DNS for the route.** Tunnel DNS from `DNS=`, custom servers, and fail closed without one (decision 9, dnslan rules). *Verify:* DNS leak test site; the fake-tunnel integration test.
- [ ] **5.6 Local network Allow/Block.** LAN routes and the multicast drop, plus a netlink watcher that rewrites them when you change Wi-Fi network (decision 10). *Verify:* manual. Print or ping the router under each mode; switch networks.

## Phase 6 — the full kill switch

Goal: decision 2 completely: crash, boot, pause.

- [ ] **6.1 Unrouted policy.** Block drops unmarked traffic from the user's session cgroups (never system services); Allow direct lets it through. *Verify:* fake-tunnel integration test plus manual.
- [ ] **6.2 Blocked attempts.** Per-app drop counters (or nft log to `gated`) feed "tried 2 min ago" and the flash. *Verify:* manual. `curl` from an unrouted terminal.
- [ ] **6.3 Pause and Always protected.** Pause removes routing except for locked apps. *Verify:* integration test.
- [ ] **6.4 Crash safety.** `kill -9 gated` keeps everything blocked; restart reconciles; the UI shows the service as down meanwhile. *Verify:* manual, scripted.
- [ ] **6.5 Boot lock.** An early unit loads the coarse lock ruleset (`meta skuid`) before networking; `gated` replaces it. *Verify:* manual reboot. Nothing leaves before `gated` is up.
- [ ] **6.6 `gate run`.** The CLI starts a command in its own `gate-<name>-<n>.scope` (decision 1). *Verify:* `gate run curl …` routes separately from the terminal.

## Phase 7 — more route types

- [ ] **7.1 Direct route,** real (marks to the main table, still counted). *Verify:* integration test.
- [ ] **7.2 OpenVPN.** Run `openvpn` with `route-nopull`, read pushed DNS and state from its management interface, auth errors vs network errors (decision 3). *Verify:* manual with a real profile.
- [ ] ◆ **7.3 Decide: Tor mechanism.** Tor isn't a network interface: a transparent proxy (DNAT to TransPort/DNSPort) or tun2socks. Also bundled tor or system tor.
- [ ] **7.4 Tor.** Per 7.3. *Verify:* check.torproject.org from a routed app; nothing else affected.
- [ ] ◆ **7.5 Decide: Proton integration.** Import Proton's WireGuard configs (no new code), or sign in through their API (server list, "Fastest").
- [ ] **7.6 Proton.** Per 7.5. *Verify:* manual.
- [ ] **7.7 IPv6 through tunnels.** Today IPv6 is blackholed per route. Route it where the tunnel supports it. *Verify:* needs an IPv6-capable network.

## Phase 8 — ship it

- [ ] **8.1 Background mode.** Tray icon; closing the window doesn't stop protection (`gated` keeps running anyway). *Verify:* manual on KDE.
- [ ] **8.2 First-run experience.** Explain the Block policy, import a first route, make sure locking yourself out is hard. *Verify:* manual on a fresh user.
- [ ] **8.3 Security review.** A threat model document, review of the socket protocol, input validation, file permissions and privileges (drop what `gated` doesn't need). *Verify:* `/security-review` plus a written review.
- [ ] **8.4 Packaging.** Arch `PKGBUILD` (app, `gated`, units, polkit), then `.deb`/`.rpm`. *Verify:* install on a clean VM.
- [ ] **8.5 User docs.** README for users, the leak checklist, troubleshooting. *Verify:* someone else follows them.

---

**Open questions so far** (each is decided at its ◆ step): 2.3 socket access, 4.1 session watching, 7.3 Tor mechanism, 7.5 Proton integration.
