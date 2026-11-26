# Gate — roadmap

From the phase 1 UI (mock backend) to a real, shippable per-app router, in small steps.

**How to work through it**

- One step at a time. Each step ends with something runnable or a passing test, and a commit. Tick the box in that commit.
- The app stays usable at every step. `MockDriver` remains available (a dev flag) until the real backend fully replaces it.
- **Verify** says how a step is checked. *Sandbox* means an unprivileged `unshare -rn` namespace, which can load real nftables rulesets, so no sudo is needed. *Manual* means you run something, usually with sudo.
- New design questions are decided before the step that needs them and recorded in `docs/decisions.md`, as for 1–10. They're marked ◆ below.
- Rules from the spikes (`spikes/netroute/FINDINGS.md`, `spikes/dnslan/FINDINGS.md`) are requirements, not suggestions.

Done so far: phase 1 UI, decisions 1–14, the netroute spike (15/15), the DNS/LAN spike (32/32) and phase 2.

---

## Phase 2 — `gated` skeleton (no networking yet)

Goal: the privileged helper exists, runs the engine, and the UI talks to it. Still mocked underneath.

- [x] **2.1 Cargo workspace.** Split `src-tauri` into crates: `gate-core` (model, engine, protocol; no Tauri), `gated` (daemon binary), and the app. *Verify:* `cargo test` passes and the app runs unchanged.
- [x] **2.2 IPC protocol.** Request/response messages plus a snapshot stream, as length-prefixed JSON over a Unix socket, with a protocol version in the handshake. *Verify:* round-trip unit tests for every message.
- [x] ◆ **2.3 Decide: who may talk to `gated`.** Decided (#11): any local user, scoped to their own state by `SO_PEERCRED`; configs sent as contents.
- [x] **2.4 `gated` serves the mock.** Move `MockDriver`, the ticker and the sample data into `gated`. It listens on the socket and applies 2.3. *Verify:* run it as your user on a dev socket path; a small CLI (`gatectl snapshot`) prints the state.
- [x] **2.5 The app becomes a client.** A `RemoteDriver` in the app connects to `gated`, forwards commands and relays snapshots. It reconnects when `gated` restarts, and the UI shows "Gate service not running". *Verify:* manual. Kill and restart `gated` while the app is open.
- [x] **2.6 Persistence.** `gated` saves routes, groups, assignments and settings to `/var/lib/gate/state.json` (dev: a local path) and loads them at start. Sample data is used only on first run. *Verify:* unit tests for load/save/migration; restart keeps your edits.
- [x] **2.7 systemd unit (dev install).** `gated.service`, a `just`/script recipe to install it locally, and the socket in `/run/gate/`. *Verify:* manual. `systemctl start gated`, then the app connects.

## Phase 3 — kernel enforcement, on fake tunnels

Goal: `gated` owns the real nftables ruleset and routing tables, proven against veth fake tunnels like the spikes. No VPN yet.

- [x] **3.1 Ruleset generator.** A pure function from state to nft script: the `inet gate` table, app→mark map, marking chain (DNS before the local return), DNS DNAT/drop, the multicast/broadcast drop for LAN Block, the 127/8 guard, and counters. *Verify:* golden-file tests, plus the sandbox loads every generated ruleset. Done in `crates/gated/src/ruleset.rs`; marks are `0x4761_<slot>`, and any Gate mark that isn't a live route is dropped.
- [x] **3.2 Route tables.** Per route: one table, `ip rule fwmark`, `default via <iface>` plus a `blackhole` default, an IPv6 blackhole, and LAN entries. Uses rtnetlink (no shelling out to `ip`). *Verify:* sandbox with veth pairs. Done in `crates/gated/src/routing.rs`: table number = the route's mark, rules at priority 9000, everything tagged `proto 71`; reconcile touches only Gate's tables and rules.
- [x] **3.3 Apply and reconcile.** Atomic apply (one `nft -f` transaction). On start, adopt or replace an existing `gate` table rather than failing. **Never remove rules on an unexpected exit**, only on explicit pause, quit or uninstall (decision 2). **Keep route slots stable** (persist the uid + route → slot table, never reuse a slot soon): conntrack keeps pinned connections' marks across gated restarts, so a slot that moved to another route would carry them there. *Verify:* sandbox: apply, change, re-apply, kill -9, restart. Done in `crates/gated/src/enforce.rs` behind `gated --enforce`; `gated --remove-rules` is the explicit removal. The installed unit gains `--enforce` together with `CAP_NET_ADMIN` and `AF_NETLINK` once there's something real to enforce (3.4/5.2). A "quit Gate" command (decision 2) doesn't exist yet: with several users, one user quitting can only switch off their own rules.
- [x] **3.4 Fake-tunnel driver.** A test driver whose "tunnels" are veth + namespace, as in the spikes, so phases 3–5 can be exercised end to end without a VPN. *Verify:* manual with sudo; the spikes' checks rewritten as an integration test. Built: `crates/gated/src/fake.rs` (`gated --enforce --fake-tunnels`, plus `--app-cgroup` standing in for phase 4), `tests/fake_tunnels.rs` (sandbox), and `sudo dev/fake-tunnel-check.sh` for the manual run (9/9 on the dev machine, 2026-11-25, alongside ufw).
- [x] **3.5 Statistics.** Real throughput and "data today" from per-route nft counters, replacing the mock's random rates. Every apply replaces the table, which resets its counters, so gated keeps running totals across applies. Done in `crates/gated/src/stats.rs`: totals fold in the old counters before each replacement; each tick reports the bytes since the last one, so "data today" counts every byte except the milliseconds of each replacement (~1–2% at 2 MB/s through two replacements in the test). *Verify:* the integration test transfers known bytes.

## Phase 4 — real app detection

Goal: Gate sees the apps you actually run, identified as in decision 1.

- [x] ◆ **4.1 Decide: how a system service watches the user's session.** Decided (#12): inotify on the cgroup tree (verified); replaces D-Bus watching.
- [x] **4.2 Unit name → app ID.** A pure parser for the decision 1 table (KDE `app-…@uuid.service`, GNOME scopes, Flatpak, services, `gate-…` scopes). *Verify:* unit tests from real unit names collected on your machine. Done in `crates/gate-core/src/units.rs`, with every unit on the dev machine as fixtures; found terminal scopes and D-Bus services, recorded in decision 1's addendum.
- [x] **4.3 Desktop file lookup.** Name, icon and freedesktop `Categories` from the desktop file ID, which feed category groups. *Verify:* unit tests with fixture desktop files. Done: parsing in `crates/gate-core/src/desktop.rs` (fixtures from the dev machine), lookup in `crates/gated/src/apps.rs`. Root reads user files, so ids are validated and each opened file must be a regular file owned by its directory's owner (a symlink to `/etc/shadow` is refused), opened non-blocking, at most 64 KB.
- [x] **4.4 Watch the cgroup tree.** inotify on `app.slice` / `system.slice` plus an initial listing (decision 12). On every start, re-add the map element with `destroy` + `add`, and rebuild the map atomically to drop stale elements (netroute rules 1–2). Do this with element updates, not a table replacement: replacements restart the traffic counters (3.5). A cgroup that vanishes before the apply makes nft reject the whole transaction: pass only live paths and retry without the ones that vanished. Paths with systemd `\xNN` escapes load fine (checked in 3.1). *Verify:* manual. Open and close Firefox and watch it appear. Terminal scopes (`Unit::Terminal`) map to their terminal's app: for kitty the pid is in the name; otherwise the parent of the scope's first process. D-Bus slices hold their service one level down, which the level-5 map entry for the slice covers. Built: `crates/gated/src/watch.rs` (listing + inotify, 1 s rescan as a safety net), app changes refill the maps in one transaction (flush + add) so the table and its counters stay, with a retry without cgroups that vanished meanwhile; `tests/watch.rs` (sandbox) and `sudo dev/app-watch-check.sh` (manual: 7/7 on the dev machine, 2026-11-25). An element whose cgroup is gone lists as a bare number in `nft list map`. System services aren't routed yet: one user's choice would affect every user, so that waits for a root-approved setting (decision 2, polkit).
- [x] **4.5 Real app list.** Replace the mock app list. Real running/stopped state. Newly seen apps appear unrouted (or routed by their group). Names and categories come from 4.3's lookup; the translated name needs the user's locale, which root can't see: have the app send it when it connects (fallback: `/etc/locale.conf`). The unit then needs `ProtectHome=read-only`. *Verify:* manual, plus checking the start-up race fails closed under Block. Built (decision 15): detected apps join the list (unrouted, or their group's route), names and categories from desktop files in the user's locale (sent in the handshake), plumbing under "Background apps", unnamed scopes listed only while running; with detection on, the first-run sample has no apps. `tests/watch.rs` measures the start-up window (cgroup → element) at about 25 ms; failing closed in it needs 6.1's drop of unmarked session traffic, so that check moved there. Manual: `sudo dev/app-list-check.sh` (5/5 on the dev machine, 2026-11-25; UI checked: names, Background apps, search, apps appear when opened).
- [x] **4.6 Icons in the UI.** App initials become real icons. *Verify:* manual. Built: gated passes each desktop file's `Icon=` on with the app (saved, so stopped apps keep it); the app, which runs as the user, looks it up in their icon theme per the freedesktop spec (`crates/gate-core/src/icons.rs`: kdeglobals `[Icons] Theme`, else GTK's `gtk-icon-theme-name`; then inherited themes, hicolor, loose files; PNG and SVG only, XPM can't be shown) and hands the UI a data URL (`app_icon`, cached). No icon, or none found: the initial, as before. On the dev machine 136 of 140 desktop files resolve; the other 4 ship no icon. Manual: `sudo dev/icons-check.sh` (4/4 on the dev machine, 2026-11-25, flatpak icons from the user's exports included; UI checked).

## Phase 5 — the first real tunnel: WireGuard

Goal: route a real app through a real WireGuard tunnel, with no leaks. **The first time Gate actually protects traffic.**

- [x] **5.1 Import a `.conf`.** Parse `[Interface]`/`[Peer]`, `DNS=` and `AllowedIPs`. Store keys root-only under `/var/lib/gate/`. The add-route dialog's Browse button works. *Verify:* parser unit tests, including malformed files. Built: `crates/gate-core/src/wgconf.rs` follows wg(8)/wg-quick(8) (case-insensitive names, `#` comments anywhere, repeated `Address`/`DNS`/`AllowedIPs` add up, canonical base64 keys); errors name the line and never quote a key; `PreUp`/`PostUp`/`PreDown`/`PostDown` are ignored with a note (Gate never runs commands from a config), as are `Table`/`SaveConfig`/`FwMark`; notes for AllowedIPs short of `0.0.0.0/0` + `::/0` and for no DNS. `AddRoute` carries the file's contents (decision 11); gated re-checks it, stores it as imported in `/var/lib/gate/<uid>/wg/<route>.conf` (0600, dir 0700, atomic) before the route appears, removes it with the route and prunes leftovers on start. The route card shows the file name; `DNS=` (or Proton's 10.2.0.1) becomes the tunnel DNS. Keys never reach snapshots or `Debug` output. The dialog's Browse reads the file in the app, previews endpoint/DNS/notes or the error, and Add stays off until the file checks out. Fake configs to try: `dev/sample-configs/`. Browse tried on the dev machine (2026-11-26, mock mode) with a real Proton config: picker, preview and the new route card work.
- [x] **5.2 Bring the interface up and down.** Kernel WireGuard over netlink. Interface `gate-<id>`, address, peer. **No routes in the main table**, only in the route's own table. `rp_filter=2` and `route_localnet=1` on it (spike rules). Reconcile routing on every link change: a re-created interface has a new index, and its `default dev` route has to be added again (the blackhole covers the gap). *Verify:* manual. The interface comes up and `wg show` has a handshake. Built: `crates/gated/src/tunnel.rs` (the driver for `--enforce`) and `genl.rs` (WireGuard's generic netlink, no wireguard-tools). Connect builds `gate-<slot>` fresh from the stored config (endpoint names resolved first, IPv4 preferred), sets addresses, MTU and the sysctls, brings it up and counts as Up only after the first handshake (10 s, else Down: "No answer from …"); a peer without `PersistentKeepalive` gets 25 s, which also starts that handshake. Addresses are added with `IFA_F_NOPREFIXROUTE`: without it the kernel puts the address's subnet (and for IPv6 even a /128) into the main table, which the first manual run caught. Half-built interfaces are removed. Disconnect deletes the interface; one that vanishes is "Connection lost". The tunnel's own UDP carries `TUNNEL_MARK` (0x47620000, its socket fwmark), which `mark_out` leaves alone: the socket belongs to gated's cgroup, so without it a gated started from an app's cgroup routed the tunnel into itself (found by the end-to-end test). Link changes wake the enforcer at once, so a re-created interface's new index gets its `default dev` back. Leftover `gate-*` WireGuard links go at start and with `--remove-rules`. `gated --wg-show` stands in for `wg show`; `gatectl send -` reads a command from stdin (a config import holds a key). Sandbox tests (`tests/wireguard.rs`): real handshakes against a server namespace, the driver's failures, and gated end to end (import over the socket, traffic through the tunnel, blocked, never direct, while the interface is re-created, disconnect, `--remove-rules`). Manual: `sudo dev/wireguard-check.sh <conf>` (12/12 on the dev machine with a Proton free config, 2026-11-26, after the prefix-route fix; handshake ~114 ms).
- [ ] **5.3 Health and status.** Handshake age plus a probe through the tunnel give Up/Down and latency. Feeds the engine's retry with backoff, switch-back window and on-demand logic (decisions 3–4). *Verify:* manual. Block the endpoint with a firewall rule; the card goes Down and the apps are blocked or use their fallback.
- [ ] **5.4 End-to-end leak check.** Route Firefox through it. Use a leak checklist: IP check sites, DNS leak test, WebRTC, IPv6, killing the tunnel mid-download. Write it as `docs/leak-checklist.md` for reuse. *Verify:* manual, checklist all green.
- [ ] **5.5 DNS for the route.** Tunnel DNS from `DNS=`, custom servers, and fail closed without one (decision 9, dnslan rules). *Verify:* DNS leak test site; the fake-tunnel integration test.
- [ ] **5.6 Local network Allow/Block.** LAN routes and the multicast drop, plus a netlink watcher that rewrites them when you change Wi-Fi network (decision 10). It produces the `LanNet` list `routing::desired` takes; Allow → Block already switches in place. *Verify:* manual. Print or ping the router under each mode; switch networks.

## Phase 6 — the full kill switch

Goal: decision 2 completely: crash, boot, pause.

- [ ] **6.1 Unrouted policy.** Block drops unmarked traffic from the user's session cgroups (never system services), so terminal scopes must already be mapped to their terminal (4.4); this also closes the start-up race (an app's traffic before its element exists, ~25 ms, 4.5), so check it here; Allow direct lets it through. *Verify:* fake-tunnel integration test plus manual.
- [ ] **6.2 Blocked attempts.** Per-app drop counters (or nft log to `gated`) feed "tried 2 min ago" and the flash. *Verify:* manual. `curl` from an unrouted terminal.
- [ ] **6.3 Pause and Always protected.** Pause removes routing except for locked apps. *Verify:* integration test.
- [ ] **6.4 Crash safety.** `kill -9 gated` keeps everything blocked; restart reconciles; the UI shows the service as down meanwhile. *Verify:* manual, scripted.
- [ ] **6.5 Boot lock.** An early unit loads the coarse lock ruleset (`meta skuid`) before networking; `gated` replaces it. *Verify:* manual reboot. Nothing leaves before `gated` is up.
- [ ] **6.6 `gate run`.** The CLI starts a command in its own `gate-<name>-<n>.scope` (decision 1). *Verify:* `gate run curl …` routes separately from the terminal.

## Phase 7 — more route types

- [ ] **7.1 Direct route,** real (marks to the main table, still counted). *Verify:* integration test.
- [ ] **7.2 OpenVPN.** Run `openvpn` with `route-nopull`, read pushed DNS and state from its management interface, auth errors vs network errors (decision 3). *Verify:* manual with a real profile.
- [x] ◆ **7.3 Decide: Tor mechanism.** Decided (#13): transparent proxy to gated's own instance of system tor.
- [ ] **7.4 Tor.** Per 7.3. *Verify:* check.torproject.org from a routed app; nothing else affected.
- [x] ◆ **7.5 Decide: Proton integration.** Decided (#14): import configs now, sign-in later.
- [ ] **7.6 Proton.** Per 7.5. *Verify:* manual.
- [ ] **7.7 IPv6 through tunnels.** Today IPv6 is blackholed per route. Route it where the tunnel supports it. *Verify:* needs an IPv6-capable network.

## Phase 8 — ship it

- [ ] **8.1 Background mode.** Tray icon; closing the window doesn't stop protection (`gated` keeps running anyway). *Verify:* manual on KDE.
- [ ] **8.2 First-run experience.** Explain the Block policy, import a first route, make sure locking yourself out is hard. *Verify:* manual on a fresh user.
- [ ] **8.3 Security review.** A threat model document, review of the socket protocol, input validation, file permissions and privileges (drop what `gated` doesn't need). *Verify:* `/security-review` plus a written review.
- [ ] **8.4 Packaging.** Arch `PKGBUILD` (app, `gated`, units, polkit), then `.deb`/`.rpm`. *Verify:* install on a clean VM.
- [ ] **8.5 User docs.** README for users, the leak checklist, troubleshooting. *Verify:* someone else follows them.

---

**Open questions:** none right now. 2.3, 4.1, 7.3 and 7.5 were decided on 2026-11-24 as decisions 11–14.
