# Gate — decisions

Answers to the open questions in the design handoff, decided one at a time.

## 1. How apps are identified and detected (2026-11-20)

**Decision:** an app is identified by its **systemd unit**, normalised to an app ID:

| Unit | App ID |
| --- | --- |
| `app-org.mozilla.firefox@<uuid>.service` (KDE) / `app-gnome-firefox-<pid>.scope` (GNOME) | `org.mozilla.firefox` (desktop file ID) |
| `app-flatpak-<id>-<n>.scope` | `<id>` |
| `syncthing.service` (user) / `docker.service` (system) | unit name |
| `gate-<name>-<n>.scope` (from `gate run`) | `cli:<name>` |

- **Enforcement:** nftables matches the socket's cgroup v2, sets a fwmark per route, and policy routing sends each mark to that route's table. The kernel can't match executable paths, so Gate never routes by exe.
- **Detection:** ~~watch the systemd user (and system) manager over D-Bus (`UnitNew` / `UnitRemoved`).~~ Replaced by decision 12: watch the cgroup tree. An app Gate hasn't seen before appears unrouted.
- **Race:** a new app can open sockets before its rule exists. Under the Block policy that traffic is dropped, not leaked (fail closed). Under Allow direct it goes out direct, which is what that policy means anyway.
- **CLI tools** run in the terminal's scope, so by default they share the terminal's route. `gate run <cmd>` starts a command in its own `gate-<name>-<n>.scope` so it can have its own route. Shell aliases (`alias curl='gate run curl'`) make this invisible.

**Rejected:**
- **Executable path:** it needs PIDs moved into cgroups after they start, which leaves a window where traffic leaks via the parent's route, or eBPF.
- **eBPF exe matching for CLI tools:** too much engineering cost for now.

**Model impact:** `App` gains `appId` (stable identity) and a `kind` (`desktop` | `flatpak` | `service` | `cli`). `id` stays as Gate's internal key.

**Addendum (2026-11-25, roadmap 4.2), from the units on the dev machine:**

- **Terminals put shells in their own scopes**, not in the terminal's unit: kitty uses `kitty-<pid>-<n>.scope` (one per window), VTE terminals `vte-spawn-<uuid>.scope`, tmux `tmux-spawn-<uuid>.scope`. These belong to the terminal's app, so "CLI tools share the terminal's route" still holds. gated resolves which terminal by process (4.4). Without this, every terminal shell would count as an unknown app and be blocked under Block (6.1).
- **D-Bus activated services** (`app-dbus\x2d:1.2\x2d<bus name>.slice`, and `system-dbus…` for system ones) are services identified by bus name, e.g. `org.kde.kwalletd6`.
- **Other scopes** (`systemd-run --user --scope`, `run-r….scope`) are CLI apps identified by unit name.
- **Ignored:** slices that only group other units, sockets, mounts, swap, and `gated.service` itself.
- Parser: `crates/gate-core/src/units.rs`.

**Addendum (2026-12-18): a template service's instances are one app.** `<name>@<instance>.service` is the app `<name>@.service`, whatever the instance. KDE's crash handler (`drkonqi-coredump-launcher@<n>-<pid>-….service`) starts under a new name for every crash, and each was saved as an app of its own: 107 of the dev machine's 201, growing without end. All instances share one route. The cost: a user service with meaningful instances (one per account, say) can't have a route for each. Instances saved before are merged when the state loads; where their choices differ, the one that can leak least wins (protected if any was; a tunnel over Direct over no choice).

## 2. Kill-switch guarantee: crash, boot, pause (2026-11-20)

**Decisions:**

- **Crash: fail closed.** Enforcement lives in the kernel (nftables + policy routing), owned by a small privileged helper (`gated`, a system service), not by the UI. Every route table ends in a `blackhole` default, so a dead tunnel drops traffic rather than falling through to the main table. Neither the helper nor the UI removes rules on an unexpected exit. Only an explicit pause, quit or uninstall does.
- **Boot: block until Gate starts.** An early systemd unit loads a minimal lock ruleset before the network comes up. `gated` replaces it with the real ruleset once it is running.
- **Pause: unmanaged, except locked apps.** Pausing removes routing for everything except apps marked **Always protected**, which stay blocked while Gate is paused.

**Consequences (confirmed):**

- **The boot lock is coarser than the running rules.** nftables can only match a cgroup that already exists, and per-app cgroups don't exist at boot. The lock therefore blocks the whole user's traffic (`meta skuid <uid>`) until `gated` installs per-app rules, normally a second or two after login.
- **Gate manages the user's session by default.** System services (NetworkManager, resolved, …) are never subject to the Block policy, or the OS would break. A system service such as `docker.service` is managed only when explicitly added to a route.
- **Two processes:** the unprivileged Tauri UI talks to `gated` over a Unix socket / D-Bus. In the code, the `Driver` trait becomes the client side of that connection.

**Model impact:** `App` gains `locked: bool` ("Always protected"). The panel needs a per-app lock toggle, and the paused status line should read e.g. "All traffic passes unmanaged · 2 protected apps stay blocked".

## 3. Auto-retry and switching back from a fallback (2026-11-20)

**Decisions:**

- **Retry with backoff, for network errors only.** Timeouts, unreachable servers and lost connections retry after 2 s, 4 s, 8 s, … up to a 5 min cap. The card reads "Down · retrying in 30s", and Retry in the panel tries now and resets the backoff. Auth and config errors (bad credentials, broken profile) never retry on their own: they stay Down until the user acts, so repeated bad logins can't lock the account.
- **Switch back after 10 s stable, new connections only.** A route that comes back Up must stay Up for 10 s before Gate sends traffic to it again, so a flapping route doesn't bounce apps. After that, *new* connections use it. Existing connections stay pinned to the fallback until they close (conntrack mark), so calls, downloads and SSH sessions aren't cut off mid-stream.

**Consequences:**

- During the 10 s window the route is Up but not yet carrying traffic. `resolve()` must treat it as not usable, and the card shows "Up · switching back in 8s".
- If a fallback goes down while it still holds pinned connections, those connections die. That's correct: they are never re-routed to anything else, so nothing leaks.

**Model impact:** `Route` gains `errorKind` (`network` | `auth` | `config`), `retryAt` (time or null) and `upSince` (time or null).

## 4. Connecting on demand (2026-11-20)

**Decisions:**

- Each route has a **Connect** setting:
  - **Always:** kept up while Gate runs, and reconnected at start.
  - **On demand** (default for new routes): connects when one of its apps starts, and disconnects after 5 min with none of its apps running.
  - **Manual:** connects only when the user presses Connect.
- **Disconnect is sticky.** Pressing Disconnect puts the route in a user-Off state, whatever its setting, until the user presses Connect. Gate never overrides a deliberate disconnect.
- **Held while connecting.** While an on-demand route connects for an app, that app's traffic is held (blocked), not sent to the fallback, so the app ends up on the route the user chose. The card reads "Connecting for Firefox…".

**Interactions with earlier decisions:**

- **Failed on-demand connect:** the route goes Down and decision 3 applies. Its apps use the fallback (or are blocked), and network errors retry with backoff.
- **The 10 s stability window doesn't apply** to a first on-demand connect, because apps were held rather than moved, so there is nothing to switch back from.
- **"Off" now has two causes**, which the UI must tell apart: *Off · disconnected by you* (stays off) and *Idle · connects on demand* (no apps running right now).

**Model impact:** `Route` gains `connect` (`always` | `demand` | `manual`) and `userOff: bool`. The status `idle` splits into user-off vs waiting-on-demand, shown differently on the card.

## 5. Layout storage and window resizing (2026-11-20)

**Decisions:**

- **Storage: per machine,** as plain JSON at `~/.config/<app id>/layout.json`. Phase 1 already does this. No sync; anyone who wants it can sync the folder themselves.
- **Resizing: fixed positions plus zoom to fit.** Positions are stored in map units (pixels at 100% zoom) and never change when the window does. If the layout's extent (cards *and* their app lists) is bigger than the window, the map zooms out to fit. A larger window just adds space; the map never zooms above 100%.

**Details:**

- **Zoom is frozen during a drag** and refitted on drop, so dragging a card toward the edge doesn't make the map shrink under the pointer. Drag deltas are divided by the zoom.
- **Nodes are no longer clamped to the window.** The only limit is the top-left origin (x, y ≥ the node's half size), so the world grows to the right and down.
- **Tidy and Reset** lay out for the current window at 100% zoom.
- This replaces phase 1's display clamping (`shown` in `App.tsx`). Question 8 (manual zoom/pan) builds on the same view transform.

## 6. Groups of apps (2026-11-20)

**Decisions:**

- **Category groups** are built in and come from the desktop file's freedesktop `Categories` (Browsers = `WebBrowser`, Games = `Game`, Chat = `Chat`/`InstantMessaging`, Development, …). Membership updates by itself as apps are installed.
- **Manual groups** are user-made lists of app IDs. They are the only option for CLI tools (`cli:<name>`) and services, which have no categories.
- A group is assigned to a route the same way an app is, by drag or by the panel's "Move to" dropdown.

**Precedence** (first match wins):

1. The app's own assignment.
2. Its groups, in the order they are listed. The user can reorder them.
3. The unrouted policy.

The panel says which rule applied, e.g. "via group Browsers". Moving a single app out of a group's route creates a per-app override; "Reset to group" clears it.

**Why:** new apps that match a group are routed automatically instead of arriving as Blocked.

**Not doing:** matching by folder. Under decision 1 there is no exe path to match on.

**Model impact:** a new `Group` (`id`, `name`, `kind`: `category` | `manual`, `match`: category list or app IDs, `routeId`, `order`). `App.routeId` becomes an optional override; an app's effective route is derived. On the map, a group shows as an expandable row ("Browsers · 3 apps") in its route's app list and can be dragged like an app.

## 7. Keyboard path for the main node, and panel focus (2026-11-20)

**Decision:** keep what phase 1 built. The user deferred to the recommendation.

- **Main node:** a real button; the arrow keys move it one grid step, like route cards.
- **Panel focus:** opening the detail panel moves focus into it; closing it (×, Esc, or clicking the card again) returns focus to where it was.
- **No focus trap.** The panel is not modal: the map stays usable beside it, and trapping focus would cut keyboard users off from the map. The add-route dialog *is* modal and should trap focus. Phase 1 doesn't do that yet; it's a to-do.
- **Moving by keyboard:** apps and groups move through the panel's "Move to" dropdowns. Dragging stays mouse-only.

## 8. Large setups (2026-11-20)

**Decision: zoom, pan, and a Tidy that scales.** This builds on decision 5's view transform.

- **Zoom** runs from 25% to 100%, with Ctrl+wheel, pinch, toolbar − / + buttons, and Ctrl+− / Ctrl+= / Ctrl+0. A **Fit** button (and Ctrl+0) returns to zoom-to-fit.
- **Pan** by dragging empty map, Space+drag, or the scroll wheel / touchpad. Arrow keys still move the focused card, not the view.
- **Tidy** picks a column count from the number of routes (`max(4, ceil(sqrt(n × 1.6)))`), keeps the main node at the top centre, lets the world grow as needed, then fits.
- **Saved:** positions, as before. Zoom and pan are view state and reset to Fit on launch.

**Still open:** line pills overlapping cards when nodes sit close together (a known gap). At small zoom this gets worse. The likely fix is to hide pills below ~50% zoom, since the lines' thickness and dash still carry the information.

## 9. DNS for routed apps (2026-11-24)

**Problem:** on systems using the systemd-resolved stub (`127.0.0.53`), apps send their lookups to resolved, which makes the real query from its own (unmanaged) system service. A tunnelled app's lookups would go out direct, so the ISP sees every domain it visits. Resolved's per-link DNS can't fix this: it picks a server by domain name, not by which app asked.

**Decision: redirect per route.** gated rewrites a routed app's DNS (port 53, TCP and UDP, to the stub or anywhere else) to that route's own DNS server, so lookups travel with the app through its tunnel.

- **Each route has a DNS setting:**
  - **Tunnel's own** (default): WireGuard `DNS=`, the server OpenVPN pushes, Proton's internal resolver, Tor's `DNSPort`.
  - **Custom:** an address the user enters.
  - The Direct route keeps **system DNS** (no rewrite).
- **No server, no lookups.** A tunnel that provides no DNS server and has no custom one gets its lookups blocked (fail closed), and the panel asks for a server.
- **Follows the app's actual route.** The rewrite is keyed on the packet's mark, and the mark is whatever route the app is on right now. During a fallback, lookups use the fallback route's DNS. Blocked and held apps get no DNS.
- **Unrouted apps** follow the policy: no DNS under Block, system DNS under Allow direct.
- **DNS over HTTPS / TLS** inside apps (e.g. Firefox DoH) is ordinary traffic and is routed with the app.

**Mechanism:** `nat` `output` chain, `meta mark 0x10N th dport 53 dnat to <server>` (IPv4 and IPv6). It runs after the `route` chain that sets the mark. The DNAT gives the packet a non-local destination, so it is re-routed by its mark into the tunnel.

**Consequences:**

- **The local exemption must not swallow DNS.** The spike's marking chain returns early for local destinations (`fib daddr type local return`), which includes the stub. Port 53 has to be marked *before* that return. Verified in `spikes/dnslan`.
- **Stub redirects need `route_localnet=1` on tunnel interfaces** (verified). Without it, the kernel refuses to send the lookup's loopback source (`127.0.0.1`) out a real device. The setting would let a tunnel peer reach local-only services, so gated pairs it with a guard: drop anything arriving on a tunnel addressed to `127.0.0.0/8`, at `raw` priority before conntrack. Real replies are unaffected; a forged packet was dropped in the spike.
- **`.local` names:** routed apps can't resolve `.local` through resolved any more. Resolution via avahi / `nss-mdns` still works (it's multicast on the LAN, see decision 10).
- Routed apps bypass resolved's cache. This costs a little latency, and means nothing is shared between routes.

**Rejected:**
- **Exempt the stub:** a DNS leak on most modern distros. Not acceptable for a privacy tool.
- **Require no stub:** makes users reconfigure their system to use Gate.

**Model impact:** `Route` gains `dns` (`tunnel` | `custom` | `system`) and `dnsServer` (address or null).

## 10. Local network (LAN) traffic (2026-11-24)

**Problem:** a tunnelled app reaching a local device (printer, NAS, router page, casting) is sent into the tunnel and fails. Treating all private ranges as local would break work VPNs, whose company networks are usually `10.x`.

**Decision: a per-route setting, "Local network: Allow / Block".**

- **Allow** (default): traffic to the local network goes straight to it, outside the tunnel.
- **Block:** it is dropped. This is the default for **Tor**, so an anonymised app can't probe the LAN. Users can pick it for any route.
- The Direct route has no setting: it is always local.
- **"Local" means the networks you're actually on:** the subnets connected to the physical uplink(s) (the `scope link` routes in the main table, excluding tunnel interfaces), plus link-local `169.254.0.0/16` / `fe80::/10` and link-local multicast `224.0.0.0/24` / `ff02::/16` (mDNS, SSDP). It does **not** mean every RFC 1918 range.
- **Unrouted apps under Block** get no LAN either: Block means nothing leaves.

**Mechanism:** each route's table gets one entry per local subnet: `<subnet> dev <uplink>` (Allow) or `blackhole <subnet>` (Block). Being more specific than the table's `default`, they win. gated watches netlink for address and route changes (switching Wi-Fi networks) and rewrites the entries atomically.

**Multicast and broadcast can't be blocked by routes** (found in `spikes/dnslan`). When the mark re-routes them, the kernel picks the device from the source address and skips the route table. Block therefore also adds an nftables rule: `meta mark <route> ip daddr { 224.0.0.0/4, 255.255.255.255 } drop` (and `ff00::/8`). Under Allow they go out the uplink, as intended.

**Consequences:**

- **Overlaps:** longest prefix wins. If a VPN pushes a more specific route inside your LAN subnet, the VPN gets it. On an equal prefix (home `192.168.1.0/24`, office `192.168.1.0/24`), the LAN wins.
- **Untrusted networks:** on café Wi-Fi, "local" means strangers' devices. Allow only exposes an app to that LAN, never to the internet through it. The hint says so, and Block exists for routes where that matters.
- **Works with decision 9:** DNS for routed apps goes to the route's server, not the router, whatever this setting is.

**Rejected:**
- **Always local:** a Tor app could still reach local devices.
- **Always tunnel:** breaks printing, casting and NAS access for every routed app.

**Model impact:** `Route` gains `lan` (`allow` | `block`).

## 11. Who may talk to gated (2026-11-24)

**Decision: any local user, scoped to themselves.** *(Narrowed by decision 19: login users and root, with per-user limits.)* The socket (`/run/gate/gated.sock`) is open to local users. gated identifies each caller by `SO_PEERCRED` (uid), and every user has their own routes, groups, app assignments and keys. Nothing a user can send affects another user's traffic.

- **No paths over the socket.** Importing a config sends the file's *contents*; root never opens a file on a user's behalf.
- **Keys** live under `/var/lib/gate/<uid>/`, readable by root only. The UI never reads them back.
- **System-wide settings** (e.g. whether system services may be managed, decision 2) need root, via polkit when that feature arrives.
- No password prompts for everyday use.

**Rejected:** a `gate` group (an extra setup step, and all members are trusted alike); polkit for every change (constant prompts).

## 12. How gated detects apps (2026-11-24)

**Decision: watch the cgroup tree.** gated watches `/sys/fs/cgroup/user.slice/user-<uid>.slice/user@<uid>.service/app.slice` (and `system.slice` for services) with inotify. A unit's cgroup directory name is its unit name, so the kernel is the source of truth. This **replaces decision 1's detection over D-Bus** (`UnitNew` / `UnitRemoved`); decision 1's identity rules are unchanged.

- **Verified (2026-11-24):** inotify on `app.slice` reports `IN_CREATE` / `IN_DELETE` for a unit's cgroup (`systemd-run --user --scope` probe).
- **Narrower start-up race:** gated can add the app's map element the moment the cgroup directory appears, often before the app's first socket exists.
- **Works with the UI closed**, with no extra agent and nothing to authenticate.
- **Startup:** gated lists the existing cgroups once, then follows events. New users' trees are picked up by watching `user.slice`.

**Limit (applies to any detection method):** systemd delegates the `user@<uid>.service` subtree to the user, so a process running as you can create or join cgroups with any name, including another app's. Malware running as you could therefore borrow that app's route. Gate is a traffic router, not a defence against malware already running as you; the docs must say so.

**Rejected:** a per-user agent over D-Bus (one more process to install, keep alive and authenticate); detection in the UI (stops when the window closes).

## 13. Tor routes (2026-11-24)

**Decision: transparent proxy.** gated runs its own instance of the system `tor` package (own data directory, a TransPort and a DNSPort on loopback). For apps on a Tor route, nftables redirects TCP to the TransPort and DNS to the DNSPort. Other UDP is dropped: Tor carries TCP only.

- **Fails closed:** if tor dies, the redirect hits a closed local port, so connections fail and nothing goes direct.
- **Consequences:** a Tor route has no route table entry for traffic (the redirect happens in `nat output`), but it still gets a mark, counters and the blackhole default. Its DNS is the DNSPort (decision 9). Local network defaults to Block (decision 10).
- Bundling a tor binary isn't needed on Linux; `tor` becomes a package dependency.

**Rejected:** a tun2socks device (makes Tor look like other tunnels, but adds a dependency and still can't carry UDP).

## 14. Proton routes (2026-11-24)

**Decision: import configs now, sign in later.** The first version imports WireGuard configs downloaded from the user's Proton account and reuses the WireGuard code. Proton's DNS (`10.2.0.1`) is known. The add-route dialog asks for a config file, not a sign-in.

- **Later:** signing in, the server list and "Fastest". Proton's API is unofficial, and sign-in means handling account credentials, so it waits until everything else is solid.

**Rejected:** sign-in from the start (much more up-front work on an unofficial API); dropping the Proton type (loses the Proton-specific polish).


## 15. Which detected apps the app list shows (2026-11-25)

**Problem:** on the dev machine gated found 16 units in the session, and only a few (kitty, Steam, Syncthing, KDE Connect) are apps anyone would route. The rest is desktop plumbing: D-Bus services (notifications, kwallet, KSplash, a11y), dconf, portals, Discover's notifier. Listing all of it buries the apps people care about; hiding it would leave it blocked under Block with no way to route it.

**Decision: everything is listed; plumbing goes under "Background apps", collapsed by default.** Everything stays routable.

- **Shown:** desktop apps and Flatpaks with a desktop entry that isn't `NoDisplay`, and `gate run` tools.
- **Background:** desktop entries with `NoDisplay=true` (autostart daemons such as KDE Connect's), desktop ids without a desktop file, user services (Syncthing, dconf, portals), D-Bus services, and other scopes.
- **Scopes nothing names** (`systemd-run --user --scope`, `run-r….scope`) get a new id every run, so they're listed only while running and not saved.
- **Newly seen apps** start unrouted: their group's route if one matches (decision 6), else the unrouted policy. Under Block that means blocked, background apps included: that's what Block means, and the first-run experience (8.3) has to explain it.
- **Names and categories** come from the desktop file (4.3), in the user's language: the app tells gated its locale when it connects.
- **With detection on, the first-run sample has no apps**, only its routes and groups: the app list is the machine's.

**Rejected:** hiding plumbing entirely (unroutable, so stuck blocked under Block); a hand-kept list of known plumbing (never complete).

**Model impact:** `App` gains `background` (and `transient`, not saved, for unnamed scopes).

## 16. Lookups that bypass Gate through systemd-resolved (2026-11-26)

**Problem:** decision 9 redirects a routed app's DNS *packets* (port 53). Where systemd-resolved runs and `/etc/nsswitch.conf` lists glibc's `resolve` module (Ubuntu, Fedora and others; not the dev machine), programs hand lookups to resolved over its own socket instead, and resolved queries the normal way. Gate never sees them, so a routed app's lookups leave outside its tunnel. That holds wherever `resolve` sits in the `hosts:` line: even after `dns`, glibc asks resolved whenever a DNS lookup fails, and Gate makes them fail on purpose for routes without a server.

**Decision: detect, warn, offer a reversible fix.**

- **Detect:** gated sees resolved's socket (`/run/systemd/resolve/io.systemd.Resolve`) and `resolve` in the `hosts:` line. The snapshot says so.
- **Warn:** tunnel routes show "DNS may leave outside this tunnel", with the reason.
- **Fix, only when asked:** Fix it runs `gated --dns-fix apply` through pkexec (the desktop's password prompt). It removes `resolve` from the `hosts:` line and keeps the original line; lookups then go to resolved's stub as DNS packets, which Gate redirects. resolved keeps running and caching for everything else. **Undo** puts the original line back. It's only offered when `/etc/resolv.conf` names a nameserver, so lookups keep working.
- Gate never changes the file on its own.

**Consequences:** with the fix, lookups lose what only nss-resolve gives (resolved's extra answer details, LLMNR for single-label names); multicast `.local` via avahi is unaffected. Programs that talk to resolved's D-Bus API directly still bypass Gate (rare; noted, not handled).

**Rejected:** blocking resolved's socket per app with a cgroup BPF program (no system change, but kernel 6.7+, the most complex code in Gate, and a spike first); warning only (lookups keep leaking until the user acts by hand).

**Model impact:** `Snapshot` gains `systemDns` (`resolvedBypass`, `fixApplied`, `fixAvailable`).

**Addendum to decisions 12 and 15 (6.1, 2026-11-26):** under Block the whole session is blocked except what's routed, so the desktop's own services in `session.slice` and `background.slice` (plasmashell, kwin, pipewire, portals, powerdevil, …) are watched and listed too, as background apps, and stay routable. The login session's scope (`session-N.scope`) and `systemd --user` itself aren't apps and can't be routed: under Block they're blocked.

## 17. Background mode: the tray, the close button, start at login (2026-12-01)

**Problem:** gated enforces whether or not the app runs, but with the window closed nothing shows Gate's state, and closing the window looked like turning Gate off.

**Decision (the user accepted the four recommended options):**

- **The close button hides the window** to the tray. The first time, a desktop notification says Gate is still in the tray (once per user: a marker in the app's config folder). Quit is in the tray menu, labelled "Quit the app (the service keeps running)". Without a tray host on the session bus (GNOME without its AppIndicator extension), the close button quits as before, since a hidden window would be unreachable.
- **Start at login, hidden in the tray**, behind a "Start at login" switch in the toolbar. It's an XDG autostart entry (`app.gate.desktop`, `Exec=… --hidden`), not a setting of gated's. The user's entry overrides a system one of the same name, so packaging (8.5) can ship `/etc/xdg/autostart/app.gate.desktop` to make it on by default, and the switch writes `Hidden=true` to turn that off. Until then it's off until switched on.
- **The tray menu:** a status line (as the window's: "Gate is on" / "Proton is down"), a Gate on check item (the window's switch; disabled while the service can't be reached), Open Gate, Quit. Left-click shows or hides the window. Routes and apps stay in the window.
- **Three icon looks:** the app icon's ring and dot green (on, nothing wrong), grey (paused, a `gate.off` boot, or the app's first moments while it connects), amber (the service can't be reached, or a route is down or has no DNS server). The tooltip says which.
- **One app at a time:** a second launch brings up the running app's window (a login start with `--hidden` does nothing), so there's never a second icon.

**Consequences:** the tray speaks StatusNotifierItem over D-Bus itself (tray-icon's `ksni` backend), so it needs no libayatana-appindicator; KDE and most other desktops host it, GNOME only with the extension. The window starts hidden (`visible: false`) and is shown unless `--hidden`, so a login start never flashes it.

**Rejected:** asking on the first close (more clicks for the same outcome); routes in the tray menu (more to build and test; the window does it); one icon with only a tooltip (state not visible at a glance).

## 18. First-run experience: welcome, the Block switch, a first route (2026-12-01)

**Problem:** a new user lands on an empty route map on Allow direct (8.0a) with nothing saying what Gate does, and two ways to cut their own network: switching unrouted apps to Block (the browser, the desktop and the terminal included), and moving apps onto a route whose tunnel is down (blocked by design, decision 2).

**Decision (the user accepted the four recommended options):**

- **A welcome card** over the map the first time the window opens: what Gate does, "Add your first route" (opens the existing add-route dialog), and what Block and Allow direct mean (it stays on Allow direct; Block is a choice). Skip or Done, shown once per user (remembered in gated's per-user state), and reopenable from the toolbar.
- **Choosing Block warns first:** a dialog lists what would lose the network right now (the running apps that would be blocked), with "Move these to Direct, then Block" (only apps seen later are blocked), "Block them all", and Cancel. The window itself never needs the network (it talks to gated over a local socket), so switching back always works.
- **A new route is tested before apps go onto it:** after adding a route from the first run, Gate connects it once and shows whether it came up (and the error if not). Fail closed is unchanged: apps on a route that's down stay blocked.
- **Verified on a temporary user:** a sudo check script creates a throwaway account, the user logs into it and goes through the first run, and the script removes the account and its Gate state afterwards; the user's own settings are never touched.

**Consequences (found while building):** a new user of a real gated no longer starts from the design prototype's sample: its routes had no configs, and its Browsers group sent a new user's browser to a ProtonVPN route that could never connect, so the browser was blocked at once. They start with one Direct route and the sample's groups on no route, so nothing can block them until they choose; the mock and fake tunnels keep the sample. Users with saved state keep theirs (routes from the sample included) and don't see the card unless they open it ("Getting started"). The new command bumps the protocol to 2.

**Rejected:** a full-window wizard (more to build, hides the map that already shows most of it); hints only (Block never explained up front); a plain confirm or an auto-reverting Block (no way to keep the running apps online, or no deliberate Block while away); Direct as every new route's fallback (leaks by default); checking on the user's own account with their state moved aside.

## 19. Sharing gated fairly between users (2026-12-03)

**Problem (found in the 8.4 review, docs/security.md):** gated is one root process shared by every local user, and decision 11 let any local user use it unlimited. One user could hold all 64 connections (no one else's app could reach gated), take all 65,534 route slots (no one else could add a route), freeze every user's rule updates with one oddly named cgroup, or grow their state without end; and system accounts (a web server, a daemon) could start tunnels as root.

**Decision (made in the review, open to the user's review with the 8.4 commit):**

- **Login users and root only.** gated serves uid 0 and the uids the boot lock holds (1000–60000); anyone else is refused with "gated serves login users only". This narrows decision 11 ("any local user").
- **Per user:** 8 connections at once, 32 routes, 64 groups, names of 64 characters, 512 apps per group, 1000 running units listed. Far above a hand-made setup; state saved before is still loaded, only adding more is refused.
- **A cgroup the ruleset can't hold is left out**, logged once, never failing the other users' sync.

**Rejected:** one shared allowance for all users (one user could still use it all up); a `gate` group (decision 11's reasons).

## 20. What openvpn and desktop-file reading may do (2026-12-07)

**Problem (the 8.4 review's two recommendations, docs/security.md section 5):** openvpn, which parses what a server on the internet sends, ran as root with all seven of gated's capabilities; and `CAP_DAC_OVERRIDE` reached into users' homes for their desktop files.

**Decision (the user asked for both):**

- **openvpn runs as the `openvpn` user** (Arch's and Fedora's openvpn packages create it), **else `nobody`**, with no supplementary groups and `CAP_NET_ADMIN` alone, ambient so it survives the exec and openvpn's reconnects. Its profile and management socket are in a 0700 directory of its own under `/run/gate/ovpn` (0711). Under `nobody`, other `nobody` processes could signal it (a dropped tunnel, fail closed) but not trace it (they lack its capability); packaging (8.5) may add a user of Gate's own where the distribution has none.
- **Desktop files are opened with their user's file-system identity** (`setfsuid`/`setfsgid`, on the reading thread only, switched back at once), so the kernel applies the user's own permissions. gated has no supplementary groups, so nothing of root's is left in that check.
- `CAP_DAC_OVERRIDE` stays, for tor's and openvpn's own 0700 directories and sockets.

**Rejected:** openvpn's own `--user` (drops `CAP_NET_ADMIN` after setup, so reconnects fail without `persist-tun`, which Gate leaves out); keeping uid 0 with fewer capabilities (root still owns `/var/lib/gate`, so it could read every user's keys).

## 21. Packaging (2026-12-07)

**Decision (the user accepted the three recommendations):**

- **Installing starts nothing.** The package installs gated, the boot lock and the app, but enables and starts no unit: enforcement (and the boot lock) begin only when the user runs `sudo systemctl enable --now gated gate-lock`, which the post-install message and the app's "service not running" screen say. Debian's and Fedora's packages are built not to auto-enable either.
- **One `gate` package per distribution:** the app, `gated`, `gatectl`, `gate`, both units, the polkit policy for the app's one privileged action (decision 16's DNS fix through `pkexec`), and the docs. Arch: a `PKGBUILD` building from this repository. Debian and Fedora: `dpkg-deb` and `rpmbuild` on that distribution (binaries built on Arch need a newer glibc than they have). *(Changed while building: the plan was Tauri's own bundler, but it refuses to build without an appindicator library, which the ksni tray doesn't use; with the native tools the install and removal scripts are Gate's own.)* All formats lay out their files with `packaging/stage.sh`. No AppImage: it can't carry a system service.
- **Removing the package removes Gate from the system:** units stopped and disabled, `gated --remove-rules`, `gated --dns-fix undo`, before the binary goes (as `dev-install.sh uninstall`, 8.0e). Saved settings stay (Debian's purge deletes them).
- **Paths:** packages install to `/usr`; the units in the repository say `/usr/bin/gated`, and `dev-install.sh` rewrites them for `/usr/local`. The app looks for either.
- **Checked on throwaway QEMU VMs** (official Arch, Debian and Fedora cloud images, headless, over SSH): install, enable, a user's app routed, reboot with the boot lock, `ipv6.disable=1` once (8.0d's open point), remove, nothing left.

**Rejected:** starting gated or the boot lock at install (enforcement nobody asked for); separate app and service packages (two packages that must share a protocol version); virt-manager by hand.

## 22. License (2026-12-18)

**Decision (the user's choice):** **GPL-3.0-or-later.** Gate is a privacy tool that runs as root, so anyone who ships a changed version must publish their changes too, and users can always see what it does. "Or later" is the FSF's standard wording.

- `LICENSE` holds the FSF's text (byte for byte the canonical `gpl-3.0.txt`). Every manifest says `GPL-3.0-or-later` (Cargo, npm, the PKGBUILD, the `.rpm` spec). Packages install the text as `/usr/share/licenses/gate/LICENSE`; the `.deb` also has Debian's `/usr/share/doc/gate/copyright`, pointing at Debian's own copy of the GPL.
- Gate's dependencies are compatible with it (checked 2026-12-18): the Rust crates are MIT, Apache-2.0, BSD, ISC, Zlib, Unicode-3.0 or MPL-2.0 (GPL-3.0-compatible); the npm packages MIT, Apache-2.0, ISC or BSD, and the IBM Plex fonts OFL-1.1, which may ship alongside GPL code. The one CC-BY-4.0 package is build-time data, not shipped.

**Rejected:** MIT or Apache-2.0 (permissive: a changed Gate could ship without its source); GPL-3.0-only (a later GPL would need relicensing).

## 23. IPv6 through tunnels (2026-12-19)

**Decision (the user took the recommendation):** a tunnel with an IPv6 address carries its apps' IPv6, **on every network, also one without IPv6 of its own.** A tunnel without one keeps IPv6 blackholed, as before. No setting.

- **The catch:** an app's first packet is routed before Gate's rules can mark it. On a network without IPv6 that lookup fails, so `connect()` says "Network is unreachable" and no packet ever reaches Gate. (The roadmap had assumed the network's own IPv6 didn't matter; a sandbox showed it does.)
- **The last resort:** while some tunnel carries IPv6, a rule after `main` and `default` (priority 33000) leads to `default dev lo`. The lookup succeeds, then the packet is marked and re-routed into its tunnel. Everything else on that route is discarded by the kernel itself: an IPv6 default route through `lo` is a reject route. Nothing leaves and nothing reaches a local server, also without Gate's nftables rules.
- **What other apps notice:** IPv6 connections get "Connection refused" instead of "Network is unreachable", just as fast. The route's source address is a private one on `lo` (`fd47:6174:6500::1`), so address sorting keeps preferring IPv4 for names that have both. Its MTU is 1280, or TCP would size its packets for `lo`.
- **Firewalls with a strict IPv6 reverse-path check** (firewalld's default) would drop the tunnel's answers: their sender's route isn't the tunnel. Gate gives such answers their route's mark on arrival, and the check then looks in the route's own table.

**Rejected:** IPv6 only where the network has it (simpler, but most people's VPN IPv6 would silently not work); sending unmarked IPv6 to a tunnel interface (one missing rule away from sending other apps' traffic into it); a peerless WireGuard interface as the dead end (an interface to manage, and no safer).

---

**Validated (2026-11-20):** `spikes/netroute/` exercised decisions 1–3 on the dev machine (15/15 passed): cgroup-based per-app routing, fail closed when a tunnel dies, and pinning of running connections on a route change. Implementation rules are in `spikes/netroute/FINDINGS.md`. The two issues it left open were decided as 9 (DNS) and 10 (LAN).

**Validated (2026-11-24):** `spikes/dnslan/` exercised decisions 9 and 10 (32/32 passed): DNS redirect per route including the resolved stub, fail closed without a server, and Local network Allow/Block. Rules for gated are in `spikes/dnslan/FINDINGS.md`.
