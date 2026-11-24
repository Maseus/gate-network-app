# Gate — design handoff

Nov 20, 2026 · @Axel

## Overview

Gate is a desktop connection manager that sends each app's traffic down a route of its choice: direct, WireGuard, OpenVPN, Proton or Tor. Apps with no route are blocked, or optionally fall back to direct.

The main screen, [Gate v2](https://claude.ai/artifact/FKzCUqxGdW8cRW35yo3GRa#page-Gate-v2), is a route map. "This device" sits in the centre, each route is a node with its own line to it, and the apps hang off the route they use. The user arranges the map freely, drags apps between routes, and opens a detail panel for any route.

The design is an interactive prototype: every control described below works in it, with sample data.

## Layout

The window is a fixed 1080 × 800 px frame in the prototype, stacked top to bottom in four bands. The real app should let the map band grow with the window.

| Band | Height | Contents |
| --- | --- | --- |
| Title bar | 38 px | Window controls, "gate" |
| Status bar | \~82 px | On/off switch, status line, total throughput, Add route |
| Toolbar | 52 px | Routes label, Tidy up, Snap to grid, Reset, "Layout saved", app search |
| Route map | rest (\~634 px) | Dotted 22 px grid, main node, route nodes, lines, legend, detail panel |

- **Main node** ("This device", 240 px wide): starts near the centre and can be dragged.
- **Route nodes** (182 px wide, card about 98 px tall): one per route, plus a fixed "Blocked / No route" node for unrouted apps.
- **App list**: hangs under (or over) its card as a small tree.
- **Legend**: bottom right, explains the four line styles.
- **Detail panel**: 320 px wide, slides in from the right over the map when a node is selected.

## Interactions

Every node is placed by the user, and every placement is saved.

| Action | Input | Result |
| --- | --- | --- |
| Move a node | Drag a route card or the main node | The node follows the pointer; its line follows. Moves under 4 px count as a click. |
| Move with keyboard | Focus a route card, press arrow keys | Moves one grid step (22 px), or 8 px with snap off |
| Select a route | Click a card, or Enter/Space when focused | Opens the detail panel; click again or press Esc to close |
| Reassign an app | Drag an app onto another route | The target node shows a green dashed outline while hovering; the app moves on drop |
| Reassign from the panel | "Move to" dropdown on each app row | Same as a drag, keyboard friendly |
| Expand a list | "N more apps" button | Shows all apps; becomes "Show less" |
| Search | Type in "Find an app" | Matching apps get a green border, their routes expand, everything else dims to 35%. Esc or × clears. |
| Tidy up | Toolbar button | Main node upper centre, routes in four columns, all lists collapsed |
| Snap to grid | Toolbar toggle (on by default) | Nodes land on the 22 px dot grid |
| Reset | Toolbar button | Back to the default layout and clears the saved one |
| Pause Gate | Switch in the status bar | All lines go grey, traffic stops, the map dims to 55% |

**Which way an app list grows.** By default it hangs below its card. If the card sits directly above or below the main node (horizontal overlap), the list grows away from the main node. Otherwise it flips upward only when there isn't room below.

Esc closes the add-route dialog first, then the panel, then clears the search.

## Feature specs

### Route health

A route is in one of four states, and the one rule behind all of them: **a route that isn't Up hands its apps to its fallback; with no working fallback, those apps are blocked.** Nothing silently leaks to the direct connection.

| State | Card | Line to main node | Panel action |
| --- | --- | --- | --- |
| Up | Green dot, "server · latency" | Green, animated when carrying traffic | Disconnect |
| Connecting | Pulsing amber dot, "Connecting to …" | Amber dashed, animated, "connecting…" pill | Disabled "Connecting…" |
| Down | Red dot, red border, error text (e.g. "Auth timed out") | Red dashed, "down" pill | Retry connection |
| Off | Grey dot, "server · disconnected" | Thin grey | Connect |

When Gate itself is paused, every route shows "Paused" and every line is grey. In the prototype, connecting takes 1.5 s and always succeeds.

&#91;embedded content: route health · 4 states, 6 transitions\]

The real app also needs the "handshake fails" and "connection lost" paths, which the prototype only shows through its sample data.

### Live traffic on the lines

Each line to the main node shows what that route carries right now:

- **Thickness** goes from 2 px up to 5 px (adds 1 px per 700 KB/s).
- **Moving dashes** run outward from the device. They speed up with throughput: 2.2 s per cycle when quiet, 0.45 s at the fastest.
- **A rate pill** at the midpoint, e.g. "1.4 MB/s".
- The status bar shows the total. Rates are simulated once per second in the prototype.
- **Blocked line:** red dashed with an "N blocked" pill. When an unrouted app tries to connect, the line flashes thicker and the pill reads "blocked attempt" for one second, and that app's note updates to "tried just now".
- **Allow direct:** if unrouted apps are allowed out directly, the line turns solid amber with an "N direct" pill.

With reduced motion turned on, all animation stops; thickness and pills still carry the information.

### Detail panel

Opens when a node is selected. For a route it shows:

- Type tag, status pill, and the name (editable in place).
- Connect / Disconnect / Retry.
- Four stats: server, latency, throughput, data used today.
- The fallback picker, "If this route goes down", with a one-line explanation of what will happen.
- Every app on the route, each with a "Move to" dropdown.
- Delete route. Its apps go to Blocked (or No route, when unrouted apps are allowed direct), and any route that used it as a fallback is reset to "Block its traffic".

For the Blocked node, the panel instead shows the policy for unrouted apps (Block or Allow direct) plus its app list.

### Search

Case-insensitive substring match on app names, live as you type.

- Matching apps get a green border, and routes that contain a match expand fully.
- Routes without a match dim to 35%, and non-matching apps inside a matching route dim to 40%.
- A count ("3 matches" / "No matches") sits left of the field.

### Fallback chains

Any route can name one other route as its fallback; chains are followed until a route that is Up is found.

- The picker never offers a route whose own chain leads back, so loops are impossible.
- On the map, a fallback is an amber dashed line between the two route nodes, with a "fallback" pill.
- While a route is down and its apps really are using the fallback, the link animates and reads "fallback · 2 apps". Those apps show "via Home WireGuard" in amber.
- If the whole chain is down, the apps show "blocked · route down" in red.

Sample data: Work OpenVPN is down and falls back to Home WireGuard; ProtonVPN also falls back to Home WireGuard.

### Saved layout

Node positions and the snap setting are saved after every drag, nudge, tidy and route add. A "Layout saved" note shows for about 2 s. The prototype stores this in the browser; the real app should keep it in its own config. Reset clears it.

### Tidy up and snap

- **Snap** rounds node centres to the 22 px dot grid during drags and nudges. It is on by default.
- **Tidy up** puts the main node at 50% width / 36% height and spreads the routes across four columns (10%, 90%, 29% and 71% of the width), outer columns first. A lone card in an inner column sits at 60% height; otherwise cards stack evenly from the top of their column, so each app list has room to hang down. Tidy also collapses every list.

## Data model

Three collections drive the screen; everything else (rates, notes, line styles) is derived from them.

**Route**

| Field | Type | Notes |
| --- | --- | --- |
| id | string | Stable id; `''` is reserved for "no route" |
| name | string | User-editable |
| type | `direct` \| `wg` \| `ovpn` \| `proton` \| `tor` | Sets the tag and defaults |
| status | `up` \| `connecting` \| `failed` \| `idle` | "idle" is shown as Off |
| server | string | Endpoint or location label |
| latency | number (ms) or null | null while not Up |
| error | string or null | Shown on the card when Down |
| fallback | route id or `''` | `''` = block traffic |

**App**

| Field | Type | Notes |
| --- | --- | --- |
| id | string |  |
| name | string | Process or app name |
| routeId | route id or `''` | `''` = unrouted |
| tried | string | Last blocked attempt, for unrouted apps |

**Layout** (saved per device)

| Field | Type | Notes |
| --- | --- | --- |
| pos | map of node id → {x, y} | Node centres in map pixels; `main` and `none` included |
| snap | boolean | Snap to grid |

**Settings:** `on` (Gate running) and the unrouted-app policy, `block` (default) or `direct`. The policy is also a design tweak (`unassignedPolicy`) in the prototype.

**Resolving where an app's traffic goes:** start at the app's route. While that route isn't Up, step to its fallback. Stop at the first route that is Up, which carries the traffic; if you run out of fallbacks (or loop), the app is blocked. Unrouted apps are blocked, or go direct under the direct policy.

## Visual tokens

Dark, slightly green-tinted greys, with one green accent and colour reserved for meaning. All colours are OKLCH, as in the design.

| Token | Value | Use |
| --- | --- | --- |
| Page | oklch(0.14 0.008 150) | Behind the window |
| Window | oklch(0.19 0.008 150) | App background, map |
| Card | oklch(0.22 0.008 150) | Route cards (selected: 0.26 0.012 150) |
| Raised | oklch(0.23 0.008 150) | Main node, app rows, buttons |
| Border | oklch(0.30 0.008 150) | Card and panel borders |
| Text | oklch(0.95 0.005 150) | Primary text |
| Muted text | oklch(0.66–0.72 0.01 150) | Labels, meta (raised from 0.62 in this pass for contrast) |
| Accent / Up | oklch(0.82 0.17 145) | Up, traffic, selection, primary buttons |
| Warning | oklch(0.80 0.15 85) | Connecting, fallback, allow-direct |
| Danger | oklch(0.68 0.19 25) | Down, blocked |
| Off | oklch(0.45 0.01 150) | Idle and paused lines |

**Type:** IBM Plex Sans for the interface (status 20/600, names 15/600, body 13, labels 11–12 uppercase with 0.08em tracking). IBM Plex Mono for tags, server names, rates and counts.

**Shape:** windows 12 px radius; cards 9–10; buttons and rows 6–8; pills fully rounded. Dot grid 22 px. Cards cast a soft shadow (0 8 24, black at 35%) so they read above the lines.

## Accessibility

The map is usable without a mouse, but app reassignment by drag is mouse-only; the panel's dropdowns are the keyboard path.

**In place:**

- Route cards are real buttons. They are focusable, select with Enter/Space, move with the arrow keys, and announce "name, status, N apps" with their pressed state.
- Every control is a real button, input or select, with a visible green focus ring.
- Icon-only buttons (close, clear search) have labels; the on/off and snap switches expose their pressed state.
- The match count and "Layout saved" are announced politely.
- Status never relies on colour alone: each state has a word (Up, Down, Connecting, Off) and the lines differ in dash and thickness as well as hue.
- Reduced motion stops all animation.

**Known gaps:**

- Contrast on the muted greys hasn't been measured; check every grey label against its background before shipping.
- The main node can only be moved by mouse.
- Line pills can overlap a card when two nodes sit close together.
- The detail panel doesn't move focus into itself when it opens, or trap it.
- Lines and their pills are not exposed to screen readers. The panel and the status bar carry the same information.

## Open questions and next steps

The prototype fakes the network side. These need real decisions before build:

- [ ] How are apps identified: by executable path, by package, or by cgroup/namespace (Linux), and how are new apps detected?
- [ ] Is the kill-switch guarantee per app or system-wide when Gate crashes or is paused? "Paused" currently means all traffic passes unmanaged.
- [ ] Does a route go back to Up on its own after a failure (auto-retry with backoff), and do apps move back from the fallback straight away or after a delay?
- [ ] Should Off routes connect on demand when one of their apps opens, rather than handing those apps to the fallback?
- [ ] Where is the layout stored (app config file, synced or per machine), and what happens to it when the window is resized?
- [ ] Should apps be matchable by folder or group (e.g. all browsers), not just one at a time?
- [ ] Keyboard path for moving the main node, and focus handling for the detail panel (see Accessibility).
- [ ] Large setups: past roughly 10 routes, tidy's four-column layout overlaps; consider zoom and pan for the map.
