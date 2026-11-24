# Networking spike: findings (2026-11-20)

`spike.sh` tested Gate's core mechanism on the dev machine (Arch, kernel 7.3.4, nftables 1.1.7, KDE Plasma Wayland, ufw active): per-app routing by cgroup with nftables + policy routing + conntrack. Each "tunnel" was a veth pair into a network namespace that NATs back out through the uplink, standing in for WireGuard. The marks, route tables and NAT are the same as a real tunnel would use.

**Result: 15/15 passed** (`last-run.log`). The design in `docs/decisions.md` (decisions 1–3) holds.

## What works

| Mechanism | How |
| --- | --- |
| Per-app marking | `map app_route { typeof socket cgroupv2 level 5 : meta mark }`, applied in a `type route hook output` chain. KDE app units and `systemd-run --user --scope` both sit at level 5 under `app.slice`. |
| Per-route routing | `ip rule fwmark 0x10N table 10N` → `default via <tunnel>` plus `blackhole default metric 4000`. |
| Fail closed | When the tunnel's interface disappears, its route goes with it and the blackhole catches everything. Nothing falls through to the main table. |
| IPv6 | Each route table also gets an IPv6 `blackhole default` (with a matching `ip -6 rule`), so a tunnel without IPv6 blocks it rather than leaking. |
| Pinning (decision 3) | The first packet's mark is saved to `ct mark`; later packets restore it (`ct mark != 0 meta mark set ct mark`). Running connections survive a route change. |
| Atomic route change | `delete element` + `add element` in **one** `nft -f` transaction, so there's no instant where new connections are unmarked. |
| Local traffic | `fib daddr type local return` before marking, so loopback and the machine's own addresses aren't sent into tunnels. |

## Rules for `gated`, learned the hard way

1. **Re-add an app's element on every unit start.** The map stores the cgroup's *id*, resolved from the path when the element is added. A restarted app has the same path but a new id, so the old element no longer matches. Under the Block policy that means the app is blocked (fail closed) until gated re-adds it.
2. **Stale elements can't be deleted by path** once their cgroup is gone. Cgroup ids are 64-bit and never reused, so stale elements are harmless clutter, not a security problem. Gated should **rebuild the whole map atomically** (flush + re-add the live units, in one transaction) instead of deleting one element at a time.
3. **Check where traffic leaves in postrouting, by mark.** In the output hook, `oifname` is still the interface chosen *before* the mark re-routed the packet (confirmed separately in a sandbox). The `socket` expression isn't allowed in postrouting. Any leak check or per-route statistic must therefore match on `meta mark` in postrouting.
4. **Count connections with `ct state new`,** not bytes, when asking "did this app's connections go where they should?" Closing packets of older, pinned connections carry their old mark, and byte counters mix them in. That is correct routing, but it is noise for that question.
5. **Masquerade on the tunnel interface.** Re-routing by mark keeps the source address picked for the main table (the LAN IP), so traffic leaving through a tunnel needs `oifname <tunnel> masquerade`. wg-quick does the same for policy routing.
6. **Loose rp_filter on tunnel interfaces** (`rp_filter=2`). Arch defaults to strict, which drops replies arriving on an interface that isn't the main table's route back to the sender.
7. **nft syntax:** `fwd` is a keyword (it can't name a chain), and a closing `}` after a statement needs a newline or `;`. Gated should generate rulesets with one statement per line.

## Coexistence

- **ufw:** its `ip filter` / `ip6 filter` tables coexist with Gate's own tables. The spike had to open ufw's `FORWARD` only because the fake tunnel forwards traffic. Real WireGuard traffic is sent by the machine itself, not forwarded, so gated won't need that.
- **DNS:** on this machine `/etc/resolv.conf` points at the router, so every app does its own DNS lookups and they follow the app's route, so there's no DNS leak. **Open issue:** on systems using the systemd-resolved stub (`127.0.0.53`), resolved makes the lookups from its own cgroup, so DNS would go out direct. **Decided** in `docs/decisions.md` #9: per-route DNS redirect in nftables (mark port 53 before the local-destination return).

## Not tested yet

- Real WireGuard / OpenVPN / Tor interfaces, and their failure modes.
- A real KDE app's unit (the test used a transient scope at the same level, built the same way). Flatpak scopes.
- Detecting new apps over systemd D-Bus (`UnitNew`), and the race between an app's start and its rule.
- The boot lock ruleset (decision 2).
- Keeping LAN traffic out of tunnels (printers, NAS). Decided in `docs/decisions.md` #10, not yet tested.
- DNS redirect (decision 9): DNAT in `output` re-routing by mark, and marking stub lookups.
- The full decision-3 flow: a route comes back, waits 10 s, then new connections move back from the fallback.
