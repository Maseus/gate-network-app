# DNS and local-network spike: findings (2026-11-24)

`spike.sh` tested decisions 9 (DNS) and 10 (local network) on the dev machine (Arch, nftables 1.1.7, ufw active, systemd-resolved inactive, DNS from the router). It used the same fake tunnels as `spikes/netroute`. Each tunnel's namespace runs a tiny DNS server (`dns_server.py`) whose answer (`10.99.<n>.1`) identifies which server a lookup reached.

**Result: 32/32 passed** (`last-run.log`), after three runs that each surfaced something (below). The design holds, with three rules gated must follow.

## What works

| Check | Result |
| --- | --- |
| Lookup to the resolved stub (`127.0.0.53`) from a routed app | Redirected to the route's DNS server through its tunnel, over UDP and TCP. **Needs `route_localnet=1`** (rule 1) |
| Lookup to any other server (the router) | Redirected the same way. Nothing leaked out the uplink |
| Route switch | New lookups go to the new route's server |
| Unrouted app | Keeps system DNS, and nothing enters a tunnel |
| Route with no DNS server | Lookups dropped. The app gets an immediate `EPERM`, not a 3 s timeout |
| IPv6 lookup on a route with no IPv6 DNS | No answer, no leak. Weak evidence: this machine has no IPv6 route |
| Local network: Allow | Unicast LAN traffic, mDNS multicast and limited broadcast go straight out the uplink, never into the tunnel |
| Local network: Block | Unicast LAN traffic blocked by a route. Multicast and broadcast **need an nft rule** (rule 2) |

## Rules for gated

1. **Stub redirects need `route_localnet=1` on every tunnel interface, plus a guard.** A lookup to `127.0.0.53` has source `127.0.0.1`. After the DNAT re-routes it into a tunnel, the kernel refuses to send a loopback source out a real device (`EINVAL`). `route_localnet=1` allows it, and masquerade then fixes the source. It also lets a tunnel peer send packets *to* `127.0.0.0/8` that are delivered to local-only services (the same class of bug as Kubernetes CVE-2020-8558). **Guard:** `prerouting` at priority `raw` (before conntrack), `iifname <tunnel> ip daddr 127.0.0.0/8 drop`. Replies to redirected lookups still carry the tunnel address at that point, so they pass. Verified: a forged packet injected from the tunnel side is dropped, and stub lookups still work.
2. **Block multicast and broadcast with nftables, not routes.** When the mark re-routes a packet that already has a source address, a multicast or limited-broadcast destination makes the kernel pick the device from that source address and skip the route table (the "special hack" in `ip_route_output_key_hash_rcu`). A `blackhole 224.0.0.0/24` route did not stop mDNS. For Local network Block: `filter output`, `meta mark <route> ip daddr { 224.0.0.0/4, 255.255.255.255 } drop` (and `ff00::/8` for IPv6). The same applies to any tunnel route: **multicast and broadcast never follow a tunnel's table.** That's harmless for Allow, since they're link-local by nature.
3. **Switch a map element with `destroy` + `add`.** `add element` fails with `File exists` when the key is already there with another value, and that aborts the whole transaction, so the app stays on its old route. `delete` fails when the key is missing. `destroy` (nftables ≥ 1.0.8) doesn't. Also: nft prints marks zero-padded (`0x00000100`), so parse them as numbers.

## Ruleset shape (as tested)

- **`route` hook, `output`, priority `mangle`:**
  1. Restore `ct mark`.
  2. **Mark port 53 (TCP and UDP) by cgroup *before*** `fib daddr type local return`, or stub lookups are never marked.
  3. Then the local-destination return.
  4. Then mark everything else by cgroup.
- **`nat` hook, `output`, priority `-100`:** `meta mark <route> meta nfproto ipv4 th dport 53 dnat ip to <route's DNS>`. It runs after the mark is set. The DNAT makes the destination non-local, so the packet is re-routed by its mark.
- **`filter` hook, `output`, priority `0`:** drop port 53 for routes without a server. Drop IPv6 port 53 for routes without IPv6 DNS. Drop multicast and broadcast for Local network Block.
- **Route table per route:** `<LAN subnet> dev <uplink>` (Allow) or `blackhole <LAN subnet>` (Block), above the `default via <tunnel>`.

## Not tested yet

- A real systemd-resolved stub, and the `::1` stub some setups use. The redirect doesn't depend on anything listening, but worth a check.
- IPv6 DNS redirection on a machine with IPv6 connectivity.
- Real WireGuard / OpenVPN interfaces (all of the above should carry over: same marks, tables and hooks).
- LAN subnet changes when switching networks (gated's netlink watcher).
