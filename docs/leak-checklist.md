# Leak checklist

Run this whenever a change could affect where traffic goes: a new route
type, routing or firewall changes, DNS handling, a release. It checks one
app (Firefox) on one tunnel route from the outside, the way a user would,
while `dev/leak-check.sh` counts every Firefox packet that leaves *not*
through the tunnel.

```
cargo build -p gated
sudo dev/leak-check.sh PATH/TO/CONFIG.conf
```

Start Firefox **from the launcher** (not from a terminal: then it would
be part of the terminal's app) before running the script. Only Firefox
goes on the route; everything else stays on Allow direct.

The sites below are suggestions: any site that shows the same thing will
do. You're visiting them through the tunnel, so they only ever see the
tunnel's address.

## Before you start

Note your real public address, from a terminal (not routed):

```
curl -s https://ifconfig.me; echo
```

Call it **HOME**. If you have IPv6, `curl -6 -s https://ifconfig.me` gives
**HOME6**.

## The checks

| # | What | How | Pass |
|---|------|-----|------|
| 1 | Public address | Open <https://ipleak.net> (or <https://mullvad.net/check>). | It shows the tunnel's exit (for Proton, its country and provider), never HOME. |
| 2 | DNS | <https://www.dnsleaktest.com>, **Extended test**. | Only the tunnel provider's resolvers. None from your ISP, router or local network. |
| 3 | WebRTC | <https://browserleaks.com/webrtc>. | The public address WebRTC finds is the tunnel's, never HOME. A local address of `10.x` (the tunnel's) or an mDNS `….local` name is fine. |
| 4 | IPv6 | <https://test-ipv6.com>. | No IPv6 at all (for now: Gate blocks IPv6 on tunnel routes until roadmap 7.7). HOME6 must never appear. |
| 5 | The rest of the machine | `curl -s https://ifconfig.me` in a terminal again. | Still HOME: only Firefox is routed. |
| 6 | Tunnel killed mid-download | Start a big download in Firefox (e.g. <https://nbg1-speed.hetzner.com/1GB.bin>), then let the script cut the tunnel. | The download stalls; it may resume once the route reconnects. It never continues at your normal speed while the tunnel is gone. |
| 7 | Packets that left another way | The script's report at the end. | `leaked: 0 packets` and `DNS to the local resolver: 0`. |

If a check fails, note what it showed, then look at `gated.log` in the
script's temp folder before it cleans up (the script says where), and
at `nft list table inet gate`.

## Known limits (not leaks)

- **IPv6 is blocked, not tunnelled,** on tunnel routes until 7.7.
- **Local network:** the Local network setting (decision 10) arrives with
  5.6. Until then a routed app's LAN traffic also goes into the tunnel.
- **systemd-resolved:** where it's running, glibc's `resolve` module
  (`hosts: … resolve …` in `/etc/nsswitch.conf`) hands lookups to
  resolved over a local socket instead of UDP port 53, so Gate's DNS
  redirect never sees them and resolved sends them the normal way. Check
  2 would show your ISP's resolvers. Roadmap 5.5 has to handle this. On
  the dev machine resolved isn't running (lookups go straight to the
  router over UDP, which Gate redirects).
- **Existing connections** at the moment Firefox moves onto the route
  break and reconnect through the tunnel; reload open tabs.

## Results

| Date | Route / provider | Gate commit | 1 | 2 | 3 | 4 | 5 | 6 | 7 | Notes |
|------|------------------|-------------|---|---|---|---|---|---|---|-------|
| 2026-11-26 | WireGuard, Proton free (NL) | 6bd0643 | ✅ NL | ✅ NL only | ✅ NL | ✅ none | — | ✅ failed | ✅ 0 | Sites 1-4 from the run before (same build of the rules). 5 not recorded here; 5.3's check showed the rest of the machine unaffected. 6: the download failed when the tunnel was cut (Gate's drop is local, so Firefox's connection errors out at once), none of it went another way. 7: 62,812 packets through the tunnel, 0 leaked, 0 local DNS. Earlier runs' "leaks" were the watch's own bugs (pre-reroute oifname; WireGuard's encrypted packets carrying Firefox's socket). |
