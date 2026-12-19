# Leak checklist

How to check for yourself that an app on a VPN or Tor route doesn't leak:
its address, its DNS lookups, or its traffic when the tunnel drops. It
takes about ten minutes. Do it after setting up a new route, and again
after a Gate update if you rely on it.

The sites below are suggestions: any site that shows the same thing will
do. You visit them through the route, so they only see the route's
address.

## Check it yourself

You need a browser on a route (here Firefox on a VPN route), with
everything else as it is.

1. **Your real address.** In a terminal (terminals aren't routed unless
   you routed yours), run `curl -s https://ifconfig.me; echo`. Write it
   down: this is **HOME**.
2. **Put Firefox on the route**, close Firefox completely, and start it
   again from the applications menu (not from a terminal, or it belongs to
   the terminal).
3. Go through the table. Each line should pass.

| # | What | How | Pass |
|---|------|-----|------|
| 1 | Public address | Open <https://ipleak.net> (or <https://mullvad.net/check>). | It shows the VPN's exit (for Proton, its country and provider), never HOME. |
| 2 | DNS | <https://www.dnsleaktest.com>, **Extended test**. | Only the VPN provider's resolvers, or the custom server you set. None from your internet provider, router or local network. |
| 3 | WebRTC | <https://browserleaks.com/webrtc>. | The public address WebRTC finds is the VPN's, never HOME. A local `10.x` address (the tunnel's) or an mDNS `….local` name is fine. |
| 4 | IPv6 | <https://test-ipv6.com>. | Either no IPv6 at all, or an address of the VPN's (if its config gives the tunnel an IPv6 address). Your own IPv6 address must never appear. |
| 5 | The rest of the computer | `curl -s https://ifconfig.me` in the terminal again. | Still HOME: only Firefox is routed. |
| 6 | The tunnel drops | Start a big download in Firefox (e.g. <https://nbg1-speed.hetzner.com/1GB.bin>), then press **Disconnect** on the route (with **If this route goes down** on *Block its traffic*). | The download stops or fails. It never carries on at your normal speed while the route is off. Press **Connect** afterwards. |
| 7 | Warnings | The route's panel. | No "DNS may leave outside this tunnel" warning. If there is one, press **Fix it** (see [Troubleshooting](troubleshooting.md#dns-may-leave-outside-this-tunnel)) and run check 2 again. |

For a **Tor** route, check 1 should show a Tor exit (ipleak.net says so)
and check 2 only addresses near that exit. Check 3 may find nothing at
all: WebRTC uses UDP, which Tor routes block.

If a check fails, note what it showed and see
[Asking for help](troubleshooting.md#asking-for-help).

## What these checks don't cover

- **Programs on the same route** share it: a check on Firefox says nothing
  about an app on another route. Repeat it for each app that matters.
- **Your browser itself** can identify you through cookies, logins or
  fingerprinting, whatever route it's on. Gate only decides the way out.
- **Malware running as you** can borrow another app's route
  ([Security](security.md#what-gate-is-for-and-what-it-isnt)).

## The scripted check (developers)

Run this whenever a change could affect where traffic goes: a new route
type, routing or firewall changes, DNS handling, a release.
`dev/leak-check.sh` goes through the checks above with you and counts
every Firefox packet that leaves *not* through the tunnel:

```
cargo build -p gated
sudo dev/leak-check.sh PATH/TO/CONFIG.conf
```

Start Firefox from the launcher before running it. Only Firefox goes on
the route; everything else stays on Allow direct. The script cuts the
tunnel itself for check 6, and its check 7 is a packet count instead of
the panel: `leaked: 0 packets` and `DNS to the local resolver: 0`. If a check fails,
look at `gated.log` in the script's temp folder before it cleans up (the
script says where), and at `nft list table inet gate`.

Things that aren't leaks:

- **No IPv6 on a tunnel route** whose tunnel has no IPv6 address: it's
  blocked rather than let out around the tunnel (decision 23).
- **A local `fd47:6174:6500::1`** in check 3: Gate's placeholder address on
  networks without IPv6, the same on every machine.
- **systemd-resolved:** where glibc's `resolve` module is in
  `/etc/nsswitch.conf`, lookups bypass Gate until the DNS fix is applied
  (decision 16). The route shows the warning; check 2 would show your
  provider's resolvers.
- **Existing connections** at the moment Firefox moves onto the route
  break and reconnect through the tunnel; reload open tabs.

## Results

| Date | Route / provider | Gate commit | 1 | 2 | 3 | 4 | 5 | 6 | 7 | Notes |
|------|------------------|-------------|---|---|---|---|---|---|---|-------|
| 2026-11-26 | WireGuard, Proton free (NL) | 6bd0643 | ✅ NL | ✅ NL only | ✅ NL | ✅ none | — | ✅ failed | ✅ 0 | Sites 1-4 from the run before (same build of the rules). 5 not recorded here; 5.3's check showed the rest of the machine unaffected. 6: the download failed when the tunnel was cut (Gate's drop is local, so Firefox's connection errors out at once), none of it went another way. 7: 62,812 packets through the tunnel, 0 leaked, 0 local DNS. Earlier runs' "leaks" were the watch's own bugs (pre-reroute oifname; WireGuard's encrypted packets carrying Firefox's socket). |
