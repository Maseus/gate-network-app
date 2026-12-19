# Troubleshooting

Find what you're seeing below. If you've lost your network and just need
it back, go to [Getting your network back](recovery.md) first and come back
here afterwards.

Two commands answer most questions:

    systemctl status gated gate-lock          # is the service running?
    journalctl -b -u gated -u gate-lock       # what it said since this boot

and, as yourself (no sudo), what Gate is doing for you right now:

    gatectl status                            # your routes, their state, how many apps each has

## The window says…

### "Gate's service isn't turned on yet"

Gate is installed but has never been turned on. Installing starts nothing
on purpose. Run:

    sudo systemctl enable --now gated gate-lock

The window carries on by itself once the service is up.

### "Gate's service isn't installed"

You have the app but not the service: install the whole `gate` package
(see the [README](../README.md#install)).

### "Gate service isn't running"

The service was turned on but isn't answering. Its rules stay in the
kernel meanwhile, so the apps it manages may have no network. systemd
restarts it, within seconds at first, then at least once a minute.

1. `systemctl status gated` and `journalctl -b -u gated` say why it
   stopped.
2. If the log says **the kernel can't load the nftables modules Gate's
   rules need**, your kernel was updated since you last started the
   computer (Arch does this). Restart the computer.
3. To get your network back in the meantime: `sudo gated --remove-rules`.

### "Gate is off for this boot"

The computer was started with `gate.off` on the kernel command line, so
Gate isn't running and nothing is routed or blocked. Restart normally to
turn it back on.

### "Lost the connection to the Gate service" (a banner over the map)

The window shows the last state it knew and waits. Usually the service is
restarting (after an update, say) and the banner goes away within
seconds. If it stays, see "Gate service isn't running" above.

### "gated serves login users only"

Gate serves ordinary login accounts (user ids 1000 to 60000) and root.
System accounts can't use it.

## An app has no network

Click the app's route on the map. The panel says which route the app is
on and why ("via group Browsers").

| The app is on… | Why it's blocked | What to do |
| --- | --- | --- |
| **No route**, with the policy on **Block** | Block means nothing gets out without a route you chose. New apps arrive here. | Drag the app onto a route, or onto Direct to let it out directly. |
| A route that's **Down** | Apps on a down route are blocked, never sent out another way. | See [A route won't connect](#a-route-wont-connect). To keep the app online while the route is down, choose another route under **If this route goes down**. |
| A route that says **Connecting** | An *On demand* route holds its apps until it's up. | Wait a few seconds. If it goes Down, see below. |
| A route that's **Off · disconnected by you** | You pressed Disconnect, and Gate won't reconnect the route on its own. | Press **Connect**. |
| A route with **no DNS server** | The tunnel gave no DNS server, so the app's lookups are blocked rather than sent outside the tunnel. Addresses still work; names don't. | In the panel's DNS setting, choose **Custom server** and enter one, such as your provider's. |
| **Tor** | Tor carries only TCP. Voice and video calls, most games and anything else that uses UDP is blocked. | Use a VPN route for that app. |
| Any route, and it worked a moment ago | Moving an app to another route ends its open connections, so none of them carry on the old way. | Reload the page, or restart what was downloading. |

Other things that look like a blocked app:

- **Printer, NAS or router page unreachable** from a routed app: the
  route's **Local network** setting is *Block* (Tor's default). Set it to
  *Allow* if that route's apps should reach your local devices.
- **A command in a terminal** goes wherever the terminal goes, not where
  the app of the same name goes. Use `gate run COMMAND` to give it its
  own route.
- **IPv6 only sites** work on a VPN route only if the VPN gives the tunnel
  an IPv6 address. For WireGuard that's an address with colons on the
  config's `Address` line. Without one (many providers, Proton's free
  configs among them), and on Tor routes, Gate blocks IPv6 rather than
  letting it out around the tunnel.

## Everything is blocked, and the window shows nothing wrong

- Is the **No route** card on **Block**, with your browser, terminal or
  desktop helpers not on any route? Then they're blocked as asked. Switch
  to **Allow direct**, or put them on Direct. The Gate window itself
  doesn't need the network, so this always works.
- Right after boot, the boot lock holds your traffic until the service
  is up. If that takes more than a few seconds, the service is failing to
  start: see "Gate service isn't running" above.

## An app is missing from the list

- Open **Background apps** in the toolbar. Services and helpers without a
  window are listed there.
- Gate sees apps that are running. Start the app, and it appears within a
  second.
- An app started from a terminal is part of that terminal, so it doesn't
  appear by itself. Start it from the applications menu, or with
  `gate run`.
- Use **Find an app** in the toolbar to search by name.

## A route won't connect

The route's card and panel give the reason. Network errors (no answer,
connection lost) are retried by themselves, after 2 s, then 4 s, 8 s and
so on, up to every 5 minutes; **Retry now** tries straight away. Errors
that retrying can't fix, such as a wrong password or a broken config,
wait for you.

| What the route says | What to check |
| --- | --- |
| **No handshake with …** / **No answer from …** | The VPN server didn't answer. Check your own connection, that the config is current (providers retire servers and keys), and that your network doesn't block VPNs (some hotel and work networks do). Try another server's config. |
| **The server refused the username or password** | OpenVPN: enter them again under **Sign-in** in the panel. For Proton they're the OpenVPN credentials from your account page, not your Proton login. |
| **The server's certificate doesn't match the profile** | The profile is out of date: download it again and add a new route. |
| **The profile asks for a key passphrase or a one-time code** | Gate can't do that yet: use a profile without them. |
| **OpenVPN couldn't use this profile: …** | The profile has an option Gate doesn't accept. Gate never runs a profile's scripts, so profiles that depend on them won't work. |
| **Tor couldn't reach the Tor network…** | Your network may block Tor. The first start takes longest. |
| **No config imported** / **The stored config is damaged** | Delete the route and add it again from the file. |

`journalctl -b -u gated` has more detail. Gate never writes keys or
passwords to the log.

## "DNS may leave outside this tunnel"

Your system hands name lookups to systemd-resolved through a route Gate
can't see, so a routed app's lookups would go out your normal connection.
This is common on Fedora and Ubuntu. Press **Fix it** in the route's
panel: after asking for your password it changes one line in
`/etc/nsswitch.conf` so that lookups go a way Gate can route. **Undo**
puts the line back exactly as it was.

## The tray icon

- **No icon (GNOME):** GNOME needs the *AppIndicator and KStatusNotifierItem
  Support* extension to show tray icons. Without it, closing the window
  quits the app. The service keeps protecting you either way.
- **Amber icon:** a route is down, a route has no DNS server, or the app
  can't reach the service. The tooltip says which.
- **Grey icon:** Gate is paused, or the computer was started with
  `gate.off`.

## After a kernel update

Some distributions (Arch among them) remove the running kernel's modules
when they install a new kernel. Rules already loaded keep working, but if
the service restarts before you reboot, it can't load its rules again.
Restart the computer after a kernel update.

## Asking for help

Include the output of these. Neither contains keys or passwords, but they
name your routes and can show your VPN servers' addresses, so look them
over before you share them:

    gatectl status
    journalctl -b -u gated -u gate-lock --no-pager | tail -100
