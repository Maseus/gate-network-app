# Gate

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

Gate decides which way each app's traffic leaves your computer: straight
out, through a WireGuard, OpenVPN or Proton VPN, through Tor, or not at
all. Your browser can use a VPN while a game stays on your normal
connection, and a torrent client can be on a route that blocks it when
the VPN drops.

Gate **fails closed**. If a VPN goes down, Gate crashes or the computer is
still starting, the apps Gate protects get no network at all. Their
traffic never goes out the normal way instead. When something goes wrong
you lose your connection; you don't leak.

Linux only (systemd, nftables). Used day to day on Arch with KDE Plasma
6; the packages are checked on clean Arch, Debian 13 and Fedora 45
installs.

- **Something is blocked and you need your network back:**
  [Getting your network back](docs/recovery.md)
- **Something doesn't work as expected:** [Troubleshooting](docs/troubleshooting.md)
- **Checking that nothing leaks:** [Leak checklist](docs/leak-checklist.md)
- **What Gate protects against, and what it doesn't:** [Security](docs/security.md)

## Install

Download the package for your distribution from the
[latest release](https://github.com/Maseus/gate-network-app/releases/latest)
and install it from the folder it's in. Gate runs on 64-bit PCs (x86_64).

| Distribution | Install |
| --- | --- |
| Arch Linux | `sudo pacman -U ./gate-*.pkg.tar.zst` |
| Debian 13 | `sudo apt install ./gate_*.deb` |
| Fedora 45 | `sudo dnf install ./gate-*.rpm` |

To check the download first, get `SHA256SUMS` too and run
`sha256sum -c --ignore-missing SHA256SUMS`.

Each package contains the app, the Gate service (`gated`), the `gate`
command and the docs. For OpenVPN routes also install `openvpn`, and for
Tor routes `tor`. Gate runs its own copy of tor, so the system's `tor`
service doesn't need to be turned on.

### Build it yourself

For the newest changes, build the package from this repository, on the
distribution you install it on. Then carry on with
[Turn it on](#turn-it-on).

**Arch Linux**

```sh
sudo pacman -S --needed base-devel git cargo nodejs npm
cd packaging/arch && makepkg -si
```

**Debian 13**

```sh
sudo apt install build-essential pkg-config git nodejs npm libwebkit2gtk-4.1-dev
curl --proto =https -sSf https://sh.rustup.rs | sh   # Rust from rustup
packaging/debian/build-deb.sh            # writes target/packages/gate_*.deb
sudo apt install ./target/packages/gate_*.deb
```

**Fedora**

```sh
sudo dnf install gcc gcc-c++ pkg-config git nodejs npm webkit2gtk4.1-devel rpm-build
curl --proto =https -sSf https://sh.rustup.rs | sh
packaging/rpm/build-rpm.sh               # writes target/packages/gate-*.rpm
sudo dnf install ./target/packages/gate-*.rpm
```

### Turn it on

Installing starts nothing: nothing is routed or blocked yet. To turn Gate
on, now and at every boot:

```sh
sudo systemctl enable --now gated gate-lock
```

`gated` is the service that does the routing. `gate-lock` is the **boot
lock**: at every boot it holds your session's traffic until `gated` is
running, so nothing gets out before Gate's rules are in. That normally
takes a second or two.

Then open **Gate** from your applications menu.

## Using Gate

### The first time

The window opens on a welcome card, and you start on **Allow direct**:
every app uses your normal connection, as before, until you choose
otherwise. Nothing is blocked yet.

The window shows a **route map**: your computer in the middle, a card for
each **route** (a way out), and under each card the apps that use it.

### Add a route

Press **Add route** and choose a type. What each one needs:

- **Direct:** nothing needed. It's your normal connection, for apps you
  deliberately allow out directly.
- **WireGuard:** a `.conf` file from your VPN provider.
- **Proton:** a WireGuard `.conf` downloaded from your Proton VPN account.
- **OpenVPN:** an `.ovpn` profile. If it needs a username and password,
  enter them in the route's panel after adding it. For Proton, use the
  OpenVPN username and password from your account page, not your Proton
  login.
- **Tor:** the `tor` package. Slow but anonymous, and TCP only: other
  traffic from its apps (voice calls, most games) is blocked.

Gate stores the config root-only, never shows its keys again and never
runs scripts from it. The first time, Gate connects the new route once so
you can see that it works before you put apps on it.

### Put apps on a route

Drag an app onto a route's card, or click a route and use the menu next
to each app in its panel. **Groups** (the toolbar) route whole kinds of
app at once, such as Browsers or Games, including ones you install later.
An app's own choice wins over its group's.

Apps that run inside a terminal belong to that terminal's route. To give
a command its own route:

```sh
gate run curl https://example.com
```

It shows up as its own app (`cli:curl`) the first time, and keeps the
route you give it. `alias curl='gate run curl'` makes it automatic.

Background services (sync tools, desktop helpers) are listed under
**Background apps** in the toolbar.

### Apps without a route

The **No route** card decides what happens to apps you haven't routed:

- **Allow direct:** they use your normal connection.
- **Block:** they get no network. Only apps on a route you chose get out,
  including apps you install later. This is the safer choice. Before
  switching, Gate shows which running apps would lose the network and can
  keep those on Direct.

The Gate window itself never needs the network, so you can always switch
back.

### When a route goes down

Its apps are blocked until it's back. They are never sent out your normal
connection behind your back. Each route's panel has these settings:

- **If this route goes down:** block its traffic (the default), or use
  another route you choose. When the route comes back, new connections
  return to it after 10 seconds; running ones stay where they are until
  they close.
- **Connect:** *Always* (kept up), *On demand* (connects when one of its
  apps starts, disconnects 5 minutes after the last one stops), or
  *Manually*. If you press Disconnect, the route stays off until you
  press Connect.
- **DNS:** the tunnel's own server, or a custom one. An app's lookups go
  through its route, so your normal network never sees the names it
  looks up.
- **Local network:** *Allow* lets the route's apps reach your printer,
  NAS or router directly. *Block* keeps them away from the local network
  (the default for Tor).

If Gate warns that **DNS may leave outside this tunnel**, your system
sends lookups through systemd-resolved in a way Gate can't route (common
on Fedora and Ubuntu). **Fix it** changes one line in
`/etc/nsswitch.conf` after asking for your password, and **Undo** puts
the line back. Gate never changes it on its own.

### Pausing Gate

The switch at the top left pauses Gate: all traffic goes out unmanaged.
Apps marked **Always protected** (the lock next to an app in a route's
panel) stay blocked while Gate is paused.

### The tray

Closing the window hides it to the tray. The service keeps protecting you
whether the window is open or not. The tray icon is green when everything
is fine, grey when Gate is paused, and amber when a route is down or the
service can't be reached. **Start at login** in the toolbar starts the
app hidden in the tray. On GNOME the tray needs the AppIndicator
extension; without it, closing the window quits the app (the service
keeps running).

## If Gate blocks too much

From a terminal, this takes all of Gate's rules out until the service
next starts:

```sh
sudo gated --remove-rules
```

If you can't reach a desktop, use a text console (Ctrl+Alt+F3), or start
the computer with `gate.off` on the kernel command line: Gate stays off
for that one boot. [Getting your network back](docs/recovery.md) has the
details. You can always log in and use `sudo`: Gate only blocks traffic,
never logins.

## Updating and removing

Install a newer package the same way as the first one. A running service
is restarted so that the service and the app stay in step.

Removing the package (`sudo pacman -R gate`, `sudo apt remove gate`,
`sudo dnf remove gate`) first stops Gate and takes all its rules and
tunnels out of the system, then removes the files. Your settings stay in
`/var/lib/gate` in case you reinstall. `sudo apt purge gate` deletes them
too; on other distributions, `sudo rm -r /var/lib/gate /var/lib/gate-tor`.

## Working on Gate

See [docs/development.md](docs/development.md).

## License

Copyright © 2026 Maseus.

Gate is free software: you can redistribute it and/or modify it under the
terms of the GNU General Public License as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later
version. It is distributed in the hope that it will be useful, but
WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
or FITNESS FOR A PARTICULAR PURPOSE. See [LICENSE](LICENSE) for the full
text.

Gate is an independent project, not affiliated with or endorsed by Proton
AG. Proton and Proton VPN are trademarks of Proton AG; Gate only imports
the configuration files you download from your own Proton account.
