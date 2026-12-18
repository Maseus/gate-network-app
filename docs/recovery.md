# Getting your network back

Gate fails closed (decision 2): if something goes wrong, your apps lose
their network rather than leak. This page shows how to get it back,
from the quickest way to the most thorough. None of these steps need the
network, and none of them lose your settings.

Gate only ever blocks **login users' traffic** (uid 1000 and up). The
machine itself keeps working: you can always log in, use `sudo`, and reach
it over SSH. System services (NetworkManager, DHCP, DNS) aren't blocked
either.

## What can block you

- **The boot lock.** At boot, `gate-lock.service` blocks every login
  user's traffic before the network comes up. Once `gated` (Gate's
  service) has loaded its rules, a second or two later, it replaces the
  lock. If `gated` can't start, the lock stays.
- **The service being down.** When `gated` stops or crashes, its rules
  stay in the kernel on purpose. systemd restarts it, at first within
  seconds, then once a minute, for as long as it takes. The Gate window
  says "Gate service isn't running" meanwhile.
- **A kernel updated since this boot.** Some distributions (Arch among
  them) delete the running kernel's modules when they install a new
  kernel. Until you reboot, the kernel can't load the parts Gate's rules
  need, so a `gated` (re)started in between can't load its rules: it logs
  "the kernel can't load the nftables modules Gate's rules need … reboot".
  Rules already in keep working. Rebooting fixes it; until then, step 1
  below gets your network back.
- **Your own settings.** Under the Block policy, every app without a
  working route is blocked, and so is a route whose tunnel is down.
  In this case Gate is working as intended: change the settings in the
  window. These steps are for when you can't.

## 1. From your desktop: remove Gate's rules

In a terminal:

    sudo gated --remove-rules

This takes all of Gate's rules, routing and tunnels out of the kernel at
once, the boot lock included. Your settings stay. If `gated` is
running, or starts again later, it loads its rules again. To keep Gate
from starting at all, until you turn it back on:

    sudo systemctl disable --now gated gate-lock
    sudo gated --remove-rules

To turn it back on:

    sudo systemctl enable --now gate-lock gated

## 2. Without a desktop: a text console

Press **Ctrl+Alt+F3** (F2 to F6 all work), log in with your user name
and password, and run the commands from step 1. **Ctrl+Alt+F1** or
**F2** goes back to the desktop.

## 3. At boot: `gate.off`

Starting with `gate.off` on the kernel command line, Gate stays off for
that one boot: neither the boot lock nor `gated` runs, so nothing is
blocked. Nothing is changed for good: the next normal boot has Gate back.
The Gate window says "Gate is off for this boot".

**systemd-boot** (Arch's usual boot loader):

1. Restart. If the boot menu doesn't show, hold **Space** while the
   machine starts. From a running system, `systemctl reboot
   --boot-loader-menu=30` restarts and shows the menu for 30 seconds.
2. Choose the entry you normally boot, and press **e**.
3. Go to the end of the line, type a space and `gate.off`, then press
   **Enter**. If your disk is encrypted, you're asked for its password as
   usual.

If pressing **e** does nothing, editing is turned off in
`/boot/loader/loader.conf` (`editor no`); use the text console instead.

**GRUB** (Debian's and Fedora's): at the menu, choose the entry and press
**e**. If the menu doesn't show, hold **Shift** (or press **Esc**) while
the machine starts. Find the line that starts with `linux`, add a space
and `gate.off` at its end, then press **Ctrl+X**.

## Checking what's going on

    journalctl -b -u gate-lock -u gated     # this boot's messages from Gate
    systemctl status gated gate-lock
    sudo nft list table inet gate           # Gate's rules; a "boot_lock" chain means the lock is still in

## Removing Gate completely

Remove the package (`sudo pacman -R gate`, `sudo apt remove gate`, `sudo
dnf remove gate`). Before its files go, it stops Gate and takes all of
its rules and tunnels out, and puts `/etc/nsswitch.conf` back if Gate's
DNS fix changed it. If any of that fails it says so and what to run.
Your settings stay in `/var/lib/gate`; `sudo apt purge gate` deletes
them too.

Installed from the repository instead: `sudo packaging/dev-install.sh
uninstall` (add `--purge` to delete Gate's settings too). It removes the
services and all of Gate's rules, and says so if anything is left.

When Gate works but doesn't do what you expect, see
[Troubleshooting](troubleshooting.md).
