# Gate: threat model and security review (roadmap 8.4)

Written 2026-12-03, against the code at the 8.4 commit. Re-read it when the
socket protocol, the unit, or what gated runs as root changes.

## What Gate is for, and what it isn't

Gate decides, per app, which way that app's traffic leaves the machine
(Direct, a WireGuard/Proton/OpenVPN tunnel, Tor, or nowhere), and keeps that
promise when things fail: a tunnel down, gated crashed, the machine booting
(decision 2: fail closed).

**It protects** a user's traffic from going out the wrong way: a VPN-only
app leaking onto the plain network, DNS lookups leaking past the tunnel
(decision 9, 16), traffic slipping out before Gate is up (the boot lock,
8.1), and one local user from changing or seeing another user's routing.

**It does not protect against:**
- **Malware running as you.** systemd hands your cgroup subtree to you, so
  anything running as you can join any of your apps' cgroups and borrow its
  route (decision 12). Gate routes; it doesn't sandbox.
- **Root.** Root can remove the rules (`gated --remove-rules` is the
  documented way out, docs/recovery.md).
- **The tunnel's far end.** A VPN provider sees what you send through it;
  Tor's exit sees unencrypted traffic.
- **A machine booted with `gate.off`** (the documented way out at boot) or
  from other media.

## Who and what is trusted

| Party | Trust |
|---|---|
| root, the kernel, systemd | Fully trusted. |
| gated | Root with seven capabilities (below); trusted to enforce. |
| A login user (uid 1000–60000) | Trusted with their own routing only. May send gated anything. |
| System accounts (a web server, a daemon) | Not served at all (8.4). |
| The app (Tauri) | Runs as the user; no more trusted than the user. |
| openvpn | Run by gated as the `openvpn` user (else `nobody`) with `CAP_NET_ADMIN` alone, on a profile Gate rebuilt. Talks to a VPN server on the internet. |
| tor | Run by gated as tor's own user (`tor`, `debian-tor` or `toranon`, by distribution), else `nobody`. Talks to the Tor network. |
| Imported configs, profiles | Written by a VPN provider or the user: untrusted text, parsed by allow-list. |
| Desktop files, icon themes in a user's home | Written by that user: untrusted, read by root (desktop files) or the user (icons). |
| Cgroup names under a user's tree | Chosen by that user (they can `mkdir` there): untrusted. |

## Attack surface, and what the review found

The boundary that matters most is **local user → root**: gated is root, its
socket (`/run/gate/gated.sock`, 0666, decision 11) is open to every local
user, and several things it reads as root are written by users.

### 1. The socket protocol (`gate-core/src/protocol.rs`, `gated/src/lib.rs`)

- **Who's calling:** `SO_PEERCRED`'s uid, from the kernel; nothing the
  client says about itself is believed. Each uid has its own `Service`; no
  command names a uid, so no command can reach another user's state.
- **Framing:** 4-byte length, refused above 1 MiB before allocating;
  truncated and garbage frames end that connection only (tests:
  `protocol.rs`, `tests/server.rs`).
- **Handshake:** must come first, within 5 s, with the exact protocol
  version; a second Hello ends the connection.
- **Slow readers:** each client's outgoing messages go through a 16-message
  queue; a subscriber that falls behind skips snapshots, so it can't make
  gated buffer without end.
- **Found and fixed (8.4):** the 64-connection cap was shared by everyone,
  so one user holding 64 idle connections locked every other user's app out
  of gated. Now each uid may hold 8 (`Admission`, `MAX_CONNECTIONS_PER_USER`;
  tests: `admission_caps_each_user_and_all`,
  `one_user_can_hold_only_a_few_connections`). Refusals happen in the accept
  loop, without a thread per attempt.
- **Found and fixed (8.4):** any uid was served, including system accounts:
  a compromised web server (uid 33) could have started tunnels and tor
  processes as root and taken route slots. gated now serves root and the
  login users the boot lock holds (1000–60000) only (`served_uid`; test:
  `served_uids_are_root_and_login_users`). This narrows decision 11.
- **Found and fixed (8.4):** `Client` didn't close its connection when
  dropped (its reader thread kept the socket), which under a per-user cap
  could add up to locking a user out. Dropping a client now closes it.

### 2. Input validation (`service.rs`, `engine.rs`, the parsers)

- **No paths over the socket** (decision 11): configs arrive as text, and
  the file name is only a label (control characters stripped, 64 characters).
- **WireGuard configs** (`wgconf.rs`): 64 KB max, known keys only, keys and
  addresses parsed, `PostUp`/`PreUp` and the like are never run, only noted
  (tests in the module).
- **OpenVPN profiles** (`ovpnconf.rs`): 64 KB max, rebuilt from an
  allow-list; certificates and keys inline only (no file paths); scripts,
  routes, DNS changes, `log` and similar are dropped with a note; gated adds
  `--script-security 0`, `--route-noexec`, `--ifconfig-noexec`,
  `--dns-updown disable` after the profile so they win. The environment is
  cleared.
- **OpenVPN credentials:** line breaks and NUL refused on input; quoted for
  the management protocol (`management_quote`); sent over the management
  socket, never written where openvpn reads them; stored 0600.
- **DNS servers:** must parse as an IP address (`valid_dns_server`).
- **Route ids** come from gated, never from a client; where one becomes a
  file name (`<id>.conf`, tor's directories) it's checked to be
  `[A-Za-z0-9_-]`.
- **Found and fixed (8.4): no per-user limits.** Route slots (65,534 marks
  and routing tables) are shared by all users, as are gated's memory and
  the time each sync takes; one user could take every slot (no one else
  could add a route) or grow their state without end. Now, per user: 32
  routes, 64 groups, names of 64 characters, 512 apps per group, app ids of
  256 bytes (`service.rs`, test `limits_per_user`; the app's name fields
  stop at 64 too). A client's locale is used only if it looks like one
  (test `only_plausible_locales_are_kept`). State saved before 8.4 with more
  is still loaded; only adding more is refused.

### 3. What root reads that users write

- **Cgroup names → the nft script.** App rules are written into an nft
  script as quoted strings, and users choose their cgroup names (checked on
  the dev machine: `mkdir 'x"y;z.mount'` in your own `app.slice` works).
  `cgroup_level` allows only unit-name characters, so a name could never
  end the quoted string: **no injection**. But **found and fixed (8.4):**
  such a name made the whole ruleset be refused, and the ruleset covers
  every user, so one user could stop gated applying anyone's changes (fail
  closed, but frozen). The watcher now never lists a unit whose path the
  ruleset can't hold (logged once), and should one get through anyway it
  costs only its own rule (tests `skips_units_the_ruleset_would_refuse`,
  `a_path_the_ruleset_refuses_costs_only_its_own_rule`). Also capped at
  1000 listed units per user (`lists_at_most_so_many_units_per_user`), as
  each becomes a map element in everyone's ruleset.
- **Desktop files** (`gated/src/apps.rs`, 4.3): ids are checked before
  they become file names; the opened file must be a regular file owned by
  the owner of the directory it was found in, checked on the open file
  descriptor (so a symlink to `/etc/shadow` or another user's file is
  refused however it's reached); opened non-blocking (a FIFO can't stall
  gated); 64 KB max; and opened with that user's file-system identity
  (`setfsuid`/`setfsgid`, the reading thread only; added after the review,
  below), so the kernel checks the user's own permissions and root's
  `CAP_DAC_OVERRIDE` plays no part. Only the parsed name, categories and
  icon *name* go back to the user.
- **Icons** are read by the app, as the user, not by gated.
- **`/proc/<pid>/cgroup`** of a terminal's pid (to tell which terminal a
  scope belongs to) is only believed if it names the same user's own app
  unit.

### 4. Files and permissions

| Path | Mode | Holds |
|---|---|---|
| `/var/lib/gate` | 0700 root | every user's state |
| `/var/lib/gate/<uid>/state.json` | 0600 | routes, groups, assignments |
| `/var/lib/gate/<uid>/wg/` | 0700 | imported configs (`.conf`, `.ovpn`), private keys |
| `/var/lib/gate/<uid>/wg/<id>.auth` | 0600 | OpenVPN username/password |
| `/var/lib/gate/slots.json` | 0600 | route slot numbers |
| `/var/lib/gate-tor` | 0700 root; 0711 once a Tor route connects (tor may pass through, not list) | tor's data, one 0700 directory per route, owned by `tor` |
| `/run/gate` | 0755 root | the socket |
| `/run/gate/ovpn` | 0711 root | one 0700 directory per tunnel, openvpn's user's: its rebuilt profile (0600) and management socket |
| `/run/gate/gated.sock` | 0666 | any local user may connect (decision 11) |

Writes are atomic (temp file with the final mode from the start, fsync,
rename); the unit's `UMask=0077` covers anything else. The UI never reads a
key back. Checked on the dev machine by `sudo dev/security-check.sh`.

### 5. Privileges

gated runs as root with a bounding set of seven capabilities, verified on
the running process (`CapEff` = `cap_chown, cap_dac_override, cap_fowner,
cap_kill, cap_setgid, cap_setuid, cap_net_admin`). Why each is needed is in
`packaging/systemd/gated.service`. The rest of the sandbox:
`NoNewPrivileges`, `ProtectSystem=strict` (writes only to its state, runtime
and `/proc/sys/net`), `ProtectHome=read-only`, `PrivateTmp`, no kernel
modules/logs/clock/hostname, `RestrictNamespaces`, `MemoryDenyWriteExecute`,
`SystemCallFilter=@system-service`, devices: `/dev/net/tun` only.
`systemd-analyze security gated.service`: **3.2, "OK"**; what it still
counts against gated (network admin, host network, runs as root) is the job.

gate-lock runs with `CAP_NET_ADMIN` only.

**Nothing in the bounding set can be dropped without losing a feature.**
The review's two recommendations were done on 2026-12-07 (decision 20):

- **openvpn holds `CAP_NET_ADMIN` alone.** It parses what a VPN server on
  the internet sends, and used to run as root with all seven of gated's
  capabilities. Now gated starts it as the `openvpn` user (the openvpn
  package's; `nobody` where there is none), no supplementary groups, with
  `CAP_NET_ADMIN` as its only (ambient) capability, which its tun device
  and `--mark` need and which survives reconnects (openvpn's own `--user`
  would drop it after setup and break them). Its files are in a 0700
  directory of its own. Test: the OpenVPN sandbox, with subordinate ids
  mapped, checks its uid, its capability sets and groups while the tunnel
  works end to end; four mutations caught (two others, extra bits in the
  sets before exec, change nothing: only the ambient set survives exec).
- **Desktop files are opened as their user** (`setfsuid`, above), so
  `CAP_DAC_OVERRIDE` no longer reaches into users' homes: it's left for
  tor's and openvpn's own 0700 directories and sockets. Test
  (`tests/desktop_files.rs`, a sandbox with a second user): the user's own
  0600 file is read; their file behind a directory only root, or only
  root's group, may enter is not; the thread is root's again afterwards.
  Four mutations caught (the group one after adding the group case).

### 6. Processes gated starts

- **nft:** `nft -f -` with a script gated generated; every user-derived
  string in it passes `cgroup_level` (above); marks and ports are numbers.
- **openvpn:** above; as its own user with `CAP_NET_ADMIN` alone. Dies
  with gated (`PR_SET_PDEATHSIG`, set after the change of user, which
  would clear it, from a long-lived thread).
- **tor:** as its own user (else `nobody`, never root), with a torrc gated writes from paths and a
  pid only (no user text); control over a socket in its own 0700 directory under
  `/run/gate/tor`.
- None get a shell, and none get user-chosen arguments.

### 7. The app

Runs as the user. Content Security Policy: `default-src 'self'`, no remote
scripts or connections; Tauri permissions: `core:default` only (no shell,
no file system, no HTTP). It reads icon files as the user. Its autostart
entry is a file in the user's own `~/.config/autostart`.

### 8. Logs

gated logs uids, route names and errors to the journal, which members of
`wheel`/`adm` can read. Imported configs and credentials have redacted
`Debug` output, and openvpn's and tor's own output isn't passed on. Checked:
three days of the dev machine's journal (3,037 lines) have no password or
private key.

## Residual risks, accepted

- Same-user malware borrowing an app's route (decision 12).
- Under Allow direct, an app gated hasn't seen yet goes out directly for
  ~25 ms (4.5); under Block, the user's catch-all blocks it.
- A local user can still use their own share of gated: 32 routes, some of
  them Tor or OpenVPN processes. Shared resources are bounded, not
  partitioned evenly.
- `CAP_DAC_OVERRIDE` itself (tor's and openvpn's directories), and openvpn's
  `CAP_NET_ADMIN`: a compromised openvpn could change the machine's
  network setup, though no longer read files or become another user.

## How this was reviewed

Read every place a socket command, a user-written file or a user-chosen
name reaches root code, probed what a user can actually do on the dev
machine, wrote a failing test for each problem before fixing it, then broke
each new guard on purpose (23 mutations, all caught once two tests were
strengthened). Full suite with sandboxes required passed. The roadmap also
asks for Claude Code's `/security-review` over the change.
