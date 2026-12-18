//! systemd unit name → which app it is (decision 1, roadmap 4.2). Pure: the
//! name in, a classification out. gated feeds it the cgroup directory names
//! under the user's `app.slice` and under `system.slice` (decision 12).
//!
//! Desktop apps follow systemd's desktop environment naming
//! (systemd.io/DESKTOP_ENVIRONMENTS):
//!
//! - `app[-<launcher>]-<app id>[@<instance>].service` (KDE: `app-kitty@<uuid>.service`,
//!   autostart: `app-org.kde.kdeconnect.daemon@autostart.service`),
//! - `app[-<launcher>]-<app id>-<random>.scope` (GNOME: `app-gnome-org.gnome.Nautilus-4128.scope`,
//!   Flatpak: `app-flatpak-org.mozilla.firefox-12345.scope`).
//!
//! `-` separates the parts, so a `-` inside the app id is escaped as `\x2d`
//! and unescaped here. The app id is the desktop file id without `.desktop`.
//!
//! Beyond decision 1's table, found on the dev machine (2026-11-25):
//!
//! - **Terminal scopes.** kitty puts each window's shell in
//!   `kitty-<kitty's pid>-<n>.scope`, outside kitty's own unit; VTE terminals
//!   (GNOME Terminal) use `vte-spawn-<uuid>.scope` and tmux
//!   `tmux-spawn-<uuid>.scope`. They're the terminal's: decision 1 has CLI
//!   tools share the terminal's route. Which terminal is resolved by process
//!   (the scope's processes' parent), so that's left to gated (4.4).
//! - **D-Bus activated services**: `app-dbus\x2d:1.2\x2d<bus name>.slice`
//!   (user) and `system-dbus\x2d:1.2\x2d<bus name>.slice` (system), each
//!   holding a `dbus-:1.2-<bus name>@0.service`. Identified by bus name.
//! - **Template services** (2026-12-18): `<name>@<instance>.service` is the
//!   app `<name>@.service`, whatever the instance ([`service_app_id`]).

use crate::model::AppKind;

/// What a unit is, as far as Gate is concerned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unit {
    /// Something Gate can route, identified by `app_id`.
    App { app_id: String, kind: AppKind },
    /// A terminal's window or tab. Its processes belong to the terminal's app:
    /// `pid` is the terminal's, when the name gives it (kitty).
    Terminal { terminal: &'static str, pid: Option<u32> },
    /// Not an app: slices that only group others, sockets, mounts, gated itself.
    Ignore,
}

/// Where a unit's cgroup sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// `user.slice/user-<uid>.slice/user@<uid>.service/app.slice`
    UserApps,
    /// `system.slice`
    System,
}

/// Undoes systemd's `\xNN` escaping. A malformed escape is kept as is.
pub fn unescape(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        // `\xNN`: four bytes, the last two hex digits.
        if b[i] == b'\\' && i + 4 <= b.len() && b[i + 1] == b'x' && b[i + 2].is_ascii_hexdigit() && b[i + 3].is_ascii_hexdigit() {
            if let Ok(v) = u8::from_str_radix(std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or(""), 16) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn split_suffix(unit: &str) -> Option<(&str, &str)> {
    let dot = unit.rfind('.')?;
    Some((&unit[..dot], &unit[dot + 1..]))
}

/// `<bus name>` from an escaped `dbus\x2d:1.2\x2d<bus name>`, if it is one.
fn dbus_name(escaped: &str) -> Option<String> {
    let s = unescape(escaped);
    let rest = s.strip_prefix("dbus-:")?;
    // `:1.2` is the connection that asked for the activation.
    let (_, name) = rest.split_once('-')?;
    (!name.is_empty()).then(|| name.to_string())
}

/// The app id (and launcher) in `<parts>` of `app-<parts>`, already without
/// `@instance` or `-random`.
fn desktop(parts: &str) -> Option<Unit> {
    let (launcher, id) = match parts.split_once('-') {
        Some((l, id)) => (Some(l), id),
        None => (None, parts),
    };
    let app_id = unescape(id);
    if app_id.is_empty() {
        return None;
    }
    let kind = if launcher == Some("flatpak") { AppKind::Flatpak } else { AppKind::Desktop };
    Some(Unit::App { app_id, kind })
}

/// The scope `gate run` starts `command` in (6.6, decision 1):
/// `gate-<name>-<n>.scope`, `<name>` the command's file name escaped the
/// way systemd escapes unit names (anything but letters, digits, `_`, `:`
/// and a non-leading `.` becomes `\xNN`, so `yt-dlp` is `yt\x2ddlp`), at
/// most 64 bytes of it. `n` makes each run's name unique; the app id
/// (`cli:<name>`) is the same every run, so a route chosen once sticks.
pub fn gate_run_unit(command: &str, n: u32) -> String {
    let base = command.rsplit('/').next().unwrap_or(command);
    let base: String = base.chars().take(64).collect();
    let mut name = String::new();
    for (i, b) in base.bytes().enumerate() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b':' => name.push(b as char),
            b'.' if i > 0 => name.push('.'),
            _ => name.push_str(&format!("\\x{b:02x}")),
        }
    }
    if name.is_empty() {
        name.push_str("cmd");
    }
    format!("gate-{name}-{n}.scope")
}

/// The app id `gate run` gives `command` (`cli:<name>`): what the watcher
/// reads back from [`gate_run_unit`]'s name.
pub fn gate_run_app_id(command: &str) -> String {
    let base = command.rsplit('/').next().unwrap_or(command);
    let base: String = base.chars().take(64).collect();
    format!("cli:{}", if base.is_empty() { "cmd" } else { &base })
}

/// `gate-<name>-<n>.scope` from `gate run` (decision 1).
fn gate_run(base: &str) -> Option<Unit> {
    let rest = base.strip_prefix("gate-")?;
    let (name, n) = rest.rsplit_once('-')?;
    if name.is_empty() || n.is_empty() || !n.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(Unit::App { app_id: format!("cli:{}", unescape(name)), kind: AppKind::Cli })
}

fn terminal(base: &str) -> Option<Unit> {
    if let Some(rest) = base.strip_prefix("kitty-") {
        // kitty-<pid>-<n>
        let (pid, n) = rest.split_once('-')?;
        if n.bytes().all(|c| c.is_ascii_digit()) {
            return Some(Unit::Terminal { terminal: "kitty", pid: pid.parse().ok() });
        }
    }
    for (prefix, terminal) in [("vte-spawn-", "vte"), ("tmux-spawn-", "tmux")] {
        if base.strip_prefix(prefix).is_some_and(|r| !r.is_empty()) {
            return Some(Unit::Terminal { terminal, pid: None });
        }
    }
    None
}

/// The app id of the service `unit`: its name, without the instance for a
/// template's (`foo@bar.service` → `foo@.service`, systemd's own name for the
/// template). KDE's crash handler starts as a new instance for every crash,
/// and each was saved as an app of its own: 107 of 201 on the dev machine.
pub fn service_app_id(unit: &str) -> String {
    match unit.strip_suffix(".service").and_then(|base| base.split_once('@')) {
        Some((name, _)) if !name.is_empty() => format!("{name}@.service"),
        _ => unit.to_string(),
    }
}

/// Classifies the unit whose cgroup directory is called `unit`.
pub fn classify(unit: &str, place: Place) -> Unit {
    let Some((base, suffix)) = split_suffix(unit) else { return Unit::Ignore };
    if base.is_empty() {
        return Unit::Ignore;
    }
    match place {
        Place::System => match suffix {
            "service" if unit == "gated.service" => Unit::Ignore,
            "service" => Unit::App { app_id: service_app_id(unit), kind: AppKind::Service },
            "slice" => base
                .strip_prefix("system-")
                .and_then(dbus_name)
                .map_or(Unit::Ignore, |name| Unit::App { app_id: name, kind: AppKind::Service }),
            _ => Unit::Ignore,
        },
        Place::UserApps => {
            if let Some(parts) = base.strip_prefix("app-") {
                let found = match suffix {
                    "service" => desktop(parts.split_once('@').map_or(parts, |(p, _)| p)),
                    "scope" => parts.rsplit_once('-').and_then(|(p, random)| (!random.is_empty()).then_some(p)).and_then(desktop),
                    "slice" => dbus_name(parts).map(|name| Unit::App { app_id: name, kind: AppKind::Service }),
                    _ => None,
                };
                return found.unwrap_or(Unit::Ignore);
            }
            match suffix {
                "scope" => gate_run(base).or_else(|| terminal(base)).unwrap_or_else(|| {
                    // A scope nothing names, e.g. `systemd-run --user --scope`.
                    Unit::App { app_id: unit.to_string(), kind: AppKind::Cli }
                }),
                // A user service: identified by its unit name (syncthing.service).
                "service" => Unit::App { app_id: service_app_id(unit), kind: AppKind::Service },
                _ => Unit::Ignore,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use AppKind::*;
    use Place::*;

    fn app(id: &str, kind: AppKind) -> Unit {
        Unit::App { app_id: id.into(), kind }
    }

    /// Every unit in app.slice and system.slice on the dev machine
    /// (Arch, KDE Plasma 6, systemd 262), 2026-11-25.
    #[test]
    fn gate_run_names_round_trip() {
        // What `gate run` names a scope is what the watcher reads back.
        for (cmd, id) in [
            ("curl", "cli:curl"),
            ("/usr/bin/curl", "cli:curl"),
            ("yt-dlp", "cli:yt-dlp"),
            ("python3.12", "cli:python3.12"),
            ("./script.sh", "cli:script.sh"),
            (".hidden", "cli:.hidden"),
            ("my tool", "cli:my tool"),
            ("naïve", "cli:naïve"),
            ("a\\b", "cli:a\\b"),
        ] {
            let unit = gate_run_unit(cmd, 4242);
            assert!(unit.starts_with("gate-") && unit.ends_with("-4242.scope"), "{unit}");
            assert!(unit.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:.\\-".contains(&b)), "only unit-name characters: {unit}");
            assert_eq!(classify(&unit, UserApps), app(id, Cli), "{cmd} → {unit}");
            assert_eq!(gate_run_app_id(cmd), id, "gate run waits for the app id the watcher will see");
        }
        assert_eq!(gate_run_unit("yt-dlp", 12), r"gate-yt\x2ddlp-12.scope", "the form the dev machine's units use");
        assert_eq!(gate_run_unit("", 1), "gate-cmd-1.scope");
        assert_eq!(gate_run_unit("/usr/bin/", 1), "gate-cmd-1.scope");
        assert!(gate_run_unit(&"x".repeat(500), 1).len() < 100, "long names are cut");
    }

    #[test]
    fn units_from_the_dev_machine() {
        let user = [
            (r"app-dbus\x2d:1.26\x2dorg.a11y.atspi.Registry.slice", app("org.a11y.atspi.Registry", Service)),
            (r"app-dbus\x2d:1.2\x2dorg.freedesktop.Notifications.slice", app("org.freedesktop.Notifications", Service)),
            (r"app-dbus\x2d:1.2\x2dorg.kde.KSplash.slice", app("org.kde.KSplash", Service)),
            (r"app-dbus\x2d:1.2\x2dorg.kde.kwalletd6.slice", app("org.kde.kwalletd6", Service)),
            ("app-kitty@3287b60c27f94e6e9350d05bfbe6ad8d.service", app("kitty", Desktop)),
            ("app-kitty@ae1ae39605fa492196a95d8e96c07463.service", app("kitty", Desktop)),
            ("app-org.kde.discover.notifier@autostart.service", app("org.kde.discover.notifier", Desktop)),
            ("app-org.kde.kdeconnect.daemon@autostart.service", app("org.kde.kdeconnect.daemon", Desktop)),
            ("app-steam@bea71032824e40d6ada3662656ec04ae.service", app("steam", Desktop)),
            ("dbus.socket", Unit::Ignore),
            ("dconf.service", app("dconf.service", Service)),
            ("flatpak-session-helper.service", app("flatpak-session-helper.service", Service)),
            ("kitty-23698-0.scope", Unit::Terminal { terminal: "kitty", pid: Some(23698) }),
            ("kitty-24053-0.scope", Unit::Terminal { terminal: "kitty", pid: Some(24053) }),
            ("kitty-24053-3.scope", Unit::Terminal { terminal: "kitty", pid: Some(24053) }),
            ("syncthing.service", app("syncthing.service", Service)),
            ("xdg-desktop-portal-gtk.service", app("xdg-desktop-portal-gtk.service", Service)),
            // Made by dev/fake-tunnel-check.sh (`systemd-run --user --scope --unit=…`).
            ("gate-check-app.scope", app("gate-check-app.scope", Cli)),
        ];
        for (unit, want) in user {
            assert_eq!(classify(unit, UserApps), want, "{unit}");
        }
        let system = [
            ("accounts-daemon.service", app("accounts-daemon.service", Service)),
            ("NetworkManager.service", app("NetworkManager.service", Service)),
            ("wpa_supplicant.service", app("wpa_supplicant.service", Service)),
            ("gated.service", Unit::Ignore),
            ("boot.mount", Unit::Ignore),
            (r"\x2esnapshots.mount", Unit::Ignore),
            ("dev-zram0.swap", Unit::Ignore),
            ("systemd-journalctl.socket", Unit::Ignore),
            (r"system-dbus\x2d:1.2\x2dorg.kde.powerdevil.backlighthelper.slice", app("org.kde.powerdevil.backlighthelper", Service)),
            (r"system-gpg\x2dagent.slice", Unit::Ignore),
            ("system-getty.slice", Unit::Ignore),
        ];
        for (unit, want) in system {
            assert_eq!(classify(unit, System), want, "{unit}");
        }
    }

    /// Patterns from systemd's naming spec and other desktops, not running on
    /// the dev machine when collected.
    #[test]
    fn units_from_the_spec() {
        let cases = [
            ("app-gnome-org.gnome.Nautilus-4128.scope", app("org.gnome.Nautilus", Desktop)),
            ("app-flatpak-org.mozilla.firefox-12345.scope", app("org.mozilla.firefox", Flatpak)),
            ("app-flatpak-com.nvidia.geforcenow-3051.scope", app("com.nvidia.geforcenow", Flatpak)),
            ("app-org.mozilla.firefox@1c2d.service", app("org.mozilla.firefox", Desktop)),
            // A `-` in the desktop file id is escaped.
            (r"app-google\x2dchrome@0a1b.service", app("google-chrome", Desktop)),
            (r"app-gnome-google\x2dchrome-881.scope", app("google-chrome", Desktop)),
            // No instance part is allowed for services.
            ("app-org.kde.konsole.service", app("org.kde.konsole", Desktop)),
            ("gate-curl-1.scope", app("cli:curl", Cli)),
            (r"gate-yt\x2ddlp-12.scope", app("cli:yt-dlp", Cli)),
            ("vte-spawn-6e1f0f8c-4d55-4b0d-9a65-3b1f1a5f0c1e.scope", Unit::Terminal { terminal: "vte", pid: None }),
            ("tmux-spawn-0b7e9b52-ff07-4a4e-a3a1-5c6b0ffba3e2.scope", Unit::Terminal { terminal: "tmux", pid: None }),
            ("run-r0b1c2d3e4f5.scope", app("run-r0b1c2d3e4f5.scope", Cli)),
        ];
        for (unit, want) in cases {
            assert_eq!(classify(unit, UserApps), want, "{unit}");
        }
    }

    #[test]
    fn odd_names_are_ignored_not_misread() {
        for unit in ["", ".service", "app-.service", "app-@x.service", "app-x-.scope", "noextension", "app-foo.mount", "app-dbus.slice"] {
            assert_eq!(classify(unit, UserApps), Unit::Ignore, "{unit:?}");
        }
        // Not quite gate run or kitty: plain scopes.
        assert_eq!(classify("gate-x.scope", UserApps), app("gate-x.scope", Cli));
        assert_eq!(classify("gate-x-1a.scope", UserApps), app("gate-x-1a.scope", Cli));
        assert_eq!(classify("kitty-abc.scope", UserApps), app("kitty-abc.scope", Cli));
    }

    #[test]
    fn a_templates_instances_are_one_app() {
        let want = app("drkonqi-coredump-launcher@.service", Service);
        for unit in ["drkonqi-coredump-launcher@13-4120-1524_28727-1000.service", "drkonqi-coredump-launcher@10-45085-365431_358235-0.service"] {
            assert_eq!(classify(unit, UserApps), want, "{unit}");
            assert_eq!(classify(unit, System), want, "{unit}");
        }
        for (unit, id) in [
            ("a@b.c.service", "a@.service"),
            ("a@b@c.service", "a@.service"),
            ("a@.service", "a@.service"),
            ("syncthing.service", "syncthing.service"),
            ("@x.service", "@x.service"),
            ("org.kde.kwalletd6", "org.kde.kwalletd6"),
        ] {
            assert_eq!(service_app_id(unit), id, "{unit}");
        }
    }

    #[test]
    fn unescaping() {
        assert_eq!(unescape(r"google\x2dchrome"), "google-chrome");
        assert_eq!(unescape(r"\x2esnapshots"), ".snapshots");
        assert_eq!(unescape(r"bad\xZZ"), r"bad\xZZ");
        assert_eq!(unescape(r"cut\x2"), r"cut\x2");
        assert_eq!(unescape("plain"), "plain");
    }
}
