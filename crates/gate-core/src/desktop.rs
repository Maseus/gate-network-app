//! Desktop entries (roadmap 4.3): an app's name, icon and freedesktop
//! categories, from its `.desktop` file (Desktop Entry Specification 1.5).
//! Pure: text in, fields out. gated finds and reads the files (`apps.rs`).

/// What Gate shows for an app, from its desktop file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DesktopInfo {
    pub name: String,
    /// An icon name (looked up in the icon theme, 4.6) or an absolute path.
    pub icon: Option<String>,
    /// freedesktop Categories, e.g. `Network`, `WebBrowser`: these feed the
    /// category groups (decision 6).
    pub categories: Vec<String>,
    /// Not shown in menus: daemons such as KDE Connect's. Still an app to Gate.
    pub no_display: bool,
}

/// Whether `id` is safe to turn into a file name. Desktop ids come from unit
/// names, which users choose, and gated reads files as root.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 255
        && !id.starts_with('.')
        && !id.contains("..")
        && !id.chars().any(|c| c == '/' || c == '\\' || c.is_control())
}

/// The relative paths under an `applications` directory that can hold the
/// desktop file `id`: `a-b-c` is `a-b-c.desktop`, or in subdirectories
/// (`a/b-c.desktop`, `a/b/c.desktop`, ...), since a subdirectory's name
/// becomes a prefix of the id. At most 4 dashes are tried as directories.
pub fn candidates(id: &str) -> Vec<String> {
    if !valid_id(id) {
        return vec![];
    }
    let dashes: Vec<usize> = id.match_indices('-').map(|(i, _)| i).take(4).collect();
    (0u32..1 << dashes.len())
        .map(|mask| {
            let mut s: Vec<u8> = id.as_bytes().to_vec();
            for (bit, &i) in dashes.iter().enumerate() {
                if mask & (1 << bit) != 0 {
                    s[i] = b'/';
                }
            }
            format!("{}.desktop", String::from_utf8(s).expect("only ASCII dashes replaced"))
        })
        .collect()
}

/// Undoes the escapes of a string value (`\s`, `\n`, `\t`, `\r`, `\\`), and
/// with `list`, splits at unescaped `;`.
fn unescape(v: &str, list: bool) -> Vec<String> {
    let mut items = vec![String::new()];
    let mut chars = v.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some('s') => items.last_mut().unwrap().push(' '),
                Some('n') => items.last_mut().unwrap().push('\n'),
                Some('t') => items.last_mut().unwrap().push('\t'),
                Some('r') => items.last_mut().unwrap().push('\r'),
                Some(other) => items.last_mut().unwrap().push(other), // `\\`, `\;`
                None => items.last_mut().unwrap().push('\\'),
            },
            ';' if list => items.push(String::new()),
            c => items.last_mut().unwrap().push(c),
        }
    }
    items.retain(|s| !s.is_empty());
    items
}

/// The locale keys to try for `locale` (e.g. `sr_RS.UTF-8@latin`), best
/// first, as the spec orders them: `lang_COUNTRY@MOD`, `lang_COUNTRY`,
/// `lang@MOD`, `lang`.
fn locale_keys(locale: &str) -> Vec<String> {
    let (rest, modifier) = match locale.split_once('@') {
        Some((r, m)) => (r, Some(m)),
        None => (locale, None),
    };
    let rest = rest.split('.').next().unwrap_or(rest); // drop the encoding
    let (lang, country) = match rest.split_once('_') {
        Some((l, c)) => (l, Some(c)),
        None => (rest, None),
    };
    if lang.is_empty() || lang == "C" || lang == "POSIX" {
        return vec![];
    }
    let mut keys = vec![];
    if let (Some(c), Some(m)) = (country, modifier) {
        keys.push(format!("{lang}_{c}@{m}"));
    }
    if let Some(c) = country {
        keys.push(format!("{lang}_{c}"));
    }
    if let Some(m) = modifier {
        keys.push(format!("{lang}@{m}"));
    }
    keys.push(lang.to_string());
    keys
}

/// Parses a desktop file. `locale` picks the translated name (`LANG`-style,
/// `None` for the untranslated one). `None` if it isn't an application Gate
/// can use: another Type, `Hidden=true` (deleted, per the spec), or no Name.
pub fn parse(text: &str, locale: Option<&str>) -> Option<DesktopInfo> {
    let mut in_entry = false;
    let mut seen_entry = false;
    let mut fields: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            // Only the first group, which must be [Desktop Entry], counts.
            if seen_entry {
                break;
            }
            in_entry = trimmed == "[Desktop Entry]";
            seen_entry = true;
            if !in_entry {
                return None;
            }
            continue;
        }
        if !in_entry {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            // The first occurrence of a key wins.
            fields.entry(k.trim()).or_insert(v.trim());
        }
    }
    if fields.get("Type").copied() != Some("Application") || fields.get("Hidden").copied() == Some("true") {
        return None;
    }
    let localized = |key: &str| -> Option<String> {
        let keys = locale.map(locale_keys).unwrap_or_default();
        keys.iter()
            .find_map(|l| fields.get(format!("{key}[{l}]").as_str()))
            .or_else(|| fields.get(key))
            .map(|v| unescape(v, false).concat())
            .filter(|s| !s.trim().is_empty())
    };
    Some(DesktopInfo {
        name: localized("Name")?,
        icon: fields.get("Icon").map(|v| unescape(v, false).concat()).filter(|s| !s.is_empty()),
        categories: fields.get("Categories").map(|v| unescape(v, true)).unwrap_or_default(),
        no_display: fields.get("NoDisplay").copied() == Some("true"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Trimmed from /usr/share/applications on the dev machine (2026-11-25).
    const KITTY: &str = "[Desktop Entry]
Version=1.0
Type=Application
Name=kitty
GenericName=Terminal emulator
Comment=Fast, feature-rich, GPU based terminal
TryExec=kitty
StartupNotify=true
Exec=kitty
Icon=kitty
Categories=System;TerminalEmulator;
X-TerminalArgExec=--
X-TerminalArgTitle=--title
X-TerminalArgAppId=--class
X-TerminalArgDir=--working-directory
X-TerminalArgHold=--hold
";

    const KDECONNECTD: &str = "[Desktop Entry]
Type=Application
Exec=/usr/bin/kdeconnectd
X-KDE-StartupNotify=false
X-KDE-autostart-phase=1
X-GNOME-Autostart-enabled=false
OnlyShowIn=KDE;GNOME;Unity;XFCE;
NoDisplay=true
Icon=kdeconnect
Name=KDE Connect
Name[de]=KDE Connect
Name[fr]=KDEConnect
Name[sr@latin]=KDE‑konekcija
Name[sv]=KDE-anslut
";

    /// Firefox's entry is followed by action groups with their own Name=.
    const FIREFOX: &str = "[Desktop Entry]
Version=1.0
Name=Firefox
Name[de]=Firefox
GenericName=Web Browser
GenericName[de]=Internet-Browser
Exec=/usr/lib/firefox/firefox %u
Icon=firefox
Terminal=false
Type=Application
MimeType=text/html;text/xml;application/xhtml+xml;
StartupNotify=true
Categories=GNOME;GTK;Network;WebBrowser;
Keywords=Internet;WWW;Browser;Web;Explorer;
Actions=new-window;new-private-window;profilemanager;

[Desktop Action new-window]
Name=New Window
Name[de]=Neues Fenster
Exec=/usr/lib/firefox/firefox --new-window %u
";

    #[test]
    fn real_entries() {
        let k = parse(KITTY, None).unwrap();
        assert_eq!(k, DesktopInfo { name: "kitty".into(), icon: Some("kitty".into()), categories: vec!["System".into(), "TerminalEmulator".into()], no_display: false });
        let f = parse(FIREFOX, Some("de_DE.UTF-8")).unwrap();
        assert_eq!(f.name, "Firefox", "the action group's Name doesn't leak in");
        assert_eq!(f.categories, ["GNOME", "GTK", "Network", "WebBrowser"]);
        let d = parse(KDECONNECTD, None).unwrap();
        assert!(d.no_display);
        assert!(d.categories.is_empty());
    }

    #[test]
    fn locales() {
        let name = |l: Option<&str>| parse(KDECONNECTD, l).unwrap().name;
        assert_eq!(name(None), "KDE Connect");
        assert_eq!(name(Some("en_US.UTF-8")), "KDE Connect", "no en entry: the untranslated name");
        assert_eq!(name(Some("sv_SE.UTF-8")), "KDE-anslut", "sv_SE falls back to sv");
        assert_eq!(name(Some("fr")), "KDEConnect");
        assert_eq!(name(Some("sr_RS.UTF-8@latin")), "KDE‑konekcija", "sr_RS@latin falls back to sr@latin");
        assert_eq!(name(Some("C")), "KDE Connect");
        assert_eq!(name(Some("")), "KDE Connect");
    }

    #[test]
    fn what_isnt_an_app() {
        assert_eq!(parse("[Desktop Entry]\nType=Link\nName=x\nURL=https://example.com\n", None), None);
        assert_eq!(parse("[Desktop Entry]\nType=Application\nName=x\nHidden=true\n", None), None, "Hidden means deleted");
        assert_eq!(parse("[Desktop Entry]\nType=Application\nExec=x\n", None), None, "no Name");
        assert_eq!(parse("[Desktop Entry]\nType=Application\nName=  \n", None), None, "blank Name");
        assert_eq!(parse("[Something Else]\nType=Application\nName=x\n", None), None, "first group isn't the entry");
        assert_eq!(parse("Type=Application\nName=x\n", None), None, "no group at all");
        assert_eq!(parse("", None), None);
        assert_eq!(parse("\u{0}\u{1}garbage=\n[[[", None), None);
    }

    #[test]
    fn values() {
        let e = parse("# a comment\n[Desktop Entry]\nType = Application\nName=A\\sB\\\\C\nName=ignored\nCategories=Audio;Foo\\;Bar;;\nIcon=/opt/x/icon.png\r\n", None).unwrap();
        assert_eq!(e.name, "A B\\C", "escapes; the first Name wins");
        assert_eq!(e.categories, ["Audio", "Foo;Bar"]);
        assert_eq!(e.icon.as_deref(), Some("/opt/x/icon.png"));
    }

    #[test]
    fn ids_and_paths() {
        assert_eq!(candidates("kitty"), ["kitty.desktop"]);
        assert_eq!(candidates("wine-Programs-Foo"), ["wine-Programs-Foo.desktop", "wine/Programs-Foo.desktop", "wine-Programs/Foo.desktop", "wine/Programs/Foo.desktop"]);
        assert_eq!(candidates("Project Zomboid"), ["Project Zomboid.desktop"]);
        assert_eq!(candidates("a-b-c-d-e-f").len(), 16, "at most 4 dashes tried");
        for bad in ["", "../../etc/shadow", "..", ".hidden", "a/b", "a\\b", "a\nb", "a..b"] {
            assert!(!valid_id(bad) && candidates(bad).is_empty(), "{bad:?}");
        }
    }
}
