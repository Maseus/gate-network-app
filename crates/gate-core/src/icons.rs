//! App icons (roadmap 4.6): finds the file for a desktop entry's `Icon=` in
//! the user's icon theme, per the freedesktop Icon Theme Specification.
//!
//! The app runs this, not gated: it runs as the user, so it sees their icon
//! theme setting and their own icons, and it's the one that shows them.
//!
//! Only PNG and SVG are returned: the web view can't show XPM.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

const EXTENSIONS: [&str; 2] = ["png", "svg"];
/// Inheritance deeper than this is a loop or a broken theme.
const MAX_DEPTH: usize = 10;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Fixed,
    Scalable,
    Threshold,
}

/// One `[subdir]` of an index.theme.
#[derive(Clone, PartialEq, Eq, Debug)]
struct Dir {
    path: String,
    size: u32,
    scale: u32,
    kind: Kind,
    min: u32,
    max: u32,
    threshold: u32,
}

impl Dir {
    fn matches(&self, size: u32, scale: u32) -> bool {
        if self.scale != scale {
            return false;
        }
        match self.kind {
            Kind::Fixed => size == self.size,
            Kind::Scalable => (self.min..=self.max).contains(&size),
            Kind::Threshold => (self.size.saturating_sub(self.threshold)..=self.size + self.threshold).contains(&size),
        }
    }

    /// How far this directory's icons are from the wanted size, in device pixels.
    fn distance(&self, size: u32, scale: u32) -> u32 {
        let want = size * scale;
        let (lo, hi) = match self.kind {
            Kind::Fixed => (self.size, self.size),
            Kind::Scalable => (self.min, self.max),
            Kind::Threshold => (self.size.saturating_sub(self.threshold), self.size + self.threshold),
        };
        let (lo, hi) = (lo * self.scale, hi * self.scale);
        if want < lo {
            lo - want
        } else {
            want.saturating_sub(hi)
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
struct Theme {
    name: String,
    inherits: Vec<String>,
    dirs: Vec<Dir>,
}

/// Sections and keys of an ini-style file (index.theme, kdeglobals,
/// settings.ini). Later duplicates of a key are ignored, like desktop files.
fn ini(text: &str) -> HashMap<&str, HashMap<&str, &str>> {
    let mut out: HashMap<&str, HashMap<&str, &str>> = HashMap::new();
    let mut section = "";
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(s) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = s;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.entry(section).or_default().entry(k.trim()).or_insert(v.trim());
        }
    }
    out
}

fn list(v: Option<&&str>) -> Vec<String> {
    v.map(|v| v.split(',').map(str::trim).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default()
}

fn parse_theme(name: &str, text: &str) -> Option<Theme> {
    let ini = ini(text);
    let head = ini.get("Icon Theme")?;
    let mut paths = list(head.get("Directories"));
    paths.extend(list(head.get("ScaledDirectories")));
    let mut seen = HashSet::new();
    let dirs = paths
        .into_iter()
        .filter(|p| seen.insert(p.clone()))
        .filter_map(|path| {
            let s = ini.get(path.as_str())?;
            let num = |k: &str| s.get(k).and_then(|v| v.parse::<u32>().ok());
            let size = num("Size")?;
            let kind = match s.get("Type").copied() {
                Some("Fixed") => Kind::Fixed,
                Some("Scalable") => Kind::Scalable,
                _ => Kind::Threshold,
            };
            let scale = num("Scale").unwrap_or(1).max(1);
            Some(Dir { size, scale, kind, min: num("MinSize").unwrap_or(size), max: num("MaxSize").unwrap_or(size), threshold: num("Threshold").unwrap_or(2), path })
        })
        .collect();
    Some(Theme { name: name.to_string(), inherits: list(head.get("Inherits")), dirs })
}

/// A theme or icon name is one path component, nothing that climbs out.
fn plain_name(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

fn image(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| EXTENSIONS.contains(&e.to_ascii_lowercase().as_str())) && path.is_file()
}

/// Where icons live, in lookup order: `~/.icons`, then `icons` under the
/// XDG data dirs (data home first), then `/usr/share/pixmaps`.
pub fn base_dirs(home: Option<&Path>, data_home: Option<&Path>, data_dirs: Option<&str>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(h) = home {
        out.push(h.join(".icons"));
    }
    match (data_home, home) {
        (Some(d), _) => out.push(d.join("icons")),
        (None, Some(h)) => out.push(h.join(".local/share/icons")),
        _ => {}
    }
    let dirs = data_dirs.filter(|d| !d.is_empty()).unwrap_or("/usr/local/share:/usr/share");
    out.extend(dirs.split(':').filter(|d| d.starts_with('/')).map(|d| Path::new(d).join("icons")));
    out.push(PathBuf::from("/usr/share/pixmaps"));
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    out
}

/// The user's icon theme, from the files desktops keep it in: KDE's
/// kdeglobals `[Icons] Theme`, then GTK 4's and GTK 3's settings.ini
/// `gtk-icon-theme-name`. Each is the file's text, if it exists.
pub fn configured_theme(kdeglobals: Option<&str>, gtk_settings: &[Option<String>]) -> Option<String> {
    let kde = kdeglobals.and_then(|t| ini(t).get("Icons").and_then(|s| s.get("Theme")).map(|v| v.to_string()));
    let gtk = || gtk_settings.iter().flatten().find_map(|t| ini(t).get("Settings").and_then(|s| s.get("gtk-icon-theme-name")).map(|v| v.trim_matches('"').to_string()));
    kde.or_else(gtk).filter(|t| plain_name(t))
}

/// Finds icon files for one icon theme. Parsed themes are kept, so make one
/// and reuse it.
pub struct IconLookup {
    bases: Vec<PathBuf>,
    /// The theme, what it inherits (depth first), then hicolor.
    chain: Vec<Theme>,
}

impl IconLookup {
    pub fn new(bases: Vec<PathBuf>, theme: &str) -> Self {
        let mut l = IconLookup { bases, chain: vec![] };
        let mut seen = HashSet::new();
        l.add(theme, &mut seen, 0);
        l.add("hicolor", &mut seen, 0);
        l
    }

    /// The names of the themes searched, in order.
    pub fn themes(&self) -> Vec<&str> {
        self.chain.iter().map(|t| t.name.as_str()).collect()
    }

    fn add(&mut self, name: &str, seen: &mut HashSet<String>, depth: usize) {
        if depth > MAX_DEPTH || !plain_name(name) || !seen.insert(name.to_string()) {
            return;
        }
        // The first base dir with the theme's index.theme defines it.
        let Some(theme) = self.bases.iter().find_map(|b| std::fs::read_to_string(b.join(name).join("index.theme")).ok()).and_then(|t| parse_theme(name, &t)) else {
            return;
        };
        let inherits = theme.inherits.clone();
        self.chain.push(theme);
        for parent in inherits {
            self.add(&parent, seen, depth + 1);
        }
    }

    /// The file for `icon` (an `Icon=` value) at `size` logical pixels and
    /// `scale`: an exact size match in the nearest theme, else that theme's
    /// closest size, else the next theme; then a loose file in a base dir.
    /// An absolute path is used as it is, if it's an image.
    pub fn find(&self, icon: &str, size: u32, scale: u32) -> Option<PathBuf> {
        if icon.starts_with('/') {
            let p = PathBuf::from(icon);
            return (!icon.split('/').any(|c| c == "..") && image(&p)).then_some(p);
        }
        // Old desktop files write `Icon=foo.png`; the spec says to look up `foo`.
        let name = EXTENSIONS.iter().find_map(|e| icon.strip_suffix(&format!(".{e}"))).unwrap_or(icon);
        if !plain_name(name) {
            return None;
        }
        let scale = scale.max(1);
        for theme in &self.chain {
            if let Some(p) = self.in_theme(theme, name, size, scale) {
                return Some(p);
            }
        }
        self.bases.iter().flat_map(|b| EXTENSIONS.iter().map(move |e| b.join(format!("{name}.{e}")))).find(|p| image(p))
    }

    fn in_theme(&self, theme: &Theme, name: &str, size: u32, scale: u32) -> Option<PathBuf> {
        let roots: Vec<PathBuf> = self.bases.iter().map(|b| b.join(&theme.name)).filter(|r| r.is_dir()).collect();
        let file = |dir: &Dir| roots.iter().flat_map(|r| EXTENSIONS.iter().map(move |e| r.join(&dir.path).join(format!("{name}.{e}")))).find(|p| image(p));
        if let Some(p) = theme.dirs.iter().filter(|d| d.matches(size, scale)).find_map(file) {
            return Some(p);
        }
        let mut best: Option<(u32, PathBuf)> = None;
        for d in &theme.dirs {
            let dist = d.distance(size, scale);
            if best.as_ref().is_some_and(|(b, _)| dist >= *b) {
                continue;
            }
            if let Some(p) = file(d) {
                best = Some((dist, p));
            }
        }
        best.map(|(_, p)| p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn tmp(name: &str) -> Tmp {
        let d = std::env::temp_dir().join(format!("gate-icons-test-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        Tmp(d)
    }

    fn put(root: &Path, rel: &str, text: &str) -> PathBuf {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, text).unwrap();
        p
    }

    // Trimmed from the dev machine's breeze-dark, breeze and hicolor index.theme.
    const BREEZE_DARK: &str = "[Icon Theme]\nName=Breeze Dark\nInherits=breeze,hicolor\nDirectories=apps/48,preferences/32\nScaledDirectories=apps/48@2x\n\n[apps/48]\nSize=48\nContext=Applications\nType=Scalable\nMinSize=48\nMaxSize=256\n\n[apps/48@2x]\nSize=48\nScale=2\nType=Scalable\nMinSize=48\nMaxSize=256\n\n[preferences/32]\nSize=32\nType=Scalable\nMinSize=32\nMaxSize=256\n";
    const BREEZE: &str = "[Icon Theme]\nName=Breeze\nInherits=hicolor\nDirectories=apps/48\n\n[apps/48]\nSize=48\nType=Scalable\nMinSize=48\nMaxSize=256\n";
    const HICOLOR: &str = "[Icon Theme]\nName=Hicolor\nDirectories=16x16/apps,48x48/apps,256x256/apps,scalable/apps\n\n[16x16/apps]\nSize=16\nType=Threshold\n\n[48x48/apps]\nSize=48\nType=Threshold\n\n[256x256/apps]\nSize=256\nType=Threshold\n\n[scalable/apps]\nMinSize=1\nSize=128\nMaxSize=256\nContext=Applications\nType=Scalable\n";

    /// Two base dirs like a real system: the user's data home and /usr/share.
    fn system(name: &str) -> (Tmp, PathBuf, PathBuf) {
        let t = tmp(name);
        let user = t.0.join("home/.local/share/icons");
        let sys = t.0.join("usr/share/icons");
        put(&sys, "breeze-dark/index.theme", BREEZE_DARK);
        put(&sys, "breeze/index.theme", BREEZE);
        put(&sys, "hicolor/index.theme", HICOLOR);
        fs::create_dir_all(&user).unwrap();
        (t, user, sys)
    }

    #[test]
    fn the_theme_then_what_it_inherits_then_hicolor() {
        let (_t, user, sys) = system("chain");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        assert_eq!(l.themes(), ["breeze-dark", "breeze", "hicolor"]);
        // An unknown theme still gets hicolor.
        let (_t, user, sys) = system("chain2");
        assert_eq!(IconLookup::new(vec![user, sys], "nope").themes(), ["hicolor"]);
    }

    #[test]
    fn inheritance_loops_end() {
        let t = tmp("loop");
        put(&t.0, "a/index.theme", "[Icon Theme]\nInherits=b\nDirectories=\n");
        put(&t.0, "b/index.theme", "[Icon Theme]\nInherits=a,../escape\nDirectories=\n");
        assert_eq!(IconLookup::new(vec![t.0.clone()], "a").themes(), ["a", "b"]);
    }

    #[test]
    fn the_users_theme_wins_over_hicolor() {
        let (_t, user, sys) = system("wins");
        put(&sys, "hicolor/scalable/apps/kdeconnect.svg", "<svg/>");
        let dark = put(&sys, "breeze-dark/preferences/32/kdeconnect.svg", "<svg/>");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        assert_eq!(l.find("kdeconnect", 48, 1), Some(dark));
    }

    #[test]
    fn an_inherited_theme_before_hicolor() {
        let (_t, user, sys) = system("inherit");
        put(&sys, "hicolor/48x48/apps/firefox.png", "png");
        let breeze = put(&sys, "breeze/apps/48/firefox.svg", "<svg/>");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        assert_eq!(l.find("firefox", 48, 1), Some(breeze));
    }

    #[test]
    fn an_exact_size_before_a_closer_guess() {
        let (_t, user, sys) = system("size");
        put(&sys, "hicolor/16x16/apps/kitty.png", "png");
        let big = put(&sys, "hicolor/256x256/apps/kitty.png", "png");
        let svg = put(&sys, "hicolor/scalable/apps/kitty.svg", "<svg/>");
        let l = IconLookup::new(vec![user.clone(), sys.clone()], "breeze-dark");
        // 48 fits scalable (1..256): an exact match.
        assert_eq!(l.find("kitty", 48, 1), Some(svg.clone()));
        fs::remove_file(&svg).unwrap();
        // No match at 48: the closest wins, 16 (30 px away) over 256 (206 px away).
        assert_eq!(l.find("kitty", 48, 1), Some(sys.join("hicolor/16x16/apps/kitty.png")));
        // At 200 the big one is closer.
        assert_eq!(l.find("kitty", 200, 1), Some(big));
    }

    #[test]
    fn hidpi_takes_the_scaled_directory() {
        let (_t, user, sys) = system("scale");
        put(&sys, "breeze-dark/apps/48/steam.svg", "<svg/>");
        let x2 = put(&sys, "breeze-dark/apps/48@2x/steam.svg", "<svg/>");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        assert_eq!(l.find("steam", 48, 2), Some(x2));
    }

    #[test]
    fn the_users_own_icons_come_first() {
        let (_t, user, sys) = system("own");
        put(&sys, "hicolor/scalable/apps/org.example.App.svg", "<svg/>");
        let mine = put(&user, "hicolor/scalable/apps/org.example.App.svg", "<svg/>");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        assert_eq!(l.find("org.example.App", 48, 1), Some(mine));
    }

    #[test]
    fn loose_files_absolute_paths_and_old_style_names() {
        let (t, user, sys) = system("loose");
        let pixmaps = t.0.join("usr/share/pixmaps");
        let loose = put(&pixmaps, "steam.png", "png");
        let l = IconLookup::new(vec![user, sys.clone(), pixmaps], "breeze-dark");
        assert_eq!(l.find("steam", 48, 1), Some(loose.clone()));
        assert_eq!(l.find("steam.png", 48, 1), Some(loose.clone()), "Icon=steam.png means steam");
        assert_eq!(l.find(loose.to_str().unwrap(), 48, 1), Some(loose.clone()));
        let xpm = put(&t.0, "opt/x.xpm", "xpm");
        assert_eq!(l.find(xpm.to_str().unwrap(), 48, 1), None, "the web view can't show XPM");
        put(&sys, "hicolor/scalable/apps/only.xpm", "xpm");
        assert_eq!(l.find("only", 48, 1), None);
        assert_eq!(l.find("/nonexistent.png", 48, 1), None);
    }

    #[test]
    fn names_cant_climb_out() {
        let (t, user, sys) = system("climb");
        put(&t.0, "secret.png", "png");
        let l = IconLookup::new(vec![user, sys], "breeze-dark");
        for bad in ["../../../secret", "../secret.png", "a/b", "", ".."] {
            assert_eq!(l.find(bad, 48, 1), None, "{bad}");
        }
        let dotted = format!("{}/usr/share/icons/../../../secret.png", t.0.display());
        assert_eq!(l.find(&dotted, 48, 1), None);
    }

    #[test]
    fn base_dirs_in_order() {
        let home = Path::new("/home/u");
        assert_eq!(
            base_dirs(Some(home), None, Some("/home/u/.local/share/flatpak/exports/share:/usr/share:relative")),
            [
                PathBuf::from("/home/u/.icons"),
                "/home/u/.local/share/icons".into(),
                "/home/u/.local/share/flatpak/exports/share/icons".into(),
                "/usr/share/icons".into(),
                "/usr/share/pixmaps".into(),
            ]
        );
        assert_eq!(base_dirs(None, Some(Path::new("/d")), None), [PathBuf::from("/d/icons"), "/usr/local/share/icons".into(), "/usr/share/icons".into(), "/usr/share/pixmaps".into()]);
    }

    #[test]
    fn the_configured_theme() {
        let kde = "[General]\nColorScheme=BreezeDark\n\n[Icons]\nTheme=Papirus-Dark\n";
        let gtk = Some("[Settings]\ngtk-decoration-layout=icon:minimize\ngtk-icon-theme-name=breeze-dark\n".to_string());
        assert_eq!(configured_theme(Some(kde), std::slice::from_ref(&gtk)).as_deref(), Some("Papirus-Dark"));
        // This machine: KDE writes no [Icons] for the default, but syncs GTK's setting.
        assert_eq!(configured_theme(Some("[General]\nColorScheme=BreezeDark\n"), &[None, gtk]).as_deref(), Some("breeze-dark"));
        assert_eq!(configured_theme(None, &[Some("[Settings]\ngtk-icon-theme-name=\"Adwaita\"\n".into())]).as_deref(), Some("Adwaita"));
        assert_eq!(configured_theme(Some("[Icons]\nTheme=../x\n"), &[]), None);
        assert_eq!(configured_theme(None, &[]), None);
    }

    /// On a machine with kitty installed, the real lookup finds its icon.
    #[test]
    fn this_machines_icons() {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let data_dirs = std::env::var("XDG_DATA_DIRS").ok();
        let bases = base_dirs(home.as_deref(), None, data_dirs.as_deref());
        if !Path::new("/usr/share/applications/kitty.desktop").exists() {
            return;
        }
        let l = IconLookup::new(bases, "hicolor");
        let p = l.find("kitty", 48, 1).expect("kitty's icon");
        assert!(p.starts_with("/usr/share/icons/hicolor") || p.starts_with("/usr/share/pixmaps"), "{}", p.display());
    }
}
