//! Prints where each icon name is found in your icon theme (roadmap 4.6):
//! `cargo run -p gate-core --example icons -- kitty firefox steam`.
//! With no names, uses the `Icon=` of every desktop file in /usr/share/applications.

use gate_core::icons::{base_dirs, configured_theme, IconLookup};
use std::path::PathBuf;

fn main() {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let config = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| home.as_ref().map(|h| h.join(".config")));
    let read = |rel: &str| config.as_ref().and_then(|c| std::fs::read_to_string(c.join(rel)).ok());
    let theme = configured_theme(read("kdeglobals").as_deref(), &[read("gtk-4.0/settings.ini"), read("gtk-3.0/settings.ini")]);
    let data_home = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from);
    let l = IconLookup::new(base_dirs(home.as_deref(), data_home.as_deref(), std::env::var("XDG_DATA_DIRS").ok().as_deref()), theme.as_deref().unwrap_or("hicolor"));
    println!("themes: {}", l.themes().join(" -> "));
    let mut names: Vec<String> = std::env::args().skip(1).collect();
    if names.is_empty() {
        for e in std::fs::read_dir("/usr/share/applications").into_iter().flatten().flatten() {
            if let Ok(t) = std::fs::read_to_string(e.path()) {
                if let Some(i) = t.lines().find_map(|l| l.strip_prefix("Icon=")) {
                    if !i.trim().is_empty() {
                        names.push(i.trim().to_string());
                    }
                }
            }
        }
        names.sort();
        names.dedup();
    }
    let (mut found, total) = (0, names.len());
    for n in &names {
        match l.find(n, 48, 1) {
            Some(p) => {
                found += 1;
                println!("  {n:40} {}", p.display());
            }
            None => println!("  {n:40} (none: initial)"),
        }
    }
    println!("{found}/{total} found");
}
