//! Start at login, hidden in the tray (decision 17): an XDG autostart entry.
//!
//! The user's own entry (`~/.config/autostart/app.gate.desktop`) wins over a
//! system one of the same name (`/etc/xdg/autostart`, which packaging can
//! ship, 8.5). So the switch works the same either way: on writes the user
//! entry (or, with a system entry, removes the user's override), off removes
//! it (or, with a system entry, writes one with `Hidden=true`).

use std::io;
use std::path::{Path, PathBuf};
use std::{env, fs};

pub const FILE: &str = "app.gate.desktop";
/// Starts the app with its window hidden.
pub const HIDDEN_ARG: &str = "--hidden";

/// `$XDG_CONFIG_HOME/autostart`, or `~/.config/autostart`.
pub fn user_dir() -> Option<PathBuf> {
    let base = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))?;
    Some(base.join("autostart"))
}

/// Each of `$XDG_CONFIG_DIRS` (default `/etc/xdg`), plus `autostart`.
pub fn system_dirs() -> Vec<PathBuf> {
    let dirs = env::var("XDG_CONFIG_DIRS").ok().filter(|s| !s.is_empty()).unwrap_or_else(|| "/etc/xdg".into());
    dirs.split(':').map(PathBuf::from).filter(|p| p.is_absolute()).map(|p| p.join("autostart")).collect()
}

fn system_entry(system: &[PathBuf]) -> bool {
    system.iter().any(|d| d.join(FILE).is_file())
}

/// Whether an entry switches itself off (`Hidden=true`, or GNOME's
/// `X-GNOME-Autostart-enabled=false`).
fn switched_off(entry: &str) -> bool {
    entry.lines().map(str::trim).any(|l| {
        let Some((k, v)) = l.split_once('=') else { return false };
        match k.trim() {
            "Hidden" => v.trim() == "true",
            "X-GNOME-Autostart-enabled" => v.trim() == "false",
            _ => false,
        }
    })
}

pub fn enabled(user: &Path, system: &[PathBuf]) -> bool {
    match fs::read_to_string(user.join(FILE)) {
        Ok(entry) => !switched_off(&entry),
        Err(_) => system_entry(system),
    }
}

pub fn set(user: &Path, system: &[PathBuf], on: bool, exe: &Path) -> io::Result<()> {
    let path = user.join(FILE);
    let content = match (on, system_entry(system)) {
        // The system's entry starts Gate; the user's would only override it.
        (true, true) | (false, false) => {
            return match fs::remove_file(&path) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        (true, false) => entry(exe),
        (false, true) => "[Desktop Entry]\nType=Application\nName=Gate\nHidden=true\n".to_string(),
    };
    fs::create_dir_all(user)?;
    let tmp = path.with_extension("desktop.tmp");
    fs::write(&tmp, content)?;
    fs::rename(&tmp, &path)
}

fn entry(exe: &Path) -> String {
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Gate\n\
         Comment=Shows Gate's state in the tray\n\
         Exec={} {HIDDEN_ARG}\n\
         Terminal=false\n\
         NoDisplay=true\n\
         X-GNOME-Autostart-enabled=true\n",
        quote_exec(&exe.to_string_lossy())
    )
}

/// Quotes a path for `Exec=` (Desktop Entry spec: inside double quotes, `"`,
/// `` ` ``, `$` and `\` are escaped with `\`; then the whole value's `\` is
/// escaped again as a string value, and `%` is doubled as a field code).
pub fn quote_exec(path: &str) -> String {
    let mut q = String::from("\"");
    for c in path.chars() {
        match c {
            '"' | '`' | '$' | '\\' => {
                q.push('\\');
                q.push(c);
            }
            '%' => q.push_str("%%"),
            _ => q.push(c),
        }
    }
    q.push('"');
    q.replace('\\', "\\\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dirs {
        root: PathBuf,
        user: PathBuf,
        system: Vec<PathBuf>,
    }

    impl Dirs {
        fn new(name: &str) -> Dirs {
            let root = env::temp_dir().join(format!("gate-autostart-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let (user, sys) = (root.join("home/autostart"), root.join("etc/xdg/autostart"));
            fs::create_dir_all(&sys).unwrap();
            Dirs { root, user, system: vec![sys] }
        }
        fn ship_system_entry(&self) {
            fs::write(self.system[0].join(FILE), entry(Path::new("/usr/bin/gate"))).unwrap();
        }
        fn user_entry(&self) -> Option<String> {
            fs::read_to_string(self.user.join(FILE)).ok()
        }
    }

    impl Drop for Dirs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    const EXE: &str = "/home/me/gate/target/release/gate-app";

    #[test]
    fn without_a_system_entry_the_switch_writes_and_removes_the_users() {
        let d = Dirs::new("plain");
        assert!(!enabled(&d.user, &d.system));
        set(&d.user, &d.system, true, Path::new(EXE)).unwrap();
        assert!(enabled(&d.user, &d.system));
        let e = d.user_entry().unwrap();
        assert!(e.contains(&format!("Exec=\"{EXE}\" --hidden\n")), "{e}");
        assert!(!switched_off(&e));
        set(&d.user, &d.system, false, Path::new(EXE)).unwrap();
        assert!(!enabled(&d.user, &d.system));
        assert_eq!(d.user_entry(), None);
        // Off twice is fine.
        set(&d.user, &d.system, false, Path::new(EXE)).unwrap();
    }

    #[test]
    fn with_a_system_entry_off_overrides_it_and_on_removes_the_override() {
        let d = Dirs::new("system");
        d.ship_system_entry();
        assert!(enabled(&d.user, &d.system));
        set(&d.user, &d.system, false, Path::new(EXE)).unwrap();
        assert!(!enabled(&d.user, &d.system));
        assert!(d.user_entry().unwrap().contains("Hidden=true"));
        set(&d.user, &d.system, true, Path::new(EXE)).unwrap();
        assert!(enabled(&d.user, &d.system));
        assert_eq!(d.user_entry(), None, "the system's entry starts Gate");
    }

    #[test]
    fn a_users_entry_switched_off_another_way_counts_as_off() {
        let d = Dirs::new("gnome");
        d.ship_system_entry();
        fs::create_dir_all(&d.user).unwrap();
        fs::write(d.user.join(FILE), "[Desktop Entry]\nType=Application\nX-GNOME-Autostart-enabled=false\n").unwrap();
        assert!(!enabled(&d.user, &d.system));
        fs::write(d.user.join(FILE), "[Desktop Entry]\nHidden = true\n").unwrap();
        assert!(!enabled(&d.user, &d.system));
        fs::write(d.user.join(FILE), "[Desktop Entry]\nHidden=false\n").unwrap();
        assert!(enabled(&d.user, &d.system));
    }

    #[test]
    fn exec_paths_are_quoted() {
        assert_eq!(quote_exec("/usr/bin/gate"), "\"/usr/bin/gate\"");
        assert_eq!(quote_exec("/home/a b/gate"), "\"/home/a b/gate\"");
        assert_eq!(quote_exec("/x/100%/g"), "\"/x/100%%/g\"");
        // `$` → `\$` inside the quotes, then `\` → `\\` as a string value.
        assert_eq!(quote_exec("/x/$HOME/g"), "\"/x/\\\\$HOME/g\"");
        assert_eq!(quote_exec("/x/a\"b"), "\"/x/a\\\\\"b\"");
    }

    #[test]
    fn dirs_follow_xdg() {
        // Read only: the env is shared with other tests.
        if let Some(u) = user_dir() {
            assert!(u.ends_with("autostart") && u.is_absolute());
        }
        assert!(system_dirs().iter().all(|d| d.ends_with("autostart") && d.is_absolute()));
    }
}
