//! Finding an app's desktop file (roadmap 4.3), for one user.
//!
//! gated runs as root and reads files in the user's home, by a desktop id
//! that comes from a unit name the user chose. So:
//! - ids are checked before they become file names (no `/`, `..`, ...),
//! - the opened file must be a regular file owned by whoever owns the
//!   directory it was found in (the user for their own directories, root for
//!   system ones). That's checked on the open file, so a symlink to a file the
//!   user can't read (`/etc/shadow`) is refused, however it's reached,
//! - files are opened non-blocking (a FIFO can't stall gated) and capped at
//!   64 KB,
//! - and opened with the directory owner's file-system identity (8.4,
//!   `setfsuid`/`setfsgid`, this thread only): the kernel then checks the
//!   user's own permissions, and root's `CAP_DAC_OVERRIDE` plays no part,
//!   so gated can only open what that user could open themselves.
//!
//! The installed unit can't see /home yet (`ProtectHome=yes`); it needs
//! `ProtectHome=read-only` once gated uses this (4.5).

use gate_core::desktop::{self, DesktopInfo};
use gate_core::engine::SeenApp;
use gate_core::model::AppKind;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

const MAX_BYTES: u64 = 64 * 1024;

/// A `share` directory (holding `applications/`), who must own its files,
/// and whose identity they're opened with (`owner` and `group`).
#[derive(Clone, Debug)]
pub struct DataDir {
    pub path: PathBuf,
    pub owner: u32,
    pub group: u32,
}

/// Where `uid`'s desktop files are, most important first (XDG base dirs,
/// with the defaults: root can't see the user's environment).
pub fn data_dirs(uid: u32) -> Vec<DataDir> {
    let mut dirs = vec![];
    if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
        let share = user.dir.join(".local/share");
        let group = user.gid.as_raw();
        dirs.push(DataDir { path: share.join("flatpak/exports/share"), owner: uid, group });
        dirs.push(DataDir { path: share, owner: uid, group });
    }
    for system in ["/var/lib/flatpak/exports/share", "/usr/local/share", "/usr/share"] {
        dirs.push(DataDir { path: system.into(), owner: 0, group: 0 });
    }
    dirs
}

/// While alive, this thread opens files as `uid`/`gid` (see the module
/// notes). Where gated can't switch (not root), nothing changes.
struct FsIdentity {
    uid: nix::unistd::Uid,
    gid: nix::unistd::Gid,
}

impl FsIdentity {
    fn become_(uid: u32, gid: u32) -> FsIdentity {
        use nix::unistd::{setfsgid, setfsuid, Gid, Uid};
        // The group first, while the thread is still root's.
        let gid = setfsgid(Gid::from_raw(gid));
        let uid = setfsuid(Uid::from_raw(uid));
        FsIdentity { uid, gid }
    }
}

impl Drop for FsIdentity {
    fn drop(&mut self) {
        // Back to root first: that also gives the thread its file
        // capabilities back, which setting the group needs.
        nix::unistd::setfsuid(self.uid);
        nix::unistd::setfsgid(self.gid);
    }
}

/// Reads `path` if it exists. Errors for anything the checks refuse.
fn read_checked(path: &Path, dir: &DataDir) -> io::Result<Option<String>> {
    let owner = dir.owner;
    let opened = {
        let _as = FsIdentity::become_(dir.owner, dir.group);
        OpenOptions::new().read(true).custom_flags(libc_flags()).open(path)
    };
    let mut f = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::other("not a regular file"));
    }
    if meta.uid() != owner {
        return Err(io::Error::other(format!("owned by uid {}, expected {owner}", meta.uid())));
    }
    if meta.len() > MAX_BYTES {
        return Err(io::Error::other("too large for a desktop file"));
    }
    let mut buf = Vec::new();
    f.by_ref().take(MAX_BYTES).read_to_end(&mut buf)?;
    Ok(Some(String::from_utf8_lossy(&buf).into_owned()))
}

/// O_NONBLOCK | O_NOCTTY: opening a FIFO or a tty returns at once.
fn libc_flags() -> i32 {
    nix::fcntl::OFlag::O_NONBLOCK.bits() | nix::fcntl::OFlag::O_NOCTTY.bits()
}

/// The desktop entry for `id`, from the first directory that has one. A
/// file that exists but isn't usable (`Hidden=true`, another Type) hides
/// those after it, as the spec says. A refused file is skipped.
pub fn lookup(dirs: &[DataDir], id: &str, locale: Option<&str>) -> Option<DesktopInfo> {
    for dir in dirs {
        for rel in desktop::candidates(id) {
            let path = dir.path.join("applications").join(&rel);
            match read_checked(&path, dir) {
                Ok(Some(text)) => return desktop::parse(&text, locale),
                Ok(None) => {}
                Err(e) => eprintln!("gated: not using {}: {e}", path.display()),
            }
        }
    }
    None
}

/// What the app list shows for a running app (decision 15): its desktop
/// entry's name and categories where there is one, and whether it's
/// background plumbing or, for scopes nothing names, transient.
pub fn describe(app_id: &str, kind: AppKind, info: Option<DesktopInfo>) -> SeenApp {
    let (name, categories, background, transient, icon) = match (kind, info) {
        (AppKind::Desktop | AppKind::Flatpak, Some(i)) => (i.name, i.categories, i.no_display, false, i.icon),
        (AppKind::Desktop | AppKind::Flatpak, None) => (app_id.to_string(), vec![], true, false, None),
        (AppKind::Service, i) => match i {
            Some(i) => (i.name, vec![], true, false, i.icon),
            None => (app_id.trim_end_matches(".service").trim_end_matches('@').to_string(), vec![], true, false, None),
        },
        (AppKind::Cli, _) => match app_id.strip_prefix("cli:") {
            Some(tool) => (tool.to_string(), vec![], false, false, None),
            None => (app_id.to_string(), vec![], true, true, None),
        },
    };
    SeenApp { app_id: app_id.to_string(), name, kind, categories, background, transient, icon }
}

/// The system's locale (`LANG` in /etc/locale.conf), for users whose app
/// hasn't said which they use.
pub fn system_locale() -> Option<String> {
    let text = std::fs::read_to_string("/etc/locale.conf").ok()?;
    text.lines().find_map(|l| l.strip_prefix("LANG=")).map(|v| v.trim_matches('"').to_string()).filter(|v| !v.is_empty())
}

/// Descriptions by user, app and locale, so desktop files are read once.
#[derive(Default)]
pub struct Catalog {
    known: HashMap<(u32, String, Option<String>), SeenApp>,
}

impl Catalog {
    pub fn describe(&mut self, uid: u32, app_id: &str, kind: AppKind, locale: Option<&str>) -> SeenApp {
        let key = (uid, app_id.to_string(), locale.map(String::from));
        self.known
            .entry(key)
            .or_insert_with(|| {
                let info = (kind != AppKind::Cli).then(|| lookup(&data_dirs(uid), app_id, locale)).flatten();
                describe(app_id, kind, info)
            })
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{Duration, Instant};

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn me() -> u32 {
        nix::unistd::getuid().as_raw()
    }

    fn my_group() -> u32 {
        nix::unistd::getgid().as_raw()
    }

    /// A "user" and a "system" share dir, both owned by the test's user.
    fn dirs(name: &str) -> (Tmp, Vec<DataDir>) {
        let root = std::env::temp_dir().join(format!("gate-apps-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for d in ["user/applications", "system/applications"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        let dirs = vec![DataDir { path: root.join("user"), owner: me(), group: my_group() }, DataDir { path: root.join("system"), owner: me(), group: my_group() }];
        (Tmp(root), dirs)
    }

    fn entry(name: &str) -> String {
        format!("[Desktop Entry]\nType=Application\nName={name}\nCategories=Network;\n")
    }

    #[test]
    fn user_entries_come_first() {
        let (t, d) = dirs("order");
        fs::write(t.0.join("system/applications/org.example.App.desktop"), entry("System copy")).unwrap();
        assert_eq!(lookup(&d, "org.example.App", None).unwrap().name, "System copy");
        fs::write(t.0.join("user/applications/org.example.App.desktop"), entry("User copy")).unwrap();
        assert_eq!(lookup(&d, "org.example.App", None).unwrap().name, "User copy");
        // Hidden=true in the user's copy deletes it, system copy included.
        fs::write(t.0.join("user/applications/org.example.App.desktop"), "[Desktop Entry]\nType=Application\nName=x\nHidden=true\n").unwrap();
        assert_eq!(lookup(&d, "org.example.App", None), None);
    }

    #[test]
    fn subdirectories_prefix_the_id() {
        let (t, d) = dirs("subdir");
        fs::create_dir_all(t.0.join("user/applications/wine/Programs")).unwrap();
        fs::write(t.0.join("user/applications/wine/Programs/Notepad.desktop"), entry("Notepad")).unwrap();
        assert_eq!(lookup(&d, "wine-Programs-Notepad", None).unwrap().name, "Notepad");
    }

    #[test]
    fn refuses_what_root_shouldnt_read() {
        let (t, mut d) = dirs("refuse");
        let apps = t.0.join("user/applications");
        // A link to a root-owned file: refused on the opened file's owner.
        std::os::unix::fs::symlink("/etc/os-release", apps.join("evil.desktop")).unwrap();
        assert!(read_checked(&apps.join("evil.desktop"), &d[0]).is_err());
        assert_eq!(lookup(&d, "evil", None), None);
        // Files owned by someone else than the directory's owner.
        fs::write(apps.join("theirs.desktop"), entry("Theirs")).unwrap();
        d[0].owner = me() + 1;
        assert_eq!(lookup(&d, "theirs", None), None);
        d[0].owner = me();
        assert!(lookup(&d, "theirs", None).is_some());
        // Too big.
        fs::write(apps.join("big.desktop"), entry("Big") + &"#".repeat(70_000)).unwrap();
        assert_eq!(lookup(&d, "big", None), None);
        // Not a file name.
        assert_eq!(lookup(&d, "../applications/theirs", None), None);
    }

    #[test]
    fn a_fifo_cant_stall_gated() {
        let (t, d) = dirs("fifo");
        nix::unistd::mkfifo(&t.0.join("user/applications/stall.desktop"), nix::sys::stat::Mode::S_IRWXU).unwrap();
        let start = Instant::now();
        assert_eq!(lookup(&d, "stall", None), None);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn describing_apps() {
        let info = |no_display| DesktopInfo { name: "Firefox".into(), icon: Some("firefox".into()), categories: vec!["WebBrowser".into()], no_display };
        let d = describe("firefox", AppKind::Desktop, Some(info(false)));
        assert_eq!((d.name.as_str(), d.background, d.transient), ("Firefox", false, false));
        assert_eq!(d.categories, ["WebBrowser"]);
        assert_eq!(d.icon.as_deref(), Some("firefox"));
        assert_eq!(describe("org.kde.kdeconnect.daemon", AppKind::Service, Some(info(true))).icon.as_deref(), Some("firefox"), "services keep theirs");
        assert!(describe("org.kde.kdeconnect.daemon", AppKind::Desktop, Some(info(true))).background, "NoDisplay");
        assert!(describe("app.without.a.file", AppKind::Desktop, None).background);
        let s = describe("syncthing.service", AppKind::Service, None);
        assert_eq!((s.name.as_str(), s.background), ("syncthing", true));
        assert_eq!(s.icon, None);
        assert_eq!(describe("drkonqi-coredump-launcher@.service", AppKind::Service, None).name, "drkonqi-coredump-launcher");
        let c = describe("cli:curl", AppKind::Cli, None);
        assert_eq!((c.name.as_str(), c.background, c.transient), ("curl", false, false));
        let t = describe("run-r0b1c2.scope", AppKind::Cli, None);
        assert!(t.background && t.transient);
    }

    /// On a machine that has kitty's desktop file, the real directories work.
    #[test]
    fn this_machines_dirs() {
        let d = data_dirs(me());
        assert!(d.iter().any(|x| x.path.ends_with(".local/share") && x.owner == me()));
        if Path::new("/usr/share/applications/kitty.desktop").exists() {
            let k = lookup(&d, "kitty", Some("en_US.UTF-8")).expect("kitty's desktop file");
            assert!(k.categories.contains(&"TerminalEmulator".to_string()));
        }
    }
}
