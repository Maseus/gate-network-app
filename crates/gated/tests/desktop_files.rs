//! 8.4: gated, root, opens a user's desktop files with that user's
//! file-system identity, so the kernel checks the user's own permissions.
//! In a user namespace that maps subordinate ids (`unshare --map-auto`):
//! root there, and uid 1000 is a second user.
//!
//! The case the owner check alone lets through: a file the user owns,
//! reached through a symlink into a directory only root may enter.
//!
//! Skips without unshare or subordinate ids, unless `GATE_REQUIRE_SANDBOX=1`.

use gated::apps::{lookup, DataDir};
use std::fs;
use std::os::unix::fs::{lchown, symlink, PermissionsExt};
use std::process::Command;

const INNER: &str = "GATE_DESKTOP_SANDBOX";
const USER: u32 = 1000;

#[test]
fn sandbox_desktop_files_are_opened_as_their_user() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    let require = std::env::var_os("GATE_REQUIRE_SANDBOX").is_some();
    let out = Command::new("unshare")
        .args(["--map-auto", "--map-root-user"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "in_sandbox", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !require && text.starts_with("unshare:") {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed") && text.contains("all checks passed"), "{text}");
}

fn entry(name: &str) -> String {
    format!("[Desktop Entry]\nType=Application\nName={name}\nExec=x\n")
}

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    // As the real service runs: no supplementary groups (here the host's
    // own group would show up as root's group 0).
    nix::unistd::setgroups(&[]).expect("dropping supplementary groups");
    let base = std::env::temp_dir().join(format!("gate-desktop-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    // Removed even when a check fails (only root here can: the files are uid 1000's).
    struct Tidy(std::path::PathBuf);
    impl Drop for Tidy {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _tidy = Tidy(base.clone());
    let share = base.join("home/.local/share");
    let apps = share.join("applications");
    fs::create_dir_all(&apps).unwrap();
    for d in [base.join("home"), base.join("home/.local"), share.clone(), apps.clone()] {
        lchown(&d, Some(USER), Some(USER)).unwrap();
    }
    fs::set_permissions(base.join("home"), fs::Permissions::from_mode(0o700)).unwrap();

    // The user's own entry, private to them: gated reads it.
    fs::write(apps.join("mine.desktop"), entry("Mine")).unwrap();
    lchown(apps.join("mine.desktop"), Some(USER), Some(USER)).unwrap();
    fs::set_permissions(apps.join("mine.desktop"), fs::Permissions::from_mode(0o600)).unwrap();

    // A file the user owns, but in a directory only root may enter.
    let locked = base.join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(locked.join("secret.desktop"), entry("Secret")).unwrap();
    lchown(locked.join("secret.desktop"), Some(USER), Some(USER)).unwrap();
    symlink(locked.join("secret.desktop"), apps.join("reach.desktop")).unwrap();
    lchown(apps.join("reach.desktop"), Some(USER), Some(USER)).unwrap();

    // The same through a directory root's *group* may enter (0710): only
    // the file-system group decides that one.
    let group_only = base.join("group-only");
    fs::create_dir(&group_only).unwrap();
    fs::set_permissions(&group_only, fs::Permissions::from_mode(0o710)).unwrap();
    fs::write(group_only.join("g.desktop"), entry("Group")).unwrap();
    lchown(group_only.join("g.desktop"), Some(USER), Some(USER)).unwrap();
    symlink(group_only.join("g.desktop"), apps.join("viagroup.desktop")).unwrap();
    lchown(apps.join("viagroup.desktop"), Some(USER), Some(USER)).unwrap();

    let dirs = [DataDir { path: share.clone(), owner: USER, group: USER }];
    assert_eq!(lookup(&dirs, "mine", None).map(|i| i.name).as_deref(), Some("Mine"), "the user's own private file");
    assert_eq!(lookup(&dirs, "reach", None), None, "the user couldn't open it, so gated doesn't");
    assert_eq!(lookup(&dirs, "viagroup", None), None, "nor through root's group");
    // Root's identity is back afterwards: setfsuid answers the previous one.
    assert_eq!(nix::unistd::setfsuid(nix::unistd::Uid::from_raw(0)).as_raw(), 0, "the thread is root's again");
    assert!(fs::read_to_string(locked.join("secret.desktop")).is_ok(), "root reads it itself");

    println!("all checks passed");
}
