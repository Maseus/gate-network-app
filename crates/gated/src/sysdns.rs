//! Decision 16 on the machine: is systemd-resolved bypassing Gate, and the
//! fix (`gated --dns-fix apply|undo`, run through pkexec when the user
//! asks). The text handling is `gate_core::sysdns`.

use gate_core::sysdns::{self, SystemDns};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The files involved; tests point them elsewhere.
pub struct Paths {
    pub nsswitch: PathBuf,
    /// The original `hosts:` line, while the fix is applied.
    pub backup: PathBuf,
    pub resolv_conf: PathBuf,
    /// resolved's varlink socket: it exists while resolved runs.
    pub resolved_socket: PathBuf,
}

impl Paths {
    pub fn system() -> Paths {
        Paths {
            nsswitch: "/etc/nsswitch.conf".into(),
            backup: "/etc/nsswitch.conf.gate-backup".into(),
            resolv_conf: "/etc/resolv.conf".into(),
            resolved_socket: "/run/systemd/resolve/io.systemd.Resolve".into(),
        }
    }
}

fn read(p: &Path) -> String {
    fs::read_to_string(p).unwrap_or_default()
}

fn is_socket(p: &Path) -> bool {
    fs::metadata(p).is_ok_and(|m| m.file_type().is_socket())
}

/// What the app should show.
pub fn current(p: &Paths) -> SystemDns {
    let nsswitch = read(&p.nsswitch);
    let resolved_bypass = is_socket(&p.resolved_socket) && sysdns::uses_resolve(&nsswitch);
    SystemDns {
        resolved_bypass,
        fix_applied: p.backup.exists(),
        fix_available: resolved_bypass && sysdns::has_nameserver(&read(&p.resolv_conf)) && sysdns::without_resolve(&nsswitch).is_some(),
    }
}

/// Replaces `path` atomically, keeping its permissions (0644 if it's new).
fn write_keeping_mode(path: &Path, text: &str) -> io::Result<()> {
    let mode = fs::metadata(path).map(|m| m.permissions().mode() & 0o7777).unwrap_or(0o644);
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".gate-tmp");
    let tmp = PathBuf::from(tmp);
    {
        let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(mode).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent() {
        fs::File::open(dir)?.sync_all()?;
    }
    Ok(())
}

const BACKUP_NOTE: &str = "# Gate (decision 16) took `resolve` out of /etc/nsswitch.conf's hosts line.\n# This is the line it replaced; Gate's Undo puts it back.\n";

/// Takes `resolve` out of the `hosts:` line, saving the original first.
pub fn apply(p: &Paths) -> io::Result<String> {
    let text = fs::read_to_string(&p.nsswitch)?;
    let Some(fixed) = sysdns::without_resolve(&text) else {
        return Ok(format!("{}: the hosts line doesn't use resolve; nothing to change", p.nsswitch.display()));
    };
    if !sysdns::has_nameserver(&read(&p.resolv_conf)) {
        return Err(io::Error::other(format!(
            "{} names no nameserver: without resolve, lookups would fail; not changing anything",
            p.resolv_conf.display()
        )));
    }
    let original = sysdns::hosts_line(&text).expect("without_resolve found it");
    // An earlier backup (applied, then resolve added back by hand) keeps
    // the line from before Gate's first change.
    if !p.backup.exists() {
        write_keeping_mode(&p.backup, &format!("{BACKUP_NOTE}{original}\n"))?;
    }
    write_keeping_mode(&p.nsswitch, &fixed)?;
    Ok(format!("{}: hosts line is now \"{}\"", p.nsswitch.display(), sysdns::hosts_line(&fixed).unwrap_or("")))
}

/// Puts the original `hosts:` line back and removes the backup.
pub fn undo(p: &Paths) -> io::Result<String> {
    let backup = match fs::read_to_string(&p.backup) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok("Gate hasn't changed the hosts line; nothing to undo".into()),
        Err(e) => return Err(e),
    };
    let original = sysdns::hosts_line(&backup).ok_or_else(|| io::Error::other(format!("{} has no hosts line; not touching anything", p.backup.display())))?;
    let text = fs::read_to_string(&p.nsswitch)?;
    write_keeping_mode(&p.nsswitch, &sysdns::restore(&text, original))?;
    fs::remove_file(&p.backup)?;
    Ok(format!("{}: hosts line is back to \"{}\"", p.nsswitch.display(), original.trim()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    struct Tmp(PathBuf);
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const ARCH: &str = "passwd: files systemd\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\nnetworks: files\n";

    fn setup(name: &str, resolved: bool, resolv: &str) -> (Tmp, Paths, Option<UnixListener>) {
        let d = std::env::temp_dir().join(format!("gate-sysdns-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let p = Paths { nsswitch: d.join("nsswitch.conf"), backup: d.join("nsswitch.conf.gate-backup"), resolv_conf: d.join("resolv.conf"), resolved_socket: d.join("resolve.sock") };
        fs::write(&p.nsswitch, ARCH).unwrap();
        fs::set_permissions(&p.nsswitch, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&p.resolv_conf, resolv).unwrap();
        let sock = resolved.then(|| UnixListener::bind(&p.resolved_socket).unwrap());
        (Tmp(d), p, sock)
    }

    #[test]
    fn detects_the_bypass_only_with_resolved_running() {
        let (_t, p, _s) = setup("detect", true, "nameserver 127.0.0.53\n");
        assert_eq!(current(&p), SystemDns { resolved_bypass: true, fix_applied: false, fix_available: true });
        let (_t, p, _s) = setup("detect-off", false, "nameserver 192.168.32.1\n");
        assert_eq!(current(&p), SystemDns::default(), "the dev machine: resolved off, nothing to warn about");
        let (_t, p, _s) = setup("detect-file", false, "nameserver 1.1.1.1\n");
        fs::write(&p.resolved_socket, "").unwrap();
        assert!(!current(&p).resolved_bypass, "a plain file isn't resolved's socket");
        let (_t, p, _s) = setup("detect-nons", true, "search lan\n");
        assert_eq!(current(&p), SystemDns { resolved_bypass: true, fix_applied: false, fix_available: false }, "no nameserver: no fix offered");
    }

    #[test]
    fn apply_then_undo_restores_the_file_exactly() {
        let (_t, p, _s) = setup("apply", true, "nameserver 127.0.0.53\n");
        let msg = apply(&p).unwrap();
        assert!(msg.contains("hosts: mymachines files myhostname dns"), "{msg}");
        assert_eq!(fs::read_to_string(&p.nsswitch).unwrap(), ARCH.replace("resolve [!UNAVAIL=return] ", ""));
        assert_eq!(fs::metadata(&p.nsswitch).unwrap().permissions().mode() & 0o777, 0o644, "permissions kept");
        assert!(fs::read_to_string(&p.backup).unwrap().ends_with("hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\n"));
        assert_eq!(current(&p), SystemDns { resolved_bypass: false, fix_applied: true, fix_available: false });
        // Applying again changes nothing.
        assert!(apply(&p).unwrap().contains("nothing to change"));
        undo(&p).unwrap();
        assert_eq!(fs::read_to_string(&p.nsswitch).unwrap(), ARCH);
        assert!(!p.backup.exists());
        assert!(undo(&p).unwrap().contains("nothing to undo"));
        assert!(!current(&p).fix_applied);
    }

    #[test]
    fn other_edits_survive_undo() {
        let (_t, p, _s) = setup("edits", true, "nameserver 127.0.0.53\n");
        apply(&p).unwrap();
        let edited = fs::read_to_string(&p.nsswitch).unwrap().replace("networks: files", "networks: files dns");
        fs::write(&p.nsswitch, &edited).unwrap();
        undo(&p).unwrap();
        let back = fs::read_to_string(&p.nsswitch).unwrap();
        assert!(back.contains("networks: files dns"), "the user's later edit stays");
        assert!(back.contains("hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns"));
    }

    #[test]
    fn refuses_when_lookups_would_break() {
        let (_t, p, _s) = setup("refuse", true, "# nothing\n");
        let e = apply(&p).unwrap_err().to_string();
        assert!(e.contains("names no nameserver"), "{e}");
        assert_eq!(fs::read_to_string(&p.nsswitch).unwrap(), ARCH, "untouched");
        assert!(!p.backup.exists());
    }

    #[test]
    fn a_second_apply_keeps_the_first_original() {
        let (_t, p, _s) = setup("twice", true, "nameserver 127.0.0.53\n");
        apply(&p).unwrap();
        // The user put resolve back by hand (in another form), then Fix it again.
        fs::write(&p.nsswitch, "hosts: files resolve dns\n").unwrap();
        apply(&p).unwrap();
        undo(&p).unwrap();
        assert!(fs::read_to_string(&p.nsswitch).unwrap().contains("hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns"));
    }
}
