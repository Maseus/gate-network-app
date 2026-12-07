//! Where the app's commands go: to gated over its socket (the default), or to
//! an in-process mock service (`GATE_MOCK=1`, for UI work without gated).

use gate_core::client::Client;
use gate_core::model::Snapshot;
use gate_core::protocol::{Command, ReplyData};
use gate_core::service::Service;
use serde::Serialize;
use std::io;
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::Duration;
use tauri::{AppHandle, Emitter};

pub const SNAPSHOT_EVENT: &str = "gate:snapshot";
pub const SERVICE_EVENT: &str = "gate:service";

/// Whether the app is talking to Gate's service, shown by the UI.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ServiceStatus {
    /// `"gated"` or `"mock"`.
    pub mode: &'static str,
    pub connected: bool,
    /// The server's name when connected; why not, otherwise.
    pub detail: Option<String>,
    pub socket: Option<String>,
    /// This boot was started with `gate.off` (roadmap 8.1): gated and the
    /// boot lock didn't run, on purpose.
    pub boot_off: bool,
    /// While not connected to the system's gated: what `systemctl
    /// is-enabled gated` says (`enabled`, `disabled`, `not-found`, ...). A
    /// package installs it disabled (decision 21), so `disabled` means "not
    /// turned on yet", not "down".
    pub unit: Option<String>,
    /// The installed recovery notes (docs/recovery.md).
    pub recovery_doc: String,
}

/// Where a package puts things, then where `dev-install.sh` does (decision 21).
pub const GATED_PATHS: [&str; 2] = ["/usr/bin/gated", "/usr/local/bin/gated"];
pub const RECOVERY_DOCS: [&str; 2] = ["/usr/share/doc/gate/recovery.md", "/usr/local/share/doc/gate/recovery.md"];

/// The first of `paths` that exists, else the first.
pub fn installed(paths: &[&str]) -> String {
    paths.iter().find(|p| std::path::Path::new(p).exists()).unwrap_or(&paths[0]).to_string()
}

/// `systemctl is-enabled`'s answer: its word, or `not-found` when it only
/// complained (older systemd prints nothing for a missing unit).
pub fn unit_state(stdout: &str, stderr: &str) -> Option<String> {
    match stdout.trim() {
        "" if stderr.contains("No such file") || stderr.contains("not-found") => Some("not-found".into()),
        "" => None,
        word => Some(word.to_string()),
    }
}

fn gated_unit_state() -> Option<String> {
    let out = std::process::Command::new("systemctl").args(["is-enabled", "gated.service"]).stdin(std::process::Stdio::null()).output().ok()?;
    unit_state(&String::from_utf8_lossy(&out.stdout), &String::from_utf8_lossy(&out.stderr))
}

/// Whether the kernel command line has `gate.off` (systemd's
/// `ConditionKernelCommandLine=!gate.off` on Gate's units).
pub fn boot_off(cmdline: &str) -> bool {
    cmdline.split_whitespace().any(|w| w == "gate.off")
}

pub trait Backend: Send + Sync {
    /// Blocks until gated answers, so call it off the UI thread.
    fn request(&self, cmd: Command) -> Result<ReplyData, String>;
    /// The latest snapshot, if there is one.
    fn snapshot(&self) -> Option<Snapshot>;
    fn status(&self) -> ServiceStatus;

    /// Decision 16's fix (or its undo), which needs root: gated run through
    /// pkexec, so the desktop asks for the password. Blocks; call it off the UI thread.
    fn fix_system_dns(&self, undo: bool) -> Result<String, String> {
        // The installed gated; GATE_GATED_BIN points a dev build elsewhere.
        let gated = std::env::var("GATE_GATED_BIN").unwrap_or_else(|_| installed(&GATED_PATHS));
        if !gated.starts_with('/') {
            return Err(format!("GATE_GATED_BIN must be an absolute path, not {gated}"));
        }
        let out = std::process::Command::new("pkexec")
            .arg(&gated)
            .args(["--dns-fix", if undo { "undo" } else { "apply" }])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("can't run pkexec: {e}"))?;
        match out.status.code() {
            Some(0) => Ok(String::from_utf8_lossy(&out.stdout).trim().to_string()),
            // pkexec: 126 = not authorised or cancelled, 127 = couldn't authenticate.
            Some(126) | Some(127) => Err("Not changed: the password prompt was cancelled or refused.".into()),
            _ => Err(String::from_utf8_lossy(&out.stderr).trim().trim_start_matches("gated: ").to_string()),
        }
    }
}

// ---- In-process mock ------------------------------------------------------

pub struct Local(pub Arc<Service>);

impl Backend for Local {
    fn request(&self, cmd: Command) -> Result<ReplyData, String> {
        self.0.handle(cmd)
    }
    fn snapshot(&self) -> Option<Snapshot> {
        Some(self.0.snapshot())
    }
    fn status(&self) -> ServiceStatus {
        ServiceStatus { mode: "mock", connected: true, detail: Some("built-in mock".into()), socket: None, boot_off: false, unit: None, recovery_doc: installed(&RECOVERY_DOCS) }
    }

    /// The mock only pretends (GATE_MOCK_RESOLVED=1 shows the warning).
    fn fix_system_dns(&self, undo: bool) -> Result<String, String> {
        let d = gate_core::sysdns::SystemDns { resolved_bypass: undo, fix_applied: !undo, fix_available: undo };
        self.0.set_system_dns(d);
        Ok(if undo { "mock: put resolve back" } else { "mock: took resolve out" }.into())
    }
}

// ---- gated over its socket ------------------------------------------------

const RETRY: Duration = Duration::from_secs(1);
/// After gated refused us (e.g. a version mismatch), retrying fast won't help.
const RETRY_REFUSED: Duration = Duration::from_secs(5);
const NOT_RUNNING: &str = "The Gate service isn't running";
/// The status before the first try has finished.
pub const CONNECTING: &str = "Connecting…";

pub struct Remote {
    path: PathBuf,
    client: Mutex<Option<Arc<Client>>>,
    last: Mutex<Option<Snapshot>>,
    status: Mutex<ServiceStatus>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Remote {
    /// Starts connecting in the background; keeps reconnecting for the app's lifetime.
    pub fn start(path: PathBuf, app: AppHandle) -> Arc<Self> {
        let me = Arc::new(Remote {
            status: Mutex::new(ServiceStatus {
                mode: "gated",
                connected: false,
                detail: Some(CONNECTING.into()),
                socket: Some(path.display().to_string()),
                boot_off: boot_off(&std::fs::read_to_string("/proc/cmdline").unwrap_or_default()),
                unit: None,
                recovery_doc: installed(&RECOVERY_DOCS),
            }),
            path,
            client: Mutex::new(None),
            last: Mutex::new(None),
        });
        let runner = Arc::clone(&me);
        thread::spawn(move || runner.run(app));
        me
    }

    fn set_status(&self, app: &AppHandle, connected: bool, detail: String) {
        // Only the system's gated has a unit; asked only while it's not there.
        let system = self.path == std::path::Path::new(gate_core::protocol::SOCKET_PATH);
        let unit = if connected || !system { None } else { gated_unit_state() };
        let next = ServiceStatus { connected, detail: Some(detail), unit, ..lock(&self.status).clone() };
        let mut cur = lock(&self.status);
        if *cur != next {
            *cur = next.clone();
            drop(cur);
            let _ = app.emit(SERVICE_EVENT, next);
        }
    }

    fn run(self: Arc<Self>, app: AppHandle) {
        loop {
            let (closed_tx, closed_rx) = mpsc::channel::<()>();
            let (me, emit) = (Arc::clone(&self), app.clone());
            let on_snapshot = move |s: Snapshot| {
                *lock(&me.last) = Some(s.clone());
                let _ = emit.emit(SNAPSHOT_EVENT, s);
            };
            let on_close = move || {
                let _ = closed_tx.send(());
            };
            match Client::connect(&self.path, "gate-app", on_snapshot, on_close) {
                Ok(client) => {
                    let client = Arc::new(client);
                    let server = client.server.clone();
                    if client.subscribe().is_ok() {
                        *lock(&self.client) = Some(client);
                        self.set_status(&app, true, server);
                    }
                    let _ = closed_rx.recv(); // until the connection ends
                    *lock(&self.client) = None;
                    self.set_status(&app, false, "Lost the connection. Reconnecting…".into());
                    thread::sleep(RETRY);
                }
                Err(e) => {
                    let refused = e.kind() == io::ErrorKind::ConnectionRefused && e.raw_os_error().is_none();
                    self.set_status(&app, false, self.describe(&e));
                    thread::sleep(if refused { RETRY_REFUSED } else { RETRY });
                }
            }
        }
    }

    fn describe(&self, e: &io::Error) -> String {
        let path = self.path.display();
        match e.kind() {
            // gated refused the handshake: its reason is meant for people.
            io::ErrorKind::ConnectionRefused if e.raw_os_error().is_none() => e.to_string(),
            io::ErrorKind::NotFound => format!("{NOT_RUNNING} (no socket at {path})"),
            io::ErrorKind::ConnectionRefused => format!("{NOT_RUNNING} (nothing is listening on {path})"),
            io::ErrorKind::PermissionDenied => format!("No permission to use {path}"),
            _ => format!("Can't reach the Gate service at {path}: {e}"),
        }
    }
}

impl Backend for Remote {
    fn request(&self, cmd: Command) -> Result<ReplyData, String> {
        let client = lock(&self.client).clone().ok_or_else(|| NOT_RUNNING.to_string())?;
        client.request(cmd)
    }
    fn snapshot(&self) -> Option<Snapshot> {
        lock(&self.last).clone()
    }
    fn status(&self) -> ServiceStatus {
        lock(&self.status).clone()
    }
}

#[cfg(test)]
mod tests {
    use super::{boot_off, installed, unit_state};

    /// systemctl 262's answers on the dev machine, and an older systemd's.
    #[test]
    fn reads_systemctls_answer() {
        assert_eq!(unit_state("enabled\n", "").as_deref(), Some("enabled"));
        assert_eq!(unit_state("disabled\n", "").as_deref(), Some("disabled"));
        assert_eq!(unit_state("not-found\n", "").as_deref(), Some("not-found"));
        assert_eq!(unit_state("", "Failed to get unit file state for gated.service: No such file or directory\n").as_deref(), Some("not-found"));
        assert_eq!(unit_state("", "Failed to connect to bus\n"), None, "no answer isn't a state");
    }

    #[test]
    fn installed_paths_prefer_what_exists() {
        assert_eq!(installed(&["/nonexistent/gated", "/proc/self"]), "/proc/self");
        assert_eq!(installed(&["/nonexistent/a", "/nonexistent/b"]), "/nonexistent/a", "neither: the package's");
    }

    #[test]
    fn gate_off_only_as_its_own_word() {
        assert!(boot_off("initrd=\\initramfs-linux.img root=/dev/mapper/root rw quiet gate.off\n"));
        assert!(boot_off("gate.off quiet"));
        assert!(!boot_off("initrd=\\initramfs-linux.img root=/dev/mapper/root rw quiet\n"));
        assert!(!boot_off("gate.offline=1 xgate.off"));
    }
}
