//! gated: Gate's privileged helper (decision 2). It serves each user's Gate
//! over its socket (mock backend for tunnels and apps until phases 3.4-5),
//! and with `--enforce` keeps the kernel's nftables table and routing in line
//! with every user's settings (roadmap 3.3).
//!
//!     gated [--enforce [--fake-tunnels] [--app-cgroup APP_ID=PATH]...]
//!           [--socket PATH] [--state-dir DIR]
//!     gated --remove-rules        take Gate's rules out of the kernel (uninstall)
//!
//! Development and tests only, until the real drivers and app detection exist:
//! `--fake-tunnels` gives tunnel routes fake far ends instead of mock ones
//! (roadmap 3.4, `fake.rs`), and `--app-cgroup` says which cgroup an app runs
//! in (repeatable; phase 4 replaces it).
//!
//! Enforcing needs CAP_NET_ADMIN. The rules stay in place when gated exits,
//! whether it crashed or was stopped (decision 2): only `--remove-rules`
//! removes them.
//!
//! The socket is `--socket`, else `$GATE_SOCKET`, else /run/gate/gated.sock.
//! Settings are saved per user under `--state-dir`, else `$GATE_STATE_DIR`,
//! else /var/lib/gate. For development, run it as yourself:
//!
//!     GATE_SOCKET=$XDG_RUNTIME_DIR/gated-dev.sock \
//!     GATE_STATE_DIR=$HOME/.local/state/gate-dev cargo run -p gated

use gate_core::client::socket_path;
use gate_core::driver::{Driver, MockDriver};
use gated::enforce::{self, AppCgroups, AppSources, Enforcer, SlotTable};
use gated::watch::{self, Tree};
use gated::fake::{self, FakeDriver};
use gated::netlink::Netlink;
use gated::stats::Stats;
use gated::{load_service, saved_users, state_dir, Server};
use nix::sys::signal::{SigSet, Signal};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc};
use std::time::Duration;
use std::{env, fs, process, thread};

fn main() {
    let all: Vec<String> = env::args().collect();
    if all.get(1).map(String::as_str) == Some("--fake-far-end") {
        fake::far_end(&all[2..]);
    }
    let mut args = env::args().skip(1);
    // Block the shutdown signals before any thread starts (threads inherit the
    // mask), then take them on one thread with sigwait: no thread is ever
    // interrupted mid-save.
    let mut signals = SigSet::empty();
    signals.add(Signal::SIGINT);
    signals.add(Signal::SIGTERM);
    signals.thread_block().unwrap_or_else(|e| die(&format!("can't block signals: {e}")));

    let mut path = socket_path();
    let mut state = state_dir();
    let mut enforcing = false;
    let mut fake_tunnels = false;
    let mut cgroups = AppCgroups::new();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--enforce" => enforcing = true,
            "--fake-tunnels" => fake_tunnels = true,
            "--app-cgroup" => {
                let spec = args.next().unwrap_or_else(|| die("--app-cgroup needs APP_ID=PATH"));
                let (app, path) = spec.split_once('=').unwrap_or_else(|| die("--app-cgroup needs APP_ID=PATH"));
                let path = path.trim_start_matches('/');
                if gated::ruleset::cgroup_level(path).is_none() {
                    die(&format!("--app-cgroup: not a cgroup path gated accepts: {path}"));
                }
                cgroups.entry(app.to_string()).or_default().push(path.to_string());
            }
            "--remove-rules" => {
                enforce::remove_all().unwrap_or_else(|e| die(&format!("can't remove Gate's rules: {e}")));
                eprintln!("gated: removed Gate's nftables table and routing");
                return;
            }
            "--socket" => path = args.next().map(PathBuf::from).unwrap_or_else(|| die("--socket needs a path")),
            "--state-dir" => state = args.next().map(PathBuf::from).unwrap_or_else(|| die("--state-dir needs a path")),
            "-h" | "--help" => {
                println!("usage: gated [--enforce [--fake-tunnels] [--app-cgroup APP_ID=PATH]...] [--socket PATH] [--state-dir DIR]");
                println!("       gated --remove-rules");
                println!("  socket:    $GATE_SOCKET, else /run/gate/gated.sock");
                println!("  state dir: $GATE_STATE_DIR, else /var/lib/gate");
                return;
            }
            other => die(&format!("unknown argument {other}")),
        }
    }

    if (fake_tunnels || !cgroups.is_empty()) && !enforcing {
        die("--fake-tunnels and --app-cgroup need --enforce");
    }
    let listener = bind(&path).unwrap_or_else(|e| die(&e));
    eprintln!(
        "gated {}: listening on {}, state in {} ({})",
        env!("CARGO_PKG_VERSION"),
        path.display(),
        state.display(),
        match (enforcing, fake_tunnels) {
            (true, true) => "enforcing, fake tunnels",
            (true, false) => "enforcing, mock tunnels",
            _ => "mock backend, not enforcing",
        }
    );

    let enforcer = enforcing.then(|| {
        let mut nl = Netlink::open().unwrap_or_else(|e| die(&format!("can't enforce: {e} (gated needs CAP_NET_ADMIN)")));
        let slots = SlotTable::open(&state, &mut nl).unwrap_or_else(|e| die(&format!("can't enforce: {e} (gated needs CAP_NET_ADMIN)")));
        // Apps from the cgroup tree (4.4), plus any given with --app-cgroup.
        let cgroups = Arc::new(AppSources { config: cgroups, tree: Some(std::sync::Mutex::new(Tree::kernel())) });
        let stats = Arc::new(Stats::kernel());
        (Enforcer::new(nl, Arc::clone(&slots), Arc::clone(&cgroups), Arc::clone(&stats)), slots, cgroups, stats)
    });
    let fakes = fake_tunnels
        .then(|| enforcer.as_ref().map(|(_, s, c, st)| (Arc::clone(s), Arc::clone(c), Arc::clone(st))))
        .flatten();

    // Every change to any user's Gate wakes the enforcer, and so do apps
    // starting and stopping.
    let (wake, woken) = mpsc::sync_channel::<()>(1);
    if enforcer.is_some() {
        let w = wake.clone();
        watch::watch(watch::CGROUP_ROOT.into(), move || {
            let _ = w.try_send(());
        })
        .unwrap_or_else(|e| die(&format!("can't watch the cgroup tree: {e}")));
    }
    let state_for_users = state.clone();
    let server = Server::new(move |uid| {
        let driver: Arc<dyn Driver> = match &fakes {
            Some((slots, cgroups, stats)) => {
                Arc::new(FakeDriver::new(uid, Arc::clone(slots), Arc::clone(cgroups), Arc::clone(stats)))
            }
            None => Arc::new(MockDriver),
        };
        let service = load_service(&state_for_users, uid, driver, fake_tunnels);
        let w = wake.clone();
        service.subscribe(Box::new(move |_| !matches!(w.try_send(()), Err(mpsc::TrySendError::Disconnected(_)))));
        service
    });

    if let Some((mut enforcer, ..)) = enforcer {
        // Everyone with saved settings, connected or not: a restart must not
        // drop the rules of users who haven't opened Gate yet.
        for uid in saved_users(&state) {
            server.service_for(uid);
        }
        // Until this first sync, whatever an earlier gated left keeps enforcing.
        if let Err(e) = enforcer.sync(&server.users()) {
            eprintln!("gated: couldn't apply the rules yet: {e}");
        }
        let users = Arc::clone(&server);
        thread::spawn(move || {
            let mut last_error = None;
            loop {
                // Changes wake it at once; the timeout retries failures and re-checks.
                let _ = woken.recv_timeout(Duration::from_secs(1));
                match enforcer.sync(&users.users()) {
                    Ok(_) if last_error.is_some() => {
                        eprintln!("gated: rules applied again");
                        last_error = None;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let msg = e.to_string();
                        if last_error.as_ref() != Some(&msg) {
                            eprintln!("gated: couldn't apply the rules: {msg}");
                        }
                        last_error = Some(msg);
                    }
                }
            }
        });
    }

    let on_signal = Arc::clone(&server);
    let sock = path.clone();
    thread::spawn(move || {
        let sig = signals.wait().map(|s| s.as_str()).unwrap_or("signal");
        eprintln!("gated: {sig}: saving and exiting; firewall rules stay in place");
        on_signal.save_all();
        let _ = fs::remove_file(&sock);
        process::exit(0);
    });
    let ticker = Arc::clone(&server);
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(1));
        ticker.tick_all();
    });
    server.serve(listener);
}

/// Binds the socket, replacing a stale one but never a live gated's.
fn bind(path: &Path) -> Result<UnixListener, String> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if !meta.file_type().is_socket() {
            return Err(format!("{} exists and isn't a socket; not touching it", path.display()));
        }
        if UnixStream::connect(path).is_ok() {
            return Err(format!("another gated is already listening on {}", path.display()));
        }
        fs::remove_file(path).map_err(|e| format!("can't remove stale socket {}: {e}", path.display()))?;
    }
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("can't create {}: {e}", dir.display()))?;
    }
    let listener = UnixListener::bind(path).map_err(|e| format!("can't listen on {}: {e}", path.display()))?;
    // Any local user may connect; each only ever sees their own state (decision 11).
    fs::set_permissions(path, fs::Permissions::from_mode(0o666)).map_err(|e| e.to_string())?;
    Ok(listener)
}

fn die(msg: &str) -> ! {
    eprintln!("gated: {msg}");
    process::exit(1)
}
