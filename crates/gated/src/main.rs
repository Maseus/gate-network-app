//! gated: Gate's privileged helper (decision 2). It serves each user's Gate
//! over its socket, and with `--enforce` keeps the kernel's nftables table
//! and routing in line with every user's settings (roadmap 3.3) and brings
//! WireGuard and Proton tunnels up for real (5.2, `tunnel.rs`). Without
//! `--enforce`, tunnels and apps are the mock's.
//!
//!     gated [--enforce [--fake-tunnels] [--app-cgroup APP_ID=PATH]...]
//!           [--socket PATH] [--state-dir DIR]
//!     gated --remove-rules        take Gate's rules out of the kernel (uninstall, recovery)
//!     gated --boot-lock           block login users until gated's rules are in (8.1, gate-lock.service)
//!     gated --wg-show IFACE       a tunnel's state, like `wg show` (no private keys)
//!     gated --dns-fix apply|undo  decision 16's nsswitch.conf change (the app runs it via pkexec)
//!
//! Development and tests only: `--fake-tunnels` gives tunnel routes fake far
//! ends instead of real tunnels (roadmap 3.4, `fake.rs`), `--app-cgroup`
//! says which cgroup an app runs in (repeatable), `--session-cgroup PATH`
//! which user slice the unrouted policy blocks (6.1), and `--down-after SECS`
//! declares a silent tunnel Down sooner than the usual 15 s (5.3).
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
use gated::tunnel::{self, TunnelDriver};
use gated::netlink::Netlink;
use gated::stats::Stats;
use gated::{load_service, saved_users, state_dir, NewUser, Server};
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
    let mut health = gated::health::HealthConfig::default();
    let mut cgroups = AppCgroups::new();
    let mut session_cgroup: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--enforce" => enforcing = true,
            "--fake-tunnels" => fake_tunnels = true,
            "--down-after" => {
                let secs: f64 = args.next().and_then(|s| s.parse().ok()).filter(|s: &f64| *s > 0.0).unwrap_or_else(|| die("--down-after needs seconds"));
                health = gated::health::HealthConfig::quick(Duration::from_secs_f64(secs));
            }
            "--app-cgroup" => {
                let spec = args.next().unwrap_or_else(|| die("--app-cgroup needs APP_ID=PATH"));
                let (app, path) = spec.split_once('=').unwrap_or_else(|| die("--app-cgroup needs APP_ID=PATH"));
                let path = path.trim_start_matches('/');
                if gated::ruleset::cgroup_level(path).is_none() {
                    die(&format!("--app-cgroup: not a cgroup path gated accepts: {path}"));
                }
                cgroups.entry(app.to_string()).or_default().push(path.to_string());
            }
            "--wg-show" => {
                let iface = args.next().unwrap_or_else(|| die("--wg-show needs an interface"));
                wg_show(&iface).unwrap_or_else(|e| die(&format!("{iface}: {e}")));
                return;
            }
            "--dns-fix" => {
                // Decision 16; the app runs this through pkexec when the user asks.
                let p = gated::sysdns::Paths::system();
                let result = match args.next().as_deref() {
                    Some("apply") => gated::sysdns::apply(&p),
                    Some("undo") => gated::sysdns::undo(&p),
                    _ => die("--dns-fix needs apply or undo"),
                };
                match result {
                    Ok(msg) => {
                        println!("gated: {msg}");
                        return;
                    }
                    Err(e) => die(&e.to_string()),
                }
            }
            "--session-cgroup" => {
                let path = args.next().unwrap_or_else(|| die("--session-cgroup needs a path"));
                let path = path.trim_start_matches('/').to_string();
                if gated::ruleset::cgroup_level(&path) != Some(2) {
                    die(&format!("--session-cgroup: not a user slice (user.slice/user-N.slice): {path}"));
                }
                session_cgroup = Some(path);
            }
            "--boot-lock" => {
                match gated::bootlock::lock() {
                    Ok(gated::bootlock::Outcome::Locked) => eprintln!(
                        "gated: boot lock in: login users (uid {}-{}) are blocked until gated's rules are in",
                        gated::bootlock::FIRST_UID,
                        gated::bootlock::LAST_UID
                    ),
                    Ok(gated::bootlock::Outcome::AlreadyThere) => eprintln!("gated: Gate's table is already in the kernel; left it as it is"),
                    Err(e) => die(&format!("can't load the boot lock: {e}")),
                }
                return;
            }
            "--remove-rules" => {
                let notes = enforce::remove_all().unwrap_or_else(|e| die(&format!("can't remove Gate's rules: {e}")));
                eprintln!("gated: removed Gate's nftables table, routing and tunnels");
                for note in notes {
                    eprintln!("gated: note: {note}");
                }
                return;
            }
            "--socket" => path = args.next().map(PathBuf::from).unwrap_or_else(|| die("--socket needs a path")),
            "--state-dir" => state = args.next().map(PathBuf::from).unwrap_or_else(|| die("--state-dir needs a path")),
            "-h" | "--help" => {
                println!("usage: gated [--enforce [--fake-tunnels] [--app-cgroup APP_ID=PATH]...] [--socket PATH] [--state-dir DIR]");
                println!("       gated --remove-rules         take all of Gate's rules, routing and tunnels out of the kernel");
                println!("       gated --boot-lock            block login users' traffic until gated's rules are in (at boot)");
                println!("       gated --wg-show IFACE      a tunnel's peers, handshakes and traffic (no private keys)");
                println!("       gated --dns-fix apply|undo take resolve out of nsswitch.conf's hosts line, or put it back (decision 16)");
                println!("  socket:    $GATE_SOCKET, else /run/gate/gated.sock");
                println!("  state dir: $GATE_STATE_DIR, else /var/lib/gate");
                return;
            }
            other => die(&format!("unknown argument {other}")),
        }
    }

    if (fake_tunnels || !cgroups.is_empty() || session_cgroup.is_some()) && !enforcing {
        die("--fake-tunnels, --app-cgroup and --session-cgroup need --enforce");
    }
    let listener = bind(&path).unwrap_or_else(|e| die(&e));
    eprintln!(
        "gated {}: listening on {}, state in {} ({})",
        env!("CARGO_PKG_VERSION"),
        path.display(),
        state.display(),
        match (enforcing, fake_tunnels) {
            (true, true) => "enforcing, fake tunnels",
            (true, false) => "enforcing, real tunnels",
            _ => "mock backend, not enforcing",
        }
    );

    // Tor routes' tors (7.4): control sockets next to the socket, data
    // directories beside the state directory (`/var/lib/gate-tor`): tor
    // runs as its own user, which the root-only state directory keeps out.
    let tor_data = state.with_file_name(format!("{}-tor", state.file_name().and_then(|n| n.to_str()).unwrap_or("gate")));
    let tor = gated::tor::TorSetup::new(path.parent().unwrap_or(Path::new("/run/gate")).join("tor"), tor_data);
    let enforcer = enforcing.then(|| {
        let mut nl = Netlink::open().unwrap_or_else(|e| die(&format!("can't enforce: {e}{}", needs_admin(&e))));
        let slots = SlotTable::open(&state, &mut nl).unwrap_or_else(|e| die(&format!("can't enforce: {e}{}", needs_admin(&e))));
        // Slots numbered afresh: a Gate mark still on a connection names a
        // route of an earlier life, which a new route may now have (6.4).
        if slots.fresh {
            match gated::conntrack::forget_gate_marks() {
                Ok(()) => eprintln!("gated: routes numbered afresh; forgot connections pinned by an earlier gated"),
                Err(e) => eprintln!("gated: couldn't forget connections pinned by an earlier gated: {e}"),
            }
        }
        // Apps from the cgroup tree (4.4), plus any given with --app-cgroup.
        let cgroups = Arc::new(AppSources { config: cgroups, tree: Some(std::sync::Mutex::new(Tree::kernel())), session: session_cgroup.clone() });
        let stats = Arc::new(Stats::kernel());
        if !fake_tunnels {
            // Tunnels an earlier gated left (a crash): their routes start
            // disconnected, so nothing should still be using them.
            match tunnel::remove_stale(&mut nl) {
                Ok(gone) if !gone.is_empty() => eprintln!("gated: removed leftover tunnels {}", gone.join(", ")),
                Ok(_) => {}
                Err(e) => eprintln!("gated: couldn't check for leftover tunnels: {e}"),
            }
        }
        // tor's own connections are told apart by its uid (7.4).
        (Enforcer::new(nl, Arc::clone(&slots), Arc::clone(&cgroups), Arc::clone(&stats)).with_tor_uid(tor.uid()), slots, cgroups, stats)
    });
    let tried = Arc::new(gated::attempts::TriedReader::kernel());
    let kernel = enforcer.as_ref().map(|(_, s, apps, st)| (Arc::clone(s), Arc::clone(st), Arc::clone(apps)));

    // Every change to any user's Gate wakes the enforcer, and so do apps
    // starting and stopping.
    let (wake, woken) = mpsc::sync_channel::<()>(1);
    if enforcer.is_some() {
        let w = wake.clone();
        watch::watch(watch::CGROUP_ROOT.into(), move || {
            let _ = w.try_send(());
        })
        .unwrap_or_else(|e| die(&format!("can't watch the cgroup tree: {e}")));
        // A tunnel coming, going or being re-created (new index) needs its
        // routes at once, and so does a new network (local networks, 5.6);
        // the blackhole covers the moment in between.
        let w = wake.clone();
        gated::netlink::Netlink::watch_network(move || {
            let _ = w.try_send(());
        })
        .unwrap_or_else(|e| die(&format!("can't watch the network: {e}")));
    }
    let state_for_users = state.clone();
    // OpenVPN's rebuilt profiles and management sockets (7.2): next to the
    // socket, so /run/gate/ovpn for the service.
    let ovpn = gated::ovpn::OvpnSetup::new(path.parent().unwrap_or(Path::new("/run/gate")).join("ovpn"));
    let wake_on_nft = wake.clone();
    let server = Server::new(move |uid| {
        let watch = |apps: &Arc<AppSources>| gated::attempts::Watch::new(uid, Arc::clone(&tried), Arc::clone(apps));
        let driver: Arc<dyn Driver> = match &kernel {
            Some((slots, stats, apps)) if fake_tunnels => Arc::new(FakeDriver::new(uid, Arc::clone(slots), Arc::clone(stats)).with_attempts(watch(apps))),
            Some((slots, stats, apps)) => {
                let configs = gate_core::state::Store::for_user(&state_for_users, uid).configs();
                Arc::new(TunnelDriver::new(uid, Arc::clone(slots), Arc::clone(stats), configs).with_health(health).with_attempts(watch(apps)).with_ovpn(ovpn.clone()).with_tor(tor.clone()))
            }
            None => Arc::new(MockDriver),
        };
        // Fake tunnels are for tests, which use the sample's routes.
        let new_user = if enforcing && !fake_tunnels { NewUser::FirstRun } else { NewUser::Sample };
        let service = load_service(&state_for_users, uid, driver, enforcing, enforcing, new_user);
        let w = wake.clone();
        service.subscribe(Box::new(move |_| !matches!(w.try_send(()), Err(mpsc::TrySendError::Disconnected(_)))));
        service.set_system_dns(gated::sysdns::current(&gated::sysdns::Paths::system()));
        service
    });

    if let Some((mut enforcer, ..)) = enforcer {
        // Gate's table flushed by something else (8.0b): noticed at once.
        // Not fatal if it can't watch: the enforcer also looks every 5 s.
        let flag = enforcer.nft_changed();
        let w = wake_on_nft;
        if let Err(e) = gated::netlink::Netlink::watch_nftables(move || {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = w.try_send(());
        }) {
            eprintln!("gated: can't watch nftables ({e}); checking Gate's table every few seconds instead");
        }
        // Everyone with saved settings, connected or not: a restart must not
        // drop the rules of users who haven't opened Gate yet.
        for uid in saved_users(&state) {
            server.service_for(uid);
        }
        // Until this first sync, whatever an earlier gated left keeps
        // enforcing: the boot lock (8.1), or an earlier gated's rules.
        let boot_lock = gated::bootlock::is_locked();
        if boot_lock {
            eprintln!("gated: the boot lock is in ({} packets held so far); replacing it with Gate's rules", gated::bootlock::held().unwrap_or(0));
        }
        // A failure is said once, here, and again only when it changes.
        let mut last_error = None;
        if let Err(e) = enforcer.sync(&server.users()) {
            eprintln!("gated: couldn't apply the rules yet{}: {e}", if boot_lock { " (the boot lock stays until they are)" } else { "" });
            last_error = Some(e.to_string());
        }
        // Said once the lock is gone (the first sync, or a later retry).
        let mut waiting_lock = boot_lock;
        let users = Arc::clone(&server);
        thread::spawn(move || {
            loop {
                if waiting_lock && !gated::bootlock::is_locked() {
                    eprintln!("gated: Gate's rules are in; the boot lock is gone");
                    waiting_lock = false;
                }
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
    thread::spawn(move || {
        let paths = gated::sysdns::Paths::system();
        let mut n = 0u64;
        loop {
            thread::sleep(Duration::from_secs(1));
            // Decision 16: whether resolved bypasses Gate, every few seconds
            // (resolved starting, the fix applied or undone).
            if n.is_multiple_of(5) {
                let d = gated::sysdns::current(&paths);
                for (_, s) in ticker.users() {
                    s.set_system_dns(d);
                }
            }
            ticker.tick_all();
            n += 1;
        }
    });
    server.serve(listener);
}

/// The CAP_NET_ADMIN hint, only when that's what the error is: "needs
/// CAP_NET_ADMIN" on any failure sent people the wrong way (8.0d).
fn needs_admin(e: &std::io::Error) -> &'static str {
    match e.raw_os_error() {
        Some(nix::libc::EPERM | nix::libc::EACCES) => " (gated needs CAP_NET_ADMIN)",
        _ => "",
    }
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

/// `wg show` for one interface, from the kernel: public keys, endpoints,
/// handshake ages and traffic. Needs CAP_NET_ADMIN.
fn wg_show(iface: &str) -> std::io::Result<()> {
    let index = nix::net::if_::if_nametoindex(iface).map_err(std::io::Error::from)?;
    let dev = gated::genl::Wg::open()?.get_device(index)?;
    let b64 = |k: &[u8; 32]| gate_core::b64::encode(k);
    let size = |b: u64| match b {
        b if b >= 1 << 20 => format!("{:.1} MiB", b as f64 / (1 << 20) as f64),
        b if b >= 1 << 10 => format!("{:.1} KiB", b as f64 / 1024.0),
        b => format!("{b} B"),
    };
    println!("interface: {iface}");
    if let Some(k) = &dev.public_key {
        println!("  public key: {}", b64(k));
    }
    println!("  listening port: {}", dev.listen_port);
    println!("  fwmark: {:#x}", dev.fwmark);
    for p in &dev.peers {
        println!("\npeer: {}", b64(&p.public_key));
        if let Some(e) = p.endpoint {
            println!("  endpoint: {e}");
        }
        let ips: Vec<String> = p.allowed_ips.iter().map(|(ip, len)| format!("{ip}/{len}")).collect();
        println!("  allowed ips: {}", ips.join(", "));
        match p.last_handshake.and_then(|t| t.elapsed().ok()) {
            Some(age) => println!("  latest handshake: {} s ago", age.as_secs()),
            None => println!("  latest handshake: none"),
        }
        println!("  transfer: {} received, {} sent", size(p.rx_bytes), size(p.tx_bytes));
        if p.keepalive > 0 {
            println!("  persistent keepalive: every {} s", p.keepalive);
        }
    }
    Ok(())
}

fn die(msg: &str) -> ! {
    eprintln!("gated: {msg}");
    process::exit(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_capability_hint_only_for_permission_errors() {
        let e = |code| std::io::Error::from_raw_os_error(code);
        assert_eq!(needs_admin(&e(nix::libc::EPERM)), " (gated needs CAP_NET_ADMIN)");
        assert_eq!(needs_admin(&e(nix::libc::EACCES)), " (gated needs CAP_NET_ADMIN)");
        assert_eq!(needs_admin(&e(nix::libc::EAFNOSUPPORT)), "", "a kernel without IPv6 isn't a permission problem");
        assert_eq!(needs_admin(&std::io::Error::other("x")), "");
    }
}
