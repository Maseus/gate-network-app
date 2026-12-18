//! Roadmap 7.4: gated's tor, the process side (the redirect itself is
//! `ruleset.rs`'s `sandbox_tor_redirect`). In an unprivileged network
//! namespace with no way out:
//!
//! - **The real tor:** it starts, opens its ports, can't bootstrap, and the
//!   connect fails as a network error with tor's own reason, leaving
//!   nothing running.
//! - **A fake tor** (`FAKE_TOR`, Python) that speaks enough of the control
//!   protocol to bootstrap at once, for the paths a real tor can't reach
//!   without the internet: Up, the ports read back, the network going
//!   down, tor dying, reconnecting, disconnecting.
//!
//! Skips (passes) without unprivileged namespaces, tor or python3, unless
//! `GATE_REQUIRE_SANDBOX=1`.

use gate_core::driver::Driver;
use gate_core::engine::new_route;
use gate_core::model::{ErrorKind, Route, RouteStatus, RouteType};
use gate_core::state::Store;
use gated::enforce::SlotTable;
use gated::netlink::Netlink;
use gated::stats::{Reading, Stats};
use gated::tor::TorSetup;
use gated::tunnel::TunnelDriver;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INNER: &str = "GATE_TOR_SANDBOX";
const UID: u32 = 1000;

fn require() -> bool {
    std::env::var_os("GATE_REQUIRE_SANDBOX").is_some()
}

#[test]
fn sandbox_tor() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    for tool in ["tor", "python3"] {
        if Command::new(tool).arg("--version").stdout(Stdio::null()).stderr(Stdio::null()).status().is_err() {
            assert!(!require(), "{tool} isn't installed");
            return eprintln!("SKIPPED: no {tool}");
        }
    }
    let out = Command::new("unshare")
        .arg("-rn")
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "in_sandbox", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) if !require() => return eprintln!("SKIPPED: no unshare ({e})"),
        Err(e) => panic!("{e}"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if !require() && (text.starts_with("unshare:") || text.contains("SKIPPED")) {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed") && text.contains("all checks passed"), "{text}");
}

/// The same in a sandbox that also maps subordinate uids (`unshare
/// --map-auto`), so the `tor` user exists in it and gated, root there, can
/// become it: the path a real root gated takes. Skips without subordinate
/// ids or a `tor` user.
#[test]
fn sandbox_tor_as_its_own_user() {
    if std::env::var_os(INNER).is_some() {
        return;
    }
    let Some(tor) = tor_user() else {
        assert!(!require(), "no tor user");
        return eprintln!("SKIPPED: no tor user");
    };
    let out = Command::new("unshare")
        .args(["--map-auto", "--map-root-user", "-n"])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", "in_sandbox_own_user", "--nocapture", "--test-threads=1"])
        .env(INNER, "1")
        .output();
    let out = match out {
        Ok(o) => o,
        Err(e) => return eprintln!("SKIPPED: no unshare ({e})"),
    };
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    // No subordinate ids for this user: newuidmap refuses. Not something a test can fix.
    if text.starts_with("unshare:") {
        return eprintln!("SKIPPED: {text}");
    }
    assert!(out.status.success() && text.contains("1 passed") && text.contains("own user: all checks passed"), "tor uid {}:\n{text}", tor.uid);
}

/// What a real tor without a network ends in after `secs`. tor 0.4.9 says
/// why ("Network is unreachable"); 0.4.8 (Ubuntu 24.04) says nothing, even
/// after 20 s: then it's where it stuck.
fn no_network(error: &str, secs: u32) -> bool {
    error
        .strip_prefix(&format!("Tor couldn't reach the Tor network within {secs} s: "))
        .is_some_and(|why| why.starts_with("Network is unreachable") || why.starts_with("stuck at 0%"))
}

/// tor's own user, whatever this distribution calls it.
fn tor_user() -> Option<nix::unistd::User> {
    gated::tor::TOR_USERS.iter().find_map(|n| nix::unistd::User::from_name(n).ok().flatten())
}

#[test]
fn in_sandbox_own_user() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    assert!(Command::new("ip").args(["link", "set", "lo", "up"]).status().unwrap().success());
    let tor = tor_user().unwrap();
    let dir = std::env::temp_dir().join(format!("gate-tor-user-{}", std::process::id()));
    let run = PathBuf::from(format!("/tmp/gtu-{}", std::process::id()));
    let _tidy = Tidy(vec![dir.clone(), run.clone()]);
    std::fs::create_dir_all(&dir).unwrap();
    // A temp dir anyone may pass through, like /var/lib.
    assert!(Command::new("chmod").args(["755", dir.to_str().unwrap()]).status().unwrap().success());

    let mut setup = TorSetup::new(run.clone(), dir.join("gate-tor"));
    assert_eq!(setup.installed().user, Some((tor.uid.as_raw(), tor.gid.as_raw())), "root here, and the tor user is mapped: tor runs as it");
    assert_eq!(*setup.uid().lock().unwrap(), Some(tor.uid.as_raw()), "so its uid is exempt in the ruleset");
    setup.connect_timeout = Duration::from_secs(6);

    // Watch the tor process's uid while the connect runs.
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let run2 = run.clone();
    std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            for pid in tors(&run2) {
                if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/status")) {
                    if let Some(l) = s.lines().find(|l| l.starts_with("Uid:")) {
                        let _ = seen_tx.send(l.split_whitespace().skip(1).map(|n| n.parse::<u32>().unwrap()).collect::<Vec<_>>());
                        return;
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    });
    let e = gated::tor::connect(&setup, UID, "r1", 7).err().expect("no network: it can't bootstrap");
    // A network error means tor read its torrc and opened its data
    // directory and control socket as its own user: the directories
    // above them let it through (0711), its own are its (0700).
    assert_eq!(e.0, ErrorKind::Network, "{e:?}");
    assert!(no_network(&e.1, 6), "{}", e.1);
    let uids = seen_rx.recv_timeout(Duration::from_secs(1)).expect("saw the tor process");
    assert!(uids.iter().all(|u| *u == tor.uid.as_raw()), "real, effective, saved and fs uid are tor's: {uids:?}");
    let data = dir.join("gate-tor/1000/r1");
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(&data).unwrap()), tor.uid.as_raw(), "its data directory is its own");
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&std::fs::metadata(dir.join("gate-tor")).unwrap()), 0, "the levels above stay root's");
    wait_for("tor to exit", 5, || tors(&run).is_empty());
    println!("tor sandbox, own user: all checks passed");
}

/// Enough of tor for gated: reads its torrc, opens the control socket and
/// two listening ports, answers the commands gated sends, reports
/// bootstrap 100 a moment after SETEVENTS, reports the network down on
/// SIGUSR1, and exits when its owner's control connection closes (what
/// TAKEOWNERSHIP makes the real one do; 7.4's spike checked that).
const FAKE_TOR: &str = r##"
import os, signal, socket, sys, threading, time
args = sys.argv[1:]
conf = {}
for line in open(args[args.index("-f") + 1]):
    k, _, v = line.strip().partition(" ")
    if k and not k.startswith("#"):
        conf[k] = v
# gated clears tor's environment, so the switch is a file next to the fake.
if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), "fail")):
    print("Nov 27 06:00:00.000 [warn] Failed to parse/validate config: Unknown option 'Bogus'.  Failing.", flush=True)
    print("Nov 27 06:00:00.000 [err] Reading config failed--see warnings above.", flush=True)
    sys.exit(1)
assert conf["SocksPort"] == "0" and conf["TransPort"] == "127.0.0.1:auto" and conf["DNSPort"] == "127.0.0.1:auto", conf
trans = socket.socket(); trans.bind(("127.0.0.1", 0)); trans.listen(8)
dns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); dns.bind(("127.0.0.1", 0))
path = conf["ControlPort"][len("unix:"):]
ctl = socket.socket(socket.AF_UNIX); ctl.bind(path); ctl.listen(1)
open(os.path.join(os.path.dirname(path), "fake-pid"), "w").write(str(os.getpid()))
c, _ = ctl.accept()
f = c.makefile("rwb", buffering=0)
lock = threading.Lock()
def send(s):
    with lock:
        f.write((s + "\r\n").encode())
def down(*_):
    send("650 NETWORK_LIVENESS DOWN")
signal.signal(signal.SIGUSR1, down)
for raw in f:
    cmd = raw.decode().strip()
    if cmd.startswith("GETINFO net/listeners"):
        send('250-net/listeners/trans="127.0.0.1:%d"' % trans.getsockname()[1])
        send('250-net/listeners/dns="127.0.0.1:%d"' % dns.getsockname()[1])
        send("250 OK")
    elif cmd == "GETINFO status/bootstrap-phase":
        send('250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=50 TAG=loading_descriptors SUMMARY="Loading relay descriptors"')
        send("250 OK")
        def done():
            time.sleep(0.3)
            send('650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done"')
            send("650 NETWORK_LIVENESS UP")
        threading.Thread(target=done, daemon=True).start()
    else:
        send("250 OK")
# The owner closed the connection: like tor after TAKEOWNERSHIP.
sys.exit(0)
"##;

fn route(id: &str, status: RouteStatus) -> Route {
    let mut r = new_route(id.into(), id.into(), RouteType::Tor, "3 hops".into());
    r.status = status;
    r
}

fn wait_for(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// tor processes (real or fake) started for Gate: their torrc is in `run`.
fn tors(run: &Path) -> Vec<u32> {
    let needle = run.to_string_lossy().into_owned();
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| std::fs::read(format!("/proc/{pid}/cmdline")).is_ok_and(|c| String::from_utf8_lossy(&c).contains(&needle)))
        .collect()
}

struct Tidy(Vec<PathBuf>);

impl Drop for Tidy {
    fn drop(&mut self) {
        for d in &self.0 {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

#[test]
fn in_sandbox() {
    if std::env::var_os(INNER).is_none() {
        return;
    }
    let ip = |args: &str| assert!(Command::new("ip").args(args.split_whitespace()).status().unwrap().success());
    ip("link set lo up");
    let dir = std::env::temp_dir().join(format!("gate-tor-test-{}", std::process::id()));
    // Short: unix socket paths fit in 108 bytes.
    let run = PathBuf::from(format!("/tmp/gtr-{}", std::process::id()));
    let _tidy = Tidy(vec![dir.clone(), run.clone()]);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let fake = dir.join("fake-tor");
    std::fs::write(&fake, format!("#!/usr/bin/env python3\n{FAKE_TOR}")).unwrap();
    assert!(Command::new("chmod").args(["+x", fake.to_str().unwrap()]).status().unwrap().success());

    let state = dir.join("state");
    let mut nl = Netlink::open().unwrap();
    let slots = SlotTable::open(&state, &mut nl).unwrap();
    let driver_with = |setup: TorSetup| {
        Arc::new(TunnelDriver::new(UID, Arc::clone(&slots), Arc::new(Stats::new(|| Ok(Reading::new()))), Store::for_user(&state, UID).configs()).with_tor(setup))
    };
    let base = TorSetup::new(run.clone(), dir.join("tor-data"));
    assert_eq!(base.installed().user, None, "root in a user namespace can't switch users: tor runs as gated's own");
    assert_eq!(*base.uid().lock().unwrap(), None, "so there's no uid to exempt");

    // 1. The real tor, no network: a network error with tor's reason, in time; nothing left.
    let mut real = base.clone();
    real.connect_timeout = Duration::from_secs(5);
    let d = driver_with(real);
    let t = Instant::now();
    let e = d.connect(&route("r1", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Network, "{e:?}");
    assert!(no_network(&e.1, 5), "{}", e.1);
    assert!(t.elapsed() < Duration::from_secs(9), "{:?}", t.elapsed());
    wait_for("the real tor to exit", 5, || tors(&run).is_empty());
    assert!(!run.join(format!("{:04x}", slots.get(UID, "r1").unwrap().0)).exists(), "its run directory went too");
    assert!(dir.join("tor-data/1000/r1").is_dir(), "its data directory stays: the next connect starts from its cache");
    let mode = |p: &Path| std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(p).unwrap().permissions()) & 0o777;
    assert_eq!(mode(&dir.join("tor-data/1000/r1")), 0o700, "tor's own: private");
    // The levels above: tor's user (when it isn't gated's) must pass through, but can't list them.
    assert_eq!((mode(&dir.join("tor-data")), mode(&dir.join("tor-data/1000")), mode(&run)), (0o711, 0o711, 0o711));

    // 2. No tor installed: a config error.
    let mut missing = base.clone();
    missing.places = vec![dir.join("no-such-tor")];
    let e = driver_with(missing).connect(&route("r1", RouteStatus::Connecting)).unwrap_err();
    assert_eq!(e.0, ErrorKind::Config);
    assert!(e.1.contains("is Tor installed?"), "{}", e.1);

    // 3. The fake tor: Up, with the ports it opened.
    let mut setup = base.clone();
    setup.places = vec![fake.clone()];
    setup.down_after = Duration::from_secs(1);
    let d = driver_with(setup.clone());
    // From a thread that then ends, as gated's connect threads do: tor must outlive it.
    let d2 = Arc::clone(&d);
    let up = std::thread::spawn(move || d2.connect(&route("r1", RouteStatus::Connecting))).join().unwrap().expect("connects");
    let (dns, trans) = (up.dns.clone().unwrap(), up.trans_port.unwrap());
    assert!(dns.starts_with("127.0.0.1:") && trans > 0, "{up:?}");
    std::thread::sleep(Duration::from_millis(500));
    let first = tors(&run);
    assert_eq!(first.len(), 1, "tor outlived the thread that started it");
    assert!(std::net::TcpStream::connect(("127.0.0.1", trans)).is_ok(), "the TransPort it reported is tor's");
    let slot_run = run.join(format!("{:04x}", slots.get(UID, "r1").unwrap().0));
    assert_eq!(mode(&slot_run), 0o700, "its control socket's directory is private");
    let up_routes = [route("r1", RouteStatus::Up)];
    std::thread::sleep(Duration::from_millis(1500));
    assert!(d.dropped(&up_routes).is_empty(), "a working tor stays up");

    // 4. tor reports the network down for longer than the grace: dropped (a network error), tor stopped.
    let pid = std::fs::read_to_string(slot_run.join("fake-pid")).unwrap();
    assert!(Command::new("kill").args(["-USR1", pid.trim()]).status().unwrap().success());
    let mut lost = vec![];
    wait_for("the dropped route", 5, || {
        lost = d.dropped(&up_routes);
        !lost.is_empty()
    });
    assert_eq!(lost, [("r1".to_string(), ErrorKind::Network, "Tor lost the network for 1 s".to_string())]);
    wait_for("tor stopped", 5, || tors(&run).is_empty());

    // 5. Reconnect: a fresh tor. Then tor dies on its own: dropped.
    d.connect(&route("r1", RouteStatus::Failed)).expect("reconnects");
    let second = tors(&run);
    assert_eq!(second.len(), 1);
    assert_ne!(first, second);
    assert!(Command::new("kill").args(["-9", &second[0].to_string()]).status().unwrap().success());
    wait_for("tor's death noticed", 5, || {
        lost = d.dropped(&up_routes);
        !lost.is_empty()
    });
    assert_eq!(lost[0].2, "Tor stopped");

    // 6. Disconnect: tor and its run directory are gone; Direct and others are untouched.
    d.connect(&route("r1", RouteStatus::Failed)).expect("reconnects");
    assert_eq!(tors(&run).len(), 1);
    d.disconnect(&up_routes[0]);
    assert!(tors(&run).is_empty(), "disconnect stops tor");
    assert!(!slot_run.exists());

    // 7. tor refuses its config: a config error with tor's own words.
    std::fs::write(dir.join("fail"), "").unwrap();
    let e = d.connect(&route("r1", RouteStatus::Connecting)).unwrap_err();
    std::fs::remove_file(dir.join("fail")).unwrap();
    assert_eq!(e, (ErrorKind::Config, "Tor couldn't start: Reading config failed--see warnings above.".to_string()));
    assert!(tors(&run).is_empty());

    // 8. A route id that can't name a directory never reaches the filesystem.
    let e = gated::tor::connect(&setup, UID, "../../etc", 9).err().unwrap();
    assert_eq!(e.0, ErrorKind::Config);

    println!("tor sandbox: all checks passed");
}
