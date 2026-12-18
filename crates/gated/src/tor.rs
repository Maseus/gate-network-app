//! Tor routes (roadmap 7.4, decision 13): gated runs the system's `tor`,
//! one process per route, as a transparent proxy.
//!
//! **What tor is told.** A torrc written by gated (nothing a user typed
//! goes into it): a TransPort and a DNSPort on 127.0.0.1 with ports tor
//! picks itself (`auto`, so nothing collides with another tor or anything
//! else), no SocksPort, `.onion` names mapped into [`TOR_VIRTUAL_NET`], a
//! control socket in a directory only tor's user and root can open, its
//! own data directory per user and route (a reconnect bootstraps from its
//! cache, and keeps its entry guards, as Tor wants; two people never share
//! them). Those live beside gated's state directory, not in it
//! (`/var/lib/gate-tor`): the state directory is root-only. gated reads the ports back over the control socket
//! and the ruleset redirects the route's apps there (`ruleset.rs`).
//!
//! **Not as root.** tor parses what comes from the network, so when gated
//! is root and the system has a `tor` user (the package makes one), tor
//! runs as that user, dropped to before exec. Its own connections are
//! then told apart by uid and never marked (`meta skuid`), whichever
//! cgroup it sits in.
//!
//! **Up means bootstrapped.** The route counts as Up once tor reports
//! `BOOTSTRAP PROGRESS=100`. Until then nothing is redirected and the
//! route's apps meet its blackhole. No network: a network error after the
//! timeout, with tor's own reason ("Network is unreachable"); a torrc tor
//! refuses: a config error. There's no password, so no auth errors.
//!
//! **Down.** tor ending, its control connection closing, or tor reporting
//! the network down (`NETWORK_LIVENESS DOWN`) for longer than the health
//! check's grace: the route drops and the engine retries (decision 3).
//! While tor is gone its ports are closed, so the redirect hits nothing
//! and connections are refused: nothing goes direct.
//!
//! **No orphans.** gated takes ownership of tor over the control socket
//! (`TAKEOWNERSHIP`): tor exits when that connection closes, which a dying
//! gated always does. It's started by [`crate::spawn`] as well, after the
//! change of user so the kernel keeps the parent-death signal.

use crate::ruleset::{TorPorts, TOR_VIRTUAL_NET};
use gate_core::model::ErrorKind;
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a connect waits for tor to bootstrap. A first bootstrap with
/// no cache takes 10–30 s on a good network.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(90);
const STOP_GRACE: Duration = Duration::from_secs(3);

type Fail = (ErrorKind, String);

/// The names distributions give tor's user: Arch's, Debian's and Ubuntu's,
/// Fedora's. Only knowing the first, gated ran tor as root on the others.
pub const TOR_USERS: [&str; 3] = ["tor", "debian-tor", "toranon"];

/// The uid tor runs as, shared with the enforcer, whose rules exempt it.
pub type TorUid = Arc<Mutex<Option<u32>>>;

/// Where tor may be and where its files go.
#[derive(Clone, Debug)]
pub struct TorSetup {
    /// The places to look for tor, in order.
    pub places: Vec<PathBuf>,
    /// Root-only: one directory per route slot for its torrc and control
    /// socket. Socket paths must fit in 108 bytes.
    pub run_dir: PathBuf,
    /// Tor's data directories, `<data_dir>/<uid>/<route id>`. Not inside
    /// gated's state directory: that one is root-only (0700), and tor runs
    /// as its own user, which must be able to reach its directory.
    pub data_dir: PathBuf,
    pub connect_timeout: Duration,
    /// How long tor may report the network down before the route drops.
    pub down_after: Duration,
    uid: TorUid,
}

/// The tor on this system. Looked up at every connect, not when gated
/// starts: tor is an optional package, so it and its user often arrive
/// while gated runs (as for openvpn, [`crate::ovpn::Installed`]).
#[derive(Clone, Debug)]
pub struct Installed {
    pub binary: PathBuf,
    /// The user and group tor runs as: its own, else `nobody`, never root.
    /// None where gated can't switch users (a sandbox mapping only root):
    /// then tor runs as gated does.
    pub user: Option<(u32, u32)>,
}

impl TorSetup {
    /// tor from the usual places.
    pub fn new(run_dir: PathBuf, data_dir: PathBuf) -> TorSetup {
        let places = ["/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor"].map(PathBuf::from).to_vec();
        let setup = TorSetup { places, run_dir, data_dir, connect_timeout: CONNECT_TIMEOUT, down_after: Duration::from_secs(15), uid: TorUid::default() };
        setup.installed();
        setup
    }

    /// tor as it's installed right now; [`Self::uid`] follows. Where it's
    /// nowhere, the first place: running that fails with an error that says so.
    pub fn installed(&self) -> Installed {
        let binary = self.places.iter().find(|p| p.exists()).or(self.places.first()).cloned().unwrap_or_else(|| PathBuf::from("/usr/bin/tor"));
        let user = user_of(crate::spawn::system_user);
        *self.uid.lock().unwrap_or_else(|e| e.into_inner()) = user.map(|(u, _)| u);
        Installed { binary, user }
    }

    /// The uid tor's connections come from, if it isn't gated's own, as of
    /// the latest look.
    pub fn uid(&self) -> TorUid {
        Arc::clone(&self.uid)
    }
}

/// Who to run tor as, from what `find` knows of the system's users.
fn user_of(find: impl Fn(&str) -> Option<(u32, u32)>) -> Option<(u32, u32)> {
    TOR_USERS.iter().copied().chain(["nobody"]).find_map(find)
}

// ---- Files ------------------------------------------------------------------------

/// Only paths gated makes itself go into the torrc; refuse anything that
/// would need quoting there.
fn plain(p: &Path) -> io::Result<&str> {
    let s = p.to_str().ok_or_else(|| io::Error::other("a non-UTF-8 path"))?;
    if s.chars().any(|c| c.is_whitespace() || c.is_control() || "\"'\\#".contains(c)) {
        return Err(io::Error::other(format!("{s} can't go in a torrc")));
    }
    Ok(s)
}

/// Makes `dir` (0700) and hands it, and everything in it, to `user`.
fn private_dir(dir: &Path, user: Option<(u32, u32)>) -> io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    if let Some((uid, gid)) = user {
        chown_all(dir, uid, gid)?;
    }
    Ok(())
}

/// Makes `dir`, root's, that tor's user may pass through but not list
/// (0711): the levels above tor's own directories.
fn passage(dir: &Path) -> io::Result<()> {
    std::fs::DirBuilder::new().recursive(true).mode(0o711).create(dir)?;
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o711))
}

fn chown_all(p: &Path, uid: u32, gid: u32) -> io::Result<()> {
    let meta = std::fs::symlink_metadata(p)?;
    // Never follow a link someone planted.
    if meta.file_type().is_symlink() {
        return Ok(());
    }
    std::os::unix::fs::lchown(p, Some(uid), Some(gid))?;
    if meta.is_dir() {
        for e in std::fs::read_dir(p)? {
            chown_all(&e?.path(), uid, gid)?;
        }
    }
    Ok(())
}

/// The torrc. Everything here is gated's.
pub fn torrc(data: &Path, control: &Path, owner_pid: u32) -> io::Result<String> {
    Ok(format!(
        "# Written by gated for one Tor route (roadmap 7.4). Don't edit: gated rewrites it on every connect.\n\
         DataDirectory {data}\n\
         ControlPort unix:{control}\n\
         __OwningControllerProcess {owner_pid}\n\
         SocksPort 0\n\
         TransPort 127.0.0.1:auto\n\
         DNSPort 127.0.0.1:auto\n\
         AutomapHostsOnResolve 1\n\
         AutomapHostsSuffixes .onion,.exit\n\
         VirtualAddrNetworkIPv4 {TOR_VIRTUAL_NET}\n\
         ClientOnly 1\n\
         Log notice stdout\n",
        data = plain(data)?,
        control = plain(control)?,
    ))
}

fn write_file(path: &Path, text: &str, user: Option<(u32, u32)>) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(text.as_bytes())?;
    if let Some((uid, gid)) = user {
        std::os::unix::fs::lchown(path, Some(uid), Some(gid))?;
    }
    Ok(())
}

// ---- What tor says ------------------------------------------------------------------

/// A bootstrap status, from `GETINFO status/bootstrap-phase` or a
/// `STATUS_CLIENT` event: `NOTICE BOOTSTRAP PROGRESS=100 TAG=done
/// SUMMARY="Done"`, or with `WARNING="Network is unreachable" REASON=NOROUTE`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Bootstrap {
    pub progress: u8,
    pub summary: String,
    pub warning: Option<String>,
}

/// The value of `KEY=value` or `KEY="quoted value"` in a status line.
fn field(line: &str, key: &str) -> Option<String> {
    let start = line.find(&format!(" {key}="))? + key.len() + 2;
    let rest = &line[start..];
    if let Some(q) = rest.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = q.chars();
        while let Some(c) = chars.next() {
            match c {
                '"' => return Some(out),
                '\\' => out.extend(chars.next()),
                c => out.push(c),
            }
        }
        None
    } else {
        Some(rest.split_whitespace().next().unwrap_or("").to_string())
    }
}

pub fn bootstrap(line: &str) -> Option<Bootstrap> {
    if !line.contains(" BOOTSTRAP ") {
        return None;
    }
    Some(Bootstrap { progress: field(line, "PROGRESS")?.parse().ok()?, summary: field(line, "SUMMARY").unwrap_or_default(), warning: field(line, "WARNING") })
}

/// `127.0.0.1:43145` from `250-net/listeners/trans="127.0.0.1:43145"`.
pub fn listener_port(line: &str, which: &str) -> Option<u16> {
    let v = line.strip_prefix(&format!("250-net/listeners/{which}="))?.trim_matches('"');
    let addr: std::net::SocketAddr = v.split_whitespace().next()?.trim_matches('"').parse().ok()?;
    (addr.ip().is_loopback() && addr.port() != 0).then_some(addr.port())
}

// ---- The control connection ---------------------------------------------------------

enum Event {
    Line(String),
    Closed,
}

/// tor's last lines on stdout: the reason, when it exits before its
/// control socket is up.
#[derive(Default)]
struct Tail(Mutex<VecDeque<String>>);

impl Tail {
    fn push(&self, l: String) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if t.len() == 20 {
            t.pop_front();
        }
        t.push_back(l);
    }

    fn reason(&self) -> Option<String> {
        let t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let msg = |l: &String| l.split_once("] ").map_or(l.clone(), |(_, m)| m.to_string());
        t.iter().rev().find(|l| l.contains("[err]") || l.contains("[warn]")).or(t.back()).map(msg)
    }
}

struct Control {
    stream: UnixStream,
    rx: Receiver<Event>,
    /// Events that arrived while waiting for a reply.
    pending: VecDeque<String>,
}

impl Control {
    fn open(socket: &Path) -> io::Result<Control> {
        let stream = UnixStream::connect(socket)?;
        let (tx, rx) = mpsc::channel();
        let reader = stream.try_clone()?;
        std::thread::spawn(move || {
            for line in BufReader::new(reader).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(Event::Line(l)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
            let _ = tx.send(Event::Closed);
        });
        Ok(Control { stream, rx, pending: VecDeque::new() })
    }

    /// Sends one command and returns its reply lines. Async events (`650`)
    /// that arrive meanwhile are kept for later.
    fn command(&mut self, cmd: &str, deadline: Instant) -> Result<Vec<String>, String> {
        self.stream.write_all(format!("{cmd}\r\n").as_bytes()).map_err(|e| format!("lost tor's control connection: {e}"))?;
        let mut reply = vec![];
        let mut in_data = false;
        loop {
            let left = deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            let line = match self.rx.recv_timeout(left) {
                Ok(Event::Line(l)) => l,
                Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => return Err("tor closed its control connection".into()),
                Err(RecvTimeoutError::Timeout) => return Err(format!("tor didn't answer {cmd}")),
            };
            if in_data {
                in_data = line != ".";
                continue;
            }
            if line.starts_with("650") {
                self.pending.push_back(line);
                continue;
            }
            in_data = line.starts_with("250+");
            let last = line.len() >= 4 && line.as_bytes()[3] == b' ';
            let ok = line.starts_with('2');
            reply.push(line);
            if last {
                return if ok { Ok(reply) } else { Err(reply.join(" ")) };
            }
        }
    }

    /// The next line: a pending event first.
    fn next(&mut self, timeout: Duration) -> Result<Option<String>, ()> {
        if let Some(l) = self.pending.pop_front() {
            return Ok(Some(l));
        }
        match self.rx.recv_timeout(timeout) {
            Ok(Event::Line(l)) => Ok(Some(l)),
            Ok(Event::Closed) | Err(RecvTimeoutError::Disconnected) => Err(()),
            Err(RecvTimeoutError::Timeout) => Ok(None),
        }
    }
}

// ---- A running tor ------------------------------------------------------------------

/// One tor. Dropping it stops tor.
pub struct Session {
    child: Child,
    /// Closing it is what makes tor exit (TAKEOWNERSHIP).
    stream: UnixStream,
    run: PathBuf,
    pub ports: TorPorts,
    /// Why it dropped, once it has.
    pub failure: Arc<Mutex<Option<String>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        crate::spawn::stop(&mut self.child, STOP_GRACE);
        let _ = std::fs::remove_dir_all(&self.run);
    }
}

/// Starts tor for route `route_id` of `uid` (slot `slot`) and waits until
/// it has bootstrapped. On failure nothing is left running.
pub fn connect(setup: &TorSetup, uid: u32, route_id: &str, slot: u16) -> Result<Session, Fail> {
    let cfg = |e: io::Error| (ErrorKind::Config, e.to_string());
    if route_id.is_empty() || !route_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        return Err((ErrorKind::Config, format!("\"{route_id}\" isn't a route id")));
    }
    let tor = setup.installed();
    let run = setup.run_dir.join(format!("{slot:04x}"));
    let data = setup.data_dir.join(uid.to_string()).join(route_id);
    let control = run.join("control");
    let _ = std::fs::remove_dir_all(&run);
    // Their parents stay root's; tor's user can pass through, not look in.
    for d in [&setup.run_dir, &setup.data_dir, &setup.data_dir.join(uid.to_string())] {
        passage(d).map_err(|e| (ErrorKind::Config, format!("can't create {}: {e}", d.display())))?;
    }
    private_dir(&run, tor.user).map_err(cfg)?;
    private_dir(&data, tor.user).map_err(cfg)?;
    let torrc_path = run.join("torrc");
    let defaults = run.join("torrc-defaults");
    write_file(&torrc_path, &torrc(&data, &control, std::process::id()).map_err(cfg)?, tor.user).map_err(cfg)?;
    write_file(&defaults, "", tor.user).map_err(cfg)?;

    let mut cmd = Command::new(&tor.binary);
    cmd.arg("-f").arg(&torrc_path).arg("--defaults-torrc").arg(&defaults);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin").env("HOME", &data);
    let user = tor.user;
    // SAFETY: only async-signal-safe calls (setgroups, setgid, setuid, prctl).
    unsafe {
        cmd.pre_exec(move || {
            if let Some((uid, gid)) = user {
                if nix::libc::setgroups(0, std::ptr::null()) != 0 || nix::libc::setgid(gid) != 0 || nix::libc::setuid(uid) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            // After the change of user: the kernel clears it on one.
            crate::spawn::die_with_parent()
        });
    }
    let mut child = match crate::spawn::spawn(cmd) {
        Ok(c) => c,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&run);
            return Err((ErrorKind::Config, format!("can't run {}: {e} (is Tor installed?)", tor.binary.display())));
        }
    };
    let tail = Arc::new(Tail::default());
    for out in [child.stdout.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>)].into_iter().flatten() {
        let tail = Arc::clone(&tail);
        std::thread::spawn(move || {
            for l in BufReader::new(out).lines().map_while(Result::ok) {
                tail.push(l);
            }
        });
    }

    let deadline = Instant::now() + setup.connect_timeout;
    let result = (|| {
        let mut ctl = attach(&mut child, &control, deadline, &tail)?;
        let net = |e: String| (ErrorKind::Network, e);
        let short = Instant::now() + Duration::from_secs(5);
        ctl.command("AUTHENTICATE", short).map_err(net)?;
        // tor exits when this connection closes: a dying gated always closes it.
        ctl.command("TAKEOWNERSHIP", short).map_err(net)?;
        ctl.command("RESETCONF __OwningControllerProcess", short).map_err(net)?;
        let reply = ctl.command("GETINFO net/listeners/trans net/listeners/dns", short).map_err(net)?;
        let port = |which| reply.iter().find_map(|l| listener_port(l, which));
        let (Some(trans), Some(dns)) = (port("trans"), port("dns")) else {
            return Err((ErrorKind::Config, format!("tor didn't open its ports: {}", reply.join(" "))));
        };
        ctl.command("SETEVENTS STATUS_CLIENT NETWORK_LIVENESS", short).map_err(net)?;
        let now = ctl.command("GETINFO status/bootstrap-phase", short).map_err(net)?;
        let mut last = now.iter().find_map(|l| bootstrap(l)).unwrap_or_default();
        let mut warning = last.warning.clone();
        while last.progress < 100 {
            if Instant::now() >= deadline {
                let why = warning.map_or_else(|| format!("stuck at {}% ({})", last.progress, last.summary), |w| format!("{w} (stuck at {}%)", last.progress));
                return Err((ErrorKind::Network, format!("Tor couldn't reach the Tor network within {} s: {why}", setup.connect_timeout.as_secs())));
            }
            match ctl.next(Duration::from_millis(200)) {
                Ok(Some(l)) => {
                    if let Some(b) = bootstrap(&l) {
                        warning = b.warning.clone().or(warning);
                        last = b;
                    }
                }
                Ok(None) => {}
                Err(()) => return Err(exited(&mut child, &tail).unwrap_or((ErrorKind::Network, "tor stopped while connecting".into()))),
            }
        }
        Ok((ctl, TorPorts { trans, dns }))
    })();
    let (ctl, ports) = match result {
        Ok(x) => x,
        Err(e) => {
            crate::spawn::stop(&mut child, STOP_GRACE);
            let _ = std::fs::remove_dir_all(&run);
            return Err(e);
        }
    };
    let failure = Arc::new(Mutex::new(None));
    let stream = ctl.stream.try_clone().map_err(cfg)?;
    watch(ctl, setup.down_after, Arc::clone(&failure));
    Ok(Session { child, stream, run, ports, failure })
}

/// Why tor exited before it was up: it refused its config, mostly.
fn exited(child: &mut Child, tail: &Tail) -> Option<Fail> {
    let until = Instant::now() + Duration::from_secs(2);
    let status = loop {
        if let Ok(Some(s)) = child.try_wait() {
            break s;
        }
        if Instant::now() >= until {
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    std::thread::sleep(Duration::from_millis(50));
    let why = tail.reason().unwrap_or_else(|| format!("tor exited ({status})"));
    Some((ErrorKind::Config, format!("Tor couldn't start: {why}")))
}

fn attach(child: &mut Child, socket: &Path, deadline: Instant, tail: &Tail) -> Result<Control, Fail> {
    loop {
        if child.try_wait().ok().flatten().is_some() {
            return Err(exited(child, tail).unwrap_or((ErrorKind::Config, "tor exited".into())));
        }
        if let Ok(c) = Control::open(socket) {
            return Ok(c);
        }
        if Instant::now() >= deadline {
            return Err((ErrorKind::Config, "tor didn't open its control socket".into()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// After it's up: the control connection closing (tor ended), or the
/// network down for longer than `down_after`, is a drop.
fn watch(mut ctl: Control, down_after: Duration, failure: Arc<Mutex<Option<String>>>) {
    std::thread::spawn(move || {
        let mut down_since: Option<Instant> = None;
        let why = loop {
            match ctl.next(Duration::from_millis(250)) {
                Ok(Some(l)) => {
                    if l.starts_with("650 NETWORK_LIVENESS DOWN") {
                        down_since.get_or_insert_with(Instant::now);
                    } else if l.starts_with("650 NETWORK_LIVENESS UP") {
                        down_since = None;
                    }
                }
                Ok(None) => {}
                Err(()) => break "Tor stopped".to_string(),
            }
            if down_since.is_some_and(|t| t.elapsed() >= down_after) {
                break format!("Tor lost the network for {} s", down_after.as_secs());
            }
        };
        failure.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(why);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tor_gets_its_own_user_on_every_distribution() {
        let on = |names: &'static [(&'static str, u32)]| user_of(|n| names.iter().find(|(u, _)| *u == n).map(|(_, id)| (*id, *id)));
        assert_eq!(on(&[("nobody", 65534), ("tor", 43)]), Some((43, 43)), "Arch");
        assert_eq!(on(&[("nobody", 65534), ("debian-tor", 110)]), Some((110, 110)), "Debian, Ubuntu");
        assert_eq!(on(&[("nobody", 65534), ("toranon", 990)]), Some((990, 990)), "Fedora");
        assert_eq!(on(&[("nobody", 65534)]), Some((65534, 65534)), "no user of its own: nobody, never root");
        assert_eq!(on(&[]), None);
    }

    #[test]
    fn a_tor_installed_later_is_found() {
        let dir = std::env::temp_dir().join(format!("gate-tor-places-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (first, second) = (dir.join("first"), dir.join("second"));
        let mut setup = TorSetup::new(dir.join("run"), dir.join("data"));
        setup.places = vec![first.clone(), second.clone()];
        assert_eq!(setup.installed().binary, first, "nowhere: the first place, for the error");
        std::fs::write(&second, "").unwrap();
        assert_eq!(setup.installed().binary, second, "installed since, by the same setup");
        // The enforcer holds the same cell, so it follows every look.
        let seen = setup.uid();
        *seen.lock().unwrap() = Some(1);
        let user = setup.clone().installed().user;
        assert_eq!(*seen.lock().unwrap(), user.map(|(u, _)| u));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn bootstrap_lines() {
        // As tor 0.4.9 sent them in 7.4's spike.
        let warn = r#"650 STATUS_CLIENT WARN BOOTSTRAP PROGRESS=0 TAG=starting SUMMARY="Starting" WARNING="Network is unreachable" REASON=NOROUTE COUNT=1 RECOMMENDATION=warn HOSTID="A678" HOSTADDR="23.129.64.198:443""#;
        assert_eq!(bootstrap(warn), Some(Bootstrap { progress: 0, summary: "Starting".into(), warning: Some("Network is unreachable".into()) }));
        let done = r#"250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done SUMMARY="Done""#;
        assert_eq!(bootstrap(done).unwrap().progress, 100);
        let quoted = r#"650 STATUS_CLIENT NOTICE BOOTSTRAP PROGRESS=75 TAG=enough_dirinfo SUMMARY="Loaded \"enough\" directory info""#;
        assert_eq!(bootstrap(quoted).unwrap().summary, "Loaded \"enough\" directory info");
        assert_eq!(bootstrap("650 NETWORK_LIVENESS UP"), None);
    }

    #[test]
    fn listener_ports() {
        assert_eq!(listener_port(r#"250-net/listeners/trans="127.0.0.1:43145""#, "trans"), Some(43145));
        assert_eq!(listener_port(r#"250-net/listeners/dns="127.0.0.1:46064""#, "dns"), Some(46064));
        assert_eq!(listener_port(r#"250-net/listeners/dns="0.0.0.0:53""#, "dns"), None, "only loopback");
        assert_eq!(listener_port(r#"250-net/listeners/dns="""#, "dns"), None);
        assert_eq!(listener_port(r#"250-net/listeners/trans="127.0.0.1:43145""#, "dns"), None);
    }

    #[test]
    fn the_torrc_is_gateds_own() {
        let t = torrc(Path::new("/var/lib/gate/tor/1000/r5"), Path::new("/run/gate/tor/0005/control"), 42).unwrap();
        for line in ["DataDirectory /var/lib/gate/tor/1000/r5", "ControlPort unix:/run/gate/tor/0005/control", "SocksPort 0", "TransPort 127.0.0.1:auto", "DNSPort 127.0.0.1:auto", "__OwningControllerProcess 42", "VirtualAddrNetworkIPv4 10.192.0.0/10"] {
            assert!(t.lines().any(|l| l == line), "{line} missing:\n{t}");
        }
        assert!(torrc(Path::new("/tmp/a b"), Path::new("/c"), 1).is_err(), "a path that would need quoting");
        assert!(torrc(Path::new("/tmp/a\nControlPort 9051"), Path::new("/c"), 1).is_err());
    }
}
