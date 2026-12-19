//! OpenVPN tunnels (roadmap 7.2): gated runs the system's `openvpn`, one
//! process per route, and drives it over its management interface.
//!
//! **What openvpn is allowed to do.** It gets the profile rebuilt by
//! [`gate_core::ovpnconf`] (no scripts, no routes, no files), and on its
//! command line, after the profile so they win:
//!
//! - `--dev gate-<slot> --dev-type tun`: Gate's name, so routing (5.2)
//!   treats it like any other tunnel.
//! - `--route-nopull --route-noexec --ifconfig-noexec`: openvpn touches no
//!   route and no address. gated adds the address itself with
//!   `NOPREFIXROUTE` (the 5.2 lesson: a prefix route in `main` would pull
//!   everyone's traffic for that subnet into the tunnel) and the route's own
//!   table gets `default dev gate-<slot>` as usual.
//! - `--dns-updown disable`: openvpn 2.7 otherwise rewrites the system's
//!   DNS. gated learns the pushed DNS server from the push reply instead,
//!   and sets it per route. Only for 2.7 and later ([`dns_updown_option`]):
//!   2.6 has no such script, and refuses the option, so every OpenVPN
//!   route failed on it (found by CI, Ubuntu's 2.6.19, 2026-12-18).
//! - `--mark` [`TUNNEL_MARK`]: its own encrypted packets leave through the
//!   main table, never into a tunnel, whichever cgroup openvpn sits in.
//! - `--disable-dco`: a plain tun device (the kernel's data channel
//!   offload makes a different kind of device and needs other plumbing).
//! - `--auth-retry none --script-security 0`: a refused password ends it;
//!   nothing is ever run.
//! - The username and password go over the management socket
//!   (`--management-query-passwords`), never into a file openvpn reads.
//!
//! **Errors (decision 3).** `>PASSWORD:Verification Failed` is an auth
//! error (no auto-retry, so repeated bad logins can't lock the account);
//! a profile openvpn rejects, or a certificate that doesn't match, is a
//! config error; no answer in time is a network error. After it's up, any
//! `RECONNECTING` or `EXITING` state, or the process ending, means the
//! route dropped: openvpn doesn't get to reconnect on its own (which would
//! leave the route Up while it can't carry anything); gated stops it and
//! the engine retries with backoff.
//!
//! **No orphans.** Each openvpn is started by [`crate::spawn`], so a gated
//! that dies (even `kill -9`) takes its openvpns with it; their tun devices
//! go with them.

use crate::health::{self, Health, HealthConfig, Sample};
use crate::ruleset::TUNNEL_MARK;
use gate_core::model::ErrorKind;
use gate_core::ovpnconf::{self, Profile, Pushed};
use gate_core::state::Credentials;
use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a connect waits for openvpn to be up.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a stopped openvpn gets to exit before it's killed.
const STOP_GRACE: Duration = Duration::from_secs(3);
/// The tunnel MTU when neither the server nor the profile sets one
/// (openvpn's default).
const DEFAULT_MTU: u16 = 1500;

/// Where openvpn may be, and where its per-route files go.
#[derive(Clone, Debug)]
pub struct OvpnSetup {
    /// The places to look for openvpn, in order.
    pub places: Vec<PathBuf>,
    /// Root's (0711), holding one directory per tunnel, the user's (0700),
    /// with the rebuilt profile and the management socket. Socket paths must
    /// fit in 108 bytes.
    pub run_dir: PathBuf,
    pub connect_timeout: Duration,
}

/// The openvpn on this system. Looked up at every connect, not when gated
/// starts: it's an optional package, so it (and its user) often arrives
/// while gated runs. Debian's is in /usr/sbin, so a gated that had settled
/// on /usr/bin before it was installed didn't find it until restarted
/// (found by the Debian VM check, 2026-12-18).
#[derive(Clone, Debug)]
pub struct Installed {
    pub binary: PathBuf,
    /// Who openvpn runs as (8.4), with `CAP_NET_ADMIN` only: the `openvpn`
    /// user, else `nobody`. `None` where gated can't switch users (a
    /// sandbox mapping only root): then openvpn runs as gated does.
    pub user: Option<(u32, u32)>,
}

impl OvpnSetup {
    /// openvpn from the usual places; files under `run_dir`.
    pub fn new(run_dir: PathBuf) -> OvpnSetup {
        let places = ["/usr/bin/openvpn", "/usr/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/local/bin/openvpn"].map(PathBuf::from).to_vec();
        OvpnSetup { places, run_dir, connect_timeout: CONNECT_TIMEOUT }
    }

    /// openvpn as it's installed right now. Where it's nowhere, the first
    /// place: running that fails with an error that says so.
    pub fn installed(&self) -> Installed {
        let binary = self.places.iter().find(|p| p.exists()).or(self.places.first()).cloned().unwrap_or_else(|| PathBuf::from("/usr/bin/openvpn"));
        let user = crate::spawn::system_user("openvpn").or_else(|| crate::spawn::system_user("nobody"));
        Installed { binary, user }
    }
}

/// openvpn's version, from the first line of `openvpn --version`
/// ("OpenVPN 2.6.19 x86_64-pc-linux-gnu ..."), as (major, minor). Asked at
/// every connect, so an openvpn installed or upgraded while gated runs is
/// seen as it is.
fn openvpn_version(binary: &Path) -> Option<(u32, u32)> {
    let out = Command::new(binary).arg("--version").stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    parse_version(&String::from_utf8_lossy(&out.stdout))
}

fn parse_version(text: &str) -> Option<(u32, u32)> {
    let word = text.lines().next()?.strip_prefix("OpenVPN ")?.split_whitespace().next()?;
    let mut parts = word.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Whether to pass `--dns-updown disable`: for 2.7 and later, and when the
/// version can't be read (on a 2.7, leaving it out would let openvpn change
/// the system's DNS; on a 2.6 the route fails and says why, which is safe).
fn dns_updown_option(version: Option<(u32, u32)>) -> bool {
    version.is_none_or(|v| v >= (2, 7))
}

/// The command line (everything Gate sets comes after `--config`, so it wins).
pub fn command(openvpn: &Installed, profile_path: &Path, iface: &str, socket: &Path) -> Command {
    let mut c = Command::new(&openvpn.binary);
    c.arg("--config").arg(profile_path);
    c.args(["--dev", iface, "--dev-type", "tun"]);
    c.args(["--route-nopull", "--route-noexec", "--ifconfig-noexec"]);
    if dns_updown_option(openvpn_version(&openvpn.binary)) {
        c.args(["--dns-updown", "disable"]);
    }
    c.arg("--disable-dco");
    c.args(["--auth-retry", "none", "--script-security", "0"]);
    c.args(["--mark", &TUNNEL_MARK.to_string()]);
    c.arg("--management").arg(socket).arg("unix");
    c.args(["--management-hold", "--management-query-passwords"]);
    c.args(["--verb", "3", "--suppress-timestamps"]);
    c.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    c.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    let user = openvpn.user;
    // SAFETY: only async-signal-safe calls (prctl, setgroups, setgid,
    // setuid, capset).
    unsafe {
        c.pre_exec(move || {
            // openvpn parses what a server on the internet sends: if that
            // ever goes wrong, it holds no more than its tun device needs.
            if let Some((uid, gid)) = user {
                crate::spawn::become_with_net_admin(uid, gid)?;
            }
            // After the change of user: the kernel clears it on one.
            crate::spawn::die_with_parent()
        });
    }
    c
}

// ---- The management interface --------------------------------------------------------

/// What the reader threads pass on.
enum Event {
    /// A line from the management interface.
    Line(String),
    /// The management connection closed (openvpn exited).
    Closed,
}

/// The last lines openvpn printed on stdout/stderr: before the management
/// interface is open (an option it rejects), that's the only explanation.
#[derive(Default)]
struct Tail(Mutex<VecDeque<String>>);

impl Tail {
    fn push(&self, line: String) {
        let mut t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if t.len() == 20 {
            t.pop_front();
        }
        t.push_back(line);
    }

    /// The most telling line: an error if there is one.
    fn reason(&self) -> Option<String> {
        let t = self.0.lock().unwrap_or_else(|e| e.into_inner());
        t.iter()
            .rev()
            .find(|l| l.contains("Options error") || l.contains("error") || l.contains("Error"))
            .or(t.back())
            .map(|l| l.trim().to_string())
    }
}

fn read_output(r: impl io::Read + Send + 'static, tail: Arc<Tail>) {
    std::thread::spawn(move || {
        for line in BufReader::new(r).lines().map_while(Result::ok) {
            tail.push(line);
        }
    });
}

fn read_management(stream: UnixStream, tx: Sender<Event>) {
    std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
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
}

// ---- A running tunnel -----------------------------------------------------------------

/// One openvpn and its tun device. Dropping it stops openvpn (the device
/// goes with it).
pub struct Session {
    child: Child,
    /// The tunnel's directory under `run_dir`.
    dir: PathBuf,
    mgmt: UnixStream,
    pub iface: String,
    pub index: u32,
    pub local: Ipv4Addr,
    pub dns: Option<String>,
    pub mtu: u16,
    /// Why it dropped, once it has.
    pub failure: Arc<Mutex<Option<String>>>,
    pub latency: Arc<Mutex<Option<u32>>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        stop(&mut self.child, Some(&mut self.mgmt));
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Asks openvpn to exit (over management, else SIGTERM), then kills it.
fn stop(child: &mut Child, mgmt: Option<&mut UnixStream>) {
    if let Some(m) = mgmt {
        let _ = m.write_all(b"signal SIGTERM\n");
    }
    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
    let deadline = Instant::now() + STOP_GRACE;
    while Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
}

type Fail = (ErrorKind, String);

fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(text.as_bytes())
}

/// A fresh directory for `iface`'s openvpn, the user's and private, under
/// `run_dir` (root's, 0711: openvpn's user may pass through, not list).
fn tunnel_dir(setup: &OvpnSetup, user: Option<(u32, u32)>, iface: &str) -> io::Result<PathBuf> {
    std::fs::DirBuilder::new().recursive(true).mode(0o711).create(&setup.run_dir)?;
    std::fs::set_permissions(&setup.run_dir, std::os::unix::fs::PermissionsExt::from_mode(0o711))?;
    let dir = setup.run_dir.join(iface);
    // Only gated writes in run_dir, so this is an earlier life's leftover.
    match std::fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    if let Some((uid, gid)) = user {
        std::os::unix::fs::chown(&dir, Some(uid), Some(gid))?;
    }
    Ok(dir)
}

/// Starts openvpn for `profile` on `iface` and waits until it's connected,
/// then gives the device its address. On failure nothing is left running.
pub fn connect(setup: &OvpnSetup, profile: &Profile, creds: Option<&Credentials>, iface: &str) -> Result<Session, Fail> {
    if profile.needs_auth && creds.is_none() {
        return Err((ErrorKind::Auth, "Enter the username and password for this profile".into()));
    }
    let cfg = |e: io::Error| (ErrorKind::Config, e.to_string());
    let openvpn = setup.installed();
    let dir = tunnel_dir(setup, openvpn.user, iface).map_err(|e| (ErrorKind::Config, format!("can't create openvpn's directory under {}: {e}", setup.run_dir.display())))?;
    let profile_path = dir.join("profile.ovpn");
    let socket = dir.join("mgmt.sock");
    write_private(&profile_path, &profile.render()).map_err(cfg)?;
    if let Some((uid, gid)) = openvpn.user {
        std::os::unix::fs::chown(&profile_path, Some(uid), Some(gid)).map_err(cfg)?;
    }
    let cleanup = |child: Option<&mut Child>| {
        if let Some(c) = child {
            stop(c, None);
        }
        let _ = std::fs::remove_dir_all(&dir);
    };

    let mut child = match crate::spawn::spawn(command(&openvpn, &profile_path, iface, &socket)) {
        Ok(c) => c,
        Err(e) => {
            cleanup(None);
            return Err((ErrorKind::Config, format!("can't run {}: {e} (is OpenVPN installed?)", openvpn.binary.display())));
        }
    };
    let tail = Arc::new(Tail::default());
    read_output(child.stdout.take().expect("piped"), Arc::clone(&tail));
    read_output(child.stderr.take().expect("piped"), Arc::clone(&tail));

    let deadline = Instant::now() + setup.connect_timeout;
    let result = (|| {
        let mut mgmt = attach(&mut child, &socket, deadline, &tail)?;
        let (tx, rx) = mpsc::channel();
        read_management(mgmt.try_clone().map_err(cfg)?, tx);
        send(&mut mgmt, "log on\nstate on\nhold release\n")?;
        let up = await_connected(&mut mgmt, &rx, creds, deadline, profile, &tail, &mut child)?;
        Ok((mgmt, rx, up))
    })();
    let (mgmt, rx, up) = match result {
        Ok(x) => x,
        Err(e) => {
            cleanup(Some(&mut child));
            return Err(e);
        }
    };

    let failure = Arc::new(Mutex::new(None));
    let mut session = Session {
        child,
        dir,
        mgmt,
        iface: iface.to_string(),
        index: 0,
        local: up.local,
        dns: up.pushed.dns.first().cloned(),
        mtu: up.pushed.mtu.or_else(|| profile_mtu(profile)).unwrap_or(DEFAULT_MTU),
        failure: Arc::clone(&failure),
        latency: Arc::default(),
    };
    // Dropping `session` on any error below stops openvpn.
    session.index = configure(iface, up.local, up.local6, session.mtu).map_err(|e| (ErrorKind::Config, e.to_string()))?;
    watch_events(rx, failure);
    Ok(session)
}

fn profile_mtu(p: &Profile) -> Option<u16> {
    p.options.iter().rev().find(|(n, _)| n == "tun-mtu").and_then(|(_, a)| a.first()?.parse().ok())
}

fn send(mgmt: &mut UnixStream, text: &str) -> Result<(), Fail> {
    mgmt.write_all(text.as_bytes()).map_err(|e| (ErrorKind::Network, format!("lost openvpn's management connection: {e}")))
}

/// Why openvpn exited before it was up.
fn exited(child: &mut Child, tail: &Tail) -> Option<Fail> {
    let status = child.try_wait().ok().flatten()?;
    // Give the output readers a moment to catch the last lines.
    std::thread::sleep(Duration::from_millis(50));
    let why = tail.reason().unwrap_or_else(|| format!("openvpn exited ({status})"));
    Some((ErrorKind::Config, format!("OpenVPN couldn't use this profile: {why}")))
}

/// Connects to the management socket once openvpn has opened it.
fn attach(child: &mut Child, socket: &Path, deadline: Instant, tail: &Tail) -> Result<UnixStream, Fail> {
    loop {
        if let Some(fail) = exited(child, tail) {
            return Err(fail);
        }
        if let Ok(s) = UnixStream::connect(socket) {
            return Ok(s);
        }
        if Instant::now() >= deadline {
            return Err((ErrorKind::Config, "openvpn didn't start".into()));
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

struct Up {
    local: Ipv4Addr,
    local6: Option<Ipv6Addr>,
    pushed: Pushed,
}

/// Follows openvpn until it's connected, answering its password query.
fn await_connected(mgmt: &mut UnixStream, rx: &Receiver<Event>, creds: Option<&Credentials>, deadline: Instant, profile: &Profile, tail: &Tail, child: &mut Child) -> Result<Up, Fail> {
    let mut pushed = Pushed::default();
    // The latest reason openvpn gave for not getting there, for the timeout's message.
    let mut trouble: Option<String> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        let line = match rx.recv_timeout(left.min(Duration::from_millis(200))) {
            Ok(Event::Line(l)) => l,
            Ok(Event::Closed) => {
                // Let the process finish so its last words are in.
                let until = Instant::now() + Duration::from_secs(2);
                while child.try_wait().ok().flatten().is_none() && Instant::now() < until {
                    std::thread::sleep(Duration::from_millis(20));
                }
                return Err(exited(child, tail).unwrap_or((ErrorKind::Network, "openvpn stopped while connecting".into())));
            }
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(_) => {
                let server = profile.server();
                return Err((ErrorKind::Network, match trouble {
                    Some(t) => format!("Couldn't connect to {server}: {t}"),
                    None => format!("No answer from {server}"),
                }));
            }
        };
        if line.starts_with(">PASSWORD:Need 'Auth'") {
            let Some(c) = creds else { return Err((ErrorKind::Auth, "Enter the username and password for this profile".into())) };
            let (Some(u), Some(p)) = (ovpnconf::management_quote(&c.username), ovpnconf::management_quote(&c.password)) else {
                return Err((ErrorKind::Auth, "The stored username or password holds a line break".into()));
            };
            send(mgmt, &format!("username \"Auth\" {u}\npassword \"Auth\" {p}\n"))?;
        } else if line.starts_with(">PASSWORD:Verification Failed") {
            return Err((ErrorKind::Auth, "The server refused the username or password".into()));
        } else if line.starts_with(">PASSWORD:Need") {
            // A private key passphrase, a challenge/response: not supported.
            return Err((ErrorKind::Config, "The profile asks for a key passphrase or a one-time code, which Gate doesn't support yet".into()));
        } else if let Some(fatal) = line.strip_prefix(">FATAL:") {
            return Err((ErrorKind::Config, format!("OpenVPN couldn't use this profile: {fatal}")));
        } else if let Some(log) = line.strip_prefix(">LOG:") {
            if let Some(p) = ovpnconf::pushed(log) {
                pushed = p;
            }
            // `>LOG:time,flags,message`.
            let msg = log.splitn(3, ',').nth(2).unwrap_or("");
            if msg.starts_with("VERIFY ERROR") || msg.contains("certificate verify failed") {
                return Err((ErrorKind::Config, "The server's certificate doesn't match the profile".into()));
            }
            if msg.contains("TLS Error") || msg.contains("Connection refused") || msg.contains("Network is unreachable") || msg.contains("RESOLVE") {
                trouble = Some(msg.trim().to_string());
            }
        } else if let Some(s) = ovpnconf::state(&line) {
            match s.name.as_str() {
                "CONNECTED" => {
                    let local = s.local.ok_or((ErrorKind::Config, "The server gave the tunnel no IPv4 address".to_string()))?;
                    return Ok(Up { local, local6: s.local6, pushed });
                }
                "EXITING" if s.reason == "auth-failure" => return Err((ErrorKind::Auth, "The server refused the username or password".into())),
                "RECONNECTING" if !s.reason.is_empty() => trouble = Some(s.reason),
                _ => {}
            }
        }
    }
}

/// Gives `iface` its address (no prefix route), MTU and the tunnel
/// sysctls, and brings it up. Returns its index.
fn configure(iface: &str, local: Ipv4Addr, local6: Option<Ipv6Addr>, mtu: u16) -> io::Result<u32> {
    let mut nl = crate::netlink::Netlink::open()?;
    let index = nix::net::if_::if_nametoindex(iface).map_err(|e| io::Error::other(format!("openvpn's device {iface} isn't there: {e}")))?;
    crate::tunnel::add_address(&mut nl, index, IpAddr::V4(local), 32)?;
    if let Some(v6) = local6 {
        // IPv6 may be off on this machine: without the address,
        // routing keeps the route's IPv6 blackholed (7.7).
        if let Err(e) = crate::tunnel::add_address(&mut nl, index, IpAddr::V6(v6), 128) {
            eprintln!("gated: {iface}: not adding {v6}: {e}");
        }
    }
    crate::tunnel::sysctl(iface, "rp_filter", "2")?;
    crate::tunnel::sysctl(iface, "route_localnet", "1")?;
    // Unlike WireGuard's, a tun device gets an IPv6 link-local address when
    // it comes up, and with it `fe80::/64 dev gate-…` in the main table
    // (the sandbox test found it). No address generation, so no route.
    // Without IPv6 on this machine the file isn't there, and there's
    // nothing to stop.
    match std::fs::write(format!("/proc/sys/net/ipv6/conf/{iface}/addr_gen_mode"), "1") {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io::Error::new(e.kind(), format!("can't set addr_gen_mode on {iface}: {e}"))),
        _ => {}
    }
    crate::tunnel::set_up(&mut nl, index, Some(mtu))?;
    Ok(index)
}

/// After it's up: any state other than CONNECTED, or the end of the
/// management connection, means it dropped.
fn watch_events(rx: Receiver<Event>, failure: Arc<Mutex<Option<String>>>) {
    std::thread::spawn(move || {
        let why = loop {
            match rx.recv() {
                Ok(Event::Line(l)) => {
                    if let Some(s) = ovpnconf::state(&l) {
                        match s.name.as_str() {
                            "CONNECTED" => {}
                            "RECONNECTING" => break format!("Connection lost ({})", s.reason),
                            "EXITING" => break format!("OpenVPN stopped ({})", s.reason),
                            _ => {}
                        }
                    }
                    if let Some(fatal) = l.strip_prefix(">FATAL:") {
                        break format!("OpenVPN stopped: {fatal}");
                    }
                }
                Ok(Event::Closed) | Err(_) => break "OpenVPN stopped".to_string(),
            }
        };
        let mut f = failure.lock().unwrap_or_else(|e| e.into_inner());
        f.get_or_insert(why);
    });
}

/// The health check (5.3) for an OpenVPN tunnel: the DNS probe through
/// it, every few seconds, until it fails or the session ends. OpenVPN has
/// no handshake age to read; its own `ping-restart` (seen as RECONNECTING)
/// plays that part.
pub fn watch_health(s: &Session, cfg: HealthConfig, server: String) {
    let (iface, index, failure, latency) = (s.iface.clone(), s.index, Arc::clone(&s.failure), Arc::clone(&s.latency));
    let target: Option<IpAddr> = s.dns.as_deref().and_then(|d| d.parse().ok().or_else(|| d.parse::<std::net::SocketAddr>().ok().map(|a| a.ip())));
    std::thread::spawn(move || {
        let mut health = Health::new(cfg, server, Instant::now());
        loop {
            std::thread::sleep(cfg.probe_every);
            // Gone or rebuilt (a new index): this session is over.
            if nix::net::if_::if_nametoindex(iface.as_str()).ok() != Some(index) || failure.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
                return;
            }
            let probe = target.and_then(|t| health::probe(&iface, t, cfg.probe_every.min(Duration::from_secs(2))).ok().flatten());
            let down = health.observe(Sample { at: Instant::now(), handshake_age: Some(Duration::ZERO), probe });
            *latency.lock().unwrap_or_else(|e| e.into_inner()) = health.latency;
            if let Some(why) = down {
                failure.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(why);
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_updown_only_where_openvpn_knows_it() {
        let v = |t| parse_version(t);
        assert_eq!(v("OpenVPN 2.7.10 [git:makepkg/fa51f369c5180627+] x86_64-pc-linux-gnu [SSL (OpenSSL)]"), Some((2, 7)));
        assert_eq!(v("OpenVPN 2.6.19 x86_64-pc-linux-gnu [SSL (OpenSSL)] [LZO]\nlibrary versions: ..."), Some((2, 6)));
        assert_eq!(v("OpenVPN 2.7_rc2 x86_64-pc-linux-gnu"), Some((2, 7)));
        assert_eq!(v("OpenVPN 3.0.0"), Some((3, 0)));
        assert_eq!(v(""), None);
        assert_eq!(v("openvpn: command not found"), None);
        assert!(dns_updown_option(Some((2, 7))));
        assert!(dns_updown_option(Some((3, 0))));
        assert!(!dns_updown_option(Some((2, 6))));
        assert!(!dns_updown_option(Some((2, 5))));
        assert!(dns_updown_option(None), "unknown: keep the option (fail closed)");
    }

    #[test]
    fn an_openvpn_installed_later_is_found() {
        let dir = std::env::temp_dir().join(format!("gate-ovpn-places-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (first, second) = (dir.join("first"), dir.join("second"));
        let mut setup = OvpnSetup::new(dir.join("run"));
        setup.places = vec![first.clone(), second.clone()];
        assert_eq!(setup.installed().binary, first, "nowhere: the first place, for the error");
        std::fs::write(&second, "").unwrap();
        assert_eq!(setup.installed().binary, second, "installed since, by the same setup");
        std::fs::write(&first, "").unwrap();
        assert_eq!(setup.installed().binary, first, "the first place wins");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
