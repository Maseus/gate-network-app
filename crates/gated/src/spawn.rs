//! Starting helper processes (openvpn 7.2, tor 7.4) so they can't outlive
//! gated.
//!
//! They get `PR_SET_PDEATHSIG`: the kernel signals them when their parent
//! dies, even of `kill -9`. The signal follows the *thread* that forked,
//! not the process, and gated's connect threads end once a route is up
//! (the sandbox test caught openvpn dying with them). So every helper is
//! forked from one thread that lives as long as gated.

use std::io;
use std::process::{Child, Command};
use std::sync::mpsc::{self, Sender};
use std::sync::{Mutex, OnceLock};

type SpawnRequest = (Command, Sender<io::Result<Child>>);

/// Spawns `cmd` from gated's spawner thread.
pub fn spawn(cmd: Command) -> io::Result<Child> {
    static SPAWNER: OnceLock<Mutex<Sender<SpawnRequest>>> = OnceLock::new();
    let tx = SPAWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<SpawnRequest>();
        std::thread::Builder::new()
            .name("spawner".into())
            .spawn(move || {
                for (mut cmd, reply) in rx {
                    let _ = reply.send(cmd.spawn());
                }
            })
            .expect("can't start a thread");
        Mutex::new(tx)
    });
    let (reply, answer) = mpsc::channel();
    tx.lock().unwrap_or_else(|e| e.into_inner()).send((cmd, reply)).map_err(|_| io::Error::other("the spawner thread is gone"))?;
    answer.recv().map_err(|_| io::Error::other("the spawner thread is gone"))?
}

/// Asks the kernel to SIGTERM the calling process when its parent (thread)
/// dies. For `pre_exec`: async-signal-safe. Call it after any change of
/// user: the kernel clears it when credentials change.
pub fn die_with_parent() -> io::Result<()> {
    // SAFETY: prctl takes plain integers and touches no memory here.
    if unsafe { nix::libc::prctl(nix::libc::PR_SET_PDEATHSIG, nix::libc::SIGTERM as nix::libc::c_ulong, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// SIGTERM, then SIGKILL after `grace`; reaps the child either way.
pub fn stop(child: &mut Child, grace: std::time::Duration) {
    let pid = nix::unistd::Pid::from_raw(child.id() as i32);
    let _ = nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM);
    let deadline = std::time::Instant::now() + grace;
    while std::time::Instant::now() < deadline {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let _ = child.kill();
    let _ = child.wait();
}

// ---- Running a helper as another user ---------------------------------------

/// Whether gated can switch to `uid`/`gid`: it's root, and both exist in
/// its user namespace (always, outside one; `unshare -r` maps only root,
/// a sandbox with subordinate ids maps more).
pub fn can_become(uid: u32, gid: u32) -> bool {
    let mapped = |file: &str, id: u32| {
        std::fs::read_to_string(file).is_ok_and(|m| {
            m.lines().any(|l| {
                let f: Vec<u64> = l.split_whitespace().filter_map(|n| n.parse().ok()).collect();
                f.len() == 3 && (f[0]..f[0] + f[2]).contains(&(id as u64))
            })
        })
    };
    nix::unistd::geteuid().is_root() && mapped("/proc/self/uid_map", uid) && mapped("/proc/self/gid_map", gid)
}

/// The system user `name`, if it exists and gated can become it.
pub fn system_user(name: &str) -> Option<(u32, u32)> {
    nix::unistd::User::from_name(name).ok().flatten().map(|u| (u.uid.as_raw(), u.gid.as_raw())).filter(|(u, g)| can_become(*u, *g))
}

const CAP_NET_ADMIN: u32 = 12;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// For `pre_exec`, before [`die_with_parent`]: becomes `uid`/`gid` (no
/// supplementary groups) keeping `CAP_NET_ADMIN` alone, as an ambient
/// capability so it survives the exec (8.4: openvpn needs it for its tun
/// device and `--mark`, and nothing else gated holds). Only
/// async-signal-safe calls (prctl, setgroups, setgid, setuid, capset).
pub fn become_with_net_admin(uid: u32, gid: u32) -> io::Result<()> {
    use nix::libc;
    let fail = || Err(io::Error::last_os_error());
    // SAFETY: plain syscalls on integers and on structs that live on this stack.
    unsafe {
        // Keep the permitted set across setuid (the effective set is cleared).
        if libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0
            || libc::setgroups(0, std::ptr::null()) != 0
            || libc::setgid(gid) != 0
            || libc::setuid(uid) != 0
        {
            return fail();
        }
        let header = CapHeader { version: CAPABILITY_VERSION_3, pid: 0 };
        let bit = 1u32 << CAP_NET_ADMIN;
        let data = [CapData { effective: bit, permitted: bit, inheritable: bit }, CapData { effective: 0, permitted: 0, inheritable: 0 }];
        if libc::syscall(libc::SYS_capset, &header as *const CapHeader, data.as_ptr()) != 0 {
            return fail();
        }
        if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, CAP_NET_ADMIN as libc::c_ulong, 0, 0) != 0 {
            return fail();
        }
    }
    Ok(())
}
