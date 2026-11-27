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
