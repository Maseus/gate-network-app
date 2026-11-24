//! gated: Gate's privileged helper (decision 2). It will own the nftables
//! ruleset, the routing tables and the tunnels. For now (roadmap 2.4) it serves
//! each user a mocked Gate over its socket.
//!
//!     gated [--socket PATH]
//!
//! The socket is `--socket`, else `$GATE_SOCKET`, else /run/gate/gated.sock.
//! For development, run it as yourself with a socket in your runtime dir:
//!
//!     GATE_SOCKET=$XDG_RUNTIME_DIR/gated-dev.sock cargo run -p gated

use gate_core::client::socket_path;
use gate_core::driver::MockDriver;
use gate_core::service::Service;
use gated::Server;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::{env, fs, process, thread};

fn main() {
    let mut args = env::args().skip(1);
    let mut path = socket_path();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => path = args.next().map(PathBuf::from).unwrap_or_else(|| die("--socket needs a path")),
            "-h" | "--help" => {
                println!("usage: gated [--socket PATH]   (default: $GATE_SOCKET, else /run/gate/gated.sock)");
                return;
            }
            other => die(&format!("unknown argument {other}")),
        }
    }

    let listener = bind(&path).unwrap_or_else(|e| die(&e));
    eprintln!("gated {}: listening on {} (mock backend)", env!("CARGO_PKG_VERSION"), path.display());

    let server = Server::new(|uid| {
        eprintln!("gated: new state for uid {uid} (sample data until roadmap 2.6)");
        Service::new(gate_core::sample::sample_engine(), Arc::new(MockDriver))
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
