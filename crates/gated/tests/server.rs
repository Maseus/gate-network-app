//! gated's server over a real Unix socket, with the client from gate-core.

use gate_core::client::Client;
use gate_core::driver::MockDriver;
use gate_core::model::{Policy, Snapshot};
use gate_core::protocol::{read_frame, write_frame, ClientMsg, Command, ReplyData, ServerMsg, MAX_FRAME};
use gate_core::service::Service;
use gated::Server;
use std::io::Write;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

/// Starts a server on a fresh socket; returns its path.
fn start() -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "gated-test-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let server = Server::new(|_| Service::new(gate_core::sample::sample_engine(), Arc::new(MockDriver)));
    thread::spawn(move || server.serve(listener));
    path
}

fn client(path: &Path) -> Client {
    Client::connect(path, "test", |_| {}, || {}).unwrap()
}

fn snapshot(c: &Client) -> Snapshot {
    match c.request(Command::GetSnapshot).unwrap() {
        ReplyData::Snapshot(s) => *s,
        other => panic!("expected a snapshot, got {other:?}"),
    }
}

#[test]
fn handshake_and_query() {
    let path = start();
    let c = client(&path);
    assert!(c.server.starts_with("gated "));
    let s = snapshot(&c);
    assert_eq!(s.apps.len(), 19);
    assert_eq!(s.routes.len(), 5);
}

#[test]
fn commands_change_state_and_errors_come_back() {
    let path = start();
    let c = client(&path);
    c.request(Command::SetPolicy { policy: Policy::Direct }).unwrap();
    assert_eq!(snapshot(&c).policy, Policy::Direct);
    let err = c.request(Command::DeleteGroup { id: "g-web".into() }).unwrap_err();
    assert!(err.contains("built-in"), "{err}");
}

#[test]
fn same_user_shares_state_across_connections() {
    let path = start();
    let (a, b) = (client(&path), client(&path));
    let ReplyData::Id(id) = a.request(Command::AddGroup { name: "Shared".into() }).unwrap() else { panic!() };
    assert!(snapshot(&b).groups.iter().any(|g| g.id == id));
}

#[test]
fn subscribers_get_a_snapshot_now_and_after_changes() {
    let path = start();
    let (tx, rx) = mpsc::channel();
    let c = Client::connect(&path, "test", move |s| { let _ = tx.send(s); }, || {}).unwrap();
    c.subscribe().unwrap();
    rx.recv_timeout(Duration::from_secs(2)).expect("initial snapshot");
    c.request(Command::SetOn { on: false }).unwrap();
    let s = rx.recv_timeout(Duration::from_secs(2)).expect("snapshot after change");
    assert!(!s.on);
}

#[test]
fn wrong_version_is_refused() {
    let path = start();
    let mut s = UnixStream::connect(&path).unwrap();
    write_frame(&mut s, &ClientMsg::Hello { protocol: 999, client: "old".into(), locale: None }).unwrap();
    match read_frame::<ServerMsg>(&mut s).unwrap() {
        Some(ServerMsg::Refused { reason }) => assert!(reason.contains("999")),
        other => panic!("expected refusal, got {other:?}"),
    }
    assert!(read_frame::<ServerMsg>(&mut s).unwrap().is_none(), "server closes after refusing");
}

#[test]
fn request_before_hello_is_refused() {
    let path = start();
    let mut s = UnixStream::connect(&path).unwrap();
    write_frame(&mut s, &ClientMsg::Request { id: 1, command: Command::GetSnapshot }).unwrap();
    assert!(matches!(read_frame::<ServerMsg>(&mut s).unwrap(), Some(ServerMsg::Refused { .. })));
}

#[test]
fn oversized_frame_drops_that_client_only() {
    let path = start();
    let c = client(&path);
    let mut evil = UnixStream::connect(&path).unwrap();
    evil.write_all(&(MAX_FRAME + 1).to_be_bytes()).unwrap();
    assert!(read_frame::<ServerMsg>(&mut evil).unwrap().is_none(), "closed without a reply");
    // The server and other clients carry on.
    assert_eq!(snapshot(&c).apps.len(), 19);
    assert_eq!(snapshot(&client(&path)).apps.len(), 19);
}

/// Starts a server whose users' state lives in `dir`.
fn start_with_state(dir: &Path) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "gated-test-state-{}-{}.sock",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let dir = dir.to_path_buf();
    let server = Server::new(move |uid| gated::load_service(&dir, uid, Arc::new(MockDriver), false, false));
    thread::spawn(move || server.serve(listener));
    path
}

#[test]
fn settings_survive_a_gated_restart() {
    let dir = std::env::temp_dir().join(format!("gated-test-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let first = client(&start_with_state(&dir));
    first.request(Command::RenameRoute { id: "r1".into(), name: "My ISP".into() }).unwrap();
    first.request(Command::SetPolicy { policy: Policy::Direct }).unwrap();
    first.close();

    // A second gated with the same state directory, as after a restart.
    let s = snapshot(&client(&start_with_state(&dir)));
    assert_eq!(s.routes[0].name, "My ISP");
    assert_eq!(s.policy, Policy::Direct);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn client_notices_when_the_connection_ends() {
    let path = start();
    let (tx, rx) = mpsc::channel();
    let c = Client::connect(&path, "test", |_| {}, move || { let _ = tx.send(()); }).unwrap();
    c.close();
    rx.recv_timeout(Duration::from_secs(2)).expect("on_close ran");
    assert!(c.request(Command::GetSnapshot).is_err());
}
