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
    let server = Server::new(move |uid| gated::load_service(&dir, uid, Arc::new(MockDriver), false, false, gated::NewUser::Sample));
    thread::spawn(move || server.serve(listener));
    path
}

#[test]
fn settings_survive_a_gated_restart() {
    let dir = std::env::temp_dir().join(format!("gated-test-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);

    let first = client(&start_with_state(&dir));
    first.request(Command::RenameRoute { id: "r1".into(), name: "My ISP".into() }).unwrap();
    // Block, not the default (8.0a), so the test shows it was saved.
    first.request(Command::SetPolicy { policy: Policy::Block }).unwrap();
    first.close();

    // A second gated with the same state directory, as after a restart.
    let s = snapshot(&client(&start_with_state(&dir)));
    assert_eq!(s.routes[0].name, "My ISP");
    assert_eq!(s.policy, Policy::Block);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn imported_configs_are_stored_root_only_and_tidied_on_restart() {
    use gate_core::model::RouteType;
    use gate_core::protocol::ImportedConfig;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Example keys from the wg(8) man page, never used for a real tunnel.
    const CONF: &str = "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n[Peer]\nPublicKey = xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 185.159.157.1:51820\n";
    let dir = std::env::temp_dir().join(format!("gated-test-import-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let uid = std::fs::metadata(&dir).unwrap().uid();
    let wg = dir.join(uid.to_string()).join("wg");

    let c = client(&start_with_state(&dir));
    let config = Some(ImportedConfig { file_name: "home.conf".into(), text: CONF.into() });
    let ReplyData::Id(id) = c.request(Command::AddRoute { kind: RouteType::Wg, name: String::new(), config }).unwrap() else { panic!("expected an id") };
    let stored = wg.join(format!("{id}.conf"));
    assert_eq!(std::fs::read_to_string(&stored).unwrap(), CONF);
    assert_eq!(std::fs::metadata(&stored).unwrap().permissions().mode() & 0o777, 0o600);
    let s = snapshot(&c);
    let r = s.routes.iter().find(|r| r.id == id).unwrap();
    assert_eq!((r.name.as_str(), r.server.as_str(), r.tunnel_dns.as_deref()), ("home", "home.conf", Some("10.2.0.1")));
    assert!(!serde_json::to_string(&s).unwrap().contains("yAnz5TF"), "the key never comes back");
    c.close();

    // A config whose route is gone (say, a crash mid-delete) goes on restart; the live one stays.
    std::fs::write(wg.join("r-gone.conf"), CONF).unwrap();
    let s = snapshot(&client(&start_with_state(&dir)));
    assert!(s.routes.iter().any(|r| r.id == id));
    assert!(stored.exists());
    assert!(!wg.join("r-gone.conf").exists());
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

/// Roadmap 8.0a: a user gated has never seen, or whose state file is
/// damaged, starts on and Allow direct: nothing of theirs is blocked until
/// they choose Block. (The sample's Block blocked a new user's session the
/// moment their app connected to an enforcing gated.) Either start shows the
/// welcome card (decision 18).
#[test]
fn a_new_user_starts_on_allow_direct() {
    for damaged in [false, true] {
        let dir = std::env::temp_dir().join(format!("gated-newuser-{}-{damaged}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let uid = nix::unistd::getuid().as_raw();
        if damaged {
            std::fs::create_dir_all(dir.join(uid.to_string())).unwrap();
            std::fs::write(dir.join(format!("{uid}/state.json")), "{\"version\":1,\"on\":tr").unwrap();
        }
        for (real_tunnels, real_apps) in [(false, false), (true, true)] {
            for new_user in [gated::NewUser::Sample, gated::NewUser::FirstRun] {
                let _ = std::fs::remove_file(dir.join(format!("{uid}/state.json")));
                if damaged {
                    std::fs::write(dir.join(format!("{uid}/state.json")), "{\"version\":1,\"on\":tr").unwrap();
                }
                let s = gated::load_service(&dir, uid, Arc::new(MockDriver), real_tunnels, real_apps, new_user);
                let snap = s.snapshot();
                let case = format!("damaged: {damaged}, enforcing: {real_apps}, {new_user:?}");
                assert!(snap.on, "on ({case})");
                assert_eq!(snap.policy, Policy::Direct, "Allow direct ({case})");
                assert!(!snap.welcomed, "the welcome card is shown ({case})");
                // And that's what's saved: a restart keeps it.
                let saved: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{uid}/state.json"))).unwrap()).unwrap();
                assert_eq!((saved["on"].as_bool(), saved["policy"].as_str()), (Some(true), Some("direct")), "saved as such");
                // No catch-all for the session under Allow direct (6.1).
                assert_eq!(s.with_engine(|e| gated::enforce::session_catch_all(e, uid)), None);
            }
        }
        if damaged {
            // The damaged file is kept aside, not overwritten.
            let names: Vec<String> = std::fs::read_dir(dir.join(uid.to_string())).unwrap().filter_map(|e| Some(e.ok()?.file_name().to_string_lossy().into_owned())).collect();
            assert!(names.iter().any(|n| n != "state.json" && n.starts_with("state.json")), "{names:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Decision 18: a new user of a real gated starts with nothing that can
/// block them: the only route is Direct (the prototype's routes have no
/// config and could never connect), no group sends apps anywhere, and every
/// app they open goes out directly. They haven't seen the welcome card;
/// once they skip or finish it, that's saved. The mock keeps the sample.
#[test]
fn a_new_user_of_a_real_gated_starts_with_nothing_that_can_block() {
    use gate_core::engine::SeenApp;
    use gate_core::model::{AppKind, Dest, RouteType};
    let dir = std::env::temp_dir().join(format!("gated-firstrun-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let uid = nix::unistd::getuid().as_raw();

    let s = gated::load_service(&dir, uid, Arc::new(MockDriver), true, true, gated::NewUser::FirstRun);
    let snap = s.snapshot();
    assert!(!snap.welcomed, "a new user sees the welcome card");
    let kinds: Vec<RouteType> = snap.routes.iter().map(|r| r.kind).collect();
    assert_eq!(kinds, [RouteType::Direct], "only Direct: {:?}", snap.routes.iter().map(|r| &r.name).collect::<Vec<_>>());
    assert!(!snap.groups.is_empty(), "the groups are kept, to sort apps");
    assert!(snap.groups.iter().all(|g| g.route_id.is_empty()), "but on no route");

    // Apps of every category the sample's groups know, as detection reports them.
    let seen = |app_id: &str, cats: &str| SeenApp {
        app_id: app_id.into(),
        name: app_id.into(),
        kind: AppKind::Desktop,
        categories: cats.split_whitespace().map(Into::into).collect(),
        background: false,
        transient: false,
        icon: None,
    };
    s.apps_running(&[
        seen("firefox", "Network WebBrowser"),
        seen("com.valvesoftware.Steam", "Game"),
        seen("org.signal.Signal", "Network InstantMessaging Chat"),
        seen("com.spotify.Client", "Audio AudioVideo"),
        seen("org.kde.kate", "Development"),
        seen("org.qbittorrent.qBittorrent", "Network FileTransfer P2P"),
        seen("cli:curl", ""),
    ]);
    let snap = s.snapshot();
    assert_eq!(snap.apps.len(), 7);
    for a in &snap.apps {
        assert_eq!(snap.effective[&a.id].dest, Dest::Direct, "{} goes out directly", a.app_id);
    }

    // Skipping or finishing the card is saved.
    s.handle(Command::SetWelcomed { welcomed: true }).unwrap();
    drop(s);
    let again = gated::load_service(&dir, uid, Arc::new(MockDriver), true, true, gated::NewUser::FirstRun);
    assert!(again.snapshot().welcomed, "welcomed survives a restart");
    let _ = std::fs::remove_dir_all(&dir);

    // The mock and fake tunnels still get the prototype's sample, welcome card included.
    let mock = gated::load_service(&dir, uid, Arc::new(MockDriver), true, true, gated::NewUser::Sample);
    assert!(mock.snapshot().routes.len() > 1);
    assert!(!mock.snapshot().welcomed);
    let _ = std::fs::remove_dir_all(&dir);
}

/// 8.4: one user can't hold every connection. (The tests run as one uid;
/// that other users still get in is `Admission`'s unit test.)
#[test]
fn one_user_can_hold_only_a_few_connections() {
    let path = start();
    let mut held: Vec<Client> = (0..gated::MAX_CONNECTIONS_PER_USER).map(|_| client(&path)).collect();
    let mut s = UnixStream::connect(&path).unwrap();
    // gated refuses as it accepts, without reading: its close can beat this
    // write (broken pipe, seen on CI), and the refusal is there either way.
    let _ = write_frame(&mut s, &ClientMsg::Hello { protocol: gate_core::protocol::PROTOCOL_VERSION, client: "one more".into(), locale: None });
    match read_frame::<ServerMsg>(&mut s).unwrap() {
        Some(ServerMsg::Refused { reason }) => assert!(reason.contains("from you"), "{reason}"),
        other => panic!("expected a refusal, got {other:?}"),
    }
    // Closing one gives its place back.
    held.pop();
    let back = (0..50).find_map(|_| Client::connect(&path, "test", |_| {}, || {}).ok().or_else(|| {
        thread::sleep(Duration::from_millis(20));
        None
    }));
    assert!(back.is_some(), "a place came free");
    assert_eq!(snapshot(&held[0]).apps.len(), 19, "the others carry on");
}

/// Dropping a client closes it quietly: its owner knows. (8.4's first
/// version ran `on_close` then, so `gatectl status` printed "connection
/// closed" and exited 1 after a good answer, depending on a race.)
#[test]
fn dropping_a_client_is_not_a_lost_connection() {
    let path = start();
    let lost = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let l = Arc::clone(&lost);
    let c = Client::connect(&path, "test", |_| {}, move || l.store(true, Ordering::SeqCst)).unwrap();
    snapshot(&c);
    drop(c);
    thread::sleep(Duration::from_millis(200));
    assert!(!lost.load(Ordering::SeqCst), "on_close ran for a dropped client");

    // And gatectl, whose on_close exits 1.
    for _ in 0..20 {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_gatectl")).arg("status").env("GATE_SOCKET", &path).output().unwrap();
        assert!(out.status.success() && out.stderr.is_empty(), "gatectl status: {:?} {}", out.status, String::from_utf8_lossy(&out.stderr));
    }
}
