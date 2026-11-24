mod driver;
mod engine;
mod model;

use driver::{Driver, MockDriver};
use engine::Engine;
use model::*;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{fs, thread};
use tauri::{AppHandle, Emitter, Manager, State};

const SNAPSHOT_EVENT: &str = "gate:snapshot";

pub struct Gate {
    engine: Mutex<Engine>,
    driver: Arc<dyn Driver>,
}

impl Gate {
    fn engine(&self) -> MutexGuard<'_, Engine> {
        // A panic while holding the lock leaves plain data behind; keep serving it.
        self.engine.lock().unwrap_or_else(|e| e.into_inner())
    }
}

type GateState<'a> = State<'a, Arc<Gate>>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn publish(app: &AppHandle, gate: &Gate) {
    let snap = gate.engine().snapshot(now());
    let _ = app.emit(SNAPSHOT_EVENT, snap);
}

/// Runs a mutation on the engine, then pushes the new snapshot to the UI.
fn mutate<T>(
    app: &AppHandle,
    gate: &Gate,
    f: impl FnOnce(&mut Engine) -> Result<T, String>,
) -> Result<T, String> {
    let out = f(&mut gate.engine())?;
    publish(app, gate);
    Ok(out)
}

// ---- Commands -------------------------------------------------------------

#[tauri::command]
fn get_snapshot(gate: GateState<'_>) -> Snapshot {
    gate.engine().snapshot(now())
}

#[tauri::command]
fn set_on(on: bool, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| {
        e.on = on;
        if !on {
            e.rates.clear();
            e.flash = false;
        }
        Ok(())
    })
}

#[tauri::command]
fn set_policy(policy: Policy, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| {
        e.policy = policy;
        Ok(())
    })
}

/// Hands a route the engine marked Connecting to the driver, off the main thread.
fn spawn_connect(app: &AppHandle, gate: &Arc<Gate>, route: Route) {
    let gate = Arc::clone(gate);
    let app = app.clone();
    thread::spawn(move || {
        let result = gate.driver.connect(&route);
        gate.engine().finish_connect(&route.id, result, now());
        publish(&app, &gate);
    });
}

#[tauri::command]
fn connect_route(id: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    if let Some(route) = mutate(&app, &gate, |e| e.user_connect(&id))? {
        spawn_connect(&app, gate.inner(), route);
    }
    Ok(())
}

#[tauri::command]
fn disconnect_route(id: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    let route = mutate(&app, &gate, |e| e.user_disconnect(&id))?;
    gate.driver.disconnect(&route);
    Ok(())
}

#[tauri::command]
fn set_connect_mode(id: String, mode: ConnectMode, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_connect_mode(&id, mode))
}

/// `server` is only needed for `custom`; switching back to `tunnel` keeps it for later.
#[tauri::command]
fn set_dns(id: String, mode: DnsMode, server: Option<String>, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_dns(&id, mode, server.as_deref()))
}

#[tauri::command]
fn set_lan(id: String, lan: LanMode, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_lan(&id, lan))
}

#[tauri::command]
fn add_route(kind: RouteType, name: String, app: AppHandle, gate: GateState<'_>) -> Result<String, String> {
    mutate(&app, &gate, |e| Ok(e.add_route(kind, &name)))
}

#[tauri::command]
fn delete_route(id: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    let route = gate.engine().route(&id).cloned();
    if let Some(r) = &route {
        gate.driver.disconnect(r);
    }
    mutate(&app, &gate, |e| {
        e.delete_route(&id, now());
        Ok(())
    })
}

#[tauri::command]
fn rename_route(id: String, name: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| {
        e.route_mut(&id).ok_or_else(|| format!("no route {id}"))?.name = name;
        Ok(())
    })
}

#[tauri::command]
fn set_fallback(id: String, fallback: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_fallback(&id, &fallback))
}

/// `route_id`: a route id, `""` for No route, or null to reset the app to its group.
#[tauri::command]
fn move_app(app_id: String, route_id: Option<String>, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.move_app(&app_id, route_id.as_deref(), now()))
}

#[tauri::command]
fn set_app_locked(app_id: String, locked: bool, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_locked(&app_id, locked))
}

// ---- Groups ---------------------------------------------------------------

#[tauri::command]
fn add_group(name: String, app: AppHandle, gate: GateState<'_>) -> Result<String, String> {
    mutate(&app, &gate, |e| Ok(e.add_group(&name)))
}

#[tauri::command]
fn delete_group(id: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.delete_group(&id))
}

#[tauri::command]
fn rename_group(id: String, name: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.rename_group(&id, &name))
}

#[tauri::command]
fn set_group_route(id: String, route_id: String, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_group_route(&id, &route_id))
}

#[tauri::command]
fn set_group_apps(id: String, app_ids: Vec<String>, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.set_group_apps(&id, app_ids))
}

#[tauri::command]
fn move_group(id: String, index: usize, app: AppHandle, gate: GateState<'_>) -> Result<(), String> {
    mutate(&app, &gate, |e| e.move_group(&id, index))
}

// ---- Layout (saved in the app's config dir) -------------------------------

fn layout_path(app: &AppHandle) -> Result<std::path::PathBuf, String> {
    let dir = app.path().app_config_dir().map_err(|e| e.to_string())?;
    Ok(dir.join("layout.json"))
}

#[tauri::command]
fn load_layout(app: AppHandle) -> Option<Layout> {
    let path = layout_path(&app).ok()?;
    let text = fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[tauri::command]
fn save_layout(layout: Layout, app: AppHandle) -> Result<(), String> {
    let path = layout_path(&app)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let json = serde_json::to_string_pretty(&layout).map_err(|e| e.to_string())?;
    // Write then rename, so a crash mid-save never leaves a truncated file.
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, json).map_err(|e| e.to_string())?;
    fs::rename(&tmp, &path).map_err(|e| e.to_string())
}

#[tauri::command]
fn reset_layout(app: AppHandle) -> Result<(), String> {
    match fs::remove_file(layout_path(&app)?) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

// ---- Ticker ---------------------------------------------------------------

/// Once per second: apps starting and stopping, throughput, blocked attempts,
/// and the engine's connect plan (retries, on-demand, Always).
fn tick(app: &AppHandle, gate: &Arc<Gate>) {
    let plan = {
        let mut e = gate.engine();
        let t = now();
        e.flash = false;

        for (id, running) in gate.driver.app_changes(&e.apps) {
            if let Some(a) = e.apps.iter_mut().find(|a| a.id == id) {
                a.running = running;
            }
        }

        for (id, kind, msg) in gate.driver.dropped(&e.routes) {
            e.route_lost(&id, kind, &msg, t);
        }

        let load = e.load();
        let rates = if e.on { gate.driver.rates(&e.routes, &load) } else { HashMap::new() };
        for (id, rate) in &rates {
            *e.today.entry(id.clone()).or_insert(0.0) += rate;
        }
        e.rates = rates;

        if e.on {
            let blocked: Vec<&App> =
                e.apps.iter().filter(|a| a.running && e.destination(a) == Dest::Blocked).collect();
            let hits = gate.driver.blocked_attempts(&blocked);
            if !hits.is_empty() {
                for a in e.apps.iter_mut().filter(|a| hits.contains(&a.id)) {
                    a.tried_at = Some(t);
                }
                e.flash = true;
            }
        }
        e.plan(t)
    };
    for r in plan.disconnect {
        gate.driver.disconnect(&r);
    }
    for r in plan.connect {
        spawn_connect(app, gate, r);
    }
}

// ---- Sample data (from the design prototype, extended by the decisions) ----

fn sample_engine() -> Engine {
    use ConnectMode::*;
    use RouteStatus::*;
    use RouteType::*;
    let t = now();
    let r = |id: &str, name: &str, kind, status, server: &str, latency, fallback: &str, connect| {
        let mut r = engine::new_route(id.into(), name.into(), kind, server.into());
        r.status = status;
        r.latency = latency;
        r.fallback = String::from(fallback);
        r.connect = connect;
        if status == Up {
            r.up_since = Some(t - 3600);
        }
        r
    };
    let mut work = r("r4", "Work OpenVPN", Ovpn, Failed, "vpn.work.lan", None, "r2", Demand);
    work.error = Some("Server unreachable".into());
    work.error_kind = Some(ErrorKind::Network);
    work.attempts = 3;
    work.retry_at = Some(t + 6);
    // The company resolver, so internal names work.
    work.dns = DnsMode::Custom;
    work.dns_server = Some("10.20.0.53".into());
    let mut home = r("r2", "Home WireGuard", Wg, Up, "Stockholm", Some(18), "", Always);
    home.tunnel_dns = Some("10.64.0.1".into()); // DNS= from wg0.conf
    let routes = vec![
        r("r1", "Direct", Direct, Up, "Local ISP", Some(6), "", Always),
        home,
        r("r3", "ProtonVPN", Proton, Up, "CH-12", Some(41), "r2", Demand),
        work,
        // Off on demand: Signal and OnionShare aren't running yet.
        r("r5", "Tor", Tor, Idle, "3 hops", None, "", Demand),
    ];

    use AppKind::*;
    #[rustfmt::skip]
    let apps = [
        // id, app id, name, kind, categories, own route, locked, running, tried
        ("a1", "org.mozilla.firefox", "Firefox", Desktop, "Network WebBrowser", None, true, true, None),
        ("a2", "org.signal.Signal", "Signal", Flatpak, "Network InstantMessaging Chat", Some("r5"), true, false, None),
        ("a3", "org.mozilla.Thunderbird", "Thunderbird", Desktop, "Network Email", Some("r2"), false, true, None),
        ("a4", "com.slack.Slack", "Slack", Flatpak, "Network InstantMessaging", Some("r4"), false, true, None),
        ("a5", "com.valvesoftware.Steam", "Steam", Flatpak, "Game", None, false, true, None),
        ("a6", "com.spotify.Client", "Spotify", Flatpak, "Audio Music Player AudioVideo", None, false, true, Some(t - 120)),
        ("a7", "org.qbittorrent.qBittorrent", "qBittorrent", Desktop, "Network FileTransfer P2P", None, true, true, None),
        ("a8", "cli:curl", "curl", Cli, "", None, false, true, Some(t)),
        ("a9", "com.discordapp.Discord", "Discord", Flatpak, "Network InstantMessaging", Some("r3"), false, true, None),
        ("a10", "org.chromium.Chromium", "Chromium", Desktop, "Network WebBrowser", None, false, false, None),
        ("a11", "cli:yt-dlp", "yt-dlp", Cli, "", None, false, false, None),
        ("a12", "com.mojang.Minecraft", "Minecraft", Desktop, "Game", None, false, false, None),
        ("a13", "syncthing.service", "Syncthing", Service, "", Some("r1"), false, true, None),
        ("a14", "com.nextcloud.desktopclient.nextcloud", "Nextcloud", Desktop, "Network FileTransfer", Some("r1"), false, true, None),
        ("a15", "cli:ssh", "ssh", Cli, "", Some("r2"), false, true, None),
        ("a16", "us.zoom.Zoom", "Zoom", Flatpak, "Network VideoConference", Some("r4"), false, false, None),
        ("a17", "org.onionshare.OnionShare", "OnionShare", Flatpak, "Network FileTransfer", Some("r5"), true, false, None),
        ("a18", "cli:npm", "npm", Cli, "", None, false, true, Some(t - 300)),
        ("a19", "docker.service", "Docker", Service, "", None, false, true, Some(t - 720)),
    ]
    .into_iter()
    .map(|(id, app_id, name, kind, cats, route_id, locked, running, tried_at)| App {
        id: id.into(),
        app_id: app_id.into(),
        name: name.into(),
        kind,
        categories: cats.split_whitespace().map(Into::into).collect(),
        route_id: route_id.map(Into::into),
        locked,
        running,
        tried_at,
    })
    .collect();

    let cat = |id: &str, name: &str, cats: &[&str], route_id: &str| Group {
        id: id.into(),
        name: name.into(),
        kind: GroupKind::Category,
        categories: cats.iter().map(|c| c.to_string()).collect(),
        app_ids: vec![],
        route_id: route_id.into(),
    };
    let groups = vec![
        Group {
            id: "g-dl".into(),
            name: "Downloaders".into(),
            kind: GroupKind::Manual,
            categories: vec![],
            app_ids: vec!["org.qbittorrent.qBittorrent".into(), "cli:yt-dlp".into()],
            route_id: "r3".into(),
        },
        cat("g-web", "Browsers", &["WebBrowser"], "r3"),
        cat("g-games", "Games", &["Game"], "r1"),
        cat("g-chat", "Chat", &["Chat", "InstantMessaging"], ""),
        cat("g-media", "Media", &["AudioVideo"], ""),
        cat("g-dev", "Development", &["Development"], ""),
    ];

    let today = HashMap::from([
        ("r1".into(), 2.1e6),
        ("r2".into(), 6.4e5),
        ("r3".into(), 1.4e6),
        ("r4".into(), 8.5e4),
        ("r5".into(), 4.2e4),
    ]);
    Engine::new(routes, apps, groups, today)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let gate = Arc::new(Gate { engine: Mutex::new(sample_engine()), driver: Arc::new(MockDriver) });

    tauri::Builder::default()
        .manage(Arc::clone(&gate))
        .setup(move |app| {
            let handle = app.handle().clone();
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(1));
                tick(&handle, &gate);
                publish(&handle, &gate);
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            set_on,
            set_policy,
            connect_route,
            disconnect_route,
            set_connect_mode,
            set_dns,
            set_lan,
            add_route,
            delete_route,
            rename_route,
            set_fallback,
            move_app,
            set_app_locked,
            add_group,
            delete_group,
            rename_group,
            set_group_route,
            set_group_apps,
            move_group,
            load_layout,
            save_layout,
            reset_layout,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Gate");
}
