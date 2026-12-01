//! The Gate app's backend. By default the app is a client of gated (roadmap
//! 2.5); `GATE_MOCK=1` runs the mock in-process instead, for UI work without
//! gated. Every UI action becomes a protocol `Command` either way.

mod autostart;
mod backend;
mod icons;
mod tray;

use backend::{Backend, Local, Remote, ServiceStatus, SNAPSHOT_EVENT};
use gate_core::client::socket_path;
use gate_core::driver::MockDriver;
use gate_core::model::*;
use gate_core::protocol::{Command, ImportedConfig, ReplyData};
use gate_core::ovpnconf;
use gate_core::state::Credentials;
use gate_core::wgconf::{self, Summary};
use gate_core::sample::sample_engine;
use gate_core::service::Service;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, thread};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

type GateState<'a> = State<'a, Arc<dyn Backend>>;

/// Sends a command on the blocking pool, so a slow gated never freezes the window.
async fn call(gate: &Arc<dyn Backend>, cmd: Command) -> Result<ReplyData, String> {
    let backend = Arc::clone(gate);
    tauri::async_runtime::spawn_blocking(move || backend.request(cmd)).await.map_err(|e| e.to_string())?
}

async fn run(gate: &Arc<dyn Backend>, cmd: Command) -> Result<(), String> {
    call(gate, cmd).await.map(|_| ())
}

async fn run_id(gate: &Arc<dyn Backend>, cmd: Command) -> Result<String, String> {
    match call(gate, cmd).await? {
        ReplyData::Id(id) => Ok(id),
        other => Err(format!("unexpected reply {other:?}")),
    }
}

// ---- Commands -------------------------------------------------------------

/// The latest snapshot, or null while the service hasn't sent one.
#[tauri::command]
fn get_snapshot(gate: GateState<'_>) -> Option<Snapshot> {
    gate.snapshot()
}

#[tauri::command]
fn get_service_status(gate: GateState<'_>) -> ServiceStatus {
    gate.status()
}

#[tauri::command]
async fn set_on(on: bool, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetOn { on }).await
}

#[tauri::command]
async fn set_policy(policy: Policy, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetPolicy { policy }).await
}

/// The welcome card was skipped or finished (decision 18).
#[tauri::command]
async fn set_welcomed(welcomed: bool, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetWelcomed { welcomed }).await
}

#[tauri::command]
async fn connect_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::Connect { id }).await
}

#[tauri::command]
async fn disconnect_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::Disconnect { id }).await
}

#[tauri::command]
async fn set_connect_mode(id: String, mode: ConnectMode, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetConnectMode { id, mode }).await
}

/// `server` is only needed for `custom`; switching back to `tunnel` keeps it for later.
#[tauri::command]
async fn set_dns(id: String, mode: DnsMode, server: Option<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetDns { id, mode, server }).await
}

#[tauri::command]
async fn set_lan(id: String, lan: LanMode, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetLan { id, lan }).await
}

#[tauri::command]
async fn add_route(kind: RouteType, name: String, config: Option<ImportedConfig>, gate: GateState<'_>) -> Result<String, String> {
    run_id(&gate, Command::AddRoute { kind, name, config }).await
}

/// An OpenVPN route's username and password (7.2): sent to gated, which
/// keeps them root-only and never sends them back.
#[tauri::command]
async fn set_credentials(id: String, username: String, password: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetCredentials { id, credentials: Credentials { username, password } }).await
}

#[tauri::command]
async fn delete_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::DeleteRoute { id }).await
}

#[tauri::command]
async fn rename_route(id: String, name: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::RenameRoute { id, name }).await
}

#[tauri::command]
async fn set_fallback(id: String, fallback: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetFallback { id, fallback }).await
}

/// `route_id`: a route id, `""` for No route, or null to reset the app to its group.
#[tauri::command]
async fn move_app(app_id: String, route_id: Option<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::MoveApp { app_id, route_id }).await
}

#[tauri::command]
async fn set_app_locked(app_id: String, locked: bool, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetLocked { app_id, locked }).await
}

#[tauri::command]
async fn add_group(name: String, gate: GateState<'_>) -> Result<String, String> {
    run_id(&gate, Command::AddGroup { name }).await
}

#[tauri::command]
async fn delete_group(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::DeleteGroup { id }).await
}

#[tauri::command]
async fn rename_group(id: String, name: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::RenameGroup { id, name }).await
}

#[tauri::command]
async fn set_group_route(id: String, route_id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetGroupRoute { id, route_id }).await
}

#[tauri::command]
async fn set_group_apps(id: String, app_ids: Vec<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetGroupApps { id, app_ids }).await
}

#[tauri::command]
async fn move_group(id: String, index: usize, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::MoveGroup { id, index }).await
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

/// Decision 16: takes `resolve` out of nsswitch.conf's hosts line (or puts
/// it back), through pkexec.
#[tauri::command]
async fn fix_system_dns(undo: bool, gate: GateState<'_>) -> Result<String, String> {
    let gate = Arc::clone(&gate);
    tauri::async_runtime::spawn_blocking(move || gate.fix_system_dns(undo)).await.map_err(|e| e.to_string())?
}

/// Checks a picked `.conf` before it's sent (5.1): what the dialog shows,
/// or why the file can't be used. gated checks it again on import.
#[tauri::command]
fn check_wg_config(text: String) -> Result<Summary, String> {
    wgconf::parse(&text).map(|c| c.summary()).map_err(|e| e.to_string())
}

/// Checks a picked `.ovpn` the same way (7.2).
#[tauri::command]
fn check_ovpn_profile(text: String) -> Result<Summary, String> {
    ovpnconf::parse(&text).map(|p| p.summary()).map_err(|e| e.to_string())
}

/// An app's icon (`App::icon`) as a data URL, `None` for the initial (4.6).
#[tauri::command]
async fn app_icon(name: String, scale: u32) -> Option<String> {
    tauri::async_runtime::spawn_blocking(move || icons::icon_url(&name, scale)).await.ok().flatten()
}

/// Whether Gate starts at login, hidden in the tray (decision 17).
#[tauri::command]
fn get_autostart() -> bool {
    autostart::user_dir().is_some_and(|u| autostart::enabled(&u, &autostart::system_dirs()))
}

#[tauri::command]
fn set_autostart(on: bool) -> Result<(), String> {
    let user = autostart::user_dir().ok_or("Can't tell where your autostart folder is (no HOME)")?;
    let exe = std::env::current_exe().map_err(|e| format!("Can't tell where Gate is installed: {e}"))?;
    autostart::set(&user, &autostart::system_dirs(), on, &exe).map_err(|e| e.to_string())
}

/// `GATE_MOCK=1` (or `true`) runs the built-in mock instead of connecting to gated.
fn mock_mode() -> bool {
    std::env::var("GATE_MOCK").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    tauri::Builder::default()
        // First, so a second launch only brings the running app's window up
        // (or does nothing, if it's the login one with --hidden).
        .plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            if !args.iter().any(|a| a == autostart::HIDDEN_ARG) {
                tray::show_window(app, "a second launch");
            }
        }))
        .on_window_event(|window, event| {
            // The close button hides to the tray (decision 17).
            if let WindowEvent::CloseRequested { api, .. } = event {
                if tray::hide_on_close(window.app_handle()) {
                    api.prevent_close();
                }
            }
        })
        .setup(|app| {
            let handle = app.handle().clone();
            let backend: Arc<dyn Backend> = if mock_mode() {
                let service = Service::new(sample_engine(), Arc::new(MockDriver));
                // GATE_MOCK_RESOLVED=1: show decision 16's warning, as on a machine with systemd-resolved.
                if std::env::var("GATE_MOCK_RESOLVED").is_ok_and(|v| v == "1") {
                    service.set_system_dns(gate_core::sysdns::SystemDns { resolved_bypass: true, fix_applied: false, fix_available: true });
                }
                service.subscribe(Box::new(move |snap| {
                    let _ = handle.emit(SNAPSHOT_EVENT, snap);
                    true
                }));
                let ticker = Arc::clone(&service);
                thread::spawn(move || loop {
                    thread::sleep(Duration::from_secs(1));
                    ticker.tick();
                });
                Arc::new(Local(service))
            } else {
                Remote::start(socket_path(), handle)
            };
            app.manage(Arc::clone(&backend));
            match tray::Tray::start(app.handle(), backend) {
                Ok(tray) => {
                    app.manage(tray);
                }
                // No tray: the app still works as a plain window.
                Err(e) => eprintln!("gate: no tray icon: {e}"),
            }
            // The window starts hidden (tauri.conf.json) so a login start
            // never flashes it.
            if !std::env::args().any(|a| a == autostart::HIDDEN_ARG) {
                tray::show_window(app.handle(), "started without --hidden");
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            get_service_status,
            set_on,
            set_policy,
            set_welcomed,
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
            app_icon,
            check_wg_config,
            check_ovpn_profile,
            set_credentials,
            fix_system_dns,
            get_autostart,
            set_autostart,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Gate");
}
