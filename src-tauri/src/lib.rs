//! The Gate app's backend. For now it runs Gate's service in-process against
//! the mock (roadmap 2.5 swaps in a client for gated). Every UI action becomes
//! a protocol `Command`, so both paths behave the same.

use gate_core::driver::MockDriver;
use gate_core::model::*;
use gate_core::protocol::{Command, ReplyData};
use gate_core::sample::sample_engine;
use gate_core::service::Service;
use std::sync::Arc;
use std::time::Duration;
use std::{fs, thread};
use tauri::{AppHandle, Emitter, Manager, State};

const SNAPSHOT_EVENT: &str = "gate:snapshot";

type GateState<'a> = State<'a, Arc<Service>>;

fn run(gate: &Arc<Service>, cmd: Command) -> Result<(), String> {
    gate.handle(cmd).map(|_| ())
}

fn run_id(gate: &Arc<Service>, cmd: Command) -> Result<String, String> {
    match gate.handle(cmd)? {
        ReplyData::Id(id) => Ok(id),
        other => Err(format!("unexpected reply {other:?}")),
    }
}

// ---- Commands -------------------------------------------------------------

#[tauri::command]
fn get_snapshot(gate: GateState<'_>) -> Snapshot {
    gate.snapshot()
}

#[tauri::command]
fn set_on(on: bool, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetOn { on })
}

#[tauri::command]
fn set_policy(policy: Policy, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetPolicy { policy })
}

#[tauri::command]
fn connect_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::Connect { id })
}

#[tauri::command]
fn disconnect_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::Disconnect { id })
}

#[tauri::command]
fn set_connect_mode(id: String, mode: ConnectMode, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetConnectMode { id, mode })
}

/// `server` is only needed for `custom`; switching back to `tunnel` keeps it for later.
#[tauri::command]
fn set_dns(id: String, mode: DnsMode, server: Option<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetDns { id, mode, server })
}

#[tauri::command]
fn set_lan(id: String, lan: LanMode, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetLan { id, lan })
}

#[tauri::command]
fn add_route(kind: RouteType, name: String, gate: GateState<'_>) -> Result<String, String> {
    run_id(&gate, Command::AddRoute { kind, name })
}

#[tauri::command]
fn delete_route(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::DeleteRoute { id })
}

#[tauri::command]
fn rename_route(id: String, name: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::RenameRoute { id, name })
}

#[tauri::command]
fn set_fallback(id: String, fallback: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetFallback { id, fallback })
}

/// `route_id`: a route id, `""` for No route, or null to reset the app to its group.
#[tauri::command]
fn move_app(app_id: String, route_id: Option<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::MoveApp { app_id, route_id })
}

#[tauri::command]
fn set_app_locked(app_id: String, locked: bool, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetLocked { app_id, locked })
}

#[tauri::command]
fn add_group(name: String, gate: GateState<'_>) -> Result<String, String> {
    run_id(&gate, Command::AddGroup { name })
}

#[tauri::command]
fn delete_group(id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::DeleteGroup { id })
}

#[tauri::command]
fn rename_group(id: String, name: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::RenameGroup { id, name })
}

#[tauri::command]
fn set_group_route(id: String, route_id: String, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetGroupRoute { id, route_id })
}

#[tauri::command]
fn set_group_apps(id: String, app_ids: Vec<String>, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::SetGroupApps { id, app_ids })
}

#[tauri::command]
fn move_group(id: String, index: usize, gate: GateState<'_>) -> Result<(), String> {
    run(&gate, Command::MoveGroup { id, index })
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run_app() {
    let gate = Service::new(sample_engine(), Arc::new(MockDriver));

    tauri::Builder::default()
        .manage(Arc::clone(&gate))
        .setup(move |app| {
            let handle = app.handle().clone();
            gate.subscribe(Box::new(move |snap| {
                let _ = handle.emit(SNAPSHOT_EVENT, snap);
                true
            }));
            thread::spawn(move || loop {
                thread::sleep(Duration::from_secs(1));
                gate.tick();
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
