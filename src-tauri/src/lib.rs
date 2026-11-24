use gate_core::driver::{Driver, MockDriver};
use gate_core::engine::Engine;
use gate_core::model::*;
use gate_core::{now, sample::sample_engine};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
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
