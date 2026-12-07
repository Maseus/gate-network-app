//! Background mode (roadmap 8.2, decision 17): a tray icon that shows Gate's
//! state, a menu with Gate on/off, and a close button that hides the window
//! instead of quitting. gated enforces whether or not this app runs; the tray
//! only makes that visible.
//!
//! The tray talks StatusNotifierItem over D-Bus itself (tray-icon's `ksni`
//! backend), so it needs no libayatana-appindicator.

use crate::backend::{Backend, ServiceStatus, CONNECTING, SERVICE_EVENT, SNAPSHOT_EVENT};
use gate_core::model::{DnsTarget, RouteStatus, Snapshot};
use gate_core::protocol::Command;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::{fs, thread};
use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Listener, Manager, Wry};

pub const TRAY_ID: &str = "gate";

/// What the icon looks like.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Look {
    /// Gate is on and nothing needs attention.
    Normal,
    /// Gate is paused, off for this boot (`gate.off`), or not known yet
    /// (the app's first moments): grey.
    Paused,
    /// The service is down, or a route is down or has no DNS server: amber.
    Warn,
}

/// Everything the tray shows, worked out from the service status and the
/// latest snapshot. The tray is only touched when this changes.
#[derive(Clone, PartialEq, Debug)]
pub struct TrayView {
    pub look: Look,
    pub title: String,
    pub detail: String,
    /// The Gate on switch: `None` while there's no service to send it to.
    pub on: Option<bool>,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub fn view(status: &ServiceStatus, snap: Option<&Snapshot>) -> TrayView {
    if !status.connected {
        if status.boot_off {
            return TrayView {
                look: Look::Paused,
                title: "Gate is off for this boot".into(),
                detail: "Started with gate.off: nothing is managed".into(),
                on: None,
            };
        }
        // The first try takes milliseconds: grey, not a warning that
        // flashes at every start.
        if status.detail.as_deref() == Some(CONNECTING) {
            return TrayView { look: Look::Paused, title: "Connecting to the Gate service".into(), detail: String::new(), on: None };
        }
        return TrayView {
            look: Look::Warn,
            title: "Can't reach the Gate service".into(),
            detail: status.detail.clone().unwrap_or_default(),
            on: None,
        };
    }
    let Some(snap) = snap else {
        return TrayView { look: Look::Paused, title: "Connecting to the Gate service".into(), detail: String::new(), on: None };
    };
    if !snap.on {
        return TrayView {
            look: Look::Paused,
            title: "Gate is paused".into(),
            detail: "All traffic passes unmanaged".into(),
            on: Some(false),
        };
    }
    // The same two warnings as the window's status line.
    let down: Vec<_> = snap.routes.iter().filter(|r| r.status == RouteStatus::Failed).collect();
    let no_dns: Vec<_> = snap
        .routes
        .iter()
        .filter(|r| r.status == RouteStatus::Up && snap.dns.get(&r.id) == Some(&DnsTarget::Blocked))
        .collect();
    let mut parts = Vec::new();
    match down.as_slice() {
        [] => {}
        [r] => parts.push(format!("{} is down", r.name)),
        rs => parts.push(format!("{} routes are down", rs.len())),
    }
    match no_dns.as_slice() {
        [] => {}
        [r] => parts.push(format!("{} has no DNS server", r.name)),
        rs => parts.push(format!("{} routes have no DNS server", rs.len())),
    }
    if !parts.is_empty() {
        return TrayView { look: Look::Warn, title: "Gate is on".into(), detail: parts.join(" · "), on: Some(true) };
    }
    let up = snap.routes.iter().filter(|r| r.status == RouteStatus::Up).count();
    let detail = if up == 0 { "No route connected".into() } else { format!("{} up", plural(up, "route", "routes")) };
    TrayView { look: Look::Normal, title: "Gate is on".into(), detail, on: Some(true) }
}

// ---- Icons ----------------------------------------------------------------

/// Palette tokens from the design handoff (OKLCH, here in sRGB).
const ACCENT: [u8; 3] = [117, 224, 124];
const WARNING: [u8; 3] = [234, 181, 50];
const MUTED: [u8; 3] = [148, 154, 149];

/// The app icon recoloured for `look`: its green ring and dot become grey
/// (Paused) or amber (Warn); the dark tile and the anti-aliased edges keep
/// their shape. Each pixel is read as a mix of the tile's colour and the
/// green, by how far its green channel is from the tile's.
pub fn recolor(rgba: &[u8], look: Look) -> Vec<u8> {
    let target = match look {
        Look::Normal => return rgba.to_vec(),
        Look::Paused => MUTED,
        Look::Warn => WARNING,
    };
    let tile = tile_color(rgba);
    let span = (ACCENT[1] as f32 - tile[1] as f32).max(1.0);
    let mut out = rgba.to_vec();
    for px in out.chunks_exact_mut(4) {
        if px[3] == 0 {
            continue;
        }
        let t = ((px[1] as f32 - tile[1] as f32) / span).clamp(0.0, 1.0);
        if t == 0.0 {
            continue;
        }
        for c in 0..3 {
            px[c] = (tile[c] as f32 + t * (target[c] as f32 - tile[c] as f32)).round() as u8;
        }
    }
    out
}

/// The darkest opaque colour: the tile behind the ring.
fn tile_color(rgba: &[u8]) -> [u8; 3] {
    rgba.chunks_exact(4)
        .filter(|p| p[3] == 255)
        .map(|p| [p[0], p[1], p[2]])
        .min_by_key(|p| p[1])
        .unwrap_or([0, 0, 0])
}

const BASE_ICON: &[u8] = include_bytes!("../icons/128x128.png");

fn icon(look: Look) -> tauri::Result<Image<'static>> {
    let base = Image::from_bytes(BASE_ICON)?;
    Ok(Image::new_owned(recolor(base.rgba(), look), base.width(), base.height()))
}

// ---- The tray -------------------------------------------------------------

struct Items {
    status: MenuItem<Wry>,
    detail: MenuItem<Wry>,
    on: CheckMenuItem<Wry>,
}

pub struct Tray {
    icon: TrayIcon<Wry>,
    items: Items,
    last: Mutex<Option<TrayView>>,
    backend: Arc<dyn Backend>,
}

impl Tray {
    /// Builds the tray and keeps it in step with the service.
    pub fn start(app: &AppHandle, backend: Arc<dyn Backend>) -> tauri::Result<Arc<Tray>> {
        let first = view(&backend.status(), backend.snapshot().as_ref());
        let items = Items {
            status: MenuItem::with_id(app, "status", &first.title, false, None::<&str>)?,
            detail: MenuItem::with_id(app, "detail", detail_text(&first), false, None::<&str>)?,
            on: CheckMenuItem::with_id(app, "on", "Gate on", first.on.is_some(), first.on == Some(true), None::<&str>)?,
        };
        let menu = Menu::with_items(
            app,
            &[
                &items.status,
                &items.detail,
                &PredefinedMenuItem::separator(app)?,
                &items.on,
                &PredefinedMenuItem::separator(app)?,
                &MenuItem::with_id(app, "show", "Open Gate", true, None::<&str>)?,
                &MenuItem::with_id(app, "quit", "Quit the app (the service keeps running)", true, None::<&str>)?,
            ],
        )?;
        let icon = TrayIconBuilder::with_id(TRAY_ID)
            .icon(icon(first.look)?)
            .title(&first.title)
            .tooltip(&first.detail)
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_menu_event(|app, event| match event.id().as_ref() {
                "show" => show_window(app, "Open Gate in the tray menu"),
                "quit" => app.exit(0),
                "on" => {
                    if let Some(tray) = app.try_state::<Arc<Tray>>() {
                        tray.toggle_on();
                    }
                }
                _ => {}
            })
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                    toggle_window(tray.app_handle());
                }
            })
            .build(app)?;
        let tray = Arc::new(Tray { icon, items, last: Mutex::new(Some(first)), backend });
        for event in [SNAPSHOT_EVENT, SERVICE_EVENT] {
            let tray = Arc::clone(&tray);
            app.listen_any(event, move |_| tray.refresh(false));
        }
        // The backend's first connect may have failed (and said so) before
        // anyone listened, and it only speaks again on a change: catch up.
        tray.refresh(false);
        Ok(tray)
    }

    /// Shows the current state; `force` redraws even if nothing changed
    /// (the menu's check mark flips itself when clicked).
    fn refresh(&self, force: bool) {
        let next = view(&self.backend.status(), self.backend.snapshot().as_ref());
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        if !force && last.as_ref() == Some(&next) {
            return;
        }
        let prev = last.replace(next.clone());
        drop(last);
        if force || prev.as_ref().map(|p| p.look) != Some(next.look) {
            match icon(next.look) {
                Ok(img) => {
                    let _ = self.icon.set_icon(Some(img));
                }
                Err(e) => eprintln!("gate: tray icon: {e}"),
            }
        }
        let _ = self.icon.set_title(Some(&next.title));
        let _ = self.icon.set_tooltip(Some(&next.detail));
        let _ = self.items.status.set_text(&next.title);
        let _ = self.items.detail.set_text(detail_text(&next));
        let _ = self.items.on.set_enabled(next.on.is_some());
        let _ = self.items.on.set_checked(next.on == Some(true));
    }

    /// The menu's Gate on: the same switch as the window's.
    fn toggle_on(self: &Arc<Self>) {
        let cur = self.last.lock().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(|v| v.on);
        let me = Arc::clone(self);
        thread::spawn(move || {
            if let Some(on) = cur {
                if let Err(e) = me.backend.request(Command::SetOn { on: !on }) {
                    eprintln!("gate: tray: can't turn Gate {}: {e}", if on { "off" } else { "on" });
                }
            }
            // Put the check mark back to the truth; the snapshot that
            // follows a change redraws it again anyway.
            me.refresh(true);
        });
    }
}

fn detail_text(v: &TrayView) -> String {
    if v.detail.is_empty() { "—".into() } else { v.detail.clone() }
}

// ---- The window -----------------------------------------------------------

/// `why` goes to stderr: what showed the window, should it ever show
/// when it shouldn't (8.2's first check saw one after `--hidden`).
pub fn show_window(app: &AppHandle, why: &str) {
    eprintln!("gate: showing the window: {why}");
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn toggle_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        if w.is_visible().unwrap_or(false) {
            let _ = w.hide();
        } else {
            show_window(app, "a left-click on the tray icon");
        }
    }
}

/// Whether a tray host is there to show the icon. Without one (GNOME
/// without its AppIndicator extension), hiding the window would leave no
/// way back but relaunching, so the close button quits instead.
pub fn tray_host_present() -> bool {
    let has_owner = || -> zbus::Result<bool> {
        let conn = zbus::blocking::Connection::session()?;
        let reply = conn.call_method(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            Some("org.freedesktop.DBus"),
            "NameHasOwner",
            &("org.kde.StatusNotifierWatcher",),
        )?;
        reply.body().deserialize::<bool>()
    };
    has_owner().unwrap_or(false)
}

/// The close button (decision 17): hide to the tray, and the first time,
/// say so in a notification. Returns false when the window should close
/// for real (no tray host).
pub fn hide_on_close(app: &AppHandle) -> bool {
    if !tray_host_present() {
        return false;
    }
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.hide();
    }
    if let Some(marker) = notice_marker(app) {
        if !marker.exists() {
            thread::spawn(move || {
                if notify(
                    "Gate is still in the tray",
                    "Closing the window keeps Gate running. Quit it from the tray icon's menu.",
                )
                .is_ok()
                {
                    if let Some(dir) = marker.parent() {
                        let _ = fs::create_dir_all(dir);
                    }
                    let _ = fs::write(&marker, "");
                }
            });
        }
    }
    true
}

fn notice_marker(app: &AppHandle) -> Option<PathBuf> {
    Some(app.path().app_config_dir().ok()?.join("tray-notice-shown"))
}

/// A desktop notification (org.freedesktop.Notifications).
fn notify(summary: &str, body: &str) -> zbus::Result<()> {
    let conn = zbus::blocking::Connection::session()?;
    let hints: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
    conn.call_method(
        Some("org.freedesktop.Notifications"),
        "/org/freedesktop/Notifications",
        Some("org.freedesktop.Notifications"),
        "Notify",
        &("Gate", 0u32, "", summary, body, Vec::<&str>::new(), hints, -1i32),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gate_core::sample::sample_engine;

    fn connected() -> ServiceStatus {
        ServiceStatus { mode: "gated", connected: true, detail: Some("gated 0.1.0".into()), socket: None, boot_off: false, unit: None, recovery_doc: String::new() }
    }

    fn snap() -> Snapshot {
        let mut s = sample_engine().snapshot(0);
        s.on = true;
        for r in &mut s.routes {
            r.status = RouteStatus::Up;
        }
        s.dns = s.routes.iter().map(|r| (r.id.clone(), DnsTarget::System)).collect();
        s
    }

    #[test]
    fn on_with_routes_up_is_normal() {
        let s = snap();
        let v = view(&connected(), Some(&s));
        assert_eq!(v.look, Look::Normal);
        assert_eq!(v.title, "Gate is on");
        assert_eq!(v.detail, format!("{} routes up", s.routes.len()));
        assert_eq!(v.on, Some(true));
    }

    #[test]
    fn counts_routes_up_in_words() {
        let mut s = snap();
        for r in &mut s.routes[1..] {
            r.status = RouteStatus::Idle;
        }
        assert_eq!(view(&connected(), Some(&s)).detail, "1 route up");
        s.routes[0].status = RouteStatus::Connecting;
        let v = view(&connected(), Some(&s));
        assert_eq!((v.look, v.detail.as_str()), (Look::Normal, "No route connected"));
    }

    #[test]
    fn paused_is_grey_with_the_switch_off() {
        let mut s = snap();
        s.on = false;
        s.routes[0].status = RouteStatus::Failed; // doesn't matter while paused
        let v = view(&connected(), Some(&s));
        assert_eq!((v.look, v.title.as_str(), v.on), (Look::Paused, "Gate is paused", Some(false)));
    }

    #[test]
    fn a_route_down_warns_and_names_it() {
        let mut s = snap();
        s.routes[0].status = RouteStatus::Failed;
        let v = view(&connected(), Some(&s));
        assert_eq!(v.look, Look::Warn);
        assert_eq!(v.detail, format!("{} is down", s.routes[0].name));
        assert_eq!(v.on, Some(true));
        s.routes[1].status = RouteStatus::Failed;
        assert_eq!(view(&connected(), Some(&s)).detail, "2 routes are down");
    }

    #[test]
    fn a_route_up_without_dns_warns() {
        let mut s = snap();
        let id = s.routes[0].id.clone();
        s.dns.insert(id, DnsTarget::Blocked);
        let v = view(&connected(), Some(&s));
        assert_eq!(v.look, Look::Warn);
        assert_eq!(v.detail, format!("{} has no DNS server", s.routes[0].name));
        // A route that isn't up has no DNS to miss.
        s.routes[0].status = RouteStatus::Idle;
        assert_eq!(view(&connected(), Some(&s)).look, Look::Normal);
    }

    #[test]
    fn service_down_warns_and_disables_the_switch() {
        let st = ServiceStatus { connected: false, detail: Some("The Gate service isn't running (no socket at /run/gate/gated.sock)".into()), ..connected() };
        let v = view(&st, Some(&snap()));
        assert_eq!(v.look, Look::Warn);
        assert_eq!(v.title, "Can't reach the Gate service");
        assert!(v.detail.contains("isn't running"));
        assert_eq!(v.on, None);
    }

    #[test]
    fn connecting_is_grey_not_a_warning() {
        // Before the first try: no amber flash at every start.
        let st = ServiceStatus { connected: false, detail: Some(CONNECTING.into()), ..connected() };
        let v = view(&st, None);
        assert_eq!((v.look, v.title.as_str(), v.on), (Look::Paused, "Connecting to the Gate service", None));
        // Connected, but no snapshot yet.
        let v = view(&connected(), None);
        assert_eq!((v.look, v.title.as_str(), v.on), (Look::Paused, "Connecting to the Gate service", None));
    }

    #[test]
    fn gate_off_boot_is_grey_not_a_warning() {
        let st = ServiceStatus { connected: false, boot_off: true, ..connected() };
        let v = view(&st, None);
        assert_eq!((v.look, v.title.as_str(), v.on), (Look::Paused, "Gate is off for this boot", None));
    }

    fn base() -> Image<'static> {
        Image::from_bytes(BASE_ICON).unwrap()
    }

    fn px(rgba: &[u8], w: u32, x: u32, y: u32) -> [u8; 4] {
        let i = ((y * w + x) * 4) as usize;
        rgba[i..i + 4].try_into().unwrap()
    }

    #[test]
    fn icons_recolor_the_ring_and_keep_the_tile() {
        let img = base();
        let (w, rgba) = (img.width(), img.rgba());
        let (centre, tile, corner) = ((64, 64), (64, 10), (0, 0));
        assert_eq!(recolor(rgba, Look::Normal), rgba);
        for (look, want) in [(Look::Paused, MUTED), (Look::Warn, WARNING)] {
            let out = recolor(rgba, look);
            assert_eq!(out.len(), rgba.len());
            assert_eq!(px(&out, w, centre.0, centre.1)[..3], want, "{look:?} dot");
            assert_eq!(px(&out, w, tile.0, tile.1), px(rgba, w, tile.0, tile.1), "{look:?} tile");
            assert_eq!(px(&out, w, corner.0, corner.1), px(rgba, w, corner.0, corner.1), "{look:?} corner");
        }
        // The three looks differ where it matters, at the dot.
        let dots: Vec<_> = [Look::Normal, Look::Paused, Look::Warn]
            .iter()
            .map(|l| px(&recolor(rgba, *l), w, centre.0, centre.1))
            .collect();
        assert!(dots[0] != dots[1] && dots[1] != dots[2] && dots[0] != dots[2]);
    }

    #[test]
    fn an_in_between_pixel_stays_in_between() {
        // The shipped icon has two colours only, but the desktop may hand us
        // a smoothed one later: a pixel halfway between tile and ring ends
        // up halfway between tile and the new colour. Transparent stays so.
        let tile = [36, 44, 39, 255];
        let ring = [110, 224, 120, 255];
        let half = [73, 134, 80, 255];
        let clear = [0, 0, 0, 0];
        let rgba: Vec<u8> = [tile, ring, half, clear].concat();
        let out = recolor(&rgba, Look::Warn);
        assert_eq!(out[0..4], tile);
        assert_eq!(out[4..7], WARNING);
        for c in 0..3 {
            let mid = (tile[c] as i32 + WARNING[c] as i32) / 2;
            assert!((out[8 + c] as i32 - mid).abs() <= 2, "channel {c}: {} vs {mid}", out[8 + c]);
        }
        assert_eq!(out[12..16], clear);
    }
}
