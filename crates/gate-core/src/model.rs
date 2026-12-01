//! Domain types shared with the frontend (serialised as camelCase JSON).
//! These mirror the "Data model" section of the design handoff, extended by
//! docs/decisions.md.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RouteType {
    Direct,
    Wg,
    Ovpn,
    Proton,
    Tor,
}

impl RouteType {
    pub fn label(self) -> &'static str {
        match self {
            RouteType::Direct => "Direct",
            RouteType::Wg => "WireGuard",
            RouteType::Ovpn => "OpenVPN",
            RouteType::Proton => "Proton",
            RouteType::Tor => "Tor",
        }
    }

    /// Server label a freshly added route starts with.
    pub fn default_server(self) -> &'static str {
        match self {
            RouteType::Direct => "Local ISP",
            RouteType::Wg => "wg0.conf",
            RouteType::Ovpn => "client.ovpn",
            RouteType::Proton => "Fastest",
            RouteType::Tor => "3 hops",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum RouteStatus {
    Up,
    Connecting,
    /// Shown as "Down".
    Failed,
    /// Not connected. The UI tells the causes apart with `user_off` and `connect`.
    Idle,
}

/// Why a route is Down (decision 3). Only network errors retry on their own.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ErrorKind {
    Network,
    Auth,
    Config,
}

/// Where a route's DNS lookups go (decision 9).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    /// The server the tunnel provides (`Route::tunnel_dns`).
    Tunnel,
    /// `Route::dns_server`, entered by the user.
    Custom,
    /// No rewrite. Only the Direct route uses this.
    System,
}

/// Whether a route's apps reach the local network outside the tunnel (decision 10).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum LanMode {
    Allow,
    Block,
}

/// When a route connects (decision 4).
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum ConnectMode {
    /// Kept up while Gate runs.
    Always,
    /// Connects when one of its apps starts; disconnects after 5 min without any.
    Demand,
    /// Only when the user presses Connect.
    Manual,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: RouteType,
    pub status: RouteStatus,
    pub server: String,
    /// Milliseconds; `None` while not Up.
    pub latency: Option<u32>,
    /// Shown on the card while Down.
    pub error: Option<String>,
    pub error_kind: Option<ErrorKind>,
    /// Route id, or `""` to block traffic when this route is not Up.
    pub fallback: String,
    pub connect: ConnectMode,
    /// The user pressed Disconnect. Sticky: nothing reconnects it until they press Connect.
    pub user_off: bool,
    /// Unix seconds of the next automatic retry (network errors only).
    pub retry_at: Option<u64>,
    /// Unix seconds when the route last came Up.
    pub up_since: Option<u64>,
    /// Up again after being Down, but inside the 10 s stability window: not
    /// carrying new connections yet.
    pub settling: bool,
    pub dns: DnsMode,
    /// The user's server for `DnsMode::Custom`.
    pub dns_server: Option<String>,
    /// The server the tunnel provides: from its config (WireGuard `DNS=`), built
    /// in (Proton), or learned when it connects (OpenVPN's pushed server,
    /// tor's DNSPort).
    pub tunnel_dns: Option<String>,
    pub lan: LanMode,
    /// Name of the app an on-demand connect was started for. Its apps are held
    /// (blocked) while this is set.
    pub connecting_for: Option<String>,
    /// Failed attempts since the last success, for the backoff.
    #[serde(skip)]
    pub attempts: u32,
    /// Since when no app on this route has been running (on-demand disconnect).
    #[serde(skip)]
    pub idle_since: Option<u64>,
    /// A Tor route's TransPort while it's Up (7.4): where gated's ruleset
    /// redirects its apps' TCP. Learned on connect, never saved or sent:
    /// none means nothing is redirected, so the route's blackhole applies.
    #[serde(skip)]
    pub trans_port: Option<u16>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Desktop,
    Flatpak,
    Service,
    Cli,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct App {
    /// Gate's internal key.
    pub id: String,
    /// Stable identity derived from the systemd unit (decision 1), e.g.
    /// `org.mozilla.firefox`, `syncthing.service`, `cli:curl`.
    pub app_id: String,
    pub name: String,
    pub kind: AppKind,
    /// freedesktop Categories from the desktop file; empty for CLI tools and services.
    pub categories: Vec<String>,
    /// The app's own assignment, overriding its groups. `Some("")` means
    /// "No route" on purpose; `None` follows groups, then the unrouted policy.
    pub route_id: Option<String>,
    /// "Always protected": stays blocked while Gate is paused (decision 2).
    pub locked: bool,
    pub running: bool,
    /// Unix seconds of the last blocked connection attempt.
    pub tried_at: Option<u64>,
    /// Desktop plumbing (daemons, services): listed under "Background apps"
    /// (decision 15). Still routable.
    #[serde(default)]
    pub background: bool,
    /// Listed only while running and never saved: scopes with a new name on
    /// every run (`run-r….scope`).
    #[serde(default)]
    pub transient: bool,
    /// The desktop file's `Icon=`: a theme icon name or an absolute path.
    /// The app looks it up in the user's icon theme (4.6); `None` shows
    /// the name's initial.
    #[serde(default)]
    pub icon: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum GroupKind {
    /// Built in; members come from desktop-file categories.
    Category,
    /// User-made list of app ids.
    Manual,
}

/// A set of apps assigned to a route together (decision 6). Gate keeps groups in
/// precedence order: the first matching group with a route wins.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Group {
    pub id: String,
    pub name: String,
    pub kind: GroupKind,
    /// Category groups: freedesktop categories that make an app a member.
    pub categories: Vec<String>,
    /// Manual groups: member `app_id`s.
    pub app_ids: Vec<String>,
    /// Route id, or `""` when the group isn't assigned (it then has no effect).
    pub route_id: String,
}

impl Group {
    pub fn contains(&self, app: &App) -> bool {
        match self.kind {
            GroupKind::Category => app.categories.iter().any(|c| self.categories.contains(c)),
            GroupKind::Manual => self.app_ids.contains(&app.app_id),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    Block,
    Direct,
}

/// Where an app's traffic goes right now.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "id", rename_all = "lowercase")]
pub enum Dest {
    Route(String),
    Direct,
    Blocked,
    /// Waiting for an on-demand connect to finish.
    Held,
}

/// Where a route's DNS lookups end up (decision 9).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "server", rename_all = "lowercase")]
pub enum DnsTarget {
    /// Left alone: the system resolver.
    System,
    /// Rewritten to this server, reached through the tunnel.
    Server(String),
    /// No server known: lookups are dropped rather than leaked.
    Blocked,
}

/// How an app's route was decided, and where its traffic ends up.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Effective {
    /// The route the app is assigned to (`""` = unrouted), before fallbacks.
    pub route_id: String,
    /// The group that decided it; `None` for the app's own choice or the policy.
    pub group: Option<String>,
    pub dest: Dest,
}

/// Everything the frontend needs to draw the map, sent on every change.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    pub on: bool,
    pub policy: Policy,
    pub routes: Vec<Route>,
    pub apps: Vec<App>,
    /// In precedence order.
    pub groups: Vec<Group>,
    /// App id → its effective assignment.
    pub effective: HashMap<String, Effective>,
    /// Route id → where its apps' DNS lookups go.
    pub dns: HashMap<String, DnsTarget>,
    /// Route id → current throughput in KB/s.
    pub rates: HashMap<String, f64>,
    /// Route id → KB transferred today.
    pub today: HashMap<String, f64>,
    /// True for one tick after an unrouted app was blocked.
    pub flash: bool,
    /// Lookups bypassing Gate through systemd-resolved (decision 16).
    #[serde(default)]
    pub system_dns: crate::sysdns::SystemDns,
    /// False until a new user has skipped or finished the welcome card
    /// (decision 18).
    #[serde(default = "crate::model::yes")]
    pub welcomed: bool,
    /// Server clock in Unix seconds, so countdowns are computed consistently.
    pub now: u64,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

/// Map layout, saved per device. `pos` keys are route ids plus `main` and `none`,
/// in map units (pixels at 100% zoom).
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Layout {
    pub pos: HashMap<String, Point>,
    pub snap: bool,
}

pub(crate) fn yes() -> bool {
    true
}
