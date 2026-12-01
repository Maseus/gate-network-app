//! Sample data from the design prototype, extended by the decisions, for the
//! mock backend; and what a new user of a real gated starts with
//! ([`first_run_engine`], decision 18).

use crate::engine::{new_route, Engine};
use crate::model::*;
use crate::now;
use std::collections::HashMap;

pub fn sample_engine() -> Engine {
    use ConnectMode::*;
    use RouteStatus::*;
    use RouteType::*;
    let t = now();
    let r = |id: &str, name: &str, kind, status, server: &str, latency, fallback: &str, connect| {
        let mut r = new_route(id.into(), name.into(), kind, server.into());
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
        ("a1", "firefox", "Firefox", Desktop, "Network WebBrowser", None, true, true, None),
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
        background: false,
        transient: false,
        // Desktop entries usually name their icon after the app id; on a
        // machine without the app, the UI shows the initial.
        icon: matches!(kind, Desktop | Flatpak).then(|| app_id.into()),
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

/// A new user's routes and groups on a real gated (decision 18): nothing
/// that can block them (gated then starts them on Allow direct, with the
/// welcome card to see: `gated::load_service`). The sample's
/// routes are the prototype's and have no config behind them (its "Browsers"
/// group sent a new user's browser to a ProtonVPN route that could never
/// connect, so it was blocked): the only route is Direct, which always
/// works; the sample's groups are kept, sorting apps, but on no route.
pub fn first_run_engine() -> Engine {
    let mut direct = new_route("r1".into(), "Direct".into(), RouteType::Direct, RouteType::Direct.default_server().into());
    direct.connect = ConnectMode::Always;
    let mut groups = sample_engine().groups;
    for g in &mut groups {
        g.route_id.clear();
    }
    Engine::new(vec![direct], vec![], groups, HashMap::new())
}
