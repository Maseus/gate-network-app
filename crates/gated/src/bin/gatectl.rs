//! gatectl: talk to gated from a terminal.
//!
//!     gatectl status              routes and app counts
//!     gatectl watch               one line per snapshot until Ctrl-C
//!     gatectl json                the full snapshot, as JSON
//!     gatectl send '<json>'       send one command, e.g. '{"cmd":"disconnect","id":"r2"}'
//!     gatectl send -              the same, reading the command from stdin
//!
//! Uses `$GATE_SOCKET` if set, else /run/gate/gated.sock.

use gate_core::client::{socket_path, Client};
use gate_core::model::{RouteStatus, Snapshot};
use gate_core::protocol::{Command, ReplyData};
use nix::sys::signal::{signal, SigHandler, Signal};
use std::{env, process, thread};

fn main() {
    // Rust ignores SIGPIPE, so `gatectl status | head` would panic on a closed
    // pipe. Like any CLI tool, just exit quietly instead.
    // SAFETY: runs first, before any other thread exists.
    unsafe {
        let _ = signal(Signal::SIGPIPE, SigHandler::SigDfl);
    }
    let args: Vec<String> = env::args().skip(1).collect();
    let path = socket_path();
    let connect = |on_snap: fn(Snapshot)| {
        Client::connect(&path, "gatectl", on_snap, || {
            eprintln!("gatectl: connection closed");
            process::exit(1);
        })
        .unwrap_or_else(|e| die(&format!("can't reach gated at {}: {e}", path.display())))
    };

    match args.first().map(String::as_str) {
        Some("status") | None => {
            let client = connect(|_| {});
            match client.request(Command::GetSnapshot) {
                Ok(ReplyData::Snapshot(s)) => print_status(&s, &client.server),
                other => die(&format!("unexpected reply: {other:?}")),
            }
        }
        Some("json") => {
            let client = connect(|_| {});
            match client.request(Command::GetSnapshot) {
                Ok(ReplyData::Snapshot(s)) => println!("{}", serde_json::to_string_pretty(&s).unwrap_or_default()),
                other => die(&format!("unexpected reply: {other:?}")),
            }
        }
        Some("watch") => {
            let client = connect(|s| println!("{}", one_line(&s)));
            client.subscribe().unwrap_or_else(|e| die(&e.to_string()));
            loop {
                thread::park();
            }
        }
        Some("send") => {
            // `send -` reads the command from stdin: a config import carries a
            // private key, which shouldn't sit in the process list.
            let arg = args.get(1).unwrap_or_else(|| die("send needs a JSON command (or - for stdin)"));
            let json = if arg == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).unwrap_or_else(|e| die(&e.to_string()));
                s
            } else {
                arg.clone()
            };
            let cmd: Command = serde_json::from_str(&json).unwrap_or_else(|e| die(&format!("not a command: {e}")));
            let client = connect(|_| {});
            match client.request(cmd) {
                Ok(ReplyData::Snapshot(_)) => println!("ok (snapshot; use `gatectl status`)"),
                Ok(data) => println!("ok {}", serde_json::to_string(&data).unwrap_or_default()),
                Err(msg) => die(&msg),
            }
        }
        Some(other) => die(&format!("unknown command {other}; try status, watch, json or send")),
    }
}

fn status_word(s: RouteStatus) -> &'static str {
    match s {
        RouteStatus::Up => "up",
        RouteStatus::Connecting => "connecting",
        RouteStatus::Failed => "down",
        RouteStatus::Idle => "off",
    }
}

fn print_status(s: &Snapshot, server: &str) {
    println!("{server}: Gate is {} · unrouted apps: {:?}", if s.on { "on" } else { "paused" }, s.policy);
    for r in &s.routes {
        let apps = s.effective.values().filter(|e| e.route_id == r.id).count();
        let detail = match (&r.latency, &r.error) {
            (Some(ms), _) => format!("{ms} ms"),
            (_, Some(err)) => err.clone(),
            _ => String::new(),
        };
        println!("  {:<4} {:<18} {:<11} {:>2} apps  {}", r.id, r.name, status_word(r.status), apps, detail);
    }
    let running = s.apps.iter().filter(|a| a.running).count();
    println!("  {} apps ({running} running), {} groups", s.apps.len(), s.groups.len());
}

fn one_line(s: &Snapshot) -> String {
    let total = s.rates.values().sum::<f64>() + 0.0; // an empty sum is -0.0
    let routes: Vec<String> = s.routes.iter().map(|r| format!("{}={}", r.id, status_word(r.status))).collect();
    format!("{} {:>8.0} KB/s  {}", s.now, total, routes.join(" "))
}

fn die(msg: &str) -> ! {
    eprintln!("gatectl: {msg}");
    process::exit(1)
}
