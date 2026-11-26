//! gate: Gate from the terminal (roadmap 6.6, decision 1).
//!
//!     gate run [--] COMMAND [ARGS...]
//!
//! Runs COMMAND in a scope of its own, `gate-<name>-<n>.scope`, so it's its
//! own app (`cli:<name>`) and can have its own route, instead of sharing the
//! terminal's. The route is chosen in the app like any other app's, once:
//! every later `gate run <name>` gets it too. An alias makes it invisible:
//! `alias curl='gate run curl'`.
//!
//! The command keeps the terminal, the working directory and the
//! environment, and `gate` exits with its status: `gate` replaces itself
//! with `systemd-run --user --scope`, which starts COMMAND in place. No
//! privileges needed.
//!
//! **It waits for Gate first.** Under the Block policy a brand-new scope is
//! blocked until gated has added its rule (6.1, a few tens of ms), and a
//! command-line tool connects at once: curl's first lookup would be refused
//! and it would fail. So inside the scope, `gate __exec` asks gated until
//! the app shows as running, gives the rule 100 ms to load, then becomes
//! COMMAND. No gated to ask: COMMAND starts at once. Never more than 3 s.

use gate_core::client::{socket_path, Client};
use gate_core::protocol::{Command, ReplyData};
use gate_core::units::{gate_run_app_id, gate_run_unit};
use std::ffi::OsString;
use std::os::unix::process::CommandExt;
use std::process::exit;
use std::time::{Duration, Instant};

const USAGE: &str = "usage: gate run [--] COMMAND [ARGS...]\n\n  Runs COMMAND as its own app (cli:<name>), so Gate can route it apart\n  from the terminal. Choose its route in the Gate app.";

/// The `systemd-run` arguments for `gate run`'s arguments; `n` makes the
/// unit's name unique (the process id), `me` is this program (the scope
/// starts `me __exec COMMAND…`, which waits for Gate, then becomes COMMAND).
fn plan(args: &[OsString], n: u32, me: &OsString) -> Result<Vec<OsString>, String> {
    let mut args = args.iter();
    match args.next().and_then(|a| a.to_str()) {
        Some("run") => {}
        Some("-h" | "--help") | None => return Err(USAGE.into()),
        Some(other) => return Err(format!("gate: unknown command {other:?}\n\n{USAGE}")),
    }
    let mut rest: Vec<&OsString> = args.collect();
    if rest.first().is_some_and(|a| *a == "--") {
        rest.remove(0);
    }
    let Some(command) = rest.first() else { return Err(format!("gate run: no command given\n\n{USAGE}")) };
    let unit = gate_run_unit(&command.to_string_lossy(), n);
    let mut out: Vec<OsString> = ["--user", "--scope", "--quiet", "--collect"].iter().map(OsString::from).collect();
    out.push(format!("--unit={unit}").into());
    out.push("--".into());
    out.push(me.clone());
    out.push("__exec".into());
    out.extend(rest.into_iter().cloned());
    Ok(out)
}

/// How long `__exec` waits for gated at most, and for the rule to load once
/// gated lists the app.
const WAIT_MAX: Duration = Duration::from_secs(3);
const RULE_SETTLE: Duration = Duration::from_millis(100);

/// Inside the new scope: waits until gated lists `app_id` as running (its
/// rule is applied in the same pass), then a little more. Returns at once
/// if gated can't be reached.
fn wait_for_gate(app_id: &str) {
    let Ok(client) = Client::connect(&socket_path(), "gate-run", |_| {}, || {}) else { return };
    let deadline = Instant::now() + WAIT_MAX;
    while Instant::now() < deadline {
        match client.request(Command::GetSnapshot) {
            Ok(ReplyData::Snapshot(s)) if s.apps.iter().any(|a| a.app_id == app_id && a.running) => {
                std::thread::sleep(RULE_SETTLE);
                break;
            }
            Ok(_) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => break,
        }
    }
    client.close();
}

fn main() {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    if args.first().is_some_and(|a| a == "__exec") {
        let Some(command) = args.get(1) else { exit(2) };
        wait_for_gate(&gate_run_app_id(&command.to_string_lossy()));
        let err = std::process::Command::new(command).args(&args[2..]).exec();
        eprintln!("gate run: can't run {}: {err}", command.to_string_lossy());
        exit(127);
    }
    let me: OsString = std::env::current_exe().map(OsString::from).unwrap_or_else(|_| "gate".into());
    let argv = plan(&args, std::process::id(), &me).unwrap_or_else(|msg| {
        eprintln!("{msg}");
        exit(2)
    });
    // Only returns if systemd-run couldn't be started.
    let err = std::process::Command::new("systemd-run").args(&argv).exec();
    eprintln!("gate run: can't start systemd-run: {err} (gate run needs systemd's user manager)");
    exit(127);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(v: &[&str]) -> Vec<OsString> {
        v.iter().map(OsString::from).collect()
    }

    fn me() -> OsString {
        "/usr/bin/gate".into()
    }

    #[test]
    fn run_becomes_a_scope_of_its_own() {
        let p = plan(&os(&["run", "curl", "-s", "https://example.com"]), 77, &me()).unwrap();
        assert_eq!(p, os(&["--user", "--scope", "--quiet", "--collect", "--unit=gate-curl-77.scope", "--", "/usr/bin/gate", "__exec", "curl", "-s", "https://example.com"]));
        // `--` ends gate's options; the command's own `--` and flags are left alone.
        let p = plan(&os(&["run", "--", "/usr/bin/yt-dlp", "--", "-x"]), 5, &me()).unwrap();
        assert_eq!(p, os(&["--user", "--scope", "--quiet", "--collect", r"--unit=gate-yt\x2ddlp-5.scope", "--", "/usr/bin/gate", "__exec", "/usr/bin/yt-dlp", "--", "-x"]));
    }

    #[test]
    fn bad_use_says_how() {
        assert!(plan(&os(&[]), 1, &me()).unwrap_err().starts_with("usage: gate run"));
        assert!(plan(&os(&["--help"]), 1, &me()).unwrap_err().starts_with("usage:"));
        assert!(plan(&os(&["run"]), 1, &me()).unwrap_err().contains("no command given"));
        assert!(plan(&os(&["run", "--"]), 1, &me()).unwrap_err().contains("no command given"));
        assert!(plan(&os(&["fly", "x"]), 1, &me()).unwrap_err().contains("unknown command \"fly\""));
    }

    #[test]
    fn arguments_pass_through_untouched() {
        use std::os::unix::ffi::OsStringExt;
        let odd = OsString::from_vec(vec![b'a', 0xff, b'b']); // not UTF-8
        let p = plan(&[OsString::from("run"), OsString::from("echo"), odd.clone()], 1, &me()).unwrap();
        assert_eq!(p.last(), Some(&odd));
    }
}
