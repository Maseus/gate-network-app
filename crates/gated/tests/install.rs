//! Roadmap 8.1: before `packaging/dev-install.sh` starts an enforcing
//! gated, settings that would block someone's session are shown and kept or
//! moved aside on the answer. Its functions, sourced, on a temporary state
//! directory (no root, no systemd), without a terminal (`setsid`).

use std::path::Path;
use std::process::Command;

fn script() -> String {
    format!("{}/../../packaging/dev-install.sh", env!("CARGO_MANIFEST_DIR"))
}

fn check(state: &Path, answer: Option<&str>) -> (bool, String) {
    let sh = format!("set -euo pipefail\nsource {}\ncheck_saved_settings", script());
    let mut c = Command::new("setsid");
    c.args(["-w", "bash", "-c", &sh]).env("GATE_STATE", state).env_remove("GATE_SAVED");
    if let Some(a) = answer {
        c.env("GATE_SAVED", a);
    }
    let out = c.output().expect("setsid");
    (out.status.success(), format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

fn save(state: &Path, uid: u32, json: &str) {
    std::fs::create_dir_all(state.join(uid.to_string())).unwrap();
    std::fs::write(state.join(uid.to_string()).join("state.json"), json).unwrap();
}

fn asides(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir).unwrap().filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.starts_with("gate.before-")).collect()
}

#[test]
fn saved_settings_are_shown_and_kept_or_moved_aside() {
    let dir = std::env::temp_dir().join(format!("gate-install-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("gate");

    // Nothing saved (or no directory at all): nothing to ask.
    let (ok, text) = check(&state, None);
    assert!(ok && text.contains("none"), "{text}");

    // Allow direct, no routes: shown, not asked.
    save(&state, 1000, r#"{"version":1,"on":true,"policy":"direct","routes":[],"groups":[],"apps":[]}"#);
    let (ok, text) = check(&state, None);
    assert!(ok && text.contains("uid 1000: policy direct, Gate on, 0 route(s)") && !text.contains("enforce these"), "{text}");

    // Paused: nothing blocks, whatever the policy.
    save(&state, 1000, r#"{"version":1,"on":false,"policy":"block","routes":[],"groups":[],"apps":[]}"#);
    let (ok, text) = check(&state, None);
    assert!(ok && !text.contains("enforce these"), "{text}");

    // A damaged file: gated starts that user afresh (8.0a), so it's not a risk.
    save(&state, 1001, r#"{"version":1,"routes":[{"#);
    let (ok, text) = check(&state, None);
    assert!(ok && !text.contains("uid 1001"), "{text}");

    // Block (here by default: 2.7's files have no policy) with routes: asked;
    // no terminal and no answer refuses rather than guessing.
    save(&state, 1000, r#"{"version":1,"routes":[{"id":"r1","name":"Proton NL","type":"proton","server":"x"}],"groups":[],"apps":[]}"#);
    let (ok, text) = check(&state, None);
    assert!(!ok && text.contains("uid 1000: policy block, Gate on, 1 route(s) (Proton NL)") && text.contains("GATE_SAVED"), "{text}");
    assert!(state.join("1000/state.json").exists(), "nothing moved without an answer");

    // Keep: left as it is.
    let (ok, text) = check(&state, Some("keep"));
    assert!(ok && text.contains("keeping them") && state.join("1000/state.json").exists(), "{text}");

    // Fresh: moved aside, whole, not deleted.
    let (ok, text) = check(&state, Some("fresh"));
    assert!(ok && text.contains("every user starts on Allow direct"), "{text}");
    assert!(!state.exists(), "{text}");
    let moved = asides(&dir);
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert!(dir.join(&moved[0]).join("1000/state.json").exists() && dir.join(&moved[0]).join("1001/state.json").exists());

    // Allow direct with routes is asked about too: they'd be enforced for real.
    save(&state, 1000, r#"{"version":1,"on":true,"policy":"direct","routes":[{"id":"r1","name":"Tor","type":"tor"}],"groups":[],"apps":[]}"#);
    let (ok, text) = check(&state, Some("nonsense"));
    assert!(!ok && text.contains("not an answer"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}
