//! Roadmap 8.0e: `packaging/dev-install.sh uninstall` removes everything of
//! Gate's, or says what's left. Its functions, sourced in an unprivileged
//! user and network namespace (the script's systemd steps aren't run):
//! what it finds left over, and removing it with gated, or without one.

use std::process::Command;

fn script() -> String {
    format!("{}/../../packaging/dev-install.sh", env!("CARGO_MANIFEST_DIR"))
}

/// Runs `body` in a sandbox with the script's functions loaded.
fn sandboxed(body: &str, env: &[(&str, &str)]) -> Option<(bool, String)> {
    let sh = format!("set -euo pipefail\nsource {}\nip link set lo up\n{body}", script());
    let mut c = Command::new("unshare");
    c.args(["-rn", "bash", "-c", &sh]);
    for (k, v) in env {
        c.env(k, v);
    }
    let out = c.output().ok()?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    if text.starts_with("unshare:") && std::env::var_os("GATE_REQUIRE_SANDBOX").is_none() {
        return None;
    }
    Some((out.status.success(), text))
}

const PLANT: &str = r#"
    nft add table inet gate
    ip -4 rule add fwmark 0x47610005 table 0x47610005 priority 9000
    ip -6 rule add fwmark 0x47610005 table 0x47610005 priority 9000
    ip link add gate-0001 type wireguard
    ip tuntap add dev gate-0002 mode tun
    touch "$GATE_NSS_BACKUP"
"#;

#[test]
fn uninstall_finds_and_removes_whats_left() {
    let dir = std::env::temp_dir().join(format!("gate-uninstall-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    // "Installed": the gated this test was built with.
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_gated"), dir.join("bin/gated")).unwrap();
    let nss = dir.join("nsswitch.conf.gate-backup");
    let env = [("GATE_BIN", dir.join("bin").to_str().unwrap().to_string()), ("GATE_NSS_BACKUP", nss.to_str().unwrap().to_string())];
    let env: Vec<(&str, &str)> = env.iter().map(|(k, v)| (*k, v.as_str())).collect();

    // 1. Nothing of Gate's: nothing reported.
    let Some((ok, text)) = sandboxed(r#"echo "LEFT[$(leftovers)]""#, &env) else { return eprintln!("SKIPPED: no unshare") };
    assert!(ok && text.contains("LEFT[]"), "{text}");

    // 2. Everything of Gate's planted: all of it reported.
    let (ok, text) = sandboxed(&format!(r#"{PLANT}
        leftovers"#), &env).unwrap();
    assert!(ok, "{text}");
    for what in ["Gate's nftables table", "routing rules with Gate's marks (ip -4 rule)", "routing rules with Gate's marks (ip -6 rule)", "gate-0001 gate-0002", "decision 16's change"] {
        assert!(text.contains(what), "{what} not reported:\n{text}");
    }

    // 3. Removed with gated: the kernel's part all gone; nsswitch's only if
    //    it's the real file's backup (gated undoes /etc's), so it stays here.
    let (ok, text) = sandboxed(&format!(r#"{PLANT}
        remove_from_system
        echo "LEFT[$(leftovers)]""#), &env).unwrap();
    assert!(ok, "{text}");
    assert!(text.contains("LEFT[decision 16's change to /etc/nsswitch.conf"), "only the planted backup is left:\n{text}");
    let left = text.split("LEFT[").nth(1).and_then(|s| s.split(']').next()).unwrap();
    for gone in ["nftables table", "ip -4 rule", "ip -6 rule", "gate-0001"] {
        assert!(!left.contains(gone), "{gone} survived removal:\n{text}");
    }

    // 4. The installed gated already gone (a half-finished earlier
    //    uninstall): this repository's build does it.
    let empty0 = dir.join("empty0");
    std::fs::create_dir_all(&empty0).unwrap();
    let env_repo: Vec<(&str, &str)> = vec![("GATE_BIN", empty0.to_str().unwrap()), env[1]];
    let (ok, text) = sandboxed(&format!(r#"{PLANT}
        remove_from_system
        echo "LEFT[$(leftovers)]""#), &env_repo).unwrap();
    assert!(ok && text.contains("/target/"), "removed with the repository's build:\n{text}");
    let left = text.split("LEFT[").nth(1).and_then(|s| s.split(']').next()).unwrap();
    assert!(!left.contains("nftables") && !left.contains("rule") && !left.contains("gate-0001"), "{text}");

    // 5. No gated anywhere: it says so and fails, instead of "Removed".
    let bare = dir.join("bare/packaging");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::copy(script(), bare.join("dev-install.sh")).unwrap();
    let mut env2 = env.clone();
    let empty = dir.join("empty");
    std::fs::create_dir_all(&empty).unwrap();
    env2[0] = ("GATE_BIN", empty.to_str().unwrap());
    let sh = format!("set -euo pipefail\nsource {}\nip link set lo up\n{PLANT}\nif remove_from_system; then echo RESULT=ok; else echo RESULT=failed; fi\necho \"LEFT[$(leftovers)]\"", bare.join("dev-install.sh").display());
    let mut c = Command::new("unshare");
    c.args(["-rn", "bash", "-c", &sh]);
    for (k, v) in &env2 {
        c.env(k, v);
    }
    let out = c.output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("RESULT=failed") && text.contains("No gated binary") && text.contains("cargo build -p gated"), "{text}");
    assert!(text.contains("Gate's nftables table"), "and it's all still reported:\n{text}");

    // 6. Only an old gated installed (from before --remove-rules, like the
    //    dev machine's 2.7 install), nothing built: recognised, not run.
    let old = dir.join("old");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::write(old.join("gated"), "#!/bin/sh\necho 'usage: gated [--socket PATH] [--state-dir DIR]'\n[ \"$1\" = --help ] || { echo ran >&2; exit 1; }\n").unwrap();
    assert!(Command::new("chmod").args(["+x", old.join("gated").to_str().unwrap()]).status().unwrap().success());
    let sh = format!("set -euo pipefail\nsource {}\nif remove_from_system; then echo RESULT=ok; else echo RESULT=failed; fi", bare.join("dev-install.sh").display());
    let out = Command::new("unshare").args(["-rn", "bash", "-c", &sh]).env("GATE_BIN", old.to_str().unwrap()).output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("RESULT=failed") && text.contains("too old") && !text.contains("ran"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}
