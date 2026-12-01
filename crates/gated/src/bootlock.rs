//! The boot lock (roadmap 8.1, decision 2): `gated --boot-lock`, run by
//! `gate-lock.service` before the network comes up, so nothing of a user's
//! session leaves before gated's own rules are in.
//!
//! - **Coarse.** Per-app cgroups don't exist yet at boot, so it blocks by
//!   user: every socket of a login user (uid [`FIRST_UID`]..=[`LAST_UID`],
//!   login.defs' defaults) is dropped, except to the machine itself. DNS is
//!   dropped even to the machine (the resolved stub would ask on the user's
//!   behalf), as gated's Block does (decision 9). System services (root,
//!   NetworkManager, resolved, sshd, systemd's dynamic users above 60000)
//!   aren't touched, so the machine itself comes up normally.
//! - **Gate's own table.** The lock *is* `table inet gate`, with one chain.
//!   gated's first ruleset replaces the table in one transaction (`delete
//!   table` + the new one), so there's no moment between the lock and the
//!   real rules; if gated can't load them, the lock stays (fail closed).
//!   `gated --remove-rules` removes it like the rest of Gate.
//! - **Never over gated's rules.** The table is *created* (`create table`
//!   fails if it exists), in the same transaction as the chain: run while
//!   gated is enforcing, it changes nothing.
//! - **Only what's built into nf_tables.** The lock uses `meta`, the
//!   transport header, counters and anonymous sets, all part of `nf_tables`
//!   itself: no `fib`, `ct` or `socket`, which are modules of their own.
//!   Those can fail to load (on Arch, a kernel update deletes the running
//!   kernel's modules until the next boot), and a lock that doesn't load is
//!   no lock (seen on the dev machine, 2026-12-01). "To the machine itself"
//!   is therefore `meta oif lo`: the kernel routes every local destination,
//!   127.0.0.1 or one of its own addresses, out of `lo`.
//! - **Way out:** booting with `gate.off` on the kernel command line skips
//!   both units (`ConditionKernelCommandLine=!gate.off`); from a console,
//!   `sudo gated --remove-rules`. See docs/recovery.md.

use crate::enforce::{nft, table_present};
use crate::ruleset::TABLE;
use std::io;
use std::process::Command;

/// The first and last uid the lock blocks: login.defs' `UID_MIN` and `UID_MAX`.
pub const FIRST_UID: u32 = 1000;
pub const LAST_UID: u32 = 60000;
/// The lock's chain, and its counter of packets held.
pub const CHAIN: &str = "boot_lock";
pub const COUNTER: &str = "boot_lock_held";

/// The `nft -f` script that loads the lock, or fails without changing
/// anything if Gate's table is already there.
pub fn script() -> String {
    let users = format!("meta skuid {FIRST_UID}-{LAST_UID}");
    format!(
        "# Gate's boot lock (gated --boot-lock). gated replaces this table with its rules once it runs.\n\
         create table inet {TABLE}\n\
         add counter inet {TABLE} {COUNTER}\n\
         add chain inet {TABLE} {CHAIN} {{ type filter hook output priority filter; policy accept; }}\n\
         add rule inet {TABLE} {CHAIN} meta l4proto {{ tcp, udp }} th dport 53 {users} counter name {COUNTER} drop\n\
         add rule inet {TABLE} {CHAIN} meta oif lo accept\n\
         add rule inet {TABLE} {CHAIN} {users} counter name {COUNTER} drop\n"
    )
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The lock is in.
    Locked,
    /// Gate's table was already there (gated's rules, or an earlier lock): left alone.
    AlreadyThere,
}

/// Loads the lock unless Gate's table exists.
pub fn lock() -> io::Result<Outcome> {
    if table_present() {
        return Ok(Outcome::AlreadyThere);
    }
    match nft(&script()) {
        Ok(()) => Ok(Outcome::Locked),
        // gated created its table in between: `create table` refused, nothing changed.
        Err(_) if table_present() && !is_locked() => Ok(Outcome::AlreadyThere),
        Err(e) => Err(e),
    }
}

/// Whether the table in the kernel is the boot lock (not gated's rules).
pub fn is_locked() -> bool {
    Command::new("nft")
        .args(["list", "chain", "inet", TABLE, CHAIN])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// How many packets the lock has held, while it's in.
pub fn held() -> Option<u64> {
    let out = Command::new("nft").args(["list", "counter", "inet", TABLE, COUNTER]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    parse_packets(&String::from_utf8_lossy(&out.stdout))
}

fn parse_packets(listing: &str) -> Option<u64> {
    let mut words = listing.split_whitespace();
    while let Some(w) = words.next() {
        if w == "packets" {
            return words.next()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lock_only_creates() {
        let s = script();
        assert!(s.contains("create table inet gate\n"), "{s}");
        assert!(!s.contains("delete") && !s.contains("flush"), "never removes anything: {s}");
        // DNS before the local accept, so the resolved stub is no way around it.
        let dns = s.find("th dport 53").unwrap();
        assert!(dns < s.find("meta oif lo accept").unwrap(), "{s}");
        assert!(s.contains("meta skuid 1000-60000 counter name boot_lock_held drop\n"), "{s}");
    }

    /// Every word of the lock's rules is something `nf_tables.ko` does
    /// itself, so it loads even when no other module can (a kernel updated
    /// under the running one). Anything new here must be checked against
    /// that first: `unshare -rn nft -f` on a kernel that can't load modules.
    #[test]
    fn the_lock_needs_no_module_but_nf_tables() {
        const BUILT_IN: &[&str] = &[
            "meta", "l4proto", "skuid", "oif", "lo", "th", "dport", "53", "{", "}", "tcp,", "udp", "counter", "name", COUNTER, "accept", "drop",
        ];
        let users = format!("{FIRST_UID}-{LAST_UID}");
        let prefix = format!("add rule inet {TABLE} {CHAIN} ");
        let rules: Vec<_> = script().lines().filter_map(|l| l.strip_prefix(prefix.as_str())).map(str::to_owned).collect();
        assert_eq!(rules.len(), 3, "{}", script());
        for rule in &rules {
            for word in rule.split_whitespace() {
                assert!(BUILT_IN.contains(&word) || word == users, "`{word}` in `{rule}` may need a module of its own");
            }
        }
    }

    #[test]
    fn reads_the_counter() {
        let listing = "table inet gate {\n\tcounter boot_lock_held {\n\t\tpackets 12 bytes 840\n\t}\n}\n";
        assert_eq!(parse_packets(listing), Some(12));
        assert_eq!(parse_packets("table inet gate {\n}\n"), None);
    }
}
