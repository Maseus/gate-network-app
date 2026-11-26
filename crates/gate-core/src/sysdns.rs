//! Lookups that bypass Gate through systemd-resolved (decision 16).
//!
//! Where resolved runs and `/etc/nsswitch.conf`'s `hosts:` line lists
//! glibc's `resolve` module, programs ask resolved over its socket instead
//! of sending DNS packets, so Gate's per-route redirect (decision 9) never
//! sees their lookups. The fix, applied only when the user asks: drop
//! `resolve` from that line (lookups then go to resolved's stub as DNS
//! packets), keeping the original line so Undo can put it back.
//!
//! Pure text handling here; gated reads and writes the files.

use serde::{Deserialize, Serialize};

/// What the app shows about it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SystemDns {
    /// resolved runs and the `hosts:` line uses `resolve`: routed apps'
    /// lookups can leave outside their tunnel.
    pub resolved_bypass: bool,
    /// Gate's fix is in place (Undo is possible).
    pub fix_applied: bool,
    /// The fix can be offered: `/etc/resolv.conf` names a nameserver, so
    /// lookups keep working without `resolve`.
    pub fix_available: bool,
}

/// The `hosts:` line of an nsswitch.conf, if there is one.
pub fn hosts_line(text: &str) -> Option<&str> {
    text.lines().find(|l| l.trim_start().strip_prefix("hosts:").is_some())
}

/// The sources (and their `[...]` actions) on a `hosts:` line, as tokens:
/// an action group is one token even if it has spaces inside.
fn sources(line: &str) -> Vec<String> {
    let rest = line.trim_start().strip_prefix("hosts:").unwrap_or("");
    let mut out: Vec<String> = vec![];
    let mut open: Option<String> = None;
    for word in rest.split_whitespace() {
        match open.as_mut() {
            Some(group) => {
                group.push(' ');
                group.push_str(word);
                if word.ends_with(']') {
                    out.push(open.take().unwrap());
                }
            }
            None if word.starts_with('[') && !word.ends_with(']') => open = Some(word.to_string()),
            None => out.push(word.to_string()),
        }
    }
    out.extend(open);
    out
}

/// Whether the `hosts:` line uses glibc's `resolve` module (anywhere: after
/// `dns` it still answers whenever a DNS lookup fails).
pub fn uses_resolve(nsswitch: &str) -> bool {
    hosts_line(nsswitch).is_some_and(|l| sources(l).iter().any(|s| s == "resolve"))
}

/// The file with `resolve` (and the action right after it) taken out of
/// the `hosts:` line; `None` if there's nothing to take out.
pub fn without_resolve(nsswitch: &str) -> Option<String> {
    let line = hosts_line(nsswitch)?;
    let tokens = sources(line);
    let mut kept = vec![];
    let mut skip_action = false;
    let mut changed = false;
    for t in tokens {
        if t == "resolve" {
            changed = true;
            skip_action = true;
            continue;
        }
        if skip_action && t.starts_with('[') {
            skip_action = false;
            continue;
        }
        skip_action = false;
        kept.push(t);
    }
    // A line left starting with an action would apply it to nothing.
    while kept.first().is_some_and(|t| t.starts_with('[')) {
        kept.remove(0);
    }
    if !changed {
        return None;
    }
    if kept.is_empty() {
        kept.push("files".into());
        kept.push("dns".into());
    }
    Some(replace_line(nsswitch, line, &format!("hosts: {}", kept.join(" "))))
}

/// `text` with its `hosts:` line set back to `original` (Undo).
pub fn restore(nsswitch: &str, original: &str) -> String {
    match hosts_line(nsswitch) {
        Some(line) => replace_line(nsswitch, line, original.trim_end()),
        None => format!("{}{}{original}\n", nsswitch, if nsswitch.ends_with('\n') || nsswitch.is_empty() { "" } else { "\n" }),
    }
}

fn replace_line(text: &str, old: &str, new: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut done = false;
    for l in text.split_inclusive('\n') {
        let body = l.strip_suffix('\n').unwrap_or(l);
        if !done && body == old {
            out.push_str(new);
            if l.ends_with('\n') {
                out.push('\n');
            }
            done = true;
        } else {
            out.push_str(l);
        }
    }
    out
}

/// Whether a resolv.conf names a nameserver.
pub fn has_nameserver(resolv_conf: &str) -> bool {
    resolv_conf.lines().any(|l| {
        let mut w = l.split_whitespace();
        w.next() == Some("nameserver") && w.next().is_some_and(|a| a.parse::<std::net::IpAddr>().is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Arch (the dev machine), Ubuntu and Fedora defaults.
    const ARCH: &str = "# Name Service Switch configuration file.\npasswd: files systemd\nhosts: mymachines resolve [!UNAVAIL=return] files myhostname dns\nnetworks: files\n";
    const UBUNTU: &str = "passwd:         files systemd\nhosts:          files mdns4_minimal [NOTFOUND=return] dns\nnetworks:       files\n";
    const UBUNTU_RESOLVED: &str = "hosts:          files mdns4_minimal [NOTFOUND=return] resolve [!UNAVAIL=return] dns myhostname\n";
    const FEDORA: &str = "hosts:      files myhostname resolve [!UNAVAIL=return] dns\n";

    #[test]
    fn finds_resolve_wherever_it_is() {
        assert!(uses_resolve(ARCH));
        assert!(uses_resolve(FEDORA));
        assert!(uses_resolve(UBUNTU_RESOLVED));
        assert!(!uses_resolve(UBUNTU), "mdns4_minimal isn't resolve");
        assert!(uses_resolve("hosts: files dns resolve\n"), "after dns still counts");
        assert!(!uses_resolve("# hosts: resolve\nhosts: files dns\n"), "comments don't count");
        assert!(!uses_resolve("passwd: files resolve\n"), "only the hosts line");
        assert!(!uses_resolve(""));
    }

    #[test]
    fn takes_out_resolve_and_its_action() {
        assert_eq!(without_resolve(ARCH).unwrap(), ARCH.replace("hosts: mymachines resolve [!UNAVAIL=return] files myhostname dns", "hosts: mymachines files myhostname dns"));
        assert_eq!(hosts_line(&without_resolve(FEDORA).unwrap()), Some("hosts: files myhostname dns"));
        assert_eq!(hosts_line(&without_resolve(UBUNTU_RESOLVED).unwrap()), Some("hosts: files mdns4_minimal [NOTFOUND=return] dns myhostname"), "other actions stay");
        assert_eq!(hosts_line(&without_resolve("hosts: resolve [ !UNAVAIL=return ] dns\n").unwrap()), Some("hosts: dns"), "an action with spaces");
        assert_eq!(hosts_line(&without_resolve("hosts: files dns resolve\n").unwrap()), Some("hosts: files dns"));
        assert_eq!(hosts_line(&without_resolve("hosts: resolve\n").unwrap()), Some("hosts: files dns"), "never an empty line");
        assert_eq!(hosts_line(&without_resolve("hosts: resolve [!UNAVAIL=return] [NOTFOUND=return] dns\n").unwrap()), Some("hosts: dns"), "no action left with nothing before it");
        assert_eq!(without_resolve(UBUNTU), None);
        assert!(!uses_resolve(&without_resolve(ARCH).unwrap()));
    }

    #[test]
    fn the_rest_of_the_file_is_untouched() {
        let text = format!("{ARCH}# trailing comment\nhosts_extra: x\n");
        let fixed = without_resolve(&text).unwrap();
        assert_eq!(fixed.lines().count(), text.lines().count());
        for (a, b) in text.lines().zip(fixed.lines()).filter(|(a, _)| !a.starts_with("hosts:")) {
            assert_eq!(a, b);
        }
        assert!(without_resolve("hosts: resolve dns").unwrap().ends_with("dns"), "no newline added");
    }

    #[test]
    fn undo_puts_the_line_back() {
        let original = hosts_line(ARCH).unwrap().to_string();
        let fixed = without_resolve(ARCH).unwrap();
        assert_eq!(restore(&fixed, &original), ARCH);
        // A hosts line removed meanwhile: the original goes back at the end.
        assert_eq!(restore("passwd: files\n", "hosts: resolve dns"), "passwd: files\nhosts: resolve dns\n");
        assert_eq!(restore("passwd: files", "hosts: resolve dns"), "passwd: files\nhosts: resolve dns\n");
    }

    #[test]
    fn nameservers() {
        assert!(has_nameserver("nameserver 192.168.32.1\n"));
        assert!(has_nameserver("# resolved\nnameserver 127.0.0.53\noptions edns0\n"));
        assert!(has_nameserver("nameserver ::1\n"));
        assert!(!has_nameserver("# nameserver 1.1.1.1\nsearch lan\n"));
        assert!(!has_nameserver("nameserver\n"));
        assert!(!has_nameserver(""));
    }

    #[test]
    fn serialised_for_the_app() {
        let s = SystemDns { resolved_bypass: true, fix_applied: false, fix_available: true };
        assert_eq!(serde_json::to_string(&s).unwrap(), r#"{"resolvedBypass":true,"fixApplied":false,"fixAvailable":true}"#);
    }
}
