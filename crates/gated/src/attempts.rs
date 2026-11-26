//! Blocked apps' connection attempts (roadmap 6.2): what the UI shows as
//! "tried 2 min ago" and the flash.
//!
//! The ruleset counts every packet it drops for being blocked in a dynamic
//! set keyed by the sender's cgroup (`tried_l5`). nft lists each key as the
//! cgroup's path with a packet count. An app tried when the count on one of
//! its cgroups changed since the last look. Nothing about where it tried to
//! go is kept.
//!
//! Counts restart when the table is replaced or an element times out
//! (an hour without attempts), so any change counts, not only growth.

use crate::ruleset::TABLE;
use std::collections::HashMap;
use std::io;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Cgroup path → packets dropped for being blocked.
pub type Tried = HashMap<String, u64>;

/// How stale a reading may be before the next request reads the kernel again.
const FRESH: Duration = Duration::from_millis(500);

/// Parses `nft -j list set inet gate tried_l5`. Keys of cgroups that are
/// gone list as numbers; they're skipped.
pub fn parse(json: &str) -> io::Result<Tried> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(io::Error::other)?;
    let mut out = Tried::new();
    for o in v["nftables"].as_array().into_iter().flatten() {
        for e in o["set"]["elem"].as_array().into_iter().flatten() {
            let (Some(path), Some(n)) = (e["elem"]["val"].as_str(), e["elem"]["counter"]["packets"].as_u64()) else { continue };
            *out.entry(path.to_string()).or_default() += n;
        }
    }
    Ok(out)
}

/// Reads the set from the kernel. No table (yet): no attempts.
pub fn read_kernel() -> io::Result<Tried> {
    let out = Command::new("nft")
        .args(["-j", "list", "set", "inet", TABLE, "tried_l5"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("can't run nft: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("No such file") {
            return Ok(Tried::new());
        }
        return Err(io::Error::other(format!("nft: {}", err.trim())));
    }
    parse(&String::from_utf8_lossy(&out.stdout))
}

type Reader = Box<dyn Fn() -> io::Result<Tried> + Send + Sync>;

/// One reading shared by every user's driver, refreshed at most twice a second.
pub struct TriedReader {
    read: Reader,
    cache: Mutex<(Tried, Option<Instant>)>,
}

impl TriedReader {
    pub fn new(read: impl Fn() -> io::Result<Tried> + Send + Sync + 'static) -> TriedReader {
        TriedReader { read: Box::new(read), cache: Mutex::new((Tried::new(), None)) }
    }

    pub fn kernel() -> TriedReader {
        TriedReader::new(read_kernel)
    }

    pub fn reading(&self) -> Tried {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.1.is_none_or(|t| t.elapsed() >= FRESH) {
            match (self.read)() {
                Ok(r) => *c = (r, Some(Instant::now())),
                // Keep the last reading; the next call tries again.
                Err(e) => eprintln!("gated: can't read blocked attempts: {e}"),
            }
        }
        c.0.clone()
    }
}

/// One driver's memory of the counts it has seen.
#[derive(Default)]
pub struct Attempts {
    last: HashMap<String, u64>,
}

impl Attempts {
    /// Which of `apps` (id, its cgroups) tried since the last call.
    pub fn tried(&mut self, reading: &Tried, apps: &[(String, Vec<String>)]) -> Vec<String> {
        let mut out = vec![];
        for (id, paths) in apps {
            let mut tried = false;
            for p in paths {
                match reading.get(p) {
                    Some(&n) => {
                        // An element exists only once a packet updated it.
                        tried |= self.last.get(p) != Some(&n);
                        self.last.insert(p.clone(), n);
                    }
                    None => {
                        self.last.remove(p);
                    }
                }
            }
            if tried {
                out.push(id.clone());
            }
        }
        out
    }
}

/// What a kernel driver needs to answer `Driver::blocked_attempts` for
/// one user: the shared reading, where each app runs, and its memory.
pub struct Watch {
    uid: u32,
    reader: std::sync::Arc<TriedReader>,
    apps: std::sync::Arc<crate::enforce::AppSources>,
    seen: Mutex<Attempts>,
}

impl Watch {
    pub fn new(uid: u32, reader: std::sync::Arc<TriedReader>, apps: std::sync::Arc<crate::enforce::AppSources>) -> Watch {
        Watch { uid, reader, apps, seen: Mutex::default() }
    }

    /// Ids of `blocked` apps that tried since the last call.
    pub fn blocked_attempts(&self, blocked: &[&gate_core::model::App]) -> Vec<String> {
        let apps: Vec<(String, Vec<String>)> = blocked.iter().map(|a| (a.id.clone(), self.apps.paths(self.uid, &a.app_id))).collect();
        let reading = self.reader.reading();
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).tried(&reading, &apps)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@1.service";
    const WIN: &str = "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@2.service";

    fn reading(v: &[(&str, u64)]) -> Tried {
        v.iter().map(|(p, n)| (p.to_string(), *n)).collect()
    }

    fn firefox() -> Vec<(String, Vec<String>)> {
        vec![("a1".into(), vec![APP.into(), WIN.into()])]
    }

    #[test]
    fn parses_what_nft_lists() {
        // `nft -j list set inet gate tried_l5`, shape from the dev machine (nft 1.1.7).
        let json = r#"{"nftables": [{"metainfo": {"version": "1.1.7"}}, {"set": {"family": "inet", "name": "tried_l5", "table": "gate", "type": {"typeof": {"socket": {"key": "cgroupv2"}}}, "flags": ["timeout", "dynamic"], "elem": [
            {"elem": {"val": "user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox@1.service", "timeout": 3600, "expires": 3590, "counter": {"packets": 3, "bytes": 180}}},
            {"elem": {"val": 9876, "counter": {"packets": 1, "bytes": 60}}}
        ]}}]}"#;
        assert_eq!(parse(json).unwrap(), reading(&[(APP, 3)]), "a gone cgroup (a number) is skipped");
        assert!(parse(r#"{"nftables": [{"set": {"name": "tried_l5"}}]}"#).unwrap().is_empty(), "no elements yet");
        assert!(parse("not json").is_err());
    }

    #[test]
    fn an_app_tried_when_its_count_changes() {
        let mut a = Attempts::default();
        assert!(a.tried(&reading(&[]), &firefox()).is_empty(), "nothing yet");
        assert_eq!(a.tried(&reading(&[(APP, 2)]), &firefox()), ["a1"], "first attempt");
        assert!(a.tried(&reading(&[(APP, 2)]), &firefox()).is_empty(), "no new attempt");
        assert_eq!(a.tried(&reading(&[(APP, 2), (WIN, 1)]), &firefox()), ["a1"], "another of its cgroups");
        assert_eq!(a.tried(&reading(&[(APP, 5), (WIN, 1)]), &firefox()), ["a1"]);
        // The table was replaced: counts restart, and a new attempt still counts.
        assert_eq!(a.tried(&reading(&[(APP, 1)]), &firefox()), ["a1"]);
        // Timed out of the set, then back.
        assert!(a.tried(&reading(&[]), &firefox()).is_empty());
        assert_eq!(a.tried(&reading(&[(APP, 1)]), &firefox()), ["a1"], "the same count after it was gone is new");
    }

    #[test]
    fn only_its_own_cgroups_count() {
        let mut a = Attempts::default();
        let other = "user.slice/user-1000.slice/user@1000.service/app.slice/app-steam@1.service";
        assert!(a.tried(&reading(&[(other, 7)]), &firefox()).is_empty());
        let two = vec![("a1".to_string(), vec![APP.to_string()]), ("a2".to_string(), vec![other.to_string()])];
        assert_eq!(a.tried(&reading(&[(other, 8)]), &two), ["a2"]);
    }

    #[test]
    fn the_reading_is_shared_and_cached() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let n = Arc::new(AtomicUsize::new(0));
        let c = Arc::clone(&n);
        let r = TriedReader::new(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok(reading(&[(APP, 1)]))
        });
        assert_eq!(r.reading(), reading(&[(APP, 1)]));
        r.reading();
        assert_eq!(n.load(Ordering::SeqCst), 1, "read once within 500 ms");
        let failing = TriedReader::new(|| Err(io::Error::other("nft gone")));
        assert!(failing.reading().is_empty(), "no reading yet: nothing tried");
    }
}
