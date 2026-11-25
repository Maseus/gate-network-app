//! Real traffic statistics (roadmap 3.5), from the per-route counters in
//! Gate's nftables table (`tx_<slot>` in postrouting by mark, `rx_<slot>` on
//! input by conntrack mark; see `ruleset`).
//!
//! The counters restart at zero whenever the enforcer replaces the table, so
//! this keeps a running total per slot: a replacement first folds the old
//! table's counts into a base, under the same lock as reading, so totals
//! only grow. Traffic between that last read and the swap (milliseconds:
//! one `nft` run) goes uncounted. Replacements are meant to be rare: app
//! starts and stops update map elements in place (4.4). If that's ever not
//! good enough, update the table in place too, keeping its counter objects.
//!
//! Drivers turn totals into the engine's numbers: each tick reports the
//! bytes since its previous tick, as KB (1 KB = 1000 bytes, as the UI shows
//! them). At gated's one-second tick that's KB/s, and "data today", the sum
//! of those, counts every byte.

use crate::ruleset::{Slot, TABLE};
use std::collections::{HashMap, HashSet};
use std::io;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How stale a reading may be before the next request reads the kernel again.
const FRESH: Duration = Duration::from_millis(500);

/// Bytes per slot (tx + rx), as the kernel's counters have them now.
pub type Reading = HashMap<Slot, u64>;
type Reader = Box<dyn Fn() -> io::Result<Reading> + Send + Sync>;

/// Parses `nft -j list counters table inet gate`.
pub fn parse_counters(json: &str) -> io::Result<Reading> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(io::Error::other)?;
    let mut out = Reading::new();
    for item in v["nftables"].as_array().into_iter().flatten() {
        let c = &item["counter"];
        let Some(name) = c["name"].as_str() else { continue };
        let Some(hex) = name.strip_prefix("tx_").or_else(|| name.strip_prefix("rx_")) else { continue };
        let (Ok(slot), Some(bytes)) = (u16::from_str_radix(hex, 16), c["bytes"].as_u64()) else { continue };
        *out.entry(Slot(slot)).or_default() += bytes;
    }
    Ok(out)
}

/// Reads Gate's counters from the kernel. No table yet: no traffic.
pub fn read_kernel() -> io::Result<Reading> {
    let out = Command::new("nft")
        .args(["-j", "list", "counters", "table", "inet", TABLE])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| io::Error::new(e.kind(), format!("can't run nft: {e}")))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("No such file") {
            return Ok(Reading::new());
        }
        return Err(io::Error::other(format!("nft: {}", err.trim())));
    }
    parse_counters(&String::from_utf8_lossy(&out.stdout))
}

struct Inner {
    /// Counts from tables that have since been replaced.
    base: HashMap<Slot, u64>,
    /// The last reading of the current table, and when it was taken.
    current: Reading,
    read_at: Option<Instant>,
}

pub struct Stats {
    inner: Mutex<Inner>,
    read: Reader,
}

impl Stats {
    pub fn new(read: impl Fn() -> io::Result<Reading> + Send + Sync + 'static) -> Stats {
        Stats { inner: Mutex::new(Inner { base: HashMap::new(), current: Reading::new(), read_at: None }), read: Box::new(read) }
    }

    pub fn kernel() -> Stats {
        Stats::new(read_kernel)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Bytes each slot has carried since gated started enforcing.
    pub fn totals(&self) -> HashMap<Slot, u64> {
        let mut s = self.lock();
        if s.read_at.is_none_or(|t| t.elapsed() >= FRESH) {
            match (self.read)() {
                Ok(r) => {
                    s.current = r;
                    s.read_at = Some(Instant::now());
                }
                // Keep the last reading; the next call tries again.
                Err(e) => eprintln!("gated: can't read traffic counters: {e}"),
            }
        }
        let mut t = s.base.clone();
        for (slot, b) in &s.current {
            *t.entry(*slot).or_default() += b;
        }
        t
    }

    /// Runs `replace` (which swaps in a new table) with the old table's
    /// counts folded into the base first. `live`: the slots the new table
    /// has; others are forgotten. If `replace` fails, nothing changes.
    pub fn replacing<T>(&self, live: &HashSet<Slot>, replace: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let mut s = self.lock();
        let last = (self.read)().unwrap_or_else(|_| s.current.clone());
        let out = replace()?;
        for (slot, b) in last {
            *s.base.entry(slot).or_default() += b;
        }
        s.base.retain(|slot, _| live.contains(slot));
        s.current = Reading::new();
        s.read_at = Some(Instant::now());
        Ok(out)
    }
}

/// Turns a route's growing total into per-tick amounts.
#[derive(Default)]
pub struct Ticks {
    last: HashMap<String, u64>,
}

impl Ticks {
    /// KB since the previous call for each `(route id, total bytes)`. A
    /// route seen for the first time starts from its current total (no
    /// burst of everything before). Routes not given are forgotten.
    pub fn kb(&mut self, totals: impl IntoIterator<Item = (String, u64)>) -> HashMap<String, f64> {
        let mut out = HashMap::new();
        let mut next = HashMap::new();
        for (id, total) in totals {
            let prev = *self.last.get(&id).unwrap_or(&total);
            out.insert(id.clone(), total.saturating_sub(prev) as f64 / 1000.0);
            next.insert(id, total);
        }
        self.last = next;
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn parses_nft_json() {
        let json = r#"{"nftables": [{"metainfo": {"version": "1.1.7"}},
            {"counter": {"family": "inet", "name": "blocked", "table": "gate", "packets": 3, "bytes": 180}},
            {"counter": {"family": "inet", "name": "tx_0002", "table": "gate", "packets": 10, "bytes": 1500}},
            {"counter": {"family": "inet", "name": "rx_0002", "table": "gate", "packets": 8, "bytes": 9000}},
            {"counter": {"family": "inet", "name": "tx_00ff", "table": "gate", "packets": 1, "bytes": 60}}]}"#;
        let r = parse_counters(json).unwrap();
        assert_eq!(r, HashMap::from([(Slot(2), 10_500), (Slot(0xff), 60)]));
        assert!(parse_counters("not json").is_err());
    }

    /// A kernel whose counters the test sets.
    fn fake() -> (Stats, Arc<Mutex<Reading>>) {
        let kernel = Arc::new(Mutex::new(Reading::new()));
        let k = Arc::clone(&kernel);
        (Stats::new(move || Ok(k.lock().unwrap().clone())), kernel)
    }

    #[test]
    fn totals_survive_table_replacements() {
        let (stats, kernel) = fake();
        let live = HashSet::from([Slot(1), Slot(2)]);
        *kernel.lock().unwrap() = HashMap::from([(Slot(1), 100), (Slot(2), 5)]);
        // Replaced: counters restart at zero, totals don't.
        stats
            .replacing(&live, || {
                *kernel.lock().unwrap() = Reading::new();
                Ok(())
            })
            .unwrap();
        assert_eq!(stats.totals(), HashMap::from([(Slot(1), 100), (Slot(2), 5)]));
        *kernel.lock().unwrap() = HashMap::from([(Slot(1), 40)]);
        std::thread::sleep(FRESH);
        assert_eq!(stats.totals()[&Slot(1)], 140);
        // A refused replacement keeps the old table, so nothing is folded.
        let r: io::Result<()> = stats.replacing(&live, || Err(io::Error::other("nft said no")));
        assert!(r.is_err());
        std::thread::sleep(FRESH);
        assert_eq!(stats.totals()[&Slot(1)], 140);
        // A slot that's gone from the table is forgotten.
        stats.replacing(&HashSet::from([Slot(1)]), || Ok(())).unwrap();
        assert!(!stats.totals().contains_key(&Slot(2)));
    }

    #[test]
    fn ticks_report_growth_in_kb() {
        let mut t = Ticks::default();
        // First sight: no burst.
        assert_eq!(t.kb([("r1".into(), 5_000_000)])["r1"], 0.0);
        assert_eq!(t.kb([("r1".into(), 5_250_000)])["r1"], 250.0);
        // A total that went backwards (shouldn't happen) never goes negative.
        assert_eq!(t.kb([("r1".into(), 1)])["r1"], 0.0);
        // Forgotten routes start afresh.
        t.kb([("r2".into(), 10)]);
        assert_eq!(t.kb([("r1".into(), 9_000)])["r1"], 0.0);
    }
}
