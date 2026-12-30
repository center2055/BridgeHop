//! On-disk cache of fetched bridge lists, with a stale fallback for offline / censored use.
//!
//! Best-effort: all I/O errors are swallowed (a missing or unreadable cache simply means no
//! fallback). Ported in spirit from OnionHop's bridge cache (7-day freshness + stale fallback).

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::paths;

const CACHE_FILE: &str = "source-cache.json";

#[derive(Default, Serialize, Deserialize)]
struct CacheStore {
    entries: HashMap<String, CacheEntry>,
}

/// A cached list older than this is stale and must be labelled as such
/// wherever it is shown (spec D16).
pub const FRESH_TTL_SECS: u64 = 7 * 24 * 60 * 60;

#[derive(Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    /// When these lines were fetched (Unix seconds).
    pub updated_unix: u64,
    pub lines: Vec<String>,
}

impl CacheEntry {
    /// Age of this entry in seconds at `now_unix`.
    pub fn age_secs(&self, now_unix: u64) -> u64 {
        now_unix.saturating_sub(self.updated_unix)
    }

    /// Fresh means within [`FRESH_TTL_SECS`]; older entries are stale and
    /// may only be served labelled with their age (D16).
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        self.age_secs(now_unix) <= FRESH_TTL_SECS
    }
}

/// Store fetched lines for a key.
///
/// Never shrink good data (spec D2): if a fetch returns fewer lines than the
/// cache already holds (e.g. every mirror failed and only built-ins came
/// back), the cached lines are kept and merged with the new ones instead of
/// being overwritten.
/// Returns the stored entry's fetch timestamp. When a smaller fetch is
/// merged into a larger cached list (D2), the timestamp stays at the older
/// fetch: merged data must not masquerade as fresh (D16).
pub fn put(key: &str, lines: &[String]) -> u64 {
    let mut store = load();
    let (merged, updated_unix) = match store.entries.get(key) {
        Some(existing) if existing.lines.len() > lines.len() => {
            (merge_lines(&existing.lines, lines), existing.updated_unix)
        }
        _ => (lines.to_vec(), now_unix()),
    };
    store.entries.insert(
        key.to_string(),
        CacheEntry {
            updated_unix,
            lines: merged,
        },
    );
    let _ = save(&store);
    updated_unix
}

/// Union of two line lists, first-seen order preserved.
fn merge_lines(existing: &[String], new: &[String]) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    existing
        .iter()
        .chain(new.iter())
        .filter(|line| seen.insert((*line).clone()))
        .cloned()
        .collect()
}

/// Retrieve a cached entry for a key, if present.
pub fn get(key: &str) -> Option<CacheEntry> {
    load().entries.get(key).cloned()
}

fn load() -> CacheStore {
    let path = paths::data_dir().join(CACHE_FILE);
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

fn save(store: &CacheStore) -> std::io::Result<()> {
    let dir = paths::ensure_data_dir()?;
    let json = serde_json::to_string(store).map_err(std::io::Error::other)?;
    // Atomic replace (D10): a crash mid-write must not corrupt the cache.
    // The temp name is unique per call (not just per process) so concurrent
    // saves in one process cannot clobber each other's temp file — on
    // Windows a shared temp path also fails while another handle is open.
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!("{CACHE_FILE}.tmp-{}-{seq}", std::process::id()));
    std::fs::write(&tmp, json)?;
    let dest = dir.join(CACHE_FILE);
    match std::fs::rename(&tmp, &dest) {
        Ok(()) => Ok(()),
        Err(err) => {
            // Windows cannot rename over a destination that another handle
            // holds open (e.g. a concurrent reader); fall back to
            // remove-then-rename there. Other platforms keep atomicity.
            #[cfg(windows)]
            {
                let _ = std::fs::remove_file(&dest);
                if std::fs::rename(&tmp, &dest).is_ok() {
                    return Ok(());
                }
            }
            let _ = std::fs::remove_file(&tmp);
            Err(err)
        }
    }
}

/// Panic wipe (A12): remove the source cache file. Returns true when a
/// cache file was present and removed.
pub fn wipe() -> bool {
    let path = paths::data_dir().join(CACHE_FILE);
    std::fs::remove_file(path).is_ok()
}

/// Cache file path (doctor/diagnostics).
pub fn cache_path() -> std::path::PathBuf {
    paths::data_dir().join(CACHE_FILE)
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_age_and_freshness_are_enforced() {
        // D16: age is computed and freshness expires after the TTL.
        let entry = CacheEntry {
            updated_unix: 1_000_000,
            lines: vec!["x".to_string()],
        };
        assert_eq!(entry.age_secs(1_000_000 + 3600), 3600);
        assert!(entry.is_fresh(1_000_000 + FRESH_TTL_SECS));
        assert!(!entry.is_fresh(1_000_000 + FRESH_TTL_SECS + 1));
        // Clock skew backwards must not underflow.
        assert_eq!(entry.age_secs(0), 0);
    }

    #[test]
    fn merge_never_shrinks_cached_lines() {
        // D2 regression.
        let existing = vec!["a".to_string(), "b".to_string(), "c".to_string()];
        let new = vec!["b".to_string(), "d".to_string()];
        assert_eq!(merge_lines(&existing, &new), vec!["a", "b", "c", "d"]);
    }
}
