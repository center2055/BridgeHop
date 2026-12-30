//! On-disk cache of fetched bridge lists, with a stale fallback for offline / censored use.
//!
//! Best-effort: all I/O errors are swallowed (a missing or unreadable cache simply means no
//! fallback). Ported in spirit from OnionHop's bridge cache (7-day freshness + stale fallback).
//!
//! D2 (per-transport success): an entry tracks each transport group separately
//! ([`TransportCacheEntry`]) with its own fetch timestamp. A fetch that succeeds for one
//! transport and fails for another updates only the successful group; the failed group is
//! retained untouched and served labelled with its own age/staleness. Good data never
//! shrinks: a smaller successful list for a transport is merged into the cached group and
//! keeps the older timestamp, so merged data never masquerades as fresh (D16). The
//! aggregate `lines`/`updated_unix` are derived from the groups (union; oldest timestamp),
//! so a partially stale entry is stale as a whole. Legacy entries written before
//! per-transport tracking (aggregate lines only) are migrated in memory by grouping their
//! lines by parsed transport; nothing is dropped.
//!
//! Writes are atomic (unique temp file + rename, D10) and serialised by an in-process
//! mutex plus an advisory lock file, so concurrent transport-group fetches in one process
//! (or a CLI and UI process at once) cannot clobber each other's merge. The lock is
//! advisory and time-bounded: a wedged holder never blocks fetching, it only loses the
//! mutual-exclusion guarantee for that one write.

use std::collections::{BTreeMap, HashMap};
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

/// One transport's cached lines with the time that transport last fetched
/// successfully (D2: success and staleness are tracked per transport).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportCacheEntry {
    /// When this transport's lines were fetched (Unix seconds).
    pub updated_unix: u64,
    pub lines: Vec<String>,
}

impl TransportCacheEntry {
    /// Age of this group in seconds at `now_unix`.
    pub fn age_secs(&self, now_unix: u64) -> u64 {
        now_unix.saturating_sub(self.updated_unix)
    }

    /// Fresh means within [`FRESH_TTL_SECS`]; older groups are stale and
    /// may only be served labelled with their age (D16).
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        self.age_secs(now_unix) <= FRESH_TTL_SECS
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    /// Oldest contributing transport fetch (Unix seconds): an entry is only
    /// as fresh as its stalest group (D2/D16).
    pub updated_unix: u64,
    /// Union of every transport group's lines.
    pub lines: Vec<String>,
    /// Per-transport groups (D2). Empty in legacy entries; derived from
    /// `lines` by [`CacheEntry::transport_entries`] in that case.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub transports: BTreeMap<String, TransportCacheEntry>,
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

    /// The per-transport groups of this entry. Stored groups are
    /// authoritative (the aggregate `lines` is derived from them at
    /// write time, so reconciling it back in would resurrect lines an
    /// authoritative replace deliberately removed). Legacy entries with
    /// no stored groups are grouped by parsed line transport at the
    /// entry's timestamp, so migration never drops good data (D2).
    pub fn transport_entries(&self) -> BTreeMap<String, TransportCacheEntry> {
        if !self.transports.is_empty() {
            return self
                .transports
                .iter()
                .filter(|(_, group)| !group.lines.is_empty())
                .map(|(name, group)| (name.clone(), group.clone()))
                .collect();
        }
        group_lines_by_transport(&self.lines)
            .into_iter()
            .map(|(transport, lines)| {
                (
                    transport,
                    TransportCacheEntry {
                        updated_unix: self.updated_unix,
                        lines,
                    },
                )
            })
            .collect()
    }

    /// One transport's cached group, if present and non-empty.
    pub fn transport_entry(&self, transport: &str) -> Option<TransportCacheEntry> {
        self.transport_entries()
            .remove(&canonical_transport(transport))
            .filter(|group| !group.lines.is_empty())
    }
}

/// Canonical transport token for cache grouping: meek aliases collapse to
/// the `meek-azure` source token used everywhere else.
pub(crate) fn canonical_transport(transport: &str) -> String {
    match transport.trim().to_ascii_lowercase().as_str() {
        "meek" | "meek_lite" | "meek_azure" => "meek-azure".to_string(),
        other => other.to_string(),
    }
}

/// Group lines by their parsed transport. Unparseable lines are kept under
/// `unknown` rather than dropped (never shrink, D2).
fn group_lines_by_transport(lines: &[String]) -> BTreeMap<String, Vec<String>> {
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in lines {
        let transport = crate::parse::parse_bridge_line(line)
            .filter(|bridge| bridge.invalid_reason.is_none())
            .map(|bridge| canonical_transport(bridge.transport.token()))
            .unwrap_or_else(|| "unknown".to_string());
        groups.entry(transport).or_default().push(line.clone());
    }
    groups
}

/// How a successful fetch updates a cached transport group.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum MergeMode {
    /// Collector lists: never shrink (D2). A smaller list is merged into
    /// the cached group and keeps the older timestamp.
    MergeNeverShrink,
    /// Authoritative refresh (official built-ins, D21): a validated
    /// non-empty group replaces the cached one, so upstream removals take
    /// effect. Groups absent from the refresh are retained untouched, and
    /// a failed/empty refresh never reaches this path, so failure still
    /// never shrinks good data.
    ReplaceAuthoritative,
}

/// Pure per-transport merge (D2): apply `updates` (only transports that
/// fetched successfully) to `existing`, retaining every other group with
/// its own timestamp. Empty updates are ignored — an empty result is a
/// failure, never a reason to clear a group.
pub(crate) fn merge_entry(
    existing: Option<&CacheEntry>,
    updates: &[(String, Vec<String>)],
    now_unix: u64,
    mode: MergeMode,
) -> CacheEntry {
    let mut groups = existing
        .map(|entry| entry.transport_entries())
        .unwrap_or_default();
    for (transport, lines) in updates {
        if lines.is_empty() {
            continue;
        }
        let transport = canonical_transport(transport);
        let merged = match (mode, groups.get(&transport)) {
            (MergeMode::MergeNeverShrink, Some(old)) if old.lines.len() > lines.len() => {
                TransportCacheEntry {
                    // Merged data keeps the older timestamp: it must not
                    // masquerade as fresh (D16).
                    updated_unix: old.updated_unix,
                    lines: merge_lines(&old.lines, lines),
                }
            }
            _ => TransportCacheEntry {
                updated_unix: now_unix,
                lines: lines.clone(),
            },
        };
        groups.insert(transport, merged);
    }
    let mut lines: Vec<String> = Vec::new();
    for group in groups.values() {
        lines = merge_lines(&lines, &group.lines);
    }
    let updated_unix = groups
        .values()
        .map(|group| group.updated_unix)
        .min()
        .unwrap_or(now_unix);
    CacheEntry {
        updated_unix,
        lines,
        transports: groups,
    }
}

/// Store fetched lines for a key, grouped by parsed transport.
///
/// Never shrink good data (spec D2): see [`merge_entry`]. Returns the
/// stored entry's (oldest-group) fetch timestamp.
pub fn put(key: &str, lines: &[String]) -> u64 {
    let updates: Vec<(String, Vec<String>)> = group_lines_by_transport(lines).into_iter().collect();
    put_transports(key, &updates).updated_unix
}

/// Store per-transport fetch results for a key (D2): only the listed
/// transports are updated; every other cached group is retained with its
/// own timestamp and staleness. Returns the stored entry.
pub fn put_transports(key: &str, updates: &[(String, Vec<String>)]) -> CacheEntry {
    update_entry(key, updates, MergeMode::MergeNeverShrink)
}

/// Store an authoritative per-transport refresh (D21 built-ins): listed
/// groups replace their cached counterparts; absent groups are retained.
pub fn replace_transports(key: &str, updates: &[(String, Vec<String>)]) -> CacheEntry {
    update_entry(key, updates, MergeMode::ReplaceAuthoritative)
}

fn update_entry(key: &str, updates: &[(String, Vec<String>)], mode: MergeMode) -> CacheEntry {
    // Serialise load-merge-save so concurrent transport-group fetches
    // cannot lose each other's groups (D2/D10 locked writes).
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = LOCK.lock().unwrap_or_else(|err| err.into_inner());
    let _file_lock = FileLock::acquire();
    let mut store = load();
    let entry = merge_entry(store.entries.get(key), updates, now_unix(), mode);
    store.entries.insert(key.to_string(), entry.clone());
    let _ = save(&store);
    entry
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

/// Advisory cross-process lock for load-merge-save (D10 locked writes).
/// Time-bounded and stale-breaking: after ~5 s, or if the lock file is
/// older than 30 s (a crashed holder), the write proceeds unlocked rather
/// than blocking a fetch. Best-effort like the rest of the cache. The
/// budget covers a holder doing load-merge-save of a large cache on a
/// slow disk/runner; giving up earlier would silently lose the mutual
/// exclusion the lock exists for.
struct FileLock {
    path: std::path::PathBuf,
    held: bool,
}

impl FileLock {
    fn acquire() -> Self {
        let path = paths::data_dir().join(format!("{CACHE_FILE}.lock"));
        if paths::ensure_data_dir().is_err() {
            return FileLock { path, held: false };
        }
        Self::acquire_at(path, 250)
    }

    /// Acquire the lock at `path`, retrying every 20 ms up to `attempts`
    /// times. Split out so contention/stale behaviour is unit-testable
    /// against a temp path instead of the real data directory.
    fn acquire_at(path: std::path::PathBuf, attempts: usize) -> Self {
        let mut held = false;
        {
            for _ in 0..attempts {
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(mut file) => {
                        use std::io::Write;
                        let _ = writeln!(file, "{}", std::process::id());
                        held = true;
                        break;
                    }
                    Err(_) => {
                        let stale = std::fs::metadata(&path)
                            .and_then(|meta| meta.modified())
                            .ok()
                            .and_then(|modified| modified.elapsed().ok())
                            .is_some_and(|age| age.as_secs() > 30);
                        if stale {
                            let _ = std::fs::remove_file(&path);
                            continue;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(20));
                    }
                }
            }
        }
        FileLock { path, held }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        if self.held {
            let _ = std::fs::remove_file(&self.path);
        }
    }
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

/// Panic wipe (A12): remove the source cache file. Returns true when a
/// cache file was present and removed.
pub fn wipe() -> bool {
    let _ = std::fs::remove_file(paths::data_dir().join(format!("{CACHE_FILE}.lock")));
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

    fn lines(items: &[&str]) -> Vec<String> {
        crate::test_support::install_panic_hook();
        items.iter().map(|s| s.to_string()).collect()
    }

    fn unique_lock_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "bridgehop-cache-lock-{tag}-{}-{seq}.lock",
            std::process::id()
        ))
    }

    #[test]
    fn file_lock_contention_is_bounded_and_release_frees_it() {
        crate::test_support::install_panic_hook();
        let path = unique_lock_path("contention");
        let _ = std::fs::remove_file(&path);
        let first = FileLock::acquire_at(path.clone(), 5);
        assert!(first.held, "uncontended lock is held");
        // A second acquirer gives up after its bounded budget instead of
        // blocking forever (or stealing the lock).
        let started = std::time::Instant::now();
        let second = FileLock::acquire_at(path.clone(), 5);
        assert!(!second.held, "contended lock is not stolen");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "contention wait is bounded, took {:?}",
            started.elapsed()
        );
        drop(second);
        assert!(path.exists(), "giving up must not delete the holder's lock");
        drop(first);
        assert!(!path.exists(), "release removes the lock file");
        let third = FileLock::acquire_at(path.clone(), 5);
        assert!(third.held, "lock is re-acquirable after release");
        drop(third);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn cache_age_and_freshness_are_enforced() {
        // D16: age is computed and freshness expires after the TTL.
        let entry = CacheEntry {
            updated_unix: 1_000_000,
            lines: vec!["x".to_string()],
            transports: BTreeMap::new(),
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

    #[test]
    fn per_transport_merge_retains_failed_transport_with_its_own_staleness() {
        // D2: obfs4 succeeds, webtunnel fails (absent from updates). The
        // webtunnel group must survive untouched, still stale, and the
        // aggregate timestamp must stay at the oldest group.
        let old = 1_000_000;
        let existing = merge_entry(
            None,
            &[
                ("obfs4".to_string(), lines(&["obfs4-old"])),
                ("webtunnel".to_string(), lines(&["webtunnel-old"])),
            ],
            old,
            MergeMode::MergeNeverShrink,
        );
        let now = old + FRESH_TTL_SECS + 3600;
        let merged = merge_entry(
            Some(&existing),
            &[("obfs4".to_string(), lines(&["obfs4-new-a", "obfs4-new-b"]))],
            now,
            MergeMode::MergeNeverShrink,
        );
        let groups = merged.transport_entries();
        assert_eq!(
            groups["obfs4"].lines,
            lines(&["obfs4-new-a", "obfs4-new-b"])
        );
        assert_eq!(groups["obfs4"].updated_unix, now);
        assert!(groups["obfs4"].is_fresh(now));
        assert_eq!(groups["webtunnel"].lines, lines(&["webtunnel-old"]));
        assert_eq!(groups["webtunnel"].updated_unix, old);
        assert!(
            !groups["webtunnel"].is_fresh(now),
            "failed transport stays stale"
        );
        assert_eq!(
            merged.updated_unix, old,
            "aggregate is as old as its stalest group"
        );
        assert!(!merged.is_fresh(now));
        assert_eq!(merged.lines.len(), 3, "no group lost from the aggregate");
    }

    #[test]
    fn smaller_success_merges_per_transport_and_keeps_old_timestamp() {
        // D2/D16: a truncated-but-valid list must not shrink the group or
        // refresh its timestamp.
        let existing = merge_entry(
            None,
            &[("obfs4".to_string(), lines(&["a", "b", "c"]))],
            1_000_000,
            MergeMode::MergeNeverShrink,
        );
        let merged = merge_entry(
            Some(&existing),
            &[("obfs4".to_string(), lines(&["b", "d"]))],
            2_000_000,
            MergeMode::MergeNeverShrink,
        );
        let group = &merged.transport_entries()["obfs4"];
        assert_eq!(group.lines, lines(&["a", "b", "c", "d"]));
        assert_eq!(group.updated_unix, 1_000_000);
    }

    #[test]
    fn empty_update_never_clears_a_group() {
        let existing = merge_entry(
            None,
            &[("obfs4".to_string(), lines(&["a"]))],
            1_000_000,
            MergeMode::MergeNeverShrink,
        );
        let merged = merge_entry(
            Some(&existing),
            &[("obfs4".to_string(), Vec::new())],
            2_000_000,
            MergeMode::ReplaceAuthoritative,
        );
        assert_eq!(merged.transport_entries()["obfs4"].lines, lines(&["a"]));
        assert_eq!(merged.transport_entries()["obfs4"].updated_unix, 1_000_000);
    }

    #[test]
    fn authoritative_replace_retains_absent_groups() {
        // D21: refreshed snowflake replaces (upstream removals apply);
        // conjure, absent from the refresh, is retained with its age.
        let existing = merge_entry(
            None,
            &[
                (
                    "snowflake".to_string(),
                    lines(&["snow-old-a", "snow-old-b"]),
                ),
                ("conjure".to_string(), lines(&["conjure-old"])),
            ],
            1_000_000,
            MergeMode::ReplaceAuthoritative,
        );
        let merged = merge_entry(
            Some(&existing),
            &[("snowflake".to_string(), lines(&["snow-new"]))],
            2_000_000,
            MergeMode::ReplaceAuthoritative,
        );
        let groups = merged.transport_entries();
        assert_eq!(groups["snowflake"].lines, lines(&["snow-new"]));
        assert_eq!(groups["snowflake"].updated_unix, 2_000_000);
        assert_eq!(groups["conjure"].lines, lines(&["conjure-old"]));
        assert_eq!(groups["conjure"].updated_unix, 1_000_000);
    }

    #[test]
    fn legacy_entry_groups_are_derived_by_transport() {
        // Entries written before per-transport tracking migrate in memory:
        // grouped by parsed transport, meek aliases collapsed, bare lines
        // are vanilla, unparseable lines kept under `unknown`.
        let legacy = CacheEntry {
            updated_unix: 1_000_000,
            lines: lines(&[
                "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC iat-mode=0",
                "meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com",
                "5.6.7.8:443 03FB5AF28A45562076CA5520CCAF05D7F15330E8",
                "not a bridge line at all !!!",
            ]),
            transports: BTreeMap::new(),
        };
        let groups = legacy.transport_entries();
        assert_eq!(groups["obfs4"].lines.len(), 1);
        assert_eq!(groups["meek-azure"].lines.len(), 1);
        assert_eq!(groups["vanilla"].lines.len(), 1);
        assert_eq!(groups["unknown"].lines.len(), 1);
        assert!(groups.values().all(|g| g.updated_unix == 1_000_000));
        // A merge on top of a legacy entry retains every legacy group.
        let merged = merge_entry(
            Some(&legacy),
            &[("obfs4".to_string(), lines(&["obfs4-new-a", "obfs4-new-b"]))],
            2_000_000,
            MergeMode::MergeNeverShrink,
        );
        assert_eq!(merged.lines.len(), 5);
        assert_eq!(merged.updated_unix, 1_000_000);
    }
}
