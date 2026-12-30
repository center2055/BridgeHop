//! SQLite persistence: scan runs, per-result history, and per-bridge reliability.
//!
//! Uses a bundled SQLite (statically linked, no system dependency). The database lives at
//! `<data-dir>/bridgehop.db`. Reliability is computed on the fly with a `GROUP BY` query rather
//! than maintained as a table.

use rusqlite::{params, Connection, Transaction};
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::model::ScanResult;
use crate::parse::parse_bridge_line;
use crate::paths;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS bridge (
    id           TEXT PRIMARY KEY,
    raw          TEXT NOT NULL,
    transport    TEXT NOT NULL,
    host         TEXT,
    port         INTEGER,
    fingerprint  TEXT,
    front_host   TEXT,
    params_json  TEXT,
    country      TEXT,
    asn          INTEGER,
    as_org       TEXT,
    first_seen   INTEGER NOT NULL,
    last_seen    INTEGER NOT NULL,
    source       TEXT,
    label        TEXT
);

CREATE TABLE IF NOT EXISTS scan_run (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    started_unix     INTEGER NOT NULL,
    finished_unix    INTEGER NOT NULL,
    source           TEXT,
    transport_filter TEXT,
    deep             INTEGER NOT NULL DEFAULT 0,
    total            INTEGER NOT NULL,
    reachable        INTEGER NOT NULL,
    slow             INTEGER NOT NULL,
    fronted          INTEGER NOT NULL,
    unreachable      INTEGER NOT NULL,
    unparsed         INTEGER NOT NULL,
    cancelled        INTEGER NOT NULL DEFAULT 0,
    unsupported      INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS scan_result (
    run_id       INTEGER NOT NULL REFERENCES scan_run(id) ON DELETE CASCADE,
    bridge_id    TEXT NOT NULL REFERENCES bridge(id),
    reachability TEXT NOT NULL,
    ping_ms      INTEGER,
    detail       TEXT,
    deep_ok      INTEGER,
    deep_ms      INTEGER,
    probed_host  TEXT,
    probed_port  INTEGER,
    ts_unix      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_result_bridge ON scan_result(bridge_id, ts_unix);
CREATE INDEX IF NOT EXISTS ix_result_run ON scan_result(run_id);

-- v3 (P4): isolated-Tor verification records + per-network memory.
-- record_json is the redacted VerifyRecord (flight timeline included);
-- raw is kept only so VERIFIED lines can be exported by explicit action.
CREATE TABLE IF NOT EXISTS verify_record (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    bridge_id        TEXT NOT NULL,
    raw              TEXT NOT NULL,
    transport        TEXT NOT NULL,
    verdict          TEXT NOT NULL,
    highest_stage    TEXT,
    failure          TEXT,
    cold             INTEGER NOT NULL DEFAULT 1,
    network_label    TEXT NOT NULL DEFAULT '',
    vpn_detected     INTEGER NOT NULL DEFAULT 0,
    representative   INTEGER NOT NULL DEFAULT 1,
    bootstrap_percent INTEGER NOT NULL DEFAULT 0,
    bytes            INTEGER NOT NULL DEFAULT 0,
    throughput_bps   INTEGER,
    run_id           TEXT NOT NULL DEFAULT '',
    session_id       TEXT NOT NULL DEFAULT '',
    ts_unix          INTEGER NOT NULL,
    record_json      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_verify_bridge ON verify_record(bridge_id, network_label, ts_unix);

-- v4 (A21): local on-device AI. One model row (weights + aggregate
-- metrics only; no bridge lines, hostnames or raw IPs) plus the
-- user's enable/disable toggle. Panic wipe deletes both.
CREATE TABLE IF NOT EXISTS ai_model (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    model_json   TEXT NOT NULL,
    trained_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ai_settings (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1
);
"#;

/// Current schema version. Bump only by appending a [`Migration`] below;
/// never edit a shipped migration (D11).
pub const CURRENT_SCHEMA_VERSION: i64 = 4;

/// One additive, transactional schema step (D11). `apply` runs inside the
/// single migration transaction: if any step fails, every step — including
/// the `user_version` bump — rolls back and the database is left exactly at
/// its previous version with user data intact. Migrations must only add
/// tables/columns/indexes; dropping or rewriting user data is forbidden.
struct Migration {
    to_version: i64,
    name: &'static str,
    apply: fn(&Transaction<'_>) -> Result<()>,
}

fn add_column_if_missing(
    tx: &Transaction<'_>,
    table: &str,
    column: &str,
    decl: &str,
) -> Result<()> {
    let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
    let cols: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    if !cols.iter().any(|c| c == column) {
        tx.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {decl};"))?;
    }
    Ok(())
}

/// Ordered migration steps. The base [`SCHEMA`] (CREATE IF NOT EXISTS) runs
/// first inside the same transaction, so a fresh database and a v1 database
/// converge through the identical path.
const MIGRATIONS: &[Migration] = &[
    Migration {
        to_version: 2,
        name: "cancelled/unsupported run tallies",
        apply: |tx| {
            for column in ["cancelled", "unsupported"] {
                add_column_if_missing(tx, "scan_run", column, "INTEGER NOT NULL DEFAULT 0")?;
            }
            Ok(())
        },
    },
    Migration {
        to_version: 3,
        name: "per-network labels (verify_record table comes from SCHEMA)",
        apply: |tx| {
            for table in ["scan_run", "scan_result"] {
                add_column_if_missing(tx, table, "network_label", "TEXT NOT NULL DEFAULT ''")?;
            }
            Ok(())
        },
    },
    Migration {
        to_version: 4,
        name: "local AI model + settings (tables come from SCHEMA)",
        apply: |_tx| Ok(()),
    },
];

fn user_version(conn: &Connection) -> Result<i64> {
    Ok(conn.query_row("PRAGMA user_version", [], |r| r.get(0))?)
}

/// Apply every migration newer than the database's `user_version`, up to
/// `target`, in ONE transaction (D11). On any error the transaction is
/// dropped uncommitted, so SQLite rolls the whole upgrade back — schema,
/// data and version marker alike. A database newer than `target` is
/// refused rather than silently downgraded/mangled.
fn migrate(conn: &mut Connection, target: i64, migrations: &[Migration]) -> Result<()> {
    let version = user_version(conn)?;
    if version > target {
        return Err(crate::error::Error::Other(format!(
            "database schema v{version} is newer than this build supports (v{target}); refusing to open it"
        )));
    }
    if version == target {
        // Still ensure base tables exist (e.g. a version-stamped but
        // partially-created file); CREATE IF NOT EXISTS is a no-op otherwise.
        conn.execute_batch(SCHEMA)?;
        return Ok(());
    }
    let tx = conn.transaction()?;
    tx.execute_batch(SCHEMA)?;
    for migration in migrations
        .iter()
        .filter(|m| m.to_version > version && m.to_version <= target)
    {
        (migration.apply)(&tx).map_err(|e| {
            crate::error::Error::Other(format!(
                "migration to v{} ({}) failed and was rolled back: {e}",
                migration.to_version, migration.name
            ))
        })?;
    }
    // user_version is transactional in SQLite: it commits or rolls back
    // together with the schema changes above.
    tx.execute_batch(&format!("PRAGMA user_version = {target};"))?;
    tx.commit()?;
    Ok(())
}

/// Quarantine history query, prepared once by batch callers (§14).
const QUARANTINE_SQL: &str = "SELECT verdict, ts_unix FROM verify_record \
     WHERE bridge_id = ?1 AND network_label = ?2 \
     AND verdict NOT IN ('CANCELLED','UNSUPPORTED','INVALID_CONFIG','UNTESTED') \
     ORDER BY ts_unix DESC, id DESC LIMIT 50";

/// Metadata describing a scan run being recorded.
#[derive(Debug, Clone)]
pub struct RunMeta {
    pub started_unix: u64,
    pub source: String,
    pub transport_filter: String,
    pub deep: bool,
}

/// A summary row for a past scan run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummary {
    pub id: i64,
    pub started_unix: u64,
    pub finished_unix: u64,
    pub source: String,
    pub transport_filter: String,
    pub deep: bool,
    pub total: u32,
    pub reachable: u32,
    pub slow: u32,
    pub fronted: u32,
    pub unreachable: u32,
    pub unparsed: u32,
    #[serde(default)]
    pub cancelled: u32,
    #[serde(default)]
    pub unsupported: u32,
}

/// Aggregated reliability for a single bridge across all recorded scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Reliability {
    pub bridge_id: String,
    pub raw: String,
    pub transport: String,
    pub country: Option<String>,
    pub asn: Option<u32>,
    /// Observed success rate: successes / eligible probes (0.0..=1.0).
    /// Named `uptime` for wire compatibility; it is not uptime.
    pub uptime: f64,
    /// Wilson score lower bound (z = 1.96) of the success rate; ranking key.
    #[serde(default)]
    pub wilson_lower: f64,
    #[serde(default)]
    pub successes: u32,
    pub probes: u32,
    pub avg_ms: Option<f64>,
    pub last_unix: u64,
}

/// Quarantine state for one bridge on one network (SPEC §9.1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineState {
    pub consecutive_failures: u32,
    pub retry_after_unix: Option<u64>,
    pub quarantined: bool,
}

/// Candidate ordering result: testable bridges in ranked order, plus the
/// quarantined ones held back on this network.
pub struct CandidateSelection {
    pub ordered: Vec<crate::model::Bridge>,
    pub quarantined: Vec<(crate::model::Bridge, QuarantineState)>,
}

/// A VERIFIED/STABLE bridge line with its evidence context (§13).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifiedLine {
    pub raw: String,
    pub transport: String,
    pub verdict: String,
    pub network_label: String,
    pub tested_unix: u64,
}

/// The SQLite-backed store.
pub struct Store {
    conn: Connection,
    path: Option<std::path::PathBuf>,
}

impl Store {
    /// Open (and migrate) the database at the default data-dir location.
    pub fn open() -> Result<Store> {
        let dir = paths::ensure_data_dir()?;
        Self::open_at(dir.join("bridgehop.db"))
    }

    /// Open (and migrate) the database at a specific path.
    pub fn open_at(path: impl AsRef<std::path::Path>) -> Result<Store> {
        let path = path.as_ref().to_path_buf();
        // D11: back up an older-schema database file before migrating it.
        // Generalised for every future version bump, not just pre-v3.
        if path.is_file() {
            let existing = Connection::open(&path)?;
            // Fold any WAL content into the main file first, or the copy
            // below could miss the most recent committed rows.
            existing.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
            let version = user_version(&existing)?;
            drop(existing);
            if version < CURRENT_SCHEMA_VERSION {
                let backup = path.with_extension(format!("db.bak-v{version}"));
                if !backup.exists() {
                    // Visible error (D11): a failed backup must not be
                    // swallowed — migrating without one risks user data,
                    // and on Windows a sharing violation would otherwise
                    // surface only as a missing backup file. An existing
                    // backup is never overwritten: it is the oldest,
                    // pre-migration copy.
                    std::fs::copy(&path, &backup)?;
                }
            }
        }
        let conn = Connection::open(&path)?;
        Self::init(conn, Some(path))
    }

    /// Open an in-memory database (used in tests).
    pub fn open_in_memory() -> Result<Store> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn, None)
    }

    /// Apply pragmas, schema and additive migrations (D11). Migrations only
    /// ever add columns/tables — user data is never dropped.
    fn init(mut conn: Connection, path: Option<std::path::PathBuf>) -> Result<Store> {
        // Pragmas that cannot run inside a transaction go first; the schema
        // + migrations + version bump then commit or roll back as one (D11).
        conn.execute_batch(
            "PRAGMA foreign_keys = ON; \
             PRAGMA journal_mode = WAL; \
             PRAGMA busy_timeout = 5000; \
             PRAGMA synchronous = NORMAL;",
        )?;
        migrate(&mut conn, CURRENT_SCHEMA_VERSION, MIGRATIONS)?;
        Ok(Store { conn, path })
    }

    /// Schema version of the opened database (for doctor/diagnostics).
    pub fn schema_version(&self) -> i64 {
        self.conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0)
    }

    /// Database file path, when file-backed.
    pub fn path(&self) -> Option<&std::path::Path> {
        self.path.as_deref()
    }

    /// Delete all recorded scans (runs, results, and bridges), resetting history and reliability.
    pub fn clear(&mut self) -> Result<()> {
        self.conn.execute_batch(
            "DELETE FROM verify_record; DELETE FROM scan_result; \
             DELETE FROM scan_run; DELETE FROM bridge; \
             DELETE FROM ai_model; DELETE FROM ai_settings;",
        )?;
        Ok(())
    }

    /// Panic wipe (A12): delete every recorded bridge, scan and verify
    /// record, then VACUUM so freed pages do not linger in the file.
    /// Source-cache files are wiped by the caller (see sources::cache).
    pub fn panic_wipe(&mut self) -> Result<()> {
        self.clear()?;
        self.conn.execute_batch("VACUUM;")?;
        Ok(())
    }

    /// Persist a completed scan run and all of its results. Returns the new run id.
    pub fn record_run(&mut self, meta: &RunMeta, results: &[ScanResult]) -> Result<i64> {
        let now = now_unix();
        let mut reachable = 0u32;
        let mut slow = 0u32;
        let mut fronted = 0u32;
        let mut unreachable = 0u32;
        let mut unparsed = 0u32;
        let mut cancelled = 0u32;
        let mut unsupported = 0u32;
        for r in results {
            use crate::model::Reachability::*;
            match r.reachability {
                Reachable => reachable += 1,
                Slow => slow += 1,
                Fronted => fronted += 1,
                Unreachable => unreachable += 1,
                Unparsed => unparsed += 1,
                Cancelled => cancelled += 1,
                Unsupported => unsupported += 1,
            }
        }

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO scan_run \
             (started_unix, finished_unix, source, transport_filter, deep, total, reachable, slow, fronted, unreachable, unparsed, cancelled, unsupported) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                // rusqlite >= 0.38 dropped u64: ToSql; unix seconds fit i64
                // until year 292277026596, clamp rather than wrap.
                i64::try_from(meta.started_unix).unwrap_or(i64::MAX),
                i64::try_from(now).unwrap_or(i64::MAX),
                meta.source,
                meta.transport_filter,
                meta.deep as i64,
                results.len() as i64,
                reachable,
                slow,
                fronted,
                unreachable,
                unparsed,
                cancelled,
                unsupported
            ],
        )?;
        let run_id = tx.last_insert_rowid();

        {
            let mut upsert_bridge = tx.prepare(
                "INSERT INTO bridge (id, raw, transport, host, port, fingerprint, front_host, params_json, country, asn, as_org, first_seen, last_seen, source) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12, ?13) \
                 ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen, raw = excluded.raw, \
                 transport = excluded.transport, host = excluded.host, port = excluded.port, \
                 fingerprint = excluded.fingerprint, front_host = excluded.front_host, \
                 params_json = excluded.params_json, \
                 country = COALESCE(excluded.country, country), \
                 asn = COALESCE(excluded.asn, asn), \
                 as_org = COALESCE(excluded.as_org, as_org)",
            )?;
            let mut insert_result = tx.prepare(
                "INSERT INTO scan_result \
                 (run_id, bridge_id, reachability, ping_ms, detail, deep_ok, deep_ms, probed_host, probed_port, ts_unix) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            )?;

            for r in results {
                // D1: store every eligible probe, success *and* failure, or the
                // reliability rate is always 100%. Cancelled/unsupported/unparsed
                // results are not evidence and are excluded from statistics (D13);
                // the Library query below only lists bridges with a real success.
                if !r.reachability.is_statistical_evidence() {
                    continue;
                }
                let parsed = parse_bridge_line(&r.raw);
                let fingerprint = parsed.as_ref().and_then(|b| b.fingerprint.clone());
                let front_host = parsed.as_ref().and_then(|b| b.front_host.clone());
                let params_json = parsed
                    .as_ref()
                    .and_then(|b| serde_json::to_string(&b.params).ok());
                let (country, asn, as_org) = match &r.geo {
                    Some(g) => (g.country.clone(), g.asn.map(|a| a as i64), g.as_org.clone()),
                    None => (None, None, None),
                };

                upsert_bridge.execute(params![
                    r.bridge_id,
                    r.raw,
                    r.transport.token(),
                    r.probed_host,
                    r.probed_port,
                    fingerprint,
                    front_host,
                    params_json,
                    country,
                    asn,
                    as_org,
                    i64::try_from(now).unwrap_or(i64::MAX),
                    meta.source,
                ])?;

                let deep_ok = r.deep.as_ref().map(|d| d.ok as i64);
                let deep_ms = r.deep.as_ref().and_then(|d| d.socks_ms.map(|m| m as i64));

                insert_result.execute(params![
                    run_id,
                    r.bridge_id,
                    r.reachability.as_str(),
                    r.ping_ms.map(|m| m as i64),
                    r.detail,
                    deep_ok,
                    deep_ms,
                    r.probed_host,
                    r.probed_port,
                    i64::try_from(now).unwrap_or(i64::MAX),
                ])?;
            }
        }

        tx.commit()?;
        Ok(run_id)
    }

    /// Most recent scan runs, newest first.
    pub fn list_runs(&self, limit: usize) -> Result<Vec<RunSummary>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, started_unix, finished_unix, source, transport_filter, deep, \
             total, reachable, slow, fronted, unreachable, unparsed, cancelled, unsupported \
             FROM scan_run ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |row| {
            Ok(RunSummary {
                id: row.get(0)?,
                started_unix: row.get::<_, i64>(1)? as u64,
                finished_unix: row.get::<_, i64>(2)? as u64,
                source: row.get(3)?,
                transport_filter: row.get(4)?,
                deep: row.get::<_, i64>(5)? != 0,
                total: row.get::<_, i64>(6)? as u32,
                reachable: row.get::<_, i64>(7)? as u32,
                slow: row.get::<_, i64>(8)? as u32,
                fronted: row.get::<_, i64>(9)? as u32,
                unreachable: row.get::<_, i64>(10)? as u32,
                unparsed: row.get::<_, i64>(11)? as u32,
                cancelled: row.get::<_, i64>(12)? as u32,
                unsupported: row.get::<_, i64>(13)? as u32,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Remove a single bridge and all its recorded scan results from the library.
    pub fn delete_bridge(&mut self, id: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM verify_record WHERE bridge_id = ?1",
            params![id],
        )?;
        tx.execute("DELETE FROM scan_result WHERE bridge_id = ?1", params![id])?;
        tx.execute("DELETE FROM bridge WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }

    /// Persist one isolated-Tor verification record (P4). Cancelled
    /// records are stored for the flight history but excluded from every
    /// statistic/quarantine computation below (D13).
    pub fn record_verify(
        &mut self,
        raw: &str,
        record: &crate::verify::VerifyRecord,
    ) -> Result<i64> {
        let json = serde_json::to_string(record).unwrap_or_default();
        self.conn.execute(
            "INSERT INTO verify_record (bridge_id, raw, transport, verdict, highest_stage, \
             failure, cold, network_label, vpn_detected, representative, bootstrap_percent, \
             bytes, throughput_bps, run_id, session_id, ts_unix, record_json) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                record.bridge_id,
                raw,
                record.transport,
                record.verdict.label(),
                record.highest_stage,
                record.failure,
                record.cold as i64,
                record.network_label,
                record.vpn_detected as i64,
                record.representative as i64,
                record.bootstrap_percent as i64,
                i64::try_from(record.bytes).unwrap_or(i64::MAX),
                record
                    .throughput_bps
                    .map(|v| i64::try_from(v).unwrap_or(i64::MAX)),
                record.run_id,
                record.session_id,
                i64::try_from(record.timestamp_unix).unwrap_or(i64::MAX),
                json,
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Earlier VERIFIED/STABLE passes for a bridge (S5 promotion input).
    pub fn previous_verified(
        &self,
        bridge_id: &str,
    ) -> Result<Vec<crate::verify::advanced::PreviousVerified>> {
        let mut stmt = self.conn.prepare(
            "SELECT ts_unix, session_id, network_label FROM verify_record \
             WHERE bridge_id = ?1 AND verdict IN ('VERIFIED','STABLE') \
             ORDER BY ts_unix DESC LIMIT 20",
        )?;
        let rows = stmt.query_map(params![bridge_id], |row| {
            Ok(crate::verify::advanced::PreviousVerified {
                timestamp_unix: row.get::<_, i64>(0)? as u64,
                session_id: row.get(1)?,
                network_label: row.get(2)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Quarantine state for one bridge on one network (§9.1): consecutive
    /// real failures (cancelled/unsupported/invalid excluded; a VERIFIED
    /// or STABLE pass resets and releases), and the earliest retry time.
    pub fn quarantine_state(
        &self,
        bridge_id: &str,
        network_label: &str,
        now_unix: u64,
    ) -> Result<QuarantineState> {
        let mut stmt = self.conn.prepare(QUARANTINE_SQL)?;
        Self::quarantine_state_prepared(&mut stmt, bridge_id, network_label, now_unix)
    }

    /// [`Store::quarantine_state`] on a caller-prepared statement, so
    /// batch callers (`select_candidates`) prepare the SQL once instead
    /// of once per bridge (§14 bench: prepare-per-bridge dominated
    /// candidate ranking at 1k–10k entries).
    fn quarantine_state_prepared(
        stmt: &mut rusqlite::Statement<'_>,
        bridge_id: &str,
        network_label: &str,
        now_unix: u64,
    ) -> Result<QuarantineState> {
        let rows = stmt.query_map(params![bridge_id, network_label], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
        })?;
        let mut consecutive_failures = 0u32;
        let mut last_failure_unix = None;
        for row in rows {
            let (verdict, ts) = row?;
            if verdict == "VERIFIED" || verdict == "STABLE" {
                break;
            }
            consecutive_failures += 1;
            if last_failure_unix.is_none() {
                last_failure_unix = Some(ts);
            }
        }
        let retry_after_unix = match (
            crate::verify::ranking::quarantine_retry_delay_secs(consecutive_failures),
            last_failure_unix,
        ) {
            (Some(delay), Some(last)) => Some(last.saturating_add(delay)),
            _ => None,
        };
        Ok(QuarantineState {
            consecutive_failures,
            retry_after_unix,
            quarantined: retry_after_unix.is_some_and(|t| now_unix < t),
        })
    }

    /// Order verify candidates (§9.1): quarantined bridges on this
    /// network are separated out; the rest are Thompson-sampled from
    /// their decay-weighted verify history on this network, with the
    /// Iran starting order as tie-break for unseen bridges.
    pub fn select_candidates(
        &self,
        bridges: Vec<crate::model::Bridge>,
        network_label: &str,
        now_unix: u64,
        seed: u64,
    ) -> Result<CandidateSelection> {
        use crate::verify::ranking::{beta_posterior, iran_starting_rank, Outcome, Rng};
        let mut rng = Rng::new(seed);
        let mut scored: Vec<(f64, u8, crate::model::Bridge)> = Vec::new();
        let mut quarantined = Vec::new();
        // Prepare both per-bridge queries once (§14): re-preparing the
        // same SQL for every candidate dominated ranking cost at scale.
        let mut quarantine_stmt = self.conn.prepare(QUARANTINE_SQL)?;
        let mut history_stmt = self.conn.prepare(
            "SELECT verdict, ts_unix FROM verify_record \
             WHERE bridge_id = ?1 AND network_label = ?2 AND representative = 1 \
             AND verdict NOT IN ('CANCELLED','UNSUPPORTED','INVALID_CONFIG','UNTESTED')",
        )?;
        for bridge in bridges {
            let state = Self::quarantine_state_prepared(
                &mut quarantine_stmt,
                &bridge.id,
                network_label,
                now_unix,
            )?;
            if state.quarantined {
                quarantined.push((bridge, state));
                continue;
            }
            let mut outcomes = Vec::new();
            {
                let rows = history_stmt.query_map(params![bridge.id, network_label], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as u64))
                })?;
                for row in rows {
                    let (verdict, ts) = row?;
                    outcomes.push(Outcome {
                        success: verdict == "VERIFIED" || verdict == "STABLE",
                        age_hours: now_unix.saturating_sub(ts) as f64 / 3600.0,
                    });
                }
            }
            let (alpha, beta) = beta_posterior(&outcomes);
            let score = rng.sample_beta(alpha, beta);
            scored.push((score, iran_starting_rank(bridge.transport.token()), bridge));
        }
        scored.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        Ok(CandidateSelection {
            ordered: scored.into_iter().map(|(_, _, b)| b).collect(),
            quarantined,
        })
    }

    /// Latest VERIFIED/STABLE line per bridge on a network (§13 export
    /// default: verified only, with test time and network label).
    pub fn verified_lines(&self, network_label: &str) -> Result<Vec<VerifiedLine>> {
        let mut stmt = self.conn.prepare(
            "SELECT raw, transport, verdict, network_label, MAX(ts_unix) \
             FROM verify_record \
             WHERE verdict IN ('VERIFIED','STABLE') \
             AND (?1 = '' OR network_label = ?1) \
             GROUP BY bridge_id ORDER BY MAX(ts_unix) DESC",
        )?;
        let rows = stmt.query_map(params![network_label], |row| {
            Ok(VerifiedLine {
                raw: row.get(0)?,
                transport: row.get(1)?,
                verdict: row.get(2)?,
                network_label: row.get(3)?,
                tested_unix: row.get::<_, i64>(4)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// Recorded stage durations for adaptive calibration (A13): parsed
    /// from the redacted verify records on one network ('' = all).
    /// Cancelled stages are excluded — they carry no timing evidence.
    pub fn stage_duration_samples(
        &self,
        network_label: &str,
    ) -> Result<Vec<crate::verify::intelligence::StageDurationSample>> {
        let mut stmt = self.conn.prepare(
            "SELECT transport, network_label, record_json FROM verify_record \
             WHERE representative = 1 AND (?1 = '' OR network_label = ?1) \
             ORDER BY ts_unix DESC LIMIT 500",
        )?;
        let rows = stmt.query_map(params![network_label], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (transport, label, json) = row?;
            let Ok(record) = serde_json::from_str::<crate::verify::VerifyRecord>(&json) else {
                continue;
            };
            for stage in &record.stages {
                if stage.status == crate::verify::StageStatus::Cancelled {
                    continue;
                }
                out.push(crate::verify::intelligence::StageDurationSample {
                    transport: transport.clone(),
                    network_label: label.clone(),
                    stage: stage.stage.clone(),
                    duration_ms: stage.duration_ms,
                    success: stage.status == crate::verify::StageStatus::Passed,
                });
            }
        }
        Ok(out)
    }

    /// STABLE-maintenance re-check candidates (A19): latest
    /// VERIFIED/STABLE per bridge on a network, with quarantine state.
    pub fn recheck_candidates(
        &self,
        network_label: &str,
        now_unix: u64,
    ) -> Result<Vec<crate::verify::intelligence::RecheckCandidate>> {
        let mut stmt = self.conn.prepare(
            "SELECT bridge_id, transport, verdict, MAX(ts_unix) FROM verify_record \
             WHERE verdict IN ('VERIFIED','STABLE') \
             AND (?1 = '' OR network_label = ?1) GROUP BY bridge_id",
        )?;
        let rows = stmt.query_map(params![network_label], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)? as u64,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (bridge_id, transport, verdict, tested_unix) = row?;
            let state = self.quarantine_state(&bridge_id, network_label, now_unix)?;
            out.push(crate::verify::intelligence::RecheckCandidate {
                bridge_id,
                transport,
                verdict,
                last_verified_unix: tested_unix,
                consecutive_failures: state.consecutive_failures,
                quarantined_until_unix: state.retry_after_unix,
                // Directory download + 256 KiB S4 payload, rounded up.
                estimated_bytes: 512 * 1024,
            });
        }
        Ok(out)
    }

    /// Per-bridge reliability leaderboard (the Library), ranked by Wilson lower
    /// bound then lowest latency. Only bridges with at least one real success
    /// are listed; the rate itself counts every eligible probe (D1). A probe
    /// whose deep check failed is a failure, not a success (D3).
    /// Local AI toggle (A21): default ON for local-only training;
    /// the user can disable it, which also blocks retraining.
    pub fn ai_enabled(&self) -> Result<bool> {
        let enabled: Option<i64> = self
            .conn
            .query_row("SELECT enabled FROM ai_settings WHERE id = 1", [], |r| {
                r.get(0)
            })
            .ok();
        Ok(enabled.map(|v| v != 0).unwrap_or(true))
    }

    pub fn set_ai_enabled(&mut self, enabled: bool) -> Result<()> {
        self.conn.execute(
            "INSERT INTO ai_settings (id, enabled) VALUES (1, ?1) \
             ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled",
            params![enabled as i64],
        )?;
        Ok(())
    }

    /// Persist the local AI model (weights + metrics only).
    pub fn save_ai_model(&mut self, model: &crate::verify::ai::AiModel) -> Result<()> {
        let json = serde_json::to_string(model)
            .map_err(|e| crate::error::Error::Other(format!("AI model does not serialize: {e}")))?;
        self.conn.execute(
            "INSERT INTO ai_model (id, model_json, trained_unix) VALUES (1, ?1, ?2) \
             ON CONFLICT(id) DO UPDATE SET model_json = excluded.model_json, \
             trained_unix = excluded.trained_unix",
            params![json, i64::try_from(model.trained_unix).unwrap_or(i64::MAX)],
        )?;
        Ok(())
    }

    /// Load the stored model. A model from an incompatible format
    /// version is refused (None), never misread.
    pub fn load_ai_model(&self) -> Result<Option<crate::verify::ai::AiModel>> {
        let json: Option<String> = self
            .conn
            .query_row("SELECT model_json FROM ai_model WHERE id = 1", [], |r| {
                r.get(0)
            })
            .ok();
        let Some(json) = json else {
            return Ok(None);
        };
        let model: crate::verify::ai::AiModel = match serde_json::from_str(&json) {
            Ok(m) => m,
            Err(_) => return Ok(None),
        };
        if model.version != crate::verify::ai::AI_MODEL_VERSION
            || model.weights.len() != crate::verify::ai::FEATURE_NAMES.len()
        {
            return Ok(None);
        }
        Ok(Some(model))
    }

    /// Delete the stored model (disable + wipe path, A21).
    pub fn delete_ai_model(&mut self) -> Result<()> {
        self.conn.execute("DELETE FROM ai_model", [])?;
        Ok(())
    }

    /// Verify history for local AI training (A21): parsed bridge +
    /// record pairs, oldest first, capped. Unparseable lines/records
    /// are skipped, never guessed.
    pub fn ai_history(
        &self,
        limit: usize,
    ) -> Result<Vec<(crate::model::Bridge, crate::verify::VerifyRecord)>> {
        let mut stmt = self.conn.prepare(
            "SELECT raw, record_json FROM verify_record \
             ORDER BY ts_unix DESC, id DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (raw, json) = row?;
            let (Some(bridge), Ok(record)) = (
                parse_bridge_line(&raw),
                serde_json::from_str::<crate::verify::VerifyRecord>(&json),
            ) else {
                continue;
            };
            out.push((bridge, record));
        }
        out.reverse();
        Ok(out)
    }

    pub fn reliability(&self, limit: usize) -> Result<Vec<Reliability>> {
        // Success = S1 pass and (no deep check or deep check passed).
        const SUCCESS: &str = "(r.reachability IN ('reachable','slow','fronted') \
                               AND (r.deep_ok IS NULL OR r.deep_ok = 1))";
        let mut stmt = self.conn.prepare(&format!(
            "SELECT b.id, b.raw, b.transport, b.country, b.asn, \
             SUM(CASE WHEN {SUCCESS} THEN 1 ELSE 0 END) AS successes, \
             COUNT(*) AS probes, AVG(r.ping_ms) AS avg_ms, MAX(r.ts_unix) AS last_unix \
             FROM scan_result r JOIN bridge b ON b.id = r.bridge_id \
             GROUP BY r.bridge_id \
             HAVING successes > 0"
        ))?;
        let rows = stmt.query_map([], |row| {
            let successes = row.get::<_, i64>(5)? as u32;
            let probes = row.get::<_, i64>(6)? as u32;
            Ok(Reliability {
                bridge_id: row.get(0)?,
                raw: row.get(1)?,
                transport: row.get(2)?,
                country: row.get(3)?,
                asn: row.get::<_, Option<i64>>(4)?.map(|v| v as u32),
                uptime: if probes > 0 {
                    f64::from(successes) / f64::from(probes)
                } else {
                    0.0
                },
                wilson_lower: wilson_lower_bound(successes, probes),
                successes,
                probes,
                avg_ms: row.get(7)?,
                last_unix: row.get::<_, i64>(8)? as u64,
            })
        })?;
        let mut out = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        out.sort_by(|a, b| {
            b.wilson_lower
                .partial_cmp(&a.wilson_lower)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    a.avg_ms
                        .unwrap_or(f64::INFINITY)
                        .partial_cmp(&b.avg_ms.unwrap_or(f64::INFINITY))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        out.truncate(limit);
        Ok(out)
    }
}

/// Wilson score lower bound for a binomial proportion (z = 1.96, ~95%).
/// 1/1 ≈ 0.207, 98/100 ≈ 0.930: small samples are not over-trusted.
pub fn wilson_lower_bound(successes: u32, probes: u32) -> f64 {
    if probes == 0 {
        return 0.0;
    }
    let n = f64::from(probes);
    let p = f64::from(successes) / n;
    let z = 1.96_f64;
    let denom = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * ((p * (1.0 - p) + z * z / (4.0 * n)) / n).sqrt();
    ((centre - margin) / denom).clamp(0.0, 1.0)
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Reachability, ScanResult, Transport};

    fn sample(reachability: Reachability, ping: Option<u32>) -> ScanResult {
        ScanResult {
            bridge_id: "abc123".to_string(),
            raw: "1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4".to_string(),
            transport: Transport::Vanilla,
            probed_host: "1.2.3.4".to_string(),
            probed_port: 8080,
            ping_ms: ping,
            reachability,
            detail: "test".to_string(),
            deep: None,
            geo: None,
        }
    }

    #[test]
    fn records_run_and_lists_it() {
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 100,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        let id = store
            .record_run(&meta, &[sample(Reachability::Reachable, Some(120))])
            .unwrap();
        assert!(id > 0);

        let runs = store.list_runs(10).unwrap();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].total, 1);
        assert_eq!(runs[0].reachable, 1);
        assert_eq!(runs[0].source, "manual");
    }

    #[test]
    fn clear_wipes_runs_and_reliability() {
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 100,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        store
            .record_run(&meta, &[sample(Reachability::Reachable, Some(120))])
            .unwrap();
        assert_eq!(store.list_runs(10).unwrap().len(), 1);

        store.clear().unwrap();
        assert!(store.list_runs(10).unwrap().is_empty());
        assert!(store.reliability(10).unwrap().is_empty());
    }

    #[test]
    fn reliability_aggregates_across_runs() {
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 1,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        // Same bridge working across two runs (reachable, then slow) -> 2 probes, 100% uptime,
        // averaged latency. Only working probes are recorded.
        store
            .record_run(&meta, &[sample(Reachability::Reachable, Some(100))])
            .unwrap();
        store
            .record_run(&meta, &[sample(Reachability::Slow, Some(300))])
            .unwrap();

        let rel = store.reliability(10).unwrap();
        assert_eq!(rel.len(), 1);
        assert_eq!(rel[0].probes, 2);
        assert!((rel[0].uptime - 1.0).abs() < 1e-9);
        assert_eq!(rel[0].avg_ms, Some(200.0));
    }

    #[test]
    fn reliability_counts_failures() {
        // D1 regression: 1 success of 4 eligible probes = 25%, never 100%.
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 1,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        store
            .record_run(&meta, &[sample(Reachability::Reachable, Some(100))])
            .unwrap();
        for _ in 0..3 {
            store
                .record_run(&meta, &[sample(Reachability::Unreachable, None)])
                .unwrap();
        }
        let rel = store.reliability(10).unwrap();
        assert_eq!(rel.len(), 1);
        assert_eq!(rel[0].probes, 4);
        assert_eq!(rel[0].successes, 1);
        assert!((rel[0].uptime - 0.25).abs() < 1e-9);

        // 2 of 3 = 66.67%.
        let mut store = Store::open_in_memory().unwrap();
        for r in [
            Reachability::Reachable,
            Reachability::Slow,
            Reachability::Unreachable,
        ] {
            store.record_run(&meta, &[sample(r, Some(100))]).unwrap();
        }
        let rel = store.reliability(10).unwrap();
        assert!((rel[0].uptime - 2.0 / 3.0).abs() < 1e-9);
    }

    #[test]
    fn wilson_lower_bound_matches_spec_examples() {
        assert!((wilson_lower_bound(1, 1) - 0.207).abs() < 0.001);
        assert!((wilson_lower_bound(98, 100) - 0.930).abs() < 0.001);
        assert_eq!(wilson_lower_bound(0, 0), 0.0);
    }

    #[test]
    fn cancelled_and_deep_failed_are_not_successes() {
        // D13: cancelled probes are excluded from statistics entirely.
        // D3: a deep-failed probe is a failure, so with no real success the
        // bridge does not enter the Library.
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 1,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: true,
        };
        let mut deep_failed = sample(Reachability::Reachable, Some(100));
        deep_failed.deep = Some(crate::model::DeepResult {
            ok: false,
            method: "obfs4".into(),
            socks_ms: None,
            detail: "handshake failed".into(),
        });
        store
            .record_run(
                &meta,
                &[
                    deep_failed,
                    sample(Reachability::Cancelled, None),
                    sample(Reachability::Unsupported, None),
                ],
            )
            .unwrap();
        assert!(store.reliability(10).unwrap().is_empty());
        let run = &store.list_runs(10).unwrap()[0];
        assert_eq!(run.cancelled, 1);
        assert_eq!(run.unsupported, 1);
    }

    #[test]
    fn does_not_save_non_working_bridges() {
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 1,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        // A scan of one down and one unparsed bridge: the run is recorded (History), but neither
        // bridge lands in the library.
        let run = store
            .record_run(
                &meta,
                &[
                    sample(Reachability::Unreachable, None),
                    sample(Reachability::Unparsed, None),
                ],
            )
            .unwrap();
        assert!(run > 0);
        assert_eq!(store.list_runs(10).unwrap()[0].total, 2);
        assert!(store.reliability(10).unwrap().is_empty());
    }

    #[test]
    fn delete_bridge_removes_it_from_the_library() {
        let mut store = Store::open_in_memory().unwrap();
        let meta = RunMeta {
            started_unix: 1,
            source: "manual".to_string(),
            transport_filter: "all".to_string(),
            deep: false,
        };
        store
            .record_run(&meta, &[sample(Reachability::Reachable, Some(100))])
            .unwrap();
        assert_eq!(store.reliability(10).unwrap().len(), 1);

        store.delete_bridge("abc123").unwrap();
        assert!(store.reliability(10).unwrap().is_empty());
    }

    fn verify_record(
        bridge: &crate::model::Bridge,
        verdict: crate::verify::VerifyVerdict,
        ts: u64,
        session: &str,
        network: &str,
    ) -> crate::verify::VerifyRecord {
        let opts = crate::verify::VerifyOptions {
            network_label: network.into(),
            session_id: session.into(),
            run_id: "run-1".into(),
            ..Default::default()
        };
        let mut record = crate::verify::VerifyRecord::new(bridge, &opts);
        record.verdict = verdict;
        record.timestamp_unix = ts;
        record
    }

    #[test]
    fn verify_records_quarantine_selection_and_verified_lines() {
        use crate::verify::VerifyVerdict::*;
        let mut store = Store::open_in_memory().unwrap();
        assert_eq!(store.schema_version(), 4);
        let bridge = parse_bridge_line(
            "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0",
        )
        .unwrap();
        // Three real failures on "home" -> quarantined for 30 min (§9.1);
        // a cancelled record in between does not count (D13).
        for (verdict, ts) in [
            (Failed, 1_000),
            (Cancelled, 1_100),
            (Failed, 1_200),
            (Failed, 1_300),
        ] {
            let r = verify_record(&bridge, verdict, ts, "s1", "home");
            store.record_verify(&bridge.raw, &r).unwrap();
        }
        let state = store.quarantine_state(&bridge.id, "home", 1_400).unwrap();
        assert_eq!(state.consecutive_failures, 3);
        assert!(state.quarantined);
        assert_eq!(state.retry_after_unix, Some(1_300 + 1800));
        // Per-network memory: another network is not quarantined.
        assert!(
            !store
                .quarantine_state(&bridge.id, "cafe", 1_400)
                .unwrap()
                .quarantined
        );
        // Selection holds it back on home, orders it on cafe.
        let sel = store
            .select_candidates(vec![bridge.clone()], "home", 1_400, 42)
            .unwrap();
        assert!(sel.ordered.is_empty());
        assert_eq!(sel.quarantined.len(), 1);
        let sel = store
            .select_candidates(vec![bridge.clone()], "cafe", 1_400, 42)
            .unwrap();
        assert_eq!(sel.ordered.len(), 1);
        // After the retry delay it is testable again; a VERIFIED pass
        // releases quarantine and feeds S5 + verified export.
        assert!(
            !store
                .quarantine_state(&bridge.id, "home", 3_101)
                .unwrap()
                .quarantined
        );
        let r = verify_record(&bridge, Verified, 3_200, "s2", "home");
        store.record_verify(&bridge.raw, &r).unwrap();
        let state = store.quarantine_state(&bridge.id, "home", 3_300).unwrap();
        assert_eq!(state.consecutive_failures, 0);
        assert!(!state.quarantined);
        let prev = store.previous_verified(&bridge.id).unwrap();
        assert_eq!(prev.len(), 1);
        assert_eq!(prev[0].session_id, "s2");
        let lines = store.verified_lines("home").unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].verdict, "VERIFIED");
        assert_eq!(lines[0].tested_unix, 3_200);
        assert!(store.verified_lines("cafe").unwrap().is_empty());
        // Panic wipe removes verify history too.
        store.panic_wipe().unwrap();
        assert!(store.verified_lines("").unwrap().is_empty());
        assert!(store.previous_verified(&bridge.id).unwrap().is_empty());
    }

    #[test]
    fn failed_migration_rolls_back_schema_version_and_data() {
        // D11: a migration that fails mid-way must leave the database
        // exactly as it was — earlier steps in the same upgrade, the
        // version marker, and every user row.
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE bridge (id TEXT PRIMARY KEY, raw TEXT NOT NULL); \
             INSERT INTO bridge VALUES ('x', 'obfs4 1.2.3.4:443 cert=abc'); \
             PRAGMA user_version = 3;",
        )
        .unwrap();
        const STEPS: &[Migration] = &[
            Migration {
                to_version: 4,
                name: "adds a column",
                apply: |tx| add_column_if_missing(tx, "bridge", "label2", "TEXT"),
            },
            Migration {
                to_version: 5,
                name: "deliberately broken",
                apply: |tx| {
                    tx.execute_batch("ALTER TABLE bridge ADD COLUMN boom NOPE_TYPE;")?;
                    tx.execute_batch("INSERT INTO missing_table VALUES (1);")?;
                    Ok(())
                },
            },
        ];
        let err = migrate(&mut conn, 5, STEPS).unwrap_err();
        assert!(err.to_string().contains("rolled back"), "{err}");
        assert_eq!(
            user_version(&conn).unwrap(),
            3,
            "version marker rolled back"
        );
        let mut stmt = conn.prepare("PRAGMA table_info(bridge)").unwrap();
        let cols: Vec<String> = stmt
            .query_map([], |r| r.get::<_, String>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        drop(stmt);
        assert!(
            !cols.iter().any(|c| c == "label2"),
            "v4 step rolled back too: {cols:?}"
        );
        let raw: String = conn
            .query_row("SELECT raw FROM bridge WHERE id = 'x'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(raw, "obfs4 1.2.3.4:443 cert=abc", "user data preserved");
        // Retrying with only the good step succeeds and preserves data.
        migrate(&mut conn, 4, &STEPS[..1]).unwrap();
        assert_eq!(user_version(&conn).unwrap(), 4);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM bridge", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn newer_schema_is_refused_not_mangled() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE bridge (id TEXT PRIMARY KEY); \
             INSERT INTO bridge VALUES ('x'); \
             PRAGMA user_version = 99;",
        )
        .unwrap();
        assert!(migrate(&mut conn, CURRENT_SCHEMA_VERSION, MIGRATIONS).is_err());
        assert_eq!(user_version(&conn).unwrap(), 99);
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM bridge", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn migration_from_v2_file_backs_up_and_preserves_data() {
        crate::test_support::install_panic_hook();
        // Unique per run: pid + a process-wide sequence (wall-clock nanos
        // alone can collide on coarse clocks / parallel test binaries).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "bh-migrate-{}-{seq}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("bridgehop.db");
        {
            // Simulate a v2 database with user data.
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE bridge (id TEXT PRIMARY KEY, raw TEXT NOT NULL, \
                 transport TEXT NOT NULL, host TEXT, port INTEGER, fingerprint TEXT, \
                 front_host TEXT, params_json TEXT, country TEXT, asn INTEGER, \
                 as_org TEXT, first_seen INTEGER NOT NULL, last_seen INTEGER NOT NULL, \
                 source TEXT, label TEXT); \
                 INSERT INTO bridge (id, raw, transport, first_seen, last_seen) \
                 VALUES ('x', 'obfs4 1.2.3.4:443 cert=abc', 'obfs4', 1, 2); \
                 PRAGMA user_version = 2;",
            )
            .unwrap();
        }
        let store = Store::open_at(&path).unwrap();
        assert_eq!(store.schema_version(), 4);
        assert!(
            dir.join("bridgehop.db.bak-v2").is_file(),
            "pre-migration backup"
        );
        let count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM bridge", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 1, "user data preserved, never dropped");
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ai_model_persistence_toggle_and_wipe() {
        let mut store = Store::open_in_memory().unwrap();
        assert!(store.ai_enabled().unwrap(), "local AI defaults on");
        assert!(store.load_ai_model().unwrap().is_none());
        let model = crate::verify::ai::AiModel::spec_prior(1_700_000_000);
        store.save_ai_model(&model).unwrap();
        let loaded = store.load_ai_model().unwrap().expect("model stored");
        assert_eq!(loaded.weights, model.weights);
        store.set_ai_enabled(false).unwrap();
        assert!(!store.ai_enabled().unwrap());
        store.delete_ai_model().unwrap();
        assert!(store.load_ai_model().unwrap().is_none());
        // History feeds training; panic wipe removes model + settings.
        let bridge = parse_bridge_line(
            "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0",
        )
        .unwrap();
        let r = verify_record(
            &bridge,
            crate::verify::VerifyVerdict::Verified,
            1000,
            "s1",
            "home",
        );
        store.record_verify(&bridge.raw, &r).unwrap();
        assert_eq!(store.ai_history(10).unwrap().len(), 1);
        store.save_ai_model(&model).unwrap();
        store.panic_wipe().unwrap();
        assert!(store.load_ai_model().unwrap().is_none());
        assert!(store.ai_history(10).unwrap().is_empty());
        assert!(
            store.ai_enabled().unwrap(),
            "settings wiped back to default"
        );
    }
}
