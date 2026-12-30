//! Tauri command handlers bridging the front end to `bridgehop-core`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bridgehop_core::io::{export, ExportFormat};
use bridgehop_core::sources::{self, FetchResult, Selection};
use bridgehop_core::store::{Reliability, RunMeta, RunSummary, Store};
use bridgehop_core::{parse_bridge_lines, scan_bridges, ScanOptions, ScanResult};
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, State};
use tauri_plugin_opener::OpenerExt;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::state::AppState;

/// Scan parameters sent from the UI.
#[derive(Debug, Deserialize)]
pub struct ScanRequest {
    pub lines: Vec<String>,
    pub workers: usize,
    pub timeout_ms: u64,
    #[serde(default)]
    pub deep: bool,
    /// Explicit consent to scan the whole list, lifting T11 safety caps.
    #[serde(default)]
    pub full_scan: bool,
    /// Optional label for where these bridges came from (e.g. a source URL or "manual").
    #[serde(default)]
    pub source: Option<String>,
}

/// `scan-progress` event payload: run id + result (D9 reconciliation —
/// the UI drops events from any run but the current one).
#[derive(Debug, Clone, Serialize)]
pub struct ScanProgressEvent {
    pub run_id: u64,
    pub result: ScanResult,
}

/// `scan-started` / `scan-done` payload.
#[derive(Debug, Clone, Serialize)]
pub struct ScanRunEvent {
    pub run_id: u64,
    pub count: usize,
}

/// Parse and scan the supplied bridge lines, streaming each result as a `scan-progress` event
/// and returning the full set when finished.
#[tauri::command]
pub async fn start_scan(
    app: AppHandle,
    state: State<'_, AppState>,
    request: ScanRequest,
) -> Result<Vec<ScanResult>, String> {
    let bridges = parse_bridge_lines(request.lines.iter().map(String::as_str));
    let options = ScanOptions {
        workers: request.workers,
        timeout: Duration::from_millis(request.timeout_ms),
        deep: request.deep,
        full_scan_consent: request.full_scan,
        ..ScanOptions::default()
    };
    let started_unix = unix_now();
    let source = request.source.unwrap_or_else(|| "manual".to_string());
    let deep = request.deep;

    let cancel = CancellationToken::new();
    let run_id = state.begin(cancel.clone());
    let _ = app.emit(
        "scan-started",
        ScanRunEvent {
            run_id,
            count: bridges.len(),
        },
    );

    let (tx, mut rx) = mpsc::channel::<ScanResult>(64);
    let emitter = app.clone();
    let snapshot = state.snapshot_handle();
    let forward = tokio::spawn(async move {
        while let Some(result) = rx.recv().await {
            // Record into the mount-restore snapshot as results stream
            // (only for this run; stale runs are dropped, D9).
            if let Ok(mut guard) = snapshot.lock() {
                if guard.run_id == run_id && guard.running {
                    guard.results.push(result.clone());
                }
            }
            let _ = emitter.emit("scan-progress", ScanProgressEvent { run_id, result });
        }
    });

    let results = scan_bridges(bridges, options, tx, cancel).await;
    let _ = forward.await;
    state.finish(run_id);

    // Persist the run (best-effort; never fail the scan because storage hiccuped).
    if !results.is_empty() {
        let to_store = results.clone();
        let _ = tokio::task::spawn_blocking(move || {
            if let Ok(mut store) = Store::open() {
                let meta = RunMeta {
                    started_unix,
                    source,
                    transport_filter: String::new(),
                    deep,
                };
                if let Err(e) = store.record_run(&meta, &to_store) {
                    eprintln!("warning: could not record scan history: {e}");
                }
            }
        })
        .await;
    }

    let _ = app.emit(
        "scan-done",
        ScanRunEvent {
            run_id,
            count: results.len(),
        },
    );
    Ok(results)
}

/// Latest scan snapshot for UI mount-restore (D9).
#[tauri::command]
pub fn scan_state(state: State<'_, AppState>) -> crate::state::ScanSnapshot {
    state.snapshot()
}

/// Cancel the in-flight scan, if any.
#[tauri::command]
pub fn cancel_scan(state: State<'_, AppState>) {
    state.cancel();
}

/// Fetch bridge lines from a source (collector mirror or built-in defaults).
#[tauri::command]
pub async fn fetch_bridges(selection: Selection) -> Result<FetchResult, String> {
    let client = sources::http_client();
    sources::fetch_with_cache(&selection, &client)
        .await
        .map_err(|err| err.to_string())
}

/// List recent scan runs (newest first).
#[tauri::command]
pub async fn list_runs(limit: usize) -> Result<Vec<RunSummary>, String> {
    tokio::task::spawn_blocking(move || {
        let store = Store::open().map_err(|e| e.to_string())?;
        store.list_runs(limit).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Per-bridge reliability leaderboard across all recorded scans.
#[tauri::command]
pub async fn reliability(limit: usize) -> Result<Vec<Reliability>, String> {
    tokio::task::spawn_blocking(move || {
        let store = Store::open().map_err(|e| e.to_string())?;
        store.reliability(limit).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Delete all recorded scan history (runs, results, reliability), clearing the Library.
#[tauri::command]
pub async fn clear_history() -> Result<(), String> {
    tokio::task::spawn_blocking(|| {
        let mut store = Store::open().map_err(|e| e.to_string())?;
        store.clear().map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Remove a single bridge (and its recorded results) from the Library.
#[tauri::command]
pub async fn delete_bridge(id: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let mut store = Store::open().map_err(|e| e.to_string())?;
        store.delete_bridge(&id).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Render bridge lines in the requested export format (plain / torrc / json).
#[tauri::command]
pub fn export_bridges(lines: Vec<String>, format: ExportFormat) -> String {
    export(&lines, format)
}

/// Prompt for a save location with a native dialog and write `contents` there. Returns the chosen
/// path, or `None` if the user cancelled.
#[cfg(desktop)]
#[tauri::command]
pub async fn save_text_file(name: String, contents: String) -> Result<Option<String>, String> {
    let chosen = tokio::task::spawn_blocking(move || {
        rfd::FileDialog::new()
            .set_file_name(&name)
            .add_filter("Text", &["txt"])
            .add_filter("JSON", &["json"])
            .add_filter("torrc", &["torrc"])
            .add_filter("All files", &["*"])
            .save_file()
    })
    .await
    .map_err(|err| err.to_string())?;

    match chosen {
        Some(path) => {
            std::fs::write(&path, contents).map_err(|err| err.to_string())?;
            Ok(Some(path.display().to_string()))
        }
        None => Ok(None),
    }
}

/// Mobile has no native save dialog; the UI hides export there. Return a clear error if invoked.
#[cfg(not(desktop))]
#[tauri::command]
pub async fn save_text_file(_name: String, _contents: String) -> Result<Option<String>, String> {
    Err("Saving to a file isn't supported on this platform yet.".to_string())
}

/// What import normalisation changed (D15): the UI shows this summary so a
/// pasted/file list is never silently rewritten — Persian digits, invisible
/// bidi/zero-width marks, Telegram backticks, fullwidth punctuation, torrc
/// `Bridge ` prefixes, duplicates and skipped blank/comment lines are all
/// counted against the original text.
#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub lines: Vec<String>,
    /// Non-blank input lines considered (plain/torrc only; = lines for JSON).
    pub total: usize,
    /// Imported lines whose text differs from the original line.
    pub changed: usize,
    pub duplicates_removed: usize,
    /// Blank/comment/unparseable-as-bridge lines dropped.
    pub skipped: usize,
    pub digits_converted: usize,
    pub invisible_removed: usize,
    pub punctuation_fixed: usize,
    pub bridge_prefix_removed: usize,
    pub whitespace_fixed: usize,
    /// JSON exports carry already-normalised raws; per-line diffs are not
    /// reconstructable, so the counts above stay zero and the UI says so.
    pub json: bool,
}

/// Build the D15 report for imported file content (pure; unit-tested).
pub fn import_report(content: &str) -> ImportReport {
    let bridges = bridgehop_core::io::import(content);
    let lines: Vec<String> = bridges.iter().map(|b| b.raw.clone()).collect();
    let trimmed = content.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return ImportReport {
            total: lines.len(),
            lines,
            json: true,
            ..Default::default()
        };
    }
    let mut report = ImportReport {
        lines,
        ..Default::default()
    };
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let mut seen = std::collections::HashSet::new();
    let mut parsed = 0usize;
    for raw_line in normalized.lines() {
        let Some(bridge) = bridgehop_core::parse_bridge_line(raw_line) else {
            report.skipped += 1;
            continue;
        };
        report.total += 1;
        parsed += 1;
        if !seen.insert(bridge.id.clone()) {
            continue; // duplicate: counted below, not double-counted as changed
        }
        if bridge.raw != raw_line {
            report.changed += 1;
        }
        let has = |pred: &dyn Fn(char) -> bool| raw_line.chars().any(pred);
        if has(&|c| {
            ('\u{06f0}'..='\u{06f9}').contains(&c) || ('\u{0660}'..='\u{0669}').contains(&c)
        }) {
            report.digits_converted += 1;
        }
        if has(&|c| {
            c == '`'
                || c == '\u{feff}'
                || ('\u{200b}'..='\u{200f}').contains(&c)
                || ('\u{202a}'..='\u{202e}').contains(&c)
                || ('\u{2066}'..='\u{2069}').contains(&c)
                || c == '\u{00ad}'
        }) {
            report.invisible_removed += 1;
        }
        if has(&|c| c == '\u{ff1a}' || c == '\u{ff1d}') {
            report.punctuation_fixed += 1;
        }
        if raw_line
            .trim_start()
            .get(..7)
            .is_some_and(|h| h.eq_ignore_ascii_case("Bridge "))
        {
            report.bridge_prefix_removed += 1;
        }
        if raw_line.trim() != raw_line
            || has(&|c| c == '\t' || c == '\u{00a0}')
            || raw_line.contains("  ")
        {
            report.whitespace_fixed += 1;
        }
    }
    report.duplicates_removed = parsed.saturating_sub(report.lines.len());
    report
}

/// Open a file picker, read the chosen file, and parse bridge lines from it (plain, torrc, or
/// JSON exported by BridgeHop). Returns the parsed lines plus the D15
/// normalisation-diff summary, or `None` if the user cancelled.
#[cfg(desktop)]
#[tauri::command]
pub async fn import_bridges_file() -> Result<Option<ImportReport>, String> {
    let chosen = tokio::task::spawn_blocking(|| {
        rfd::FileDialog::new()
            .add_filter("Bridge lists", &["txt", "json", "torrc"])
            .add_filter("All files", &["*"])
            .pick_file()
    })
    .await
    .map_err(|err| err.to_string())?;

    match chosen {
        Some(path) => {
            let content = std::fs::read_to_string(&path).map_err(|err| err.to_string())?;
            Ok(Some(import_report(&content)))
        }
        None => Ok(None),
    }
}

/// Mobile has no native file picker; the UI hides import there. Return a clear error if invoked.
#[cfg(not(desktop))]
#[tauri::command]
pub async fn import_bridges_file() -> Result<Option<ImportReport>, String> {
    Err("Importing from a file isn't supported on this platform yet.".to_string())
}

/// Render a bridge line (or any text) as an SVG QR code for sharing.
#[tauri::command]
pub fn qr_svg(text: String) -> Result<String, String> {
    bridgehop_core::io::qr_svg(&text).map_err(|err| err.to_string())
}

/// Encode a bridge line as a SlipNet `slipnet://` config URI for import into SlipNet.
#[tauri::command]
pub fn slipnet_uri(line: String) -> Result<String, String> {
    bridgehop_core::io::to_slipnet_uri(&line)
        .ok_or_else(|| "could not parse bridge line".to_string())
}

/// obfs4 / pluggable-transport availability for deep verify.
#[derive(serde::Serialize)]
pub struct DeepStatus {
    pub available: bool,
    pub pt_dir: String,
}

/// Whether an obfs4 client is installed, and where BridgeHop looks for PT binaries (desktop only).
#[cfg(desktop)]
#[tauri::command]
pub fn deep_status() -> DeepStatus {
    DeepStatus {
        available: bridgehop_core::scan::deep::obfs4_available(),
        pt_dir: bridgehop_core::scan::deep::pt_dir().display().to_string(),
    }
}

/// Deep verify spawns native PT clients, which mobile sandboxes forbid: always report unavailable.
#[cfg(not(desktop))]
#[tauri::command]
pub fn deep_status() -> DeepStatus {
    DeepStatus {
        available: false,
        pt_dir: String::new(),
    }
}

/// Open a URL (or path) with the OS default handler, via the opener plugin — no console flash on
/// Windows, and works on Android.
#[tauri::command]
pub fn open_external(app: AppHandle, target: String) -> Result<(), String> {
    // D20: only ever hand https URLs to the OS handler — never file:, custom
    // schemes, or control-character smuggling from bridge/source data.
    let valid = target.starts_with("https://")
        && target.len() > "https://".len()
        && !target.chars().any(|c| c.is_control() || c.is_whitespace());
    if !valid {
        return Err("refusing to open non-https URL".to_string());
    }
    app.opener()
        .open_url(target, None::<&str>)
        .map_err(|e| e.to_string())
}

/// Create the pluggable-transport directory (if needed) and reveal it in the file manager.
#[cfg(desktop)]
#[tauri::command]
pub fn open_pt_dir(app: AppHandle) -> Result<(), String> {
    let dir = bridgehop_core::scan::deep::pt_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    app.opener()
        .open_path(dir.display().to_string(), None::<&str>)
        .map_err(|e| e.to_string())
}

/// No pluggable-transport directory on mobile (deep verify is desktop-only).
#[cfg(not(desktop))]
#[tauri::command]
pub fn open_pt_dir() -> Result<(), String> {
    Err("Deep verify isn't available on this platform.".to_string())
}

/// Real-verification parameters sent from the UI (SPEC §13).
#[derive(Debug, Deserialize)]
pub struct VerifyRequest {
    pub lines: Vec<String>,
    /// Explicit consent to lift the §10 safety caps.
    #[serde(default)]
    pub full_scan: bool,
    #[serde(default)]
    pub network_label: String,
    #[serde(default)]
    pub vpn: bool,
    /// A25 multi-round S4 (default 3, clamped 1..=5).
    #[serde(default = "default_rounds")]
    pub rounds: u32,
    /// A29 dynamic local-AI ordering + online learning (default on;
    /// local only, user can disable in the AI card).
    #[serde(default = "default_true")]
    pub ai: bool,
}

fn default_rounds() -> u32 {
    3
}

fn default_true() -> bool {
    true
}

/// Run isolated-Tor verification (S3+S4) over the supplied lines with
/// §10 safety caps, streaming each record as a `verify-progress` event.
/// Reuses the run-id cancel registry (D9); records persist to the store
/// with S5 promotion and quarantine-aware candidate ordering (§9.1).
/// Desktop only: mobile sandboxes forbid spawning tor/PT clients.
#[cfg(desktop)]
#[tauri::command]
pub async fn start_verify(
    app: AppHandle,
    state: State<'_, AppState>,
    request: VerifyRequest,
) -> Result<Vec<bridgehop_core::verify::VerifyRecord>, String> {
    use bridgehop_core::verify::engine::verify_bridge;
    use bridgehop_core::verify::VerifyOptions;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let bridges = parse_bridge_lines(request.lines.iter().map(String::as_str));
    if bridges.is_empty() {
        return Err("no bridge lines found".to_string());
    }
    let full_scan = request.full_scan;
    let cap = if full_scan { usize::MAX } else { 12 };
    let network_label = request.network_label.clone();

    // Candidate ordering + quarantine from store memory (best-effort).
    let bridges = {
        let label = network_label.clone();
        tokio::task::spawn_blocking(move || {
            let ordered = Store::open().ok().and_then(|store| {
                store
                    .select_candidates(
                        bridges.clone(),
                        &label,
                        unix_now(),
                        unix_now() ^ (std::process::id() as u64),
                    )
                    .ok()
                    .map(|sel| sel.ordered)
            });
            ordered.unwrap_or(bridges)
        })
        .await
        .map_err(|e| e.to_string())?
    };
    let candidates: Vec<_> = bridges.iter().take(cap).cloned().collect();
    let raw_by_id: std::collections::HashMap<String, String> = bridges
        .iter()
        .map(|b| (b.id.clone(), b.raw.clone()))
        .collect();

    let cancel = CancellationToken::new();
    let run_id = state.begin(cancel.clone());
    let opts = VerifyOptions {
        network_label: network_label.clone(),
        vpn_detected: request.vpn,
        run_id: format!("verify-{}", unix_now()),
        session_id: format!("session-{}-{}", unix_now(), std::process::id()),
        rounds: request.rounds.clamp(1, 5),
        ..Default::default()
    };
    // A29 dynamic live ordering when AI is on: batches of <=2,
    // online learning after each result, remaining pool re-ranked,
    // budgets adapted inside caps. Tested count stays <= cap.
    let ai_dynamic = request.ai
        && Store::open()
            .ok()
            .and_then(|s| s.ai_enabled().ok())
            .unwrap_or(false);
    let mut dynamic_records: Option<Vec<bridgehop_core::verify::VerifyRecord>> = None;
    if ai_dynamic {
        use bridgehop_core::verify::ai::{adapt_budgets, AiModel, FeatureContext, LiveOrdering};
        let model = Store::open()
            .ok()
            .and_then(|s| s.load_ai_model().ok().flatten())
            .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
        let pool: Vec<_> = bridges
            .iter()
            .map(|b| {
                (
                    b.clone(),
                    FeatureContext {
                        network_label: network_label.clone(),
                        hour_of_day: ((unix_now() / 3600) % 24) as f64,
                        ..Default::default()
                    },
                    false,
                )
            })
            .collect();
        let mut live = LiveOrdering::new(model, pool, cap.min(12), if full_scan { 0 } else { 3 });
        let mut records = Vec::new();
        let mut recent_first_byte: Vec<u64> = Vec::new();
        let mut recent_failures = 0usize;
        loop {
            if cancel.is_cancelled() {
                break;
            }
            let base =
                bridgehop_core::verify::Timeouts::for_transport(&bridgehop_core::Transport::Obfs4);
            let ceiling = bridgehop_core::verify::Timeouts::for_transport(
                &bridgehop_core::Transport::Snowflake,
            );
            let budgets = adapt_budgets(
                &base,
                &ceiling,
                2,
                &recent_first_byte,
                recent_failures,
                records.len(),
            );
            let batch = live.next_batch(budgets.concurrency);
            if batch.is_empty() {
                break;
            }
            let mut join = tokio::task::JoinSet::new();
            for bridge in batch {
                let mut opts = opts.clone();
                let b_base = bridgehop_core::verify::Timeouts::for_transport(&bridge.transport);
                opts.timeouts = Some(
                    adapt_budgets(
                        &b_base,
                        &ceiling,
                        2,
                        &recent_first_byte,
                        recent_failures,
                        records.len(),
                    )
                    .timeouts(),
                );
                let cancel = cancel.clone();
                let app = app.clone();
                join.spawn(async move {
                    let record = verify_bridge(&bridge, &opts, &cancel).await;
                    let _ = app.emit("verify-progress", &record);
                    (bridge, record)
                });
            }
            while let Some(done) = join.join_next().await {
                if let Ok((bridge, record)) = done {
                    if let Some(ms) = record.first_byte_ms {
                        recent_first_byte.push(ms);
                    }
                    if !record.verdict.is_verified() {
                        recent_failures += 1;
                    }
                    live.observe(&bridge, &record);
                    records.push(record);
                }
            }
            // Persist online-updated model after every batch.
            if let Ok(mut store) = Store::open() {
                let _ = store.save_ai_model(&live.model);
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        dynamic_records = Some(records);
    }
    let semaphore = Arc::new(tokio::sync::Semaphore::new(2));
    let verified = Arc::new(AtomicUsize::new(0));
    let mut join = tokio::task::JoinSet::new();
    let static_candidates: Vec<_> = if dynamic_records.is_some() {
        Vec::new()
    } else {
        candidates
    };
    for (i, bridge) in static_candidates.into_iter().enumerate() {
        let opts = opts.clone();
        let cancel = cancel.clone();
        let semaphore = semaphore.clone();
        let verified = verified.clone();
        let app = app.clone();
        join.spawn(async move {
            let _permit = semaphore.acquire().await.ok()?;
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            if !full_scan && verified.load(Ordering::Relaxed) >= 3 {
                return None;
            }
            let record = verify_bridge(&bridge, &opts, &cancel).await;
            if record.verdict.is_verified() {
                verified.fetch_add(1, Ordering::Relaxed);
            }
            let _ = app.emit("verify-progress", &record);
            Some(record)
        });
    }
    let mut records = dynamic_records.unwrap_or_default();
    while let Some(done) = join.join_next().await {
        if let Ok(Some(record)) = done {
            records.push(record);
        }
    }
    state.finish(run_id);

    // Persist with S5 promotion (best-effort; never fail the run).
    let mut records = records;
    let to_store = records.clone();
    let ai_dynamic_persist = ai_dynamic;
    let promoted = tokio::task::spawn_blocking(move || {
        let ai_dynamic = ai_dynamic_persist;
        let mut records = to_store;
        if let Ok(mut store) = Store::open() {
            for record in records.iter_mut() {
                if record.verdict.is_verified() {
                    if let Ok(previous) = store.previous_verified(&record.bridge_id) {
                        bridgehop_core::verify::advanced::promote_to_stable(record, &previous);
                    }
                }
                if let Some(raw) = raw_by_id.get(&record.bridge_id) {
                    let _ = store.record_verify(raw, record);
                    // A29 online learning after every result (the
                    // dynamic path already learned live).
                    if !ai_dynamic {
                        ai_online_learn(&mut store, raw, record);
                    }
                }
            }
        }
        records
    })
    .await
    .map_err(|e| e.to_string())?;
    records = promoted;
    let _ = app.emit("verify-done", records.len());
    Ok(records)
}

#[cfg(not(desktop))]
#[tauri::command]
pub async fn start_verify(
    _app: AppHandle,
    _state: State<'_, AppState>,
    _request: VerifyRequest,
) -> Result<Vec<bridgehop_core::verify::VerifyRecord>, String> {
    Err("Real verification spawns tor/lyrebird and is desktop-only on this platform.".to_string())
}

/// Doctor: what this machine can actually run (A12).
#[tauri::command]
pub fn doctor() -> bridgehop_core::verify::engine::DoctorReport {
    bridgehop_core::verify::engine::doctor(&bridgehop_core::verify::VerifyOptions::default())
}

/// VERIFIED/STABLE lines only, with test time and network label (§13).
#[tauri::command]
pub async fn verified_lines(
    network_label: String,
) -> Result<Vec<bridgehop_core::store::VerifiedLine>, String> {
    tokio::task::spawn_blocking(move || {
        let store = Store::open().map_err(|e| e.to_string())?;
        store
            .verified_lines(&network_label)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod import_report_tests {
    use super::import_report;

    #[test]
    fn counts_what_normalisation_changed() {
        // Persian digits + fullwidth colon, torrc prefix, a duplicate, a
        // comment and a blank line: every change must be accounted for (D15).
        let content = "# comment\n\
            Bridge obfs4 1.2.3.4\u{ff1a}443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0\n\
            obfs4 \u{06f1}.\u{06f2}.\u{06f3}.\u{06f4}:\u{06f4}\u{06f4}\u{06f3} A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0\n\
            obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0\n\n";
        let r = import_report(content);
        assert_eq!(r.lines.len(), 1, "duplicates collapse to one bridge");
        assert_eq!(r.total, 3);
        assert_eq!(r.duplicates_removed, 2);
        assert_eq!(r.skipped, 2, "comment + blank");
        assert_eq!(r.bridge_prefix_removed, 1);
        assert_eq!(r.punctuation_fixed, 1);
        assert!(r.changed >= 1);
        assert!(!r.json);
    }

    #[test]
    fn clean_import_reports_no_changes_and_json_is_labelled() {
        let clean =
            "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0\n";
        let r = import_report(clean);
        assert_eq!((r.changed, r.duplicates_removed, r.skipped), (0, 0, 0));
        let r = import_report("{\"bridges\": []}");
        assert!(r.json);
    }
}

/// A29 online learning after every verify result (shared shape with
/// the CLI): one incremental update, persisted immediately.
fn ai_online_learn(store: &mut Store, raw: &str, record: &bridgehop_core::verify::VerifyRecord) {
    use bridgehop_core::verify::ai::{
        extract_features, online_update, sample_label, AiModel, AiSample, FeatureContext,
    };
    if !store.ai_enabled().unwrap_or(false) {
        return;
    }
    let Some(label) = sample_label(record) else {
        return;
    };
    let Some(bridge) = bridgehop_core::parse_bridge_line(raw) else {
        return;
    };
    let mut model = store
        .load_ai_model()
        .ok()
        .flatten()
        .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
    let ctx = FeatureContext {
        network_label: record.network_label.clone(),
        hour_of_day: ((record.timestamp_unix / 3600) % 24) as f64,
        ..Default::default()
    };
    let sample = AiSample {
        bridge_id: bridge.id.clone(),
        transport: bridge.transport.token().to_string(),
        network_label: record.network_label.clone(),
        timestamp_unix: record.timestamp_unix,
        features: extract_features(&bridge, &ctx),
        label,
    };
    online_update(&mut model, &sample);
    let _ = store.save_ai_model(&model);
}

/// Local AI status for the Verify page card (A21/A29).
#[derive(Debug, Clone, Serialize)]
pub struct AiStatus {
    pub enabled: bool,
    pub basis: String,
    pub sample_count: usize,
    pub online_updates: u64,
    pub accuracy: Option<f64>,
    pub auc: Option<f64>,
    pub calibration_error: Option<f64>,
    pub trained_unix: Option<u64>,
    pub exploration: f64,
    pub drift_needs_retrain: bool,
}

fn ai_status_of(store: &Store) -> AiStatus {
    use bridgehop_core::verify::ai::{build_samples, drift_report, exploration_rate};
    let enabled = store.ai_enabled().unwrap_or(true);
    let model = store.load_ai_model().ok().flatten();
    let history = store.ai_history(5000).unwrap_or_default();
    let samples = build_samples(&history, 0.5);
    let drift = model.as_ref().map(|m| drift_report(m, &samples, 60));
    AiStatus {
        enabled,
        basis: model
            .as_ref()
            .map(|m| m.basis.clone())
            .unwrap_or_else(|| "spec_prior".into()),
        sample_count: samples.len(),
        online_updates: model.as_ref().map(|m| m.online_updates).unwrap_or(0),
        accuracy: model
            .as_ref()
            .and_then(|m| m.metrics.as_ref().map(|x| x.accuracy)),
        auc: model
            .as_ref()
            .and_then(|m| m.metrics.as_ref().map(|x| x.auc)),
        calibration_error: model
            .as_ref()
            .and_then(|m| m.metrics.as_ref().map(|x| x.calibration_error)),
        trained_unix: model.as_ref().map(|m| m.trained_unix),
        exploration: model
            .as_ref()
            .map(|m| exploration_rate(m, drift.as_ref().and_then(|d| d.recent_accuracy)))
            .unwrap_or(0.5),
        drift_needs_retrain: drift.map(|d| d.needs_retrain).unwrap_or(false),
    }
}

#[tauri::command]
pub async fn ai_status() -> Result<AiStatus, String> {
    tokio::task::spawn_blocking(move || {
        let store = Store::open().map_err(|e| e.to_string())?;
        Ok(ai_status_of(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Manual batch retrain with rollback protection (A29). Online
/// learning already runs automatically; this is the deep refresh.
#[tauri::command]
pub async fn ai_train() -> Result<AiStatus, String> {
    tokio::task::spawn_blocking(move || {
        use bridgehop_core::verify::ai::{build_samples, refresh_or_rollback, AiModel};
        let mut store = Store::open().map_err(|e| e.to_string())?;
        if !store.ai_enabled().map_err(|e| e.to_string())? {
            return Err("local AI is disabled".to_string());
        }
        let history = store.ai_history(5000).map_err(|e| e.to_string())?;
        let samples = build_samples(&history, 0.5);
        let current = store
            .load_ai_model()
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
        let (model, _action) = refresh_or_rollback(&current, &samples, unix_now());
        store.save_ai_model(&model).map_err(|e| e.to_string())?;
        Ok(ai_status_of(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Enable/disable local AI. Disabling wipes the stored model.
#[tauri::command]
pub async fn ai_set_enabled(enabled: bool) -> Result<AiStatus, String> {
    tokio::task::spawn_blocking(move || {
        let mut store = Store::open().map_err(|e| e.to_string())?;
        store.set_ai_enabled(enabled).map_err(|e| e.to_string())?;
        if !enabled {
            store.delete_ai_model().map_err(|e| e.to_string())?;
        }
        Ok(ai_status_of(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Wipe the local AI model only (history untouched).
#[tauri::command]
pub async fn ai_wipe() -> Result<AiStatus, String> {
    tokio::task::spawn_blocking(move || {
        let mut store = Store::open().map_err(|e| e.to_string())?;
        store.delete_ai_model().map_err(|e| e.to_string())?;
        Ok(ai_status_of(&store))
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Explain local-AI predictions for pasted bridge lines (A24): pure
/// on-device inference, no network traffic, prediction is never a
/// verdict. Feature keys are translated by the UI (`verify.feature.*`).
#[tauri::command]
pub async fn ai_explain(
    lines: Vec<String>,
    network_label: String,
) -> Result<Vec<bridgehop_core::verify::ai::AiPrediction>, String> {
    tokio::task::spawn_blocking(move || {
        use bridgehop_core::verify::ai::{AiModel, FeatureContext};
        let store = Store::open().map_err(|e| e.to_string())?;
        if !store.ai_enabled().map_err(|e| e.to_string())? {
            return Err("local AI is disabled".to_string());
        }
        let bridges = parse_bridge_lines(lines.iter().map(String::as_str));
        if bridges.is_empty() {
            return Err("no bridge lines found in input".to_string());
        }
        let model = store
            .load_ai_model()
            .map_err(|e| e.to_string())?
            .unwrap_or_else(|| AiModel::spec_prior(unix_now()));
        let history = store.ai_history(2000).map_err(|e| e.to_string())?;
        let predictions = bridges
            .iter()
            .map(|bridge| {
                let mut ctx = FeatureContext {
                    hour_of_day: ((unix_now() / 3600) % 24) as f64,
                    network_label: network_label.clone(),
                    ..Default::default()
                };
                for (past, record) in &history {
                    if past.id != bridge.id
                        || !record.representative
                        || record.verdict == bridgehop_core::verify::VerifyVerdict::Cancelled
                    {
                        continue;
                    }
                    ctx.past_attempts += 1;
                    if record.verdict.is_verified() {
                        ctx.past_successes += 1;
                    }
                    if record.bootstrap_percent >= 100 {
                        ctx.past_bootstraps += 1;
                    }
                    if !network_label.is_empty() && record.network_label == network_label {
                        ctx.network_match = true;
                    }
                }
                model.predict(bridge, &ctx)
            })
            .collect();
        Ok(predictions)
    })
    .await
    .map_err(|e| e.to_string())?
}
