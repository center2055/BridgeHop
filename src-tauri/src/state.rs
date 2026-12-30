//! Shared application state: the cancellation handle for the in-flight scan.

use std::sync::{Arc, Mutex};

use bridgehop_core::ScanResult;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

/// Snapshot of the latest scan for UI mount-restore (D9): after
/// navigating away and back, the page reconciles with this instead of
/// guessing — `running` says whether Stop must be shown, `run_id`
/// identifies which progress events belong to this scan, and `results`
/// is everything streamed so far.
#[derive(Debug, Clone, Default, Serialize)]
pub struct ScanSnapshot {
    pub run_id: u64,
    pub running: bool,
    pub results: Vec<ScanResult>,
}

/// Tracks the currently running scan so it can be cancelled from the UI.
///
/// Each scan gets a monotonically increasing run id (spec D9): a finishing
/// scan may only clear the handle if it is still *its* handle, so an old
/// scan completing late can never clear a newer scan's cancel token and
/// leave the UI's Stop button dead.
#[derive(Default)]
pub struct AppState {
    current: Mutex<Option<(u64, CancellationToken)>>,
    next_id: Mutex<u64>,
    snapshot: Arc<Mutex<ScanSnapshot>>,
}

impl AppState {
    /// Register a new scan, cancelling any previous one still running.
    /// Returns the run id the caller must pass to [`AppState::finish`].
    pub fn begin(&self, token: CancellationToken) -> u64 {
        let id = {
            let mut next = self.next_id.lock().unwrap_or_else(|e| e.into_inner());
            *next += 1;
            *next
        };
        if let Ok(mut guard) = self.current.lock() {
            if let Some((_, previous)) = guard.replace((id, token)) {
                previous.cancel();
            }
        }
        if let Ok(mut snapshot) = self.snapshot.lock() {
            *snapshot = ScanSnapshot {
                run_id: id,
                running: true,
                results: Vec::new(),
            };
        }
        id
    }

    /// Record one streamed result into the snapshot (only for the
    /// current run; a late result from an old scan is dropped, D9).
    pub fn record_result(&self, run_id: u64, result: ScanResult) {
        if let Ok(mut snapshot) = self.snapshot.lock() {
            if snapshot.run_id == run_id && snapshot.running {
                snapshot.results.push(result);
            }
        }
    }

    /// Cloneable handle to the snapshot store, for the streaming
    /// forwarder task that records results as they arrive.
    pub fn snapshot_handle(&self) -> Arc<Mutex<ScanSnapshot>> {
        Arc::clone(&self.snapshot)
    }

    /// Current snapshot for UI mount-restore.
    pub fn snapshot(&self) -> ScanSnapshot {
        self.snapshot
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_default()
    }

    /// Clear the handle once a scan completes — only if it is still that
    /// scan's handle.
    pub fn finish(&self, run_id: u64) {
        if let Ok(mut guard) = self.current.lock() {
            if guard.as_ref().is_some_and(|(id, _)| *id == run_id) {
                *guard = None;
            }
        }
        if let Ok(mut snapshot) = self.snapshot.lock() {
            if snapshot.run_id == run_id {
                snapshot.running = false;
            }
        }
    }

    /// Cancel the in-flight scan, if any.
    pub fn cancel(&self) {
        if let Ok(guard) = self.current.lock() {
            if let Some((_, token)) = guard.as_ref() {
                token.cancel();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_scan_finish_does_not_clear_new_scan_token() {
        // D9 regression.
        let state = AppState::default();
        let old = CancellationToken::new();
        let old_id = state.begin(old.clone());
        let new = CancellationToken::new();
        let new_id = state.begin(new.clone());
        assert!(old.is_cancelled(), "begin cancels the previous scan");
        state.finish(old_id); // old scan completes late
        state.cancel();
        assert!(
            new.is_cancelled(),
            "Stop must still reach the new scan after the old one finishes"
        );
        state.finish(new_id);
    }

    #[test]
    fn snapshot_reconciles_mount_restore_and_drops_stale_results() {
        // D9 mount-restore: snapshot carries run id + running + results;
        // a late result from an old run never enters the new snapshot.
        let state = AppState::default();
        let old_id = state.begin(CancellationToken::new());
        let new_id = state.begin(CancellationToken::new());
        let result = |host: &str| ScanResult {
            bridge_id: host.to_string(),
            raw: format!("obfs4 {host}:443 cert=abc iat-mode=0"),
            transport: bridgehop_core::Transport::Obfs4,
            probed_host: host.to_string(),
            probed_port: 443,
            ping_ms: Some(10),
            reachability: bridgehop_core::Reachability::Reachable,
            detail: String::new(),
            deep: None,
            geo: None,
        };
        state.record_result(old_id, result("10.0.0.1"));
        state.record_result(new_id, result("10.0.0.2"));
        let snapshot = state.snapshot();
        assert_eq!(snapshot.run_id, new_id);
        assert!(snapshot.running);
        assert_eq!(snapshot.results.len(), 1);
        assert_eq!(snapshot.results[0].probed_host, "10.0.0.2");
        state.finish(old_id);
        assert!(state.snapshot().running, "old finish must not stop new run");
        state.finish(new_id);
        assert!(!state.snapshot().running);
        assert_eq!(state.snapshot().results.len(), 1, "results survive finish");
    }
}
