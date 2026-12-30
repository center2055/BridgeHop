//! Shared application state: the cancellation handle for the in-flight scan.

use std::sync::Mutex;

use tokio_util::sync::CancellationToken;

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
        id
    }

    /// Clear the handle once a scan completes — only if it is still that
    /// scan's handle.
    pub fn finish(&self, run_id: u64) {
        if let Ok(mut guard) = self.current.lock() {
            if guard.as_ref().is_some_and(|(id, _)| *id == run_id) {
                *guard = None;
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
}
