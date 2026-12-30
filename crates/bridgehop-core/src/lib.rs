//! BridgeHop core engine.
//!
//! Everything BridgeHop does — parsing bridge lines, probing reachability, fetching
//! bridge sources, persistence, geo lookups and import/export — lives here. The Tauri
//! desktop app and the CLI are thin shells over this crate so they always share one
//! implementation.

/// Test-only diagnostics: surface the failing test in CI annotations.
///
/// `cargo test` captures panic output per test and GitHub Actions only
/// shows annotations, so a red macOS job previously gave no test name at
/// all. Installing this hook (idempotent, via `Once`) makes every panic
/// also emit a `::error::` workflow command naming the thread (libtest
/// names test threads after the test) when running under GitHub Actions.
/// Locally it is a no-op beyond chaining the previous hook. Call it from
/// shared test helpers so it is installed before suspect tests run;
/// test execution order is parallel, so a dedicated "first" test cannot
/// guarantee installation.
#[cfg(test)]
pub(crate) mod test_support {
    use std::sync::Once;

    static INSTALL: Once = Once::new();

    pub(crate) fn install_panic_hook() {
        INSTALL.call_once(|| {
            if std::env::var_os("GITHUB_ACTIONS").is_none() {
                return;
            }
            let previous = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                let thread = std::thread::current();
                let name = thread.name().unwrap_or("<unnamed>");
                let payload = info
                    .payload()
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("<non-string panic payload>");
                let location = info
                    .location()
                    .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                    .unwrap_or_else(|| "<unknown location>".to_string());
                // Workflow-command escaping: % first, then CR/LF, so a
                // multi-line assertion message stays one annotation.
                let message = format!("test panic in thread '{name}' at {location}: {payload}")
                    .replace('%', "%25")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A");
                eprintln!("::error title=bridgehop-core test failure::{message}");
                previous(info);
            }));
        });
    }

    #[test]
    fn panic_hook_install_is_idempotent() {
        install_panic_hook();
        install_panic_hook();
    }
}

pub mod capability;
pub mod diagnose;
pub mod error;
pub mod io;
pub mod model;
pub mod parse;
pub mod paths;
pub mod redact;
pub mod scan;
pub mod sources;
pub mod store;
pub mod verify;

pub use error::{Error, Result};
pub use io::{export_with_report, ExportReport};
pub use model::{
    Bridge, Endpoint, FrontTarget, Reachability, ScanResult, Transport, Verdict, SLOW_THRESHOLD_MS,
};
pub use parse::{parse_bridge_line, parse_bridge_lines};
pub use scan::{probe_bridge, scan as scan_bridges, ScanOptions};
