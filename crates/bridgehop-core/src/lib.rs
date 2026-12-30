//! BridgeHop core engine.
//!
//! Everything BridgeHop does — parsing bridge lines, probing reachability, fetching
//! bridge sources, persistence, geo lookups and import/export — lives here. The Tauri
//! desktop app and the CLI are thin shells over this crate so they always share one
//! implementation.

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
