//! Tier T3: deep verification by launching real pluggable-transport clients.
//!
//! Desktop-only and gated behind the `deep-verify` feature. Supports
//! obfs4, snowflake, meek_lite/meek/meek-azure and webtunnel via CMETHOD
//! discovery against lyrebird (or the dedicated snowflake/meek client);
//! anything else — or no suitable binary installed — is a typed
//! `unsupported:` result, never a fake handshake (D8).

mod pt;
mod socks;

pub use pt::{deep_verify, obfs4_available, pt_dir};
