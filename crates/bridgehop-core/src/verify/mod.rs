//! Isolated-Tor verification engine (SPEC §7): S0–S5 stages, typed failure
//! codes, verdict computed from evidence — never set by hand.
//!
//! Honesty rules enforced by construction:
//! - `VERIFIED` is earned only by a passed S4 data stage (real bytes over a
//!   circuit through one isolated tor using exactly this one bridge).
//! - SOCKS success, TCP reachability, a TLS handshake, an HTTP 101 or a
//!   broker reply can never produce `VERIFIED` (traps T2/T3).
//! - Cancelled is evidence-free and excluded from statistics (D13).

pub mod advanced;
pub mod ai;
pub mod connect;
pub mod control;
pub mod data;
pub mod engine;
pub mod intelligence;
pub mod lab;
pub mod ranking;
pub mod simulator;
pub mod standby;

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::capability::Stage;
use crate::model::{Bridge, Transport};

/// Status of one verification stage (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StageStatus {
    Passed,
    Failed,
    Unsupported,
    NotRun,
    Cancelled,
    TimedOut,
    Inconclusive,
    Blocked,
}

/// Typed failure codes (§7.4). Serialized as their stable string code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FailureCode {
    InvalidConfig,
    Unsupported,
    DnsFailure,
    DnsPoisoned,
    TcpTimeout,
    TcpRefused,
    TcpReset,
    NoRoute,
    TlsResetAfterHello,
    TlsCertMismatch,
    HttpUpgradeRejected,
    PtMissing,
    PtStartFailed,
    PtHandshakeTimeout,
    BrokerUnreachable,
    NoProxyAvailable,
    LinkHandshakeFailed,
    FingerprintMismatch,
    BootstrapStall { percent: u8, tag: String },
    CircuitFailed,
    DataStall { bytes: u64 },
    ClockSkew,
    LocalNetworkDown,
    Cancelled,
    InternalError,
    UnknownAfterStage(u8),
}

impl FailureCode {
    pub fn code(&self) -> String {
        match self {
            FailureCode::InvalidConfig => "invalid_config".into(),
            FailureCode::Unsupported => "unsupported".into(),
            FailureCode::DnsFailure => "dns_failure".into(),
            FailureCode::DnsPoisoned => "dns_poisoned".into(),
            FailureCode::TcpTimeout => "tcp_timeout".into(),
            FailureCode::TcpRefused => "tcp_refused".into(),
            FailureCode::TcpReset => "tcp_reset".into(),
            FailureCode::NoRoute => "no_route".into(),
            FailureCode::TlsResetAfterHello => "tls_reset_after_hello".into(),
            FailureCode::TlsCertMismatch => "tls_cert_mismatch".into(),
            FailureCode::HttpUpgradeRejected => "http_upgrade_rejected".into(),
            FailureCode::PtMissing => "pt_missing".into(),
            FailureCode::PtStartFailed => "pt_start_failed".into(),
            FailureCode::PtHandshakeTimeout => "pt_handshake_timeout".into(),
            FailureCode::BrokerUnreachable => "broker_unreachable".into(),
            FailureCode::NoProxyAvailable => "no_proxy_available".into(),
            FailureCode::LinkHandshakeFailed => "link_handshake_failed".into(),
            FailureCode::FingerprintMismatch => "fingerprint_mismatch".into(),
            FailureCode::BootstrapStall { percent, tag } => {
                format!("bootstrap_stall({percent},{tag})")
            }
            FailureCode::CircuitFailed => "circuit_failed".into(),
            FailureCode::DataStall { bytes } => format!("data_stall({bytes})"),
            FailureCode::ClockSkew => "clock_skew".into(),
            FailureCode::LocalNetworkDown => "local_network_down".into(),
            FailureCode::Cancelled => "cancelled".into(),
            FailureCode::InternalError => "internal_error".into(),
            FailureCode::UnknownAfterStage(n) => format!("unknown_after_stage_{n}"),
        }
    }
}

impl Serialize for FailureCode {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.code())
    }
}

/// Verdict computed from stage evidence (§7.1). `Verified` requires S4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerifyVerdict {
    Untested,
    InvalidConfig,
    Unsupported,
    Reachable,
    HandshakeOk,
    LinkVerified,
    Bootstrapped,
    Verified,
    Stable,
    Failed,
    Cancelled,
}

impl VerifyVerdict {
    pub fn label(&self) -> &'static str {
        match self {
            VerifyVerdict::Untested => "UNTESTED",
            VerifyVerdict::InvalidConfig => "INVALID_CONFIG",
            VerifyVerdict::Unsupported => "UNSUPPORTED",
            VerifyVerdict::Reachable => "REACHABLE",
            VerifyVerdict::HandshakeOk => "HANDSHAKE_OK",
            VerifyVerdict::LinkVerified => "LINK_VERIFIED",
            VerifyVerdict::Bootstrapped => "BOOTSTRAPPED",
            VerifyVerdict::Verified => "VERIFIED",
            VerifyVerdict::Stable => "STABLE",
            VerifyVerdict::Failed => "FAILED",
            VerifyVerdict::Cancelled => "CANCELLED",
        }
    }
    /// Only S4/S5 passes count as verified for safety-cap stop-after.
    pub fn is_verified(&self) -> bool {
        matches!(self, VerifyVerdict::Verified | VerifyVerdict::Stable)
    }
}

/// One stage's evidence record. Diagnostic is redacted at creation (T14).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageRecord {
    pub stage: String,
    pub status: StageStatus,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    pub diagnostic: String,
}

impl StageRecord {
    pub fn new(
        stage: Stage,
        status: StageStatus,
        duration_ms: u64,
        failure: Option<&FailureCode>,
        diagnostic: impl Into<String>,
    ) -> Self {
        StageRecord {
            stage: stage.code().to_string(),
            status,
            duration_ms,
            failure: failure.map(|f| f.code()),
            diagnostic: crate::redact::redact_text(&diagnostic.into()),
        }
    }
}

/// Evidence accumulator; the verdict is derived, contradictions
/// (e.g. VERIFIED without S4) are unrepresentable.
#[derive(Debug, Default, Clone)]
pub struct Evidence {
    pub stages: Vec<StageRecord>,
    pub invalid_config: bool,
    pub unsupported: bool,
    pub cancelled: bool,
}

impl Evidence {
    pub fn record(&mut self, rec: StageRecord) {
        self.stages.push(rec);
    }
    fn passed(&self, stage: Stage) -> bool {
        self.stages
            .iter()
            .any(|r| r.stage == stage.code() && r.status == StageStatus::Passed)
    }
    pub fn highest_passed(&self) -> Option<Stage> {
        Stage::ALL.iter().rev().copied().find(|s| self.passed(*s))
    }
    pub fn verdict(&self) -> VerifyVerdict {
        if self.passed(Stage::Stable) {
            return VerifyVerdict::Stable;
        }
        if self.passed(Stage::Data) {
            return VerifyVerdict::Verified;
        }
        if self.cancelled {
            return VerifyVerdict::Cancelled;
        }
        if self.invalid_config {
            return VerifyVerdict::InvalidConfig;
        }
        if self.unsupported {
            return VerifyVerdict::Unsupported;
        }
        match self.highest_passed() {
            Some(Stage::Bootstrap) => VerifyVerdict::Bootstrapped,
            Some(Stage::Link) => VerifyVerdict::LinkVerified,
            Some(Stage::Handshake) => VerifyVerdict::HandshakeOk,
            Some(Stage::Reachability) => VerifyVerdict::Reachable,
            Some(Stage::Parse) => {
                // Parsed but a later stage failed/timed out/blocked => Failed;
                // parsed and nothing else ran => Untested.
                let attempted = self.stages.iter().any(|r| {
                    r.stage != Stage::Parse.code()
                        && matches!(
                            r.status,
                            StageStatus::Failed | StageStatus::TimedOut | StageStatus::Blocked
                        )
                });
                if attempted {
                    VerifyVerdict::Failed
                } else {
                    VerifyVerdict::Untested
                }
            }
            _ => VerifyVerdict::Failed,
        }
    }
}

/// Per-transport timeout budget (§7.4 starting values).
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    pub handshake: Duration,
    pub bootstrap_total: Duration,
    pub bootstrap_no_progress: Duration,
    pub first_byte: Duration,
    pub data_stall: Duration,
}

impl Timeouts {
    pub fn for_transport(t: &Transport) -> Self {
        match t {
            Transport::Snowflake
            | Transport::Meek
            | Transport::MeekLite
            | Transport::MeekAzure
            | Transport::Dnstt
            | Transport::Conjure => Timeouts {
                handshake: Duration::from_secs(60),
                bootstrap_total: Duration::from_secs(240),
                bootstrap_no_progress: Duration::from_secs(90),
                first_byte: Duration::from_secs(45),
                data_stall: Duration::from_secs(30),
            },
            _ => Timeouts {
                handshake: Duration::from_secs(30),
                bootstrap_total: Duration::from_secs(120),
                bootstrap_no_progress: Duration::from_secs(45),
                first_byte: Duration::from_secs(30),
                data_stall: Duration::from_secs(20),
            },
        }
    }
}

/// Options for one isolated-Tor verification run.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub tor_path: Option<PathBuf>,
    pub pt_path: Option<PathBuf>,
    /// S4 payload size (default 256 KiB, §7.3).
    pub payload_bytes: u64,
    pub check_url: String,
    pub payload_url: String,
    pub fallback_url: String,
    pub timeouts: Option<Timeouts>,
    /// Local-only network label; never uploaded (§7.5).
    pub network_label: String,
    pub vpn_detected: bool,
    pub run_id: String,
    /// Session identifier for S5 STABLE (a later session must re-pass S4).
    pub session_id: String,
    /// Warm re-check (T9): directory holding cached consensus/descriptors
    /// to copy into the fresh DataDirectory. State is never copied, and
    /// cold/warm timings are never compared.
    pub warm_from: Option<PathBuf>,
    /// A4 soak: keep transferring payload chunks for this long after the
    /// first S4 success (consented, capped at 5 min by ProfileOptions
    /// validation in the CLI). Zero = no soak.
    pub soak: Duration,
    /// A25 multi-round S4: independent data rounds on fresh circuits
    /// (unique SOCKS credentials per round). 1 = classic single round.
    /// The CLI defaults to 3; >3 needs profiler consent there.
    pub rounds: u32,
    /// Plain-HTTP target probed once per round (in addition to the
    /// HTTPS check/payload): some censors treat HTTP and HTTPS exits
    /// differently, and the difference is evidence. Empty = skip.
    pub http_check_url: String,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        VerifyOptions {
            tor_path: None,
            pt_path: None,
            payload_bytes: 256 * 1024,
            check_url: "https://check.torproject.org/api/ip".into(),
            // A small, stable, Tor-Project-hosted payload target; fallback is
            // the check endpoint itself (connectivity proof, fewer bytes).
            payload_url: "https://check.torproject.org/torcheck/img/tor-on.png".into(),
            fallback_url: "https://check.torproject.org/api/ip".into(),
            timeouts: None,
            network_label: String::new(),
            vpn_detected: false,
            run_id: String::new(),
            session_id: String::new(),
            warm_from: None,
            soak: Duration::ZERO,
            rounds: 1,
            http_check_url: "http://check.torproject.org/api/ip".into(),
        }
    }
}

/// One S4 data round (A25): a fresh circuit (unique SOCKS
/// credentials), Tor-use confirmation, HTTPS payload, HTTP probe and
/// the A4/A17 transfer classification for that round alone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoundRecord {
    pub round: u32,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_tor: Option<bool>,
    pub bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_ms: Option<u64>,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_bps: Option<u64>,
    /// Exit relay fingerprint observed for this round's circuit, when
    /// circuit-status exposed it. Relay fingerprints are public IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_fingerprint: Option<String>,
    /// Hostname travelled inside SOCKS and resolved through Tor (T8):
    /// true when the HTTPS check answered at all.
    pub dns_through_tor: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_class: Option<String>,
}

/// Distribution summary over multi-round measurements (A25).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct RoundStats {
    pub rounds_ok: u32,
    pub rounds_total: u32,
    pub latency_p50_ms: Option<u64>,
    pub latency_p95_ms: Option<u64>,
    pub throughput_p50_bps: Option<u64>,
    pub throughput_p95_bps: Option<u64>,
    /// Mean absolute deviation of first-byte latency, ms.
    pub jitter_ms: Option<u64>,
}

fn percentile_u64(values: &mut [u64], pct: f64) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let rank = ((pct / 100.0) * values.len() as f64).ceil() as usize;
    Some(values[rank.saturating_sub(1).min(values.len() - 1)])
}

/// Pure distribution summary; failed rounds count in the denominator
/// but contribute no latency/throughput samples.
pub fn round_stats(rounds: &[RoundRecord]) -> RoundStats {
    let ok: Vec<&RoundRecord> = rounds.iter().filter(|r| r.ok).collect();
    let mut lat: Vec<u64> = ok.iter().filter_map(|r| r.first_byte_ms).collect();
    let mut thr: Vec<u64> = ok.iter().filter_map(|r| r.throughput_bps).collect();
    let jitter_ms = if lat.len() >= 2 {
        let mean = lat.iter().sum::<u64>() as f64 / lat.len() as f64;
        Some(
            (lat.iter().map(|v| (*v as f64 - mean).abs()).sum::<f64>() / lat.len() as f64).round()
                as u64,
        )
    } else {
        None
    };
    RoundStats {
        rounds_ok: ok.len() as u32,
        rounds_total: rounds.len() as u32,
        latency_p50_ms: percentile_u64(&mut lat.clone(), 50.0),
        latency_p95_ms: percentile_u64(&mut lat, 95.0),
        throughput_p50_bps: percentile_u64(&mut thr.clone(), 50.0),
        throughput_p95_bps: percentile_u64(&mut thr, 95.0),
        jitter_ms,
    }
}

/// Path diversity (A26): distinct exits and middles over observed
/// circuit paths, 0..=1. One path repeated is 0 diversity beyond the
/// guard; every round a fresh exit+middle approaches 1.
pub fn path_diversity_score(paths: &[Vec<String>]) -> Option<f64> {
    let usable: Vec<&Vec<String>> = paths.iter().filter(|p| p.len() >= 2).collect();
    if usable.is_empty() {
        return None;
    }
    let distinct = |idx_from_end: usize| -> usize {
        let mut seen: Vec<&str> = Vec::new();
        for path in &usable {
            if let Some(fp) = path.get(path.len() - 1 - idx_from_end) {
                if !seen.contains(&fp.as_str()) {
                    seen.push(fp.as_str());
                }
            }
        }
        seen.len()
    };
    let exits = distinct(0) as f64 / usable.len() as f64;
    let middles = distinct(1) as f64 / usable.len() as f64;
    Some(((exits + middles) / 2.0).clamp(0.0, 1.0))
}

/// Full result record (§7.4 shape). Flight timeline is redacted (A3/T14).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyRecord {
    pub bridge_id: String,
    pub transport: String,
    pub run_id: String,
    pub verdict: VerifyVerdict,
    pub highest_stage: Option<String>,
    pub failure: Option<String>,
    pub stages: Vec<StageRecord>,
    pub cold: bool,
    pub bootstrap_percent: u8,
    pub bootstrap_ms: Option<u64>,
    pub first_byte_ms: Option<u64>,
    pub throughput_bps: Option<u64>,
    pub bytes: u64,
    pub network_label: String,
    pub vpn_detected: bool,
    pub representative: bool,
    pub bridgehop_version: String,
    pub tor_version: Option<String>,
    pub pt_version: Option<String>,
    pub timestamp_unix: u64,
    #[serde(default)]
    pub session_id: String,
    /// A4 cut/throttle classification of the S4 transfer, when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<lab::CutProfile>,
    /// A25 multi-round S4 evidence (empty for pre-A25 records).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rounds: Vec<RoundRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_p50_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_p95_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_p50_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub throughput_p95_bps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<u64>,
    /// A26 circuit paths (guard..exit fingerprints) observed live.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub circuit_paths: Vec<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_diversity: Option<f64>,
    pub flight: Vec<String>,
}

impl VerifyRecord {
    pub fn new(bridge: &Bridge, opts: &VerifyOptions) -> Self {
        VerifyRecord {
            bridge_id: bridge.id.clone(),
            transport: bridge.transport.token().to_string(),
            run_id: opts.run_id.clone(),
            verdict: VerifyVerdict::Untested,
            highest_stage: None,
            failure: None,
            stages: Vec::new(),
            cold: opts.warm_from.is_none(),
            session_id: opts.session_id.clone(),
            bootstrap_percent: 0,
            bootstrap_ms: None,
            first_byte_ms: None,
            throughput_bps: None,
            bytes: 0,
            network_label: opts.network_label.clone(),
            vpn_detected: opts.vpn_detected,
            representative: !opts.vpn_detected,
            bridgehop_version: env!("CARGO_PKG_VERSION").to_string(),
            tor_version: None,
            pt_version: None,
            profile: None,
            rounds: Vec::new(),
            latency_p50_ms: None,
            latency_p95_ms: None,
            throughput_p50_bps: None,
            throughput_p95_bps: None,
            jitter_ms: None,
            circuit_paths: Vec::new(),
            path_diversity: None,
            timestamp_unix: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            flight: Vec::new(),
        }
    }
    /// Attach multi-round evidence and derive distribution stats.
    pub fn apply_rounds(&mut self, rounds: Vec<RoundRecord>) {
        let stats = round_stats(&rounds);
        self.latency_p50_ms = stats.latency_p50_ms;
        self.latency_p95_ms = stats.latency_p95_ms;
        self.throughput_p50_bps = stats.throughput_p50_bps;
        self.throughput_p95_bps = stats.throughput_p95_bps;
        self.jitter_ms = stats.jitter_ms;
        self.rounds = rounds;
    }
    pub fn log(&mut self, line: impl Into<String>) {
        if self.flight.len() < 512 {
            self.flight.push(crate::redact::redact_text(&line.into()));
        }
    }
    pub fn finish(&mut self, ev: &Evidence) {
        self.verdict = ev.verdict();
        self.highest_stage = ev.highest_passed().map(|s| s.code().to_string());
        self.stages = ev.stages.clone();
        self.failure = ev
            .stages
            .iter()
            .rev()
            .find_map(|r| r.failure.clone())
            .filter(|_| !self.verdict.is_verified());
    }
}

/// Reject any bridge line that could inject torrc options or control
/// commands (§7.2): control characters (incl. CR/LF/TAB/NUL) are refused.
pub fn validate_bridge_line_for_torrc(raw: &str) -> Result<(), FailureCode> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(FailureCode::InvalidConfig);
    }
    Ok(())
}

/// ClientTransportPlugin transport list for a bridge transport, if a PT
/// client is required. Vanilla needs none; obsolete/unknown are unsupported.
pub fn pt_transports(t: &Transport) -> Option<&'static str> {
    match t {
        Transport::Vanilla => None,
        Transport::Obfs4 => Some("obfs4"),
        Transport::Webtunnel => Some("webtunnel"),
        Transport::Snowflake => Some("snowflake"),
        Transport::MeekLite | Transport::Meek | Transport::MeekAzure => Some("meek_lite"),
        Transport::Conjure => Some("conjure"),
        Transport::Dnstt => Some("dnstt"),
        Transport::Obfs2 | Transport::Obfs3 | Transport::ScrambleSuit | Transport::Unknown(_) => {
            None
        }
    }
}

pub fn is_supported_for_verify(t: &Transport) -> bool {
    matches!(
        t,
        Transport::Vanilla
            | Transport::Obfs4
            | Transport::Webtunnel
            | Transport::Snowflake
            | Transport::MeekLite
            | Transport::Meek
            | Transport::MeekAzure
            | Transport::Conjure
            | Transport::Dnstt
    )
}

/// T4: a quoted/space-containing ClientTransportPlugin path starts no
/// transport. Never quote it; if the real path contains whitespace or
/// non-ASCII (e.g. Persian install dirs), copy the binary into the
/// owner-only work dir under a plain ASCII name and exec that copy.
pub fn ensure_space_free_pt_path(src: &Path, workdir: &Path) -> std::io::Result<PathBuf> {
    let s = src.to_string_lossy();
    if !s.chars().any(|c| c.is_whitespace() || !c.is_ascii()) {
        return Ok(src.to_path_buf());
    }
    let dest = workdir.join(if cfg!(windows) {
        "pt-client.exe"
    } else {
        "pt-client"
    });
    // The work dir itself may contain whitespace/non-ASCII (e.g. a
    // Windows username with a space under %TEMP%). Never hand tor a
    // spaced path (T4): fail visibly instead of starting no transport.
    if dest
        .to_string_lossy()
        .chars()
        .any(|c| c.is_whitespace() || !c.is_ascii())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "work directory path contains whitespace or non-ASCII; \
             cannot place a space-free PT binary",
        ));
    }
    std::fs::copy(src, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dest)
}

/// Build the isolated torrc (§7.2). `pt` is (transports, space-free path).
/// The PT path is written unquoted and must be whitespace-free (T4).
pub fn build_torrc(
    data_dir: &Path,
    bridge: &Bridge,
    pt: Option<(&str, &Path)>,
    owning_pid: u32,
) -> Result<String, FailureCode> {
    validate_bridge_line_for_torrc(&bridge.raw)?;
    // Windows paths: torrc is whitespace-delimited and backslash is
    // special in tor's parser, so write forward slashes and refuse a
    // whitespace data dir rather than emitting a broken line (T4).
    let dir = data_dir.to_string_lossy().replace('\\', "/");
    if dir.chars().any(|c| c.is_whitespace()) {
        return Err(FailureCode::InternalError);
    }
    let mut out = String::new();
    out.push_str(&format!("DataDirectory {dir}\n"));
    out.push_str("SocksPort 127.0.0.1:auto\n");
    out.push_str("ControlPort 127.0.0.1:auto\n");
    out.push_str(&format!("ControlPortWriteToFile {dir}/control.port\n"));
    out.push_str("CookieAuthentication 1\n");
    out.push_str("UseBridges 1\n");
    if let Some((transports, path)) = pt {
        let p = path.to_string_lossy().replace('\\', "/");
        if p.chars().any(|c| c.is_whitespace()) {
            // Refuse rather than quote: quoting silently breaks PT startup.
            return Err(FailureCode::InternalError);
        }
        out.push_str(&format!("ClientTransportPlugin {transports} exec {p}\n"));
    }
    out.push_str(&format!("Bridge {}\n", bridge.raw));
    out.push_str("SafeLogging 1\n");
    out.push_str("AvoidDiskWrites 1\n");
    out.push_str("Log notice stdout\n");
    out.push_str(&format!("__OwningControllerProcess {owning_pid}\n"));
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;

    fn ev_with(passed: &[Stage]) -> Evidence {
        let mut ev = Evidence::default();
        for s in passed {
            ev.record(StageRecord::new(*s, StageStatus::Passed, 1, None, ""));
        }
        ev
    }

    #[test]
    fn verified_requires_s4_data() {
        use Stage::*;
        assert_eq!(ev_with(&[Parse]).verdict(), VerifyVerdict::Untested);
        assert_eq!(
            ev_with(&[Parse, Reachability]).verdict(),
            VerifyVerdict::Reachable
        );
        assert_eq!(
            ev_with(&[Parse, Reachability, Handshake]).verdict(),
            VerifyVerdict::HandshakeOk
        );
        assert_eq!(
            ev_with(&[Parse, Bootstrap]).verdict(),
            VerifyVerdict::Bootstrapped
        );
        assert!(!ev_with(&[Parse, Bootstrap]).verdict().is_verified());
        assert_eq!(
            ev_with(&[Parse, Bootstrap, Data]).verdict(),
            VerifyVerdict::Verified
        );
        assert_eq!(
            ev_with(&[Parse, Bootstrap, Data, Stable]).verdict(),
            VerifyVerdict::Stable
        );
    }

    #[test]
    fn torrc_rejects_injection_and_never_quotes_pt_path() {
        let bridge = parse_bridge_line("obfs4 1.2.3.4:443 cert=abc iat-mode=0").unwrap();
        let dir = Path::new("/tmp/bh-test");
        let torrc = build_torrc(
            dir,
            &bridge,
            Some(("obfs4", Path::new("/usr/bin/lyrebird"))),
            4242,
        )
        .unwrap();
        assert!(torrc.contains("ClientTransportPlugin obfs4 exec /usr/bin/lyrebird\n"));
        assert!(!torrc.contains('"'));
        assert!(torrc.contains("SocksPort 127.0.0.1:auto"));
        assert!(torrc.contains("__OwningControllerProcess 4242"));
        // Space in PT path: refuse instead of quoting (T4).
        assert!(build_torrc(
            dir,
            &bridge,
            Some(("obfs4", Path::new("/my dir/lyrebird"))),
            1
        )
        .is_err());
        // Windows paths are written with forward slashes; a spaced data
        // dir is refused, never emitted as a broken torrc line.
        let torrc = build_torrc(
            Path::new(r"C:\Users\runner\AppData\Local\Temp\bh"),
            &bridge,
            Some(("obfs4", Path::new(r"C:\tools\lyrebird.exe"))),
            1,
        )
        .unwrap();
        assert!(torrc.contains("DataDirectory C:/Users/runner/AppData/Local/Temp/bh\n"));
        assert!(torrc.contains("ClientTransportPlugin obfs4 exec C:/tools/lyrebird.exe\n"));
        assert!(!torrc.contains('\\'));
        assert!(build_torrc(Path::new(r"C:\Users\John Doe\Temp\bh"), &bridge, None, 1).is_err());
        // Control-char injection in bridge line refused.
        let mut evil = bridge.clone();
        evil.raw = "obfs4 1.2.3.4:443\nSocksPort 0.0.0.0:9050".into();
        assert!(build_torrc(dir, &evil, None, 1).is_err());
        assert!(validate_bridge_line_for_torrc("a\rb").is_err());
        assert!(validate_bridge_line_for_torrc("a\tb").is_err());
    }

    #[test]
    fn pt_path_with_spaces_and_persian_is_copied_space_free() {
        let base = std::env::temp_dir().join(format!(
            "bh-ptpath-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&base).unwrap();
        let src_dir = base.join("مسیر نصب با فاصله");
        std::fs::create_dir_all(&src_dir).unwrap();
        let src = src_dir.join("lyrebird");
        std::fs::write(&src, b"fake-pt").unwrap();
        let work = base.join("work");
        std::fs::create_dir_all(&work).unwrap();
        if work
            .to_string_lossy()
            .chars()
            .any(|c| c.is_whitespace() || !c.is_ascii())
        {
            // %TEMP% itself is spaced (Windows username with a space):
            // equivalent behaviour is a visible refusal, never a spaced
            // path handed to tor.
            assert!(ensure_space_free_pt_path(&src, &work).is_err());
        } else {
            let out = ensure_space_free_pt_path(&src, &work).unwrap();
            assert!(!out.to_string_lossy().chars().any(|c| c.is_whitespace()));
            assert_eq!(std::fs::read(&out).unwrap(), b"fake-pt");
            // Already space-free ASCII path is used as-is.
            let plain = work.join("lyrebird");
            std::fs::write(&plain, b"x").unwrap();
            assert_eq!(ensure_space_free_pt_path(&plain, &work).unwrap(), plain);
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn failure_codes_are_stable() {
        assert_eq!(
            FailureCode::BootstrapStall {
                percent: 45,
                tag: "conn_done".into()
            }
            .code(),
            "bootstrap_stall(45,conn_done)"
        );
        assert_eq!(
            FailureCode::DataStall { bytes: 16384 }.code(),
            "data_stall(16384)"
        );
        assert_eq!(
            FailureCode::UnknownAfterStage(3).code(),
            "unknown_after_stage_3"
        );
    }
}
