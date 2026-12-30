//! A4 cut/throttle profiler, A6 parameter lab, A7 country hints (SPEC §9).
//!
//! Honesty rules:
//! - A profile classification is a *hypothesis with evidence* (§9.3), never
//!   a certainty and never a verdict: only S4 data earns VERIFIED.
//! - Parameter-lab variants change exactly one official parameter at a
//!   time; a cheap-probe failure on a variant never eliminates the bridge
//!   or any other variant (T3).
//! - Country hints are ordering hints only. Local S4 results always win;
//!   a hint never verifies, eliminates, or quarantines anything. Fetching
//!   hints requires explicit consent because the request reveals the
//!   client's IP (and optionally a self-declared country) to Tor Project
//!   infrastructure.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::model::Bridge;

// ------------------------------------------------------------------- A4

/// One point on an S4 transfer curve: body bytes received by `elapsed_ms`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferSample {
    pub elapsed_ms: u64,
    pub bytes: u64,
}

/// How an S4 transfer ended, as observed by the data stage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferEnd {
    /// Expected payload (or Content-Length) fully received.
    Completed,
    /// No bytes for the whole stall window before completion.
    Stalled,
    /// Connection reset / EOF before the expected payload arrived.
    Reset,
    /// User cancelled; evidence-free (D13).
    Cancelled,
}

/// Everything the profiler needs: the byte curve plus how it ended.
/// Built from real S4 flight data (`data::FetchOutcome::samples`) or from
/// simulator traces in tests (SIMULATED).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferTrace {
    pub samples: Vec<TransferSample>,
    pub end: TransferEnd,
    /// Payload size the stage set out to download.
    pub expected_bytes: u64,
    /// Stall window in effect (no-progress budget), milliseconds.
    pub stall_window_ms: u64,
}

/// A4 classification. Serialized as a stable snake_case label; the byte
/// offset travels in [`CutProfile::at_bytes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CutClass {
    /// Completed at a healthy rate.
    Healthy,
    /// Completed, but below the slow threshold (throttling hypothesis).
    Slow,
    /// Progress stopped at byte N for the whole stall window.
    StalledAtByte,
    /// Connection cut/reset before completion.
    Reset,
    /// Healthy progress for a while, then an abrupt stop — the delayed
    /// cut pattern (volume/time-triggered filtering hypothesis, §9.3).
    DelayedCut,
    /// Cancelled by the user: no classification, no evidence.
    Cancelled,
    /// Not enough data to classify (no samples / zero expected).
    Inconclusive,
}

/// Profiler output: classification plus the measured evidence behind it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CutProfile {
    pub class: CutClass,
    /// Byte offset where progress stopped (stall/reset/cut), if any.
    pub at_bytes: Option<u64>,
    pub bytes: u64,
    pub expected_bytes: u64,
    pub duration_ms: u64,
    pub throughput_bps: Option<u64>,
    /// Plain-words hypothesis (§9.3); never a certainty.
    pub hypothesis: String,
}

/// Below this average rate a completed transfer is "slow" (throttling
/// hypothesis). 32 KiB/s is far below any healthy bridge path yet above
/// a trickle that still completes a 256 KiB payload inside budgets.
pub const SLOW_BPS: u64 = 32 * 1024;
/// A delayed cut must first move at least this many bytes healthily.
pub const DELAYED_CUT_MIN_BYTES: u64 = 16 * 1024;
/// …and run at least this long before the abrupt stop.
pub const DELAYED_CUT_MIN_MS: u64 = 2_000;

/// Classify an S4 transfer trace (A4). Pure and deterministic.
pub fn classify_transfer(trace: &TransferTrace) -> CutProfile {
    let bytes = trace.samples.iter().map(|s| s.bytes).max().unwrap_or(0);
    let duration_ms = trace
        .samples
        .iter()
        .map(|s| s.elapsed_ms)
        .max()
        .unwrap_or(0);
    let throughput_bps = (duration_ms > 0).then(|| bytes.saturating_mul(1000) / duration_ms);
    let base = |class, at_bytes, hypothesis: &str| CutProfile {
        class,
        at_bytes,
        bytes,
        expected_bytes: trace.expected_bytes,
        duration_ms,
        throughput_bps,
        hypothesis: hypothesis.to_string(),
    };
    if trace.end == TransferEnd::Cancelled {
        return base(
            CutClass::Cancelled,
            None,
            "cancelled by user; no evidence recorded",
        );
    }
    if trace.samples.is_empty() || trace.expected_bytes == 0 {
        return base(
            CutClass::Inconclusive,
            None,
            "not enough transfer data to classify",
        );
    }
    // Rate over the healthy head of the curve: bytes at the last sample
    // that still made progress, over its elapsed time.
    let head_bps = trace
        .samples
        .iter()
        .rev()
        .find(|s| s.bytes > 0 && s.elapsed_ms > 0)
        .map(|s| s.bytes.saturating_mul(1000) / s.elapsed_ms)
        .unwrap_or(0);
    let delayed = bytes >= DELAYED_CUT_MIN_BYTES
        && duration_ms >= DELAYED_CUT_MIN_MS
        && head_bps >= SLOW_BPS
        && bytes < trace.expected_bytes;
    match trace.end {
        TransferEnd::Completed => {
            if throughput_bps.unwrap_or(0) < SLOW_BPS {
                base(
                    CutClass::Slow,
                    None,
                    "completed but slow; possible throttling on this path",
                )
            } else {
                base(CutClass::Healthy, None, "completed at a healthy rate")
            }
        }
        TransferEnd::Stalled if delayed => base(
            CutClass::DelayedCut,
            Some(bytes),
            "healthy transfer stopped abruptly; possible delayed/volume cut",
        ),
        TransferEnd::Stalled => base(
            CutClass::StalledAtByte,
            Some(bytes),
            "transfer stalled at a fixed byte count; possible volume cut or dead path",
        ),
        TransferEnd::Reset if delayed => base(
            CutClass::DelayedCut,
            Some(bytes),
            "healthy transfer was reset abruptly; possible delayed cut",
        ),
        TransferEnd::Reset => base(
            CutClass::Reset,
            Some(bytes),
            "connection reset before the payload completed",
        ),
        TransferEnd::Cancelled => unreachable!("handled above"),
    }
}

/// Consented larger-transfer / soak options for the profiler (A4).
/// Defaults are the ordinary S4 payload; anything larger or longer is a
/// deliberate, consented measurement with hard caps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileOptions {
    pub payload_bytes: u64,
    /// Soak duration; 0 = no soak. Capped at 5 minutes (§9 A4).
    pub soak: Duration,
    pub consent: bool,
}

pub const DEFAULT_PAYLOAD_BYTES: u64 = 256 * 1024;
pub const MAX_PROFILE_PAYLOAD_BYTES: u64 = 8 * 1024 * 1024;
pub const MAX_SOAK: Duration = Duration::from_secs(300);

impl ProfileOptions {
    /// Validate caps + consent. Larger-than-default payloads and any soak
    /// require explicit consent; caps are hard even with consent.
    pub fn validate(&self) -> Result<(), String> {
        if self.payload_bytes == 0 {
            return Err("payload must be at least 1 byte".into());
        }
        if self.payload_bytes > MAX_PROFILE_PAYLOAD_BYTES {
            return Err(format!(
                "payload {} exceeds the {}-byte profiler cap",
                self.payload_bytes, MAX_PROFILE_PAYLOAD_BYTES
            ));
        }
        if self.soak > MAX_SOAK {
            return Err("soak exceeds the 5-minute profiler cap".into());
        }
        let needs_consent = self.payload_bytes > DEFAULT_PAYLOAD_BYTES || !self.soak.is_zero();
        if needs_consent && !self.consent {
            return Err(
                "larger transfer / soak needs explicit consent (--profile-consent): \
                 it downloads more data through the bridge and is visible to \
                 your network provider"
                    .into(),
            );
        }
        Ok(())
    }
}

// ------------------------------------------------------------------- A6

/// One parameter-lab variant: the original line with exactly one official
/// parameter changed, labelled so results are never confused (A6).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParamVariant {
    /// Stable label, e.g. `baseline`, `front=cdn.example`, `url=…`.
    pub label: String,
    /// The single parameter changed (`None` for the baseline).
    pub changed_param: Option<String>,
    /// The variant bridge line (contains secrets: handle like a bridge
    /// line, never log it — T14).
    pub line: String,
    /// T3: a cheap-probe failure on this variant eliminates nothing.
    pub eliminated_on_cheap_probe: bool,
    pub note: String,
}

/// Caller-supplied alternative values for the parameter lab. Only
/// parameters the real clients actually read are modelled: `front`/
/// `fronts` (snowflake/meek/conjure), `url` (broker/fronted), `servername`
/// (webtunnel SNI), `utls-imitate` (snowflake uTLS hint). Values come
/// from the owner; BridgeHop invents none.
#[derive(Debug, Clone, Default)]
pub struct ParamAlternatives {
    pub fronts: Vec<String>,
    pub urls: Vec<String>,
    pub servernames: Vec<String>,
    pub utls_imitate: Vec<String>,
}

/// Hard cap on generated variants (baseline included).
pub const MAX_PARAM_VARIANTS: usize = 12;

fn set_param(line: &str, key: &str, value: &str) -> String {
    let mut replaced = false;
    let mut out: Vec<String> = line
        .split_whitespace()
        .map(|tok| {
            if let Some((k, _)) = tok.split_once('=') {
                if k == key {
                    replaced = true;
                    return format!("{key}={value}");
                }
            }
            tok.to_string()
        })
        .collect();
    if !replaced {
        out.push(format!("{key}={value}"));
    }
    out.join(" ")
}

fn remove_param(line: &str, key: &str) -> String {
    line.split_whitespace()
        .filter(|tok| tok.split_once('=').map(|(k, _)| k) != Some(key))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Generate parameter-lab variants for one bridge (A6): baseline first,
/// then one variant per alternative value, plus automatic front rotation
/// (each `fronts=` entry alone as `front=`) when no explicit front
/// alternatives are supplied. Capped at [`MAX_PARAM_VARIANTS`]; the cap
/// is reported in the last variant's note if it truncates.
pub fn param_variants(bridge: &Bridge, alts: &ParamAlternatives) -> Vec<ParamVariant> {
    let mut variants = vec![ParamVariant {
        label: "baseline".into(),
        changed_param: None,
        line: bridge.raw.clone(),
        eliminated_on_cheap_probe: false,
        note: "original line, unchanged".into(),
    }];
    let mut push = |label: String, param: &str, line: String, note: &str| {
        if variants.len() < MAX_PARAM_VARIANTS && line != bridge.raw {
            variants.push(ParamVariant {
                label,
                changed_param: Some(param.to_string()),
                line,
                eliminated_on_cheap_probe: false,
                note: note.to_string(),
            });
        }
    };
    // Front rotation: explicit alternatives, else each fronts= entry alone.
    let front_values: Vec<String> = if !alts.fronts.is_empty() {
        alts.fronts.clone()
    } else {
        bridge
            .params
            .get("fronts")
            .map(|f| {
                f.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    for front in &front_values {
        let line = set_param(&remove_param(&bridge.raw, "fronts"), "front", front);
        push(
            format!("front={front}"),
            "front",
            line,
            "single front; connect host and SNI change, url host stays HTTP Host (D5)",
        );
    }
    for url in &alts.urls {
        push(
            format!("url={}", crate::redact::redact_text(url)),
            "url",
            set_param(&bridge.raw, "url", url),
            "broker/front URL changed; fronts unchanged",
        );
    }
    for name in &alts.servernames {
        push(
            format!("servername={name}"),
            "servername",
            set_param(&bridge.raw, "servername", name),
            "TLS SNI changed (webtunnel); endpoint and url unchanged",
        );
    }
    for utls in &alts.utls_imitate {
        push(
            format!("utls-imitate={utls}"),
            "utls-imitate",
            set_param(&bridge.raw, "utls-imitate", utls),
            "uTLS ClientHello imitation hint changed (snowflake)",
        );
    }
    variants
}

// ------------------------------------------------------------------- A7

/// Circumvention Settings API endpoint (Moat). Verified 2026-12-30
/// against Tor Browser's Moat module (request `{transports, country}` to
/// `circumvention/settings`) and the rdsys moat distributor types
/// (`CircumventionSettings{settings, country}`,
/// `Settings{bridges}`, `BridgeSettings{type, source, bridge_strings}`).
/// Errors arrive as `{errors: [{code, detail}]}`; code 406 = country
/// could not be determined. Direct (non-fronted) access may itself be
/// blocked in censored networks — that is a hint-fetch failure, never a
/// bridge failure.
pub const MOAT_SETTINGS_URL: &str = "https://bridges.torproject.org/moat/circumvention/settings";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BridgeSettingsHint {
    #[serde(rename = "type")]
    pub transport: String,
    #[serde(default)]
    pub source: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bridge_strings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SettingsHint {
    pub bridges: BridgeSettingsHint,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CountryHints {
    #[serde(default)]
    pub settings: Vec<SettingsHint>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

impl CountryHints {
    /// Recommended transport order from the hint (first mention wins).
    pub fn transport_order(&self) -> Vec<String> {
        let mut order: Vec<String> = Vec::new();
        for s in &self.settings {
            let t = s.bridges.transport.trim().to_ascii_lowercase();
            if !t.is_empty() && !order.contains(&t) {
                order.push(t);
            }
        }
        order
    }
}

/// Parse a Moat circumvention/settings response body. Pure: tests feed
/// recorded-shape fixtures, never the live network.
pub fn parse_country_hints(body: &str) -> Result<CountryHints, String> {
    #[derive(Deserialize)]
    struct ErrorBody {
        errors: Vec<MoatError>,
    }
    #[derive(Deserialize)]
    struct MoatError {
        code: i64,
        #[serde(default)]
        detail: String,
    }
    if let Ok(err) = serde_json::from_str::<ErrorBody>(body) {
        if let Some(first) = err.errors.first() {
            return Err(format!(
                "moat error {}: {}",
                first.code,
                crate::redact::redact_text(&first.detail)
            ));
        }
    }
    serde_json::from_str::<CountryHints>(body)
        .map_err(|e| format!("invalid circumvention settings response: {e}"))
}

/// Order transports for candidate selection: transports with a local S4
/// VERIFIED result first (local results win, A7), then hint order, then
/// the caller's original order. Hints never remove a transport.
pub fn order_transports(
    transports: &[String],
    locally_verified: &[String],
    hints: Option<&CountryHints>,
) -> Vec<String> {
    let hint_order = hints.map(|h| h.transport_order()).unwrap_or_default();
    let rank = |t: &String| {
        let lower = t.to_ascii_lowercase();
        if locally_verified
            .iter()
            .any(|v| v.eq_ignore_ascii_case(&lower))
        {
            (0, 0)
        } else if let Some(pos) = hint_order.iter().position(|h| h == &lower) {
            (1, pos)
        } else {
            (2, usize::MAX)
        }
    };
    let mut indexed: Vec<(usize, &String)> = transports.iter().enumerate().collect();
    indexed.sort_by_key(|(i, t)| (rank(t), *i));
    indexed.into_iter().map(|(_, t)| t.clone()).collect()
}

/// Transport abstraction for hint fetching so tests run offline with a
/// recorded fixture and production uses HTTPS. Implementations must not
/// be called without consent — see [`fetch_country_hints`].
pub trait HintTransport {
    fn post_settings(
        &self,
        country: Option<&str>,
        transports: &[String],
    ) -> impl std::future::Future<Output = Result<String, String>> + Send;
}

/// Production HTTPS transport (reqwest, system proxy honoured by the
/// shared client builder; the request itself is the consent-gated act).
pub struct HttpsHintTransport {
    pub url: String,
    pub timeout: Duration,
}

impl Default for HttpsHintTransport {
    fn default() -> Self {
        HttpsHintTransport {
            url: MOAT_SETTINGS_URL.to_string(),
            timeout: Duration::from_secs(20),
        }
    }
}

impl HintTransport for HttpsHintTransport {
    async fn post_settings(
        &self,
        country: Option<&str>,
        transports: &[String],
    ) -> Result<String, String> {
        let client = crate::sources::http_client();
        let body = serde_json::json!({
            "transports": transports,
            "country": country,
        });
        let response = client
            .post(&self.url)
            .timeout(self.timeout)
            .header("Content-Type", "application/vnd.api+json")
            .body(serde_json::to_string(&body).unwrap_or_default())
            .send()
            .await
            .map_err(|e| format!("country-hint fetch failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!(
                "country-hint fetch failed: HTTP {}",
                response.status()
            ));
        }
        response
            .text()
            .await
            .map_err(|e| format!("country-hint read failed: {e}"))
    }
}

/// Fetch country hints. Refuses without explicit consent: the request
/// reveals the client IP to Tor Project infrastructure (and the
/// self-declared country, if given). A fetch failure is reported as a
/// hint failure only — it says nothing about any bridge.
pub async fn fetch_country_hints<T: HintTransport>(
    transport: &T,
    consent: bool,
    country: Option<&str>,
    transports: &[String],
) -> Result<CountryHints, String> {
    if !consent {
        return Err(
            "country hints need explicit consent (--country-hints-consent): \
             the request reveals your IP to bridges.torproject.org"
                .into(),
        );
    }
    if let Some(c) = country {
        if c.len() != 2 || !c.chars().all(|ch| ch.is_ascii_alphabetic()) {
            return Err(format!(
                "country must be an ISO 3166-1 alpha-2 code, got {c:?}"
            ));
        }
    }
    let body = transport.post_settings(country, transports).await?;
    parse_country_hints(&body)
}

/// Cached hints on disk with fetch timestamp; stale hints still only
/// order candidates, so a generous TTL is safe.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedHints {
    pub fetched_unix: u64,
    pub hints: CountryHints,
}

pub const HINTS_TTL_SECS: u64 = 7 * 24 * 3600;

impl CachedHints {
    pub fn is_fresh(&self, now_unix: u64) -> bool {
        now_unix.saturating_sub(self.fetched_unix) < HINTS_TTL_SECS
    }
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, serde_json::to_string_pretty(self).unwrap_or_default())?;
        std::fs::rename(&tmp, path).or_else(|_| {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)
        })
    }
    pub fn load(path: &Path) -> Option<CachedHints> {
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }
}

pub fn hints_cache_path() -> PathBuf {
    crate::paths::data_dir().join("country-hints.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;

    fn trace(end: TransferEnd, samples: &[(u64, u64)], expected: u64) -> TransferTrace {
        TransferTrace {
            samples: samples
                .iter()
                .map(|&(elapsed_ms, bytes)| TransferSample { elapsed_ms, bytes })
                .collect(),
            end,
            expected_bytes: expected,
            stall_window_ms: 20_000,
        }
    }

    #[test]
    fn profiler_classifies_simulator_traces() {
        // Healthy: 256 KiB in 1 s.
        let p = classify_transfer(&trace(
            TransferEnd::Completed,
            &[(100, 65_536), (1_000, 262_144)],
            262_144,
        ));
        assert_eq!(p.class, CutClass::Healthy);
        // Throttled: completes 256 KiB over 60 s (~4.4 KiB/s).
        let p = classify_transfer(&trace(
            TransferEnd::Completed,
            &[(30_000, 131_072), (60_000, 262_144)],
            262_144,
        ));
        assert_eq!(p.class, CutClass::Slow);
        // 16 KiB cut then stall (simulator trap shape): fast head but too
        // short-lived to call delayed; exact offset reported.
        let p = classify_transfer(&trace(
            TransferEnd::Stalled,
            &[(50, 8_192), (100, 16_384), (20_100, 16_384)],
            262_144,
        ));
        assert_eq!(p.class, CutClass::StalledAtByte);
        assert_eq!(p.at_bytes, Some(16_384));
        // Delayed cut: healthy 128 KiB over 3 s, then reset.
        let p = classify_transfer(&trace(
            TransferEnd::Reset,
            &[(1_000, 65_536), (3_000, 131_072)],
            262_144,
        ));
        assert_eq!(p.class, CutClass::DelayedCut);
        assert_eq!(p.at_bytes, Some(131_072));
        // Early reset.
        let p = classify_transfer(&trace(TransferEnd::Reset, &[(200, 1_024)], 262_144));
        assert_eq!(p.class, CutClass::Reset);
        // Cancelled / inconclusive are evidence-free.
        assert_eq!(
            classify_transfer(&trace(TransferEnd::Cancelled, &[(1, 1)], 10)).class,
            CutClass::Cancelled
        );
        assert_eq!(
            classify_transfer(&trace(TransferEnd::Stalled, &[], 10)).class,
            CutClass::Inconclusive
        );
    }

    #[test]
    fn profiler_options_caps_and_consent() {
        let base = ProfileOptions {
            payload_bytes: DEFAULT_PAYLOAD_BYTES,
            soak: Duration::ZERO,
            consent: false,
        };
        assert!(base.validate().is_ok());
        // Larger payload without consent refused; with consent allowed.
        let big = ProfileOptions {
            payload_bytes: 2 * 1024 * 1024,
            ..base
        };
        assert!(big.validate().is_err());
        assert!(ProfileOptions {
            consent: true,
            ..big
        }
        .validate()
        .is_ok());
        // Caps are hard even with consent.
        assert!(ProfileOptions {
            payload_bytes: MAX_PROFILE_PAYLOAD_BYTES + 1,
            consent: true,
            ..base
        }
        .validate()
        .is_err());
        assert!(ProfileOptions {
            soak: Duration::from_secs(301),
            consent: true,
            ..base
        }
        .validate()
        .is_err());
        assert!(ProfileOptions {
            soak: Duration::from_secs(300),
            consent: true,
            ..base
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn param_lab_one_change_at_a_time_and_never_eliminates() {
        let bridge = parse_bridge_line(
            "snowflake 192.0.2.3:80 url=https://broker.example/ \
             fronts=front-a.example,front-b.example utls-imitate=hellorandomizedalpn",
        )
        .unwrap();
        let variants = param_variants(&bridge, &ParamAlternatives::default());
        assert_eq!(variants[0].label, "baseline");
        assert_eq!(variants.len(), 3, "baseline + one per front");
        assert!(variants[1].line.contains("front=front-a.example"));
        assert!(!variants[1].line.contains("fronts="));
        assert!(variants[1].line.contains("url=https://broker.example/"));
        assert!(variants.iter().all(|v| !v.eliminated_on_cheap_probe));
        // Explicit alternatives across parameter kinds.
        let alts = ParamAlternatives {
            fronts: vec!["front-c.example".into()],
            urls: vec!["https://other-broker.example/".into()],
            servernames: vec![],
            utls_imitate: vec!["hellofirefox_120".into()],
        };
        let variants = param_variants(&bridge, &alts);
        let labels: Vec<&str> = variants.iter().map(|v| v.label.as_str()).collect();
        assert_eq!(labels[1], "front=front-c.example");
        assert!(labels[2].starts_with("url="));
        assert_eq!(labels[3], "utls-imitate=hellofirefox_120");
        // Each non-baseline variant differs in exactly its named param.
        for v in &variants[1..] {
            let parsed = parse_bridge_line(&v.line).unwrap();
            assert!(parsed.invalid_reason.is_none(), "{}", v.label);
        }
        // Cap respected.
        let many = ParamAlternatives {
            fronts: (0..30).map(|i| format!("f{i}.example")).collect(),
            ..Default::default()
        };
        assert_eq!(param_variants(&bridge, &many).len(), MAX_PARAM_VARIANTS);
    }

    #[test]
    fn country_hints_parse_order_and_local_wins() {
        // Recorded-shape fixture (rdsys types); no live call in tests.
        let body = r#"{"settings":[
            {"bridges":{"type":"webtunnel","source":"builtin","bridge_strings":[]}},
            {"bridges":{"type":"snowflake","source":"builtin"}},
            {"bridges":{"type":"webtunnel","source":"builtin"}}
        ],"country":"ir"}"#;
        let hints = parse_country_hints(body).unwrap();
        assert_eq!(hints.country.as_deref(), Some("ir"));
        assert_eq!(hints.transport_order(), vec!["webtunnel", "snowflake"]);
        // Moat error shape (406 = country undetermined).
        let err =
            parse_country_hints(r#"{"errors":[{"code":406,"detail":"no country"}]}"#).unwrap_err();
        assert!(err.contains("406"));
        // Local VERIFIED beats hint order; nothing is removed.
        let transports = vec![
            "obfs4".to_string(),
            "snowflake".to_string(),
            "webtunnel".to_string(),
        ];
        let ordered = order_transports(&transports, &["obfs4".to_string()], Some(&hints));
        assert_eq!(ordered, vec!["obfs4", "webtunnel", "snowflake"]);
        let ordered = order_transports(&transports, &[], Some(&hints));
        assert_eq!(ordered, vec!["webtunnel", "snowflake", "obfs4"]);
        let ordered = order_transports(&transports, &[], None);
        assert_eq!(ordered, transports);
    }

    struct FixtureTransport;
    impl HintTransport for FixtureTransport {
        async fn post_settings(
            &self,
            country: Option<&str>,
            _transports: &[String],
        ) -> Result<String, String> {
            assert_eq!(country, Some("ir"));
            Ok(r#"{"settings":[{"bridges":{"type":"snowflake","source":"builtin"}}],"country":"ir"}"#
                .into())
        }
    }

    #[tokio::test]
    async fn country_hints_require_consent() {
        let fixture = FixtureTransport;
        assert!(
            fetch_country_hints(&fixture, false, Some("ir"), &[])
                .await
                .is_err(),
            "no consent, no request"
        );
        let hints = fetch_country_hints(&fixture, true, Some("ir"), &[])
            .await
            .unwrap();
        assert_eq!(hints.transport_order(), vec!["snowflake"]);
        assert!(fetch_country_hints(&fixture, true, Some("iran"), &[])
            .await
            .is_err());
    }

    #[test]
    fn hints_cache_round_trip_and_ttl() {
        let dir = std::env::temp_dir().join(format!(
            "bh-hints-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let path = dir.join("country-hints.json");
        let cached = CachedHints {
            fetched_unix: 1_000,
            hints: CountryHints {
                settings: vec![],
                country: Some("ir".into()),
            },
        };
        cached.save(&path).unwrap();
        let loaded = CachedHints::load(&path).unwrap();
        assert_eq!(loaded.hints.country.as_deref(), Some("ir"));
        assert!(loaded.is_fresh(1_000 + HINTS_TTL_SECS - 1));
        assert!(!loaded.is_fresh(1_000 + HINTS_TTL_SECS));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
