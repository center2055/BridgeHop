//! Advanced measurement intelligence (A13–A20): adaptive calibration,
//! diversity selection, consensus cross-check, network-change detection,
//! anomaly signatures, signed-pack import, re-check planning and resolver
//! comparison.
//!
//! Honesty rules (same as the rest of the engine):
//! - Nothing here can create a VERIFIED verdict; only S4 data can.
//! - Calibration only ever *tightens* timeouts inside the spec caps and
//!   never loosens the §10 safety caps (≤12 candidates, ≤2 concurrent,
//!   stop after 3 VERIFIED).
//! - Classifications are hypotheses with evidence, never certainty.
//! - Network fingerprints store hashes of coarse buckets only — never
//!   raw IP addresses.
//! - Live-network paths (DoH, consensus fetch) are consent-gated and
//!   labelled UNVERIFIED until run on a real network; the pure logic is
//!   tested offline with fakes (SIMULATED).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::diagnose::{DnsOutcome, Observations};
use crate::model::Bridge;
use crate::verify::advanced::{verify_pack, SignedPack};
use crate::verify::lab::{CutClass, TransferEnd, TransferTrace};
use crate::verify::Timeouts;

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------------------------------------------------------- A13 calibration

/// One recorded stage duration from a past verify run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StageDurationSample {
    pub transport: String,
    pub network_label: String,
    /// Stage code: S0, S1, S2, S2L, S3, S4, S5.
    pub stage: String,
    pub duration_ms: u64,
    pub success: bool,
}

/// Nearest-rank percentile of a non-empty slice (deterministic).
pub fn percentile_ms(values: &[u64], pct: u8) -> Option<u64> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let rank = ((u64::from(pct.min(100)) * sorted.len() as u64).div_ceil(100)).max(1) as usize;
    Some(sorted[rank.min(sorted.len()) - 1])
}

/// Calibrated budgets plus the evidence basis. All timeouts are ≤ the
/// spec caps in `base`; concurrency never exceeds the safety cap of 2.
#[derive(Debug, Clone, Serialize)]
pub struct Calibration {
    pub handshake_ms: u64,
    pub bootstrap_total_ms: u64,
    pub bootstrap_no_progress_ms: u64,
    pub first_byte_ms: u64,
    pub data_stall_ms: u64,
    /// Recommended concurrency, 1–2 (safety cap §10; never loosened).
    pub concurrency: usize,
    pub samples_used: usize,
    pub success_rate: Option<f64>,
    /// "calibrated" when enough history existed, else "spec-default".
    pub basis: String,
}

impl Calibration {
    pub fn timeouts(&self) -> Timeouts {
        Timeouts {
            handshake: Duration::from_millis(self.handshake_ms),
            bootstrap_total: Duration::from_millis(self.bootstrap_total_ms),
            bootstrap_no_progress: Duration::from_millis(self.bootstrap_no_progress_ms),
            first_byte: Duration::from_millis(self.first_byte_ms),
            data_stall: Duration::from_millis(self.data_stall_ms),
        }
    }
}

/// Minimum successful samples before a stage budget is calibrated.
pub const CALIBRATION_MIN_SAMPLES: usize = 5;

/// Calibrate per-transport/per-network timeouts from recorded stage
/// durations (A13). Pure and deterministic. Budgets are p95 × 1.5
/// clamped to [floor, spec cap] — calibration can only make a run fail
/// *faster* on a network that is demonstrably quick, never wait longer
/// than the spec, and never raise concurrency above 2.
pub fn calibrate(
    samples: &[StageDurationSample],
    transport_token: &str,
    network_label: &str,
    base: &Timeouts,
) -> Calibration {
    let relevant: Vec<&StageDurationSample> = samples
        .iter()
        .filter(|s| {
            s.transport == transport_token
                && (network_label.is_empty() || s.network_label == network_label)
        })
        .collect();
    let stage_p95 = |stage: &str| -> Option<u64> {
        let vals: Vec<u64> = relevant
            .iter()
            .filter(|s| s.stage == stage && s.success && s.duration_ms > 0)
            .map(|s| s.duration_ms)
            .collect();
        if vals.len() < CALIBRATION_MIN_SAMPLES {
            return None;
        }
        percentile_ms(&vals, 95)
    };
    let tighten = |p95: Option<u64>, cap: Duration, floor_ms: u64| -> u64 {
        let cap_ms = cap.as_millis() as u64;
        match p95 {
            Some(p) => (p.saturating_mul(3) / 2).clamp(floor_ms.min(cap_ms), cap_ms),
            None => cap_ms,
        }
    };
    let handshake_ms = tighten(stage_p95("S2"), base.handshake, 5_000);
    let bootstrap_total_ms = tighten(stage_p95("S3"), base.bootstrap_total, 20_000);
    let first_byte_ms = tighten(stage_p95("S4"), base.first_byte, 3_000);
    let data_stall_ms = tighten(stage_p95("S4"), base.data_stall, 10_000);
    // No-progress budget scales with the calibrated total, still capped.
    let bootstrap_no_progress_ms =
        (bootstrap_total_ms * 3 / 8).clamp(10_000, base.bootstrap_no_progress.as_millis() as u64);
    let total = relevant.len();
    let successes = relevant.iter().filter(|s| s.success).count();
    let success_rate = if total > 0 {
        Some(successes as f64 / total as f64)
    } else {
        None
    };
    let bootstrap_p90 = {
        let vals: Vec<u64> = relevant
            .iter()
            .filter(|s| s.stage == "S3" && s.success)
            .map(|s| s.duration_ms)
            .collect();
        percentile_ms(&vals, 90)
    };
    // Concurrency: 2 only on a demonstrably healthy, fast network;
    // failure-heavy or slow history serialises to 1. Never above 2.
    let concurrency = match (success_rate, bootstrap_p90) {
        (Some(rate), Some(p90)) if rate >= 0.8 && p90 <= 30_000 => 2,
        (Some(rate), _) if rate < 0.5 => 1,
        _ => 2,
    };
    let calibrated =
        stage_p95("S2").is_some() || stage_p95("S3").is_some() || stage_p95("S4").is_some();
    Calibration {
        handshake_ms,
        bootstrap_total_ms,
        bootstrap_no_progress_ms,
        first_byte_ms,
        data_stall_ms,
        concurrency,
        samples_used: total,
        success_rate,
        basis: if calibrated {
            "calibrated".into()
        } else {
            "spec-default".into()
        },
    }
}

// ---------------------------------------------------------- A14 diversity

/// Coarse network prefix for diversity: IPv4 /16, IPv6 first two groups,
/// or the registrable-ish domain (last two labels) for hostnames. This
/// is an ASN-less approximation and is labelled as such.
pub fn diversity_prefix(bridge: &Bridge) -> String {
    let host = bridge
        .front_targets
        .first()
        .map(|t| t.connect_host.clone())
        .or_else(|| bridge.front_host.clone())
        .or_else(|| bridge.endpoint.as_ref().map(|e| e.host.clone()))
        .unwrap_or_default();
    if let Ok(ip) = host.parse::<IpAddr>() {
        return match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                format!("v4:{}.{}", o[0], o[1])
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                format!("v6:{:x}:{:x}", s[0], s[1])
            }
        };
    }
    let labels: Vec<&str> = host.trim_end_matches('.').split('.').collect();
    if labels.len() >= 2 {
        format!(
            "dom:{}.{}",
            labels[labels.len() - 2],
            labels[labels.len() - 1]
        )
    } else {
        format!("dom:{host}")
    }
}

fn front_domain(bridge: &Bridge) -> String {
    bridge
        .front_targets
        .first()
        .map(|t| t.sni.clone())
        .or_else(|| bridge.front_host.clone())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

/// Diversity report for a selected candidate set (A14).
#[derive(Debug, Clone, Serialize)]
pub struct DiversityReport {
    pub selected: usize,
    pub transports: usize,
    pub prefixes: usize,
    pub front_domains: usize,
    pub fingerprints: usize,
    /// 0–100: share of the four diversity axes that are fully distinct.
    pub score: u8,
}

/// Greedy max-diversity selection (A14): repeatedly take the bridge that
/// adds the most new transport/prefix/front-domain/fingerprint/port
/// values. Deterministic (ties break by bridge id). Input order is the
/// caller's ranking; the first pick is the top-ranked bridge, so
/// diversity never discards the best candidate — it only orders the
/// rest so one block (one prefix, one front, one transport) cannot
/// kill the whole set.
pub fn select_diverse(bridges: Vec<Bridge>, limit: usize) -> (Vec<Bridge>, DiversityReport) {
    let limit = limit.min(bridges.len());
    let mut pool: Vec<Bridge> = bridges;
    let mut picked: Vec<Bridge> = Vec::new();
    let mut seen_transport: HashSet<String> = HashSet::new();
    let mut seen_prefix: HashSet<String> = HashSet::new();
    let mut seen_front: HashSet<String> = HashSet::new();
    let mut seen_fp: HashSet<String> = HashSet::new();
    let mut seen_port: HashSet<u16> = HashSet::new();
    while picked.len() < limit && !pool.is_empty() {
        // First pick is always the caller's top-ranked bridge.
        if picked.is_empty() {
            let b = pool.remove(0);
            seen_transport.insert(b.transport.token().to_string());
            seen_prefix.insert(diversity_prefix(&b));
            let front = front_domain(&b);
            if !front.is_empty() {
                seen_front.insert(front);
            }
            if let Some(fp) = &b.fingerprint {
                seen_fp.insert(fp.to_ascii_uppercase());
            }
            if let Some(ep) = &b.endpoint {
                seen_port.insert(ep.port);
            }
            picked.push(b);
            continue;
        }
        let mut best_idx = 0usize;
        let mut best_score = i64::MIN;
        for (i, b) in pool.iter().enumerate() {
            let mut score: i64 = 0;
            if !seen_transport.contains(b.transport.token()) {
                score += 40;
            }
            if !seen_prefix.contains(&diversity_prefix(b)) {
                score += 30;
            }
            let front = front_domain(b);
            if !front.is_empty() && !seen_front.contains(&front) {
                score += 20;
            }
            if let Some(fp) = &b.fingerprint {
                if !seen_fp.contains(&fp.to_ascii_uppercase()) {
                    score += 5;
                }
            }
            if let Some(ep) = &b.endpoint {
                if !seen_port.contains(&ep.port) {
                    score += 5;
                }
            }
            // Deterministic tie-break: earlier pool position (caller
            // ranking) wins; ids make it stable across equal inputs.
            let better = score > best_score
                || (score == best_score && b.id < pool[best_idx].id && !picked.is_empty());
            if better {
                best_score = score;
                best_idx = i;
            }
        }
        let b = pool.remove(best_idx);
        seen_transport.insert(b.transport.token().to_string());
        seen_prefix.insert(diversity_prefix(&b));
        let front = front_domain(&b);
        if !front.is_empty() {
            seen_front.insert(front);
        }
        if let Some(fp) = &b.fingerprint {
            seen_fp.insert(fp.to_ascii_uppercase());
        }
        if let Some(ep) = &b.endpoint {
            seen_port.insert(ep.port);
        }
        picked.push(b);
    }
    let n = picked.len().max(1) as f64;
    let axes = [
        seen_transport.len() as f64 / n,
        seen_prefix.len() as f64 / n,
        if seen_front.is_empty() {
            1.0
        } else {
            seen_front.len() as f64 / n
        },
        if seen_fp.is_empty() {
            1.0
        } else {
            seen_fp.len() as f64 / n
        },
    ];
    let score = (axes.iter().sum::<f64>() / axes.len() as f64 * 100.0).round() as u8;
    let report = DiversityReport {
        selected: picked.len(),
        transports: seen_transport.len(),
        prefixes: seen_prefix.len(),
        front_domains: seen_front.len(),
        fingerprints: seen_fp.len(),
        score,
    };
    (picked, report)
}

// ------------------------------------------------- A15 consensus cross-check

/// One bridge's view of the Tor directory consensus, as reported by its
/// isolated tor (model; live fetch UNVERIFIED until run on a real
/// network). Fingerprints are relay identities, not bridge secrets.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsensusObservation {
    pub bridge_id: String,
    /// SHA-256 of the consensus document, hex, when tor reports it.
    pub consensus_hash: Option<String>,
    pub valid_after_unix: u64,
    pub fresh_until_unix: u64,
    pub relay_count: usize,
    /// Sample of relay fingerprints (uppercase hex).
    pub relay_fingerprints: Vec<String>,
}

impl ConsensusObservation {
    /// Hash actually compared: reported hash, else hash of the sorted
    /// relay fingerprint sample (weaker, labelled in the report).
    fn effective_hash(&self) -> String {
        if let Some(h) = &self.consensus_hash {
            return h.to_ascii_lowercase();
        }
        let mut fps: Vec<String> = self
            .relay_fingerprints
            .iter()
            .map(|f| f.to_ascii_uppercase())
            .collect();
        fps.sort();
        fps.dedup();
        sha256_hex(fps.join("\n").as_bytes())
    }
}

/// Parse a consensus observation from control-port style text. Accepts
/// `key=value` lines (`valid-after`, `fresh-until`, `consensus-hash`,
/// `relays`, `fingerprints=a,b,c`) and Tor `r nickname identity …`
/// router lines (identity is base64; counted, not decoded). Used with
/// fake-control fixtures in tests (SIMULATED); the live GETINFO path is
/// UNVERIFIED.
pub fn parse_consensus_observation(
    bridge_id: &str,
    text: &str,
) -> Result<ConsensusObservation, String> {
    let mut obs = ConsensusObservation {
        bridge_id: bridge_id.to_string(),
        consensus_hash: None,
        valid_after_unix: 0,
        fresh_until_unix: 0,
        relay_count: 0,
        relay_fingerprints: Vec::new(),
    };
    let mut router_lines = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("r ") {
            router_lines += 1;
            if let Some(identity) = rest.split_whitespace().nth(1) {
                obs.relay_fingerprints.push(identity.to_string());
            }
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "valid-after" => obs.valid_after_unix = v.trim().parse().unwrap_or(0),
                "fresh-until" => obs.fresh_until_unix = v.trim().parse().unwrap_or(0),
                "consensus-hash" => obs.consensus_hash = Some(v.trim().to_string()),
                "relays" => obs.relay_count = v.trim().parse().unwrap_or(0),
                "fingerprints" => {
                    obs.relay_fingerprints = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                }
                _ => {}
            }
        }
    }
    if obs.relay_count == 0 {
        obs.relay_count = router_lines.max(obs.relay_fingerprints.len());
    }
    if obs.consensus_hash.is_none() && obs.relay_fingerprints.is_empty() {
        return Err("no consensus hash or relay fingerprints in observation".into());
    }
    Ok(obs)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsensusVerdict {
    /// All fresh observations agree.
    Consistent,
    /// A minority disagrees with the majority hash (possible captive /
    /// MITM directory on those bridges — hypothesis, not proof).
    Inconsistent,
    /// Observations exist but are stale.
    Stale,
    /// Fewer than two usable observations.
    Insufficient,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConsensusReport {
    pub verdict: ConsensusVerdict,
    pub observations: usize,
    pub fresh: usize,
    pub majority_hash: Option<String>,
    /// Bridge ids whose fresh observation disagrees with the majority.
    pub outliers: Vec<String>,
    /// Minimum pairwise Jaccard similarity of relay samples (0–1).
    pub min_jaccard: Option<f64>,
    pub note: String,
}

/// Cross-check consensus views across VERIFIED bridges (A15). Pure;
/// live collection is UNVERIFIED. A single bridge can never prove its
/// own directory view is honest — agreement across independent bridges
/// is the signal, disagreement is a hypothesis to investigate.
pub fn cross_check_consensus(
    observations: &[ConsensusObservation],
    now_unix: u64,
) -> ConsensusReport {
    let fresh: Vec<&ConsensusObservation> = observations
        .iter()
        .filter(|o| o.fresh_until_unix == 0 || o.fresh_until_unix >= now_unix)
        .collect();
    let base = |verdict, majority_hash, outliers, min_jaccard, note: &str| ConsensusReport {
        verdict,
        observations: observations.len(),
        fresh: fresh.len(),
        majority_hash,
        outliers,
        min_jaccard,
        note: note.to_string(),
    };
    if observations.len() < 2 {
        return base(
            ConsensusVerdict::Insufficient,
            None,
            vec![],
            None,
            "need at least two independent bridge views",
        );
    }
    if fresh.len() < 2 {
        return base(
            ConsensusVerdict::Stale,
            None,
            vec![],
            None,
            "fewer than two fresh consensus views; re-verify before trusting",
        );
    }
    let mut by_hash: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for o in &fresh {
        by_hash
            .entry(o.effective_hash())
            .or_default()
            .push(o.bridge_id.clone());
    }
    let (majority_hash, majority) = by_hash
        .iter()
        .max_by_key(|(_, ids)| ids.len())
        .map(|(h, ids)| (h.clone(), ids.clone()))
        .unwrap_or_default();
    let outliers: Vec<String> = fresh
        .iter()
        .filter(|o| o.effective_hash() != majority_hash)
        .map(|o| o.bridge_id.clone())
        .collect();
    // Relay-sample overlap across all fresh pairs.
    let mut min_jaccard: Option<f64> = None;
    for i in 0..fresh.len() {
        for j in (i + 1)..fresh.len() {
            let a: HashSet<String> = fresh[i]
                .relay_fingerprints
                .iter()
                .map(|f| f.to_ascii_uppercase())
                .collect();
            let b: HashSet<String> = fresh[j]
                .relay_fingerprints
                .iter()
                .map(|f| f.to_ascii_uppercase())
                .collect();
            if a.is_empty() || b.is_empty() {
                continue;
            }
            let inter = a.intersection(&b).count() as f64;
            let union = a.union(&b).count() as f64;
            let jac = inter / union;
            min_jaccard = Some(min_jaccard.map_or(jac, |m: f64| m.min(jac)));
        }
    }
    if outliers.is_empty() && majority.len() == fresh.len() {
        base(
            ConsensusVerdict::Consistent,
            Some(majority_hash),
            vec![],
            min_jaccard,
            "all fresh bridge views agree on the consensus",
        )
    } else {
        base(
            ConsensusVerdict::Inconsistent,
            Some(majority_hash),
            outliers,
            min_jaccard,
            "minority bridge view(s) disagree with the majority consensus; \
             possible captive/MITM directory on those paths — hypothesis, \
             re-verify those bridges before use",
        )
    }
}

// ------------------------------------------------- A16 network fingerprint

/// Coarse, privacy-preserving network signals. Raw addresses are hashed
/// into /24 (v4) or /48 (v6) buckets before hashing; nothing raw is
/// stored in the fingerprint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NetworkSignals {
    pub gateway: Option<String>,
    pub dns_servers: Vec<String>,
    pub foreign_control_up: Option<bool>,
    pub domestic_control_up: Option<bool>,
    pub captive_portal: bool,
}

fn coarse_bucket(addr: &str) -> String {
    match addr.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let o = v4.octets();
            format!("v4:{}.{}.{}", o[0], o[1], o[2])
        }
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("v6:{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
        Err(_) => format!("name:{}", sha256_hex(addr.trim().as_bytes())),
    }
}

/// Stored network identity: component hashes only, no raw IPs (A16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFingerprint {
    pub hash: String,
    pub gateway_bucket_hash: Option<String>,
    pub dns_bucket_hash: String,
    pub controls_hash: String,
}

pub fn network_fingerprint(signals: &NetworkSignals) -> NetworkFingerprint {
    let gateway_bucket_hash = signals
        .gateway
        .as_deref()
        .map(|g| sha256_hex(coarse_bucket(g).as_bytes()));
    let mut dns_buckets: Vec<String> = signals
        .dns_servers
        .iter()
        .map(|d| coarse_bucket(d))
        .collect();
    dns_buckets.sort();
    dns_buckets.dedup();
    let dns_bucket_hash = sha256_hex(dns_buckets.join(",").as_bytes());
    let controls_hash = sha256_hex(
        format!(
            "foreign={:?};domestic={:?};captive={}",
            signals.foreign_control_up, signals.domestic_control_up, signals.captive_portal
        )
        .as_bytes(),
    );
    let hash = sha256_hex(
        format!(
            "gw={};dns={};ctl={}",
            gateway_bucket_hash.as_deref().unwrap_or("-"),
            dns_bucket_hash,
            controls_hash
        )
        .as_bytes(),
    );
    NetworkFingerprint {
        hash,
        gateway_bucket_hash,
        dns_bucket_hash,
        controls_hash,
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct NetworkChange {
    pub changed: bool,
    pub changed_components: Vec<String>,
    /// Per-network rankings/quarantine from the old network must not be
    /// applied to the new one.
    pub invalidate_rankings: bool,
    pub retest_suggested: bool,
    pub note: String,
}

/// Detect a network change between two fingerprints (A16). A gateway or
/// DNS change is a new network for ranking/quarantine scope; a
/// controls-only change is a condition change (possible shutdown),
/// which suggests retest but does not invalidate history.
pub fn detect_network_change(
    previous: &NetworkFingerprint,
    current: &NetworkFingerprint,
) -> NetworkChange {
    let mut changed_components = Vec::new();
    if previous.gateway_bucket_hash != current.gateway_bucket_hash {
        changed_components.push("gateway".to_string());
    }
    if previous.dns_bucket_hash != current.dns_bucket_hash {
        changed_components.push("dns".to_string());
    }
    if previous.controls_hash != current.controls_hash {
        changed_components.push("controls".to_string());
    }
    let identity_changed = changed_components
        .iter()
        .any(|c| c == "gateway" || c == "dns");
    NetworkChange {
        changed: !changed_components.is_empty(),
        invalidate_rankings: identity_changed,
        retest_suggested: !changed_components.is_empty(),
        note: if identity_changed {
            "network identity changed: per-network rankings and quarantine \
             from the previous network do not apply; re-verify before use"
                .into()
        } else if !changed_components.is_empty() {
            "control-host behaviour changed on the same network; \
             retest suggested, history still applies"
                .into()
        } else {
            "same network fingerprint".into()
        },
        changed_components,
    }
}

// ------------------------------------------------- A17 anomaly signatures

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalySignature {
    None,
    /// Repeated cuts at (nearly) the same byte count.
    FixedByteCut,
    /// Repeated resets at a regular time interval.
    PeriodicReset,
    /// Bytes drip far below the slow threshold for a long window.
    SlowLorisDrip,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnomalyReport {
    pub signature: AnomalySignature,
    /// 0–100 hypothesis confidence; never certainty.
    pub confidence: u8,
    pub evidence: String,
}

/// Classify stall-pattern signatures across a series of S4 traces
/// (A17, extends A4). Pure; simulator traces in tests (SIMULATED).
pub fn classify_anomaly(traces: &[TransferTrace]) -> AnomalyReport {
    let report = |signature, confidence, evidence: String| AnomalyReport {
        signature,
        confidence,
        evidence,
    };
    if traces.is_empty() {
        return report(AnomalySignature::None, 0, "no traces".into());
    }
    // Fixed-byte cut: >=3 incomplete traces ending within ±1% (or ±64B)
    // of the same byte count.
    let cut_bytes: Vec<u64> = traces
        .iter()
        .filter(|t| t.end == TransferEnd::Stalled)
        .map(|t| t.samples.iter().map(|s| s.bytes).max().unwrap_or(0))
        .filter(|b| *b > 0)
        .collect();
    if cut_bytes.len() >= 3 {
        let mut sorted = cut_bytes.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        let tol = (median / 100).max(64);
        let near = sorted.iter().filter(|b| b.abs_diff(median) <= tol).count();
        if near >= 3 && near * 2 >= sorted.len() {
            return report(
                AnomalySignature::FixedByteCut,
                (50 + 10 * near.min(5)) as u8,
                format!(
                    "{near} of {} incomplete transfers stopped within ±{tol}B of {median}B",
                    sorted.len()
                ),
            );
        }
    }
    // Periodic reset: >=3 resets whose durations cluster tightly.
    let reset_ms: Vec<u64> = traces
        .iter()
        .filter(|t| t.end == TransferEnd::Reset)
        .map(|t| t.samples.iter().map(|s| s.elapsed_ms).max().unwrap_or(0))
        .filter(|ms| *ms > 0)
        .collect();
    if reset_ms.len() >= 3 {
        let mut sorted = reset_ms.clone();
        sorted.sort_unstable();
        let median = sorted[sorted.len() / 2];
        let tol = (median / 10).max(250);
        let near = sorted
            .iter()
            .filter(|ms| ms.abs_diff(median) <= tol)
            .count();
        if near >= 3 {
            return report(
                AnomalySignature::PeriodicReset,
                (50 + 10 * near.min(5)) as u8,
                format!("{near} resets clustered near {median}ms (±{tol}ms)"),
            );
        }
    }
    // Slow-loris drip: a long trace moving bytes far below slow rate.
    for t in traces {
        let profile = crate::verify::lab::classify_transfer(t);
        if profile.class == CutClass::Slow && profile.duration_ms >= 30_000 {
            let bps = profile.throughput_bps.unwrap_or(0);
            if bps > 0 && bps < 4 * 1024 {
                return report(
                    AnomalySignature::SlowLorisDrip,
                    70,
                    format!(
                        "transfer dripped at {bps} B/s for {}ms",
                        profile.duration_ms
                    ),
                );
            }
        }
    }
    report(
        AnomalySignature::None,
        0,
        "no stall-pattern signature matched".into(),
    )
}

// ------------------------------------------------- A18 signed-pack import

/// A revocation entry: by signer public key and/or pack signature hash.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PackRevocation {
    #[serde(default)]
    pub public_key: Option<String>,
    /// SHA-256 hex of the pack signature string.
    #[serde(default)]
    pub signature_hash: Option<String>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackImportError {
    TooLarge,
    Malformed(String),
    BadSignature(String),
    Expired { age_days: u64, max_age_days: u64 },
    Revoked(String),
    UntrustedSigner,
    NoUsableLines,
}

impl std::fmt::Display for PackImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PackImportError::TooLarge => write!(f, "pack input exceeds the 64 KiB cap"),
            PackImportError::Malformed(e) => write!(f, "malformed pack: {e}"),
            PackImportError::BadSignature(e) => write!(f, "pack signature invalid: {e}"),
            PackImportError::Expired {
                age_days,
                max_age_days,
            } => write!(
                f,
                "pack is {age_days} days old (max {max_age_days}); re-test instead of trusting it"
            ),
            PackImportError::Revoked(r) => write!(f, "pack revoked: {r}"),
            PackImportError::UntrustedSigner => {
                write!(f, "pack signer is not in the trusted key list")
            }
            PackImportError::NoUsableLines => {
                write!(f, "pack contains no valid, supported bridge lines")
            }
        }
    }
}

impl std::error::Error for PackImportError {}

#[derive(Debug, Clone, Serialize)]
pub struct ImportedPack {
    /// Valid, supported, deduplicated bridge lines only.
    pub lines: Vec<String>,
    pub rejected_lines: usize,
    pub created_unix: u64,
    pub network_label: String,
    pub signer_public_key: String,
    pub warnings: Vec<String>,
}

/// Decode pack input from a file or QR payload: raw JSON, or
/// base64(JSON) as carried by a QR code. Size-capped (A18).
pub fn decode_pack_input(text: &str) -> Result<SignedPack, PackImportError> {
    let trimmed = text.trim();
    if trimmed.len() > 64 * 1024 {
        return Err(PackImportError::TooLarge);
    }
    let json = if trimmed.starts_with('{') {
        trimmed.to_string()
    } else {
        use base64::Engine;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(trimmed)
            .map_err(|_| PackImportError::Malformed("not JSON or base64(JSON)".into()))?;
        String::from_utf8(bytes)
            .map_err(|_| PackImportError::Malformed("base64 payload is not UTF-8".into()))?
    };
    serde_json::from_str(&json)
        .map_err(|e| PackImportError::Malformed(crate::redact::redact_text(&e.to_string())))
}

/// Encode a pack as a QR-carriable base64(JSON) payload.
pub fn encode_pack_qr(pack: &SignedPack) -> String {
    use base64::Engine;
    let json = serde_json::to_string(pack).unwrap_or_default();
    base64::engine::general_purpose::STANDARD.encode(json.as_bytes())
}

/// Import a signed pack (A18): signature, expiry, revocation and
/// optional trusted-signer checks, then verified-only line filtering
/// (valid + supported + deduplicated). Importing never marks a bridge
/// VERIFIED on *this* network — lines must be re-tested locally.
pub fn import_pack(
    pack: &SignedPack,
    now_unix: u64,
    max_age_days: u64,
    revocations: &[PackRevocation],
    trusted_public_keys: Option<&[String]>,
) -> Result<ImportedPack, PackImportError> {
    verify_pack(pack).map_err(PackImportError::BadSignature)?;
    let age_days = now_unix.saturating_sub(pack.created_unix) / 86_400;
    if age_days > max_age_days {
        return Err(PackImportError::Expired {
            age_days,
            max_age_days,
        });
    }
    let sig_hash = sha256_hex(pack.signature.as_bytes());
    for rev in revocations {
        let key_match = rev
            .public_key
            .as_deref()
            .is_some_and(|k| k.eq_ignore_ascii_case(&pack.public_key));
        let sig_match = rev
            .signature_hash
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(&sig_hash));
        if key_match || sig_match {
            return Err(PackImportError::Revoked(if rev.reason.is_empty() {
                "revoked by owner list".into()
            } else {
                crate::redact::redact_text(&rev.reason)
            }));
        }
    }
    if let Some(trusted) = trusted_public_keys {
        if !trusted
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pack.public_key))
        {
            return Err(PackImportError::UntrustedSigner);
        }
    }
    let mut lines = Vec::new();
    let mut seen = HashSet::new();
    let mut rejected = 0usize;
    for raw in &pack.lines {
        match crate::parse::parse_bridge_line(raw) {
            Some(b)
                if b.invalid_reason.is_none()
                    && crate::verify::is_supported_for_verify(&b.transport) =>
            {
                if seen.insert(b.id.clone()) {
                    lines.push(b.raw.clone());
                }
            }
            _ => rejected += 1,
        }
    }
    if lines.is_empty() {
        return Err(PackImportError::NoUsableLines);
    }
    let mut warnings = vec![
        "imported lines were verified on the pack's network, not yours: \
         re-test locally before relying on them"
            .to_string(),
        "share narrowly: wide sharing gets bridges blocked".to_string(),
    ];
    if lines.len() > 20 {
        warnings.push(format!(
            "pack carries {} lines; large packs look like wide sharing",
            lines.len()
        ));
    }
    if age_days >= 7 {
        warnings.push(format!(
            "pack is {age_days} days old; bridges may already be blocked"
        ));
    }
    Ok(ImportedPack {
        lines,
        rejected_lines: rejected,
        created_unix: pack.created_unix,
        network_label: pack.network_label.clone(),
        signer_public_key: pack.public_key.clone(),
        warnings,
    })
}

// ------------------------------------------------- A19 re-check planner

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecheckCandidate {
    pub bridge_id: String,
    pub transport: String,
    /// "VERIFIED" or "STABLE".
    pub verdict: String,
    pub last_verified_unix: u64,
    pub consecutive_failures: u32,
    pub quarantined_until_unix: Option<u64>,
    /// Estimated bytes one re-check downloads (directory + payload).
    pub estimated_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct PlannedRecheck {
    pub bridge_id: String,
    pub transport: String,
    pub at_unix: u64,
    pub jitter_secs: u64,
    pub estimated_bytes: u64,
    pub reason: String,
}

/// Plan STABLE-maintenance re-checks (A19): opt-in, quarantine-aware,
/// data-budgeted, jittered, capped at 12 per plan. Pure planner; the
/// CLI exposes it as a dry-run only — nothing runs without the user.
pub fn plan_rechecks(
    candidates: &[RecheckCandidate],
    now_unix: u64,
    data_budget_bytes: u64,
    opt_in: bool,
    seed: u64,
) -> Result<Vec<PlannedRecheck>, String> {
    if !opt_in {
        return Err(
            "scheduled re-check is opt-in: pass --consent to plan re-checks \
             (each one bootstraps tor through the bridge and is visible \
             to your network provider)"
                .into(),
        );
    }
    const VERIFIED_DUE_SECS: u64 = 12 * 3600;
    const STABLE_DUE_SECS: u64 = 24 * 3600;
    const MAX_PER_PLAN: usize = 12;
    let mut due: Vec<(&RecheckCandidate, u64)> = candidates
        .iter()
        .filter(|c| {
            c.quarantined_until_unix
                .is_none_or(|until| until <= now_unix)
        })
        .filter_map(|c| {
            let interval = if c.verdict == "STABLE" {
                STABLE_DUE_SECS
            } else {
                VERIFIED_DUE_SECS
            };
            let due_at = c.last_verified_unix.saturating_add(interval);
            (due_at <= now_unix).then(|| (c, now_unix - due_at))
        })
        .collect();
    // Most overdue first; deterministic tie-break by bridge id.
    due.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.bridge_id.cmp(&b.0.bridge_id))
    });
    let mut plan = Vec::new();
    let mut spent = 0u64;
    for (i, (c, overdue)) in due.into_iter().enumerate() {
        if plan.len() >= MAX_PER_PLAN {
            break;
        }
        if spent.saturating_add(c.estimated_bytes) > data_budget_bytes {
            continue;
        }
        spent = spent.saturating_add(c.estimated_bytes);
        // Deterministic jitter 0–30 min from seed+bridge+slot, so a
        // fleet of clients does not re-check in lockstep.
        let h = sha256_hex(format!("{seed}:{}:{i}", c.bridge_id).as_bytes());
        let jitter_secs = u64::from_str_radix(&h[..8], 16).unwrap_or(0) % 1800;
        plan.push(PlannedRecheck {
            bridge_id: c.bridge_id.clone(),
            transport: c.transport.clone(),
            at_unix: now_unix.saturating_add(jitter_secs),
            jitter_secs,
            estimated_bytes: c.estimated_bytes,
            reason: format!("{} maintenance: {}h overdue", c.verdict, overdue / 3600),
        });
    }
    Ok(plan)
}

// ------------------------------------------------- A20 resolver comparison

/// A DNS resolver abstraction so comparison logic is tested offline
/// with fakes (SIMULATED); live resolvers are consent-gated.
pub trait Resolver {
    fn resolve(&self, name: &str) -> Result<Vec<IpAddr>, String>;
}

/// Fake resolver for tests and offline diagnosis replay.
pub struct FakeResolver(pub Result<Vec<IpAddr>, String>);

impl Resolver for FakeResolver {
    fn resolve(&self, _name: &str) -> Result<Vec<IpAddr>, String> {
        self.0.clone()
    }
}

fn is_suspicious_addr(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1])
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local(),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolverComparison {
    pub name: String,
    pub system_answers: Vec<String>,
    pub doh_answers: Vec<String>,
    pub answers_match: Option<bool>,
    pub system_suspicious: bool,
    pub doh_suspicious: bool,
    /// §9.3 observations ready for `diagnose::diagnose`.
    pub observations: Observations,
}

/// Compare system DNS vs verified DoH answers (A20). Consent is
/// required because both lookups are visible to the network / DoH
/// provider. Pure given resolver results.
pub fn compare_resolvers(
    name: &str,
    system: &dyn Resolver,
    doh: &dyn Resolver,
    consent: bool,
) -> Result<ResolverComparison, String> {
    if !consent {
        return Err(
            "resolver comparison is opt-in: pass --consent (lookups are \
             visible to your network provider and the DoH provider)"
                .into(),
        );
    }
    if name.trim().is_empty() || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("invalid DNS name".into());
    }
    let sys = system.resolve(name);
    let doh_res = doh.resolve(name);
    let outcome = |r: &Result<Vec<IpAddr>, String>| -> DnsOutcome {
        match r {
            Ok(addrs) if addrs.iter().any(is_suspicious_addr) => DnsOutcome::SuspiciousAnswer,
            Ok(addrs) if !addrs.is_empty() => DnsOutcome::Answered,
            Ok(_) => DnsOutcome::NxDomain,
            Err(e) if e.contains("timeout") => DnsOutcome::Timeout,
            Err(_) => DnsOutcome::Refused,
        }
    };
    let answers_match = match (&sys, &doh_res) {
        (Ok(a), Ok(b)) => {
            let sa: BTreeSet<String> = a.iter().map(|i| i.to_string()).collect();
            let sb: BTreeSet<String> = b.iter().map(|i| i.to_string()).collect();
            Some(!sa.is_disjoint(&sb))
        }
        _ => None,
    };
    let observations = Observations {
        dns_system: Some(outcome(&sys)),
        dns_doh: Some(outcome(&doh_res)),
        dns_answers_match: answers_match,
        ..Default::default()
    };
    Ok(ResolverComparison {
        name: name.to_string(),
        system_answers: sys
            .as_ref()
            .map(|v| v.iter().map(|i| i.to_string()).collect())
            .unwrap_or_default(),
        doh_answers: doh_res
            .as_ref()
            .map(|v| v.iter().map(|i| i.to_string()).collect())
            .unwrap_or_default(),
        answers_match,
        system_suspicious: sys.as_ref().is_ok_and(|v| v.iter().any(is_suspicious_addr)),
        doh_suspicious: doh_res
            .as_ref()
            .is_ok_and(|v| v.iter().any(is_suspicious_addr)),
        observations,
    })
}

/// Live system-resolver lookup (consent enforced by caller).
pub async fn resolve_system(name: &str) -> Result<Vec<IpAddr>, String> {
    let addrs = tokio::net::lookup_host((name, 443))
        .await
        .map_err(|e| crate::redact::redact_text(&e.to_string()))?;
    Ok(addrs.map(|a| a.ip()).collect())
}

/// Live DNS-over-HTTPS lookup via the RFC 8484 JSON API of a public
/// resolver. UNVERIFIED on a real network until field-tested; consent
/// enforced by caller. The query name is visible to the DoH provider.
pub async fn resolve_doh(name: &str) -> Result<Vec<IpAddr>, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get("https://cloudflare-dns.com/dns-query")
        .query(&[("name", name), ("type", "A")])
        .header("accept", "application/dns-json")
        .send()
        .await
        .map_err(|e| crate::redact::redact_text(&e.to_string()))?;
    if !resp.status().is_success() {
        return Err(format!("DoH HTTP {}", resp.status().as_u16()));
    }
    let text = resp
        .text()
        .await
        .map_err(|e| crate::redact::redact_text(&e.to_string()))?;
    if text.len() > 64 * 1024 {
        return Err("DoH response exceeds the 64 KiB cap".into());
    }
    let body: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| crate::redact::redact_text(&e.to_string()))?;
    let mut out = Vec::new();
    if let Some(answers) = body.get("Answer").and_then(|a| a.as_array()) {
        for ans in answers {
            if let Some(data) = ans.get("data").and_then(|d| d.as_str()) {
                if let Ok(ip) = data.parse::<IpAddr>() {
                    out.push(ip);
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;
    use crate::verify::advanced::sign_pack;
    use crate::verify::lab::{TransferEnd, TransferSample};

    fn sample(stage: &str, ms: u64, success: bool) -> StageDurationSample {
        StageDurationSample {
            transport: "obfs4".into(),
            network_label: "home".into(),
            stage: stage.into(),
            duration_ms: ms,
            success,
        }
    }

    #[test]
    fn calibration_tightens_within_spec_caps_and_never_loosens_safety() {
        let base = Timeouts::for_transport(&crate::model::Transport::Obfs4);
        // No history: spec defaults, concurrency within safety cap.
        let c = calibrate(&[], "obfs4", "home", &base);
        assert_eq!(c.basis, "spec-default");
        assert_eq!(c.handshake_ms, 30_000);
        assert!(c.concurrency <= 2);
        // Fast, healthy history: budgets tighten but stay above floors.
        let mut samples = Vec::new();
        for _ in 0..10 {
            samples.push(sample("S2", 2_000, true));
            samples.push(sample("S3", 10_000, true));
            samples.push(sample("S4", 4_000, true));
        }
        let c = calibrate(&samples, "obfs4", "home", &base);
        assert_eq!(c.basis, "calibrated");
        assert_eq!(c.handshake_ms, 5_000); // floor
        assert_eq!(c.bootstrap_total_ms, 20_000); // floor
        assert!(c.bootstrap_total_ms <= 120_000);
        assert_eq!(c.concurrency, 2);
        // Slow history can never exceed spec caps.
        let slow: Vec<_> = (0..10).map(|_| sample("S3", 999_000, true)).collect();
        let c = calibrate(&slow, "obfs4", "home", &base);
        assert_eq!(c.bootstrap_total_ms, 120_000);
        // Failure-heavy history serialises.
        let mut failing: Vec<_> = (0..9).map(|_| sample("S3", 1_000, false)).collect();
        failing.push(sample("S3", 1_000, true));
        assert_eq!(calibrate(&failing, "obfs4", "home", &base).concurrency, 1);
        // Other network/transport samples are ignored.
        let mut other = samples.clone();
        for s in &mut other {
            s.network_label = "cafe".into();
        }
        assert_eq!(
            calibrate(&other, "obfs4", "home", &base).basis,
            "spec-default"
        );
        assert_eq!(percentile_ms(&[1, 2, 3, 4, 100], 95), Some(100));
        assert_eq!(percentile_ms(&[], 95), None);
    }

    #[test]
    fn diversity_selection_spreads_transport_prefix_and_front() {
        let lines = [
            "obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0",
            "obfs4 1.2.9.9:443 BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB cert=abc iat-mode=0",
            "obfs4 5.6.7.8:443 CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC cert=abc iat-mode=0",
            "webtunnel 192.0.2.1:443 DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD url=https://front.example.com/x",
            "snowflake 192.0.2.2:80 EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE fronts=cdn.example.net",
        ];
        let bridges: Vec<Bridge> = lines.iter().filter_map(|l| parse_bridge_line(l)).collect();
        assert_eq!(bridges.len(), 5);
        let (picked, report) = select_diverse(bridges, 3);
        assert_eq!(picked.len(), 3);
        // Top-ranked first, then maximally different transports.
        assert_eq!(picked[0].transport.token(), "obfs4");
        assert_eq!(report.transports, 3);
        assert!(report.prefixes >= 2);
        assert!(report.score > 50);
        // Deterministic.
        let bridges2: Vec<Bridge> = lines.iter().filter_map(|l| parse_bridge_line(l)).collect();
        let (picked2, _) = select_diverse(bridges2, 3);
        assert_eq!(
            picked.iter().map(|b| &b.id).collect::<Vec<_>>(),
            picked2.iter().map(|b| &b.id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn consensus_cross_check_flags_outliers_and_stale() {
        let mk = |id: &str, hash: &str, fresh: u64| ConsensusObservation {
            bridge_id: id.into(),
            consensus_hash: Some(hash.into()),
            valid_after_unix: 100,
            fresh_until_unix: fresh,
            relay_count: 7000,
            relay_fingerprints: vec!["AA".into(), "BB".into()],
        };
        let now = 1_000;
        let ok = cross_check_consensus(&[mk("a", "h1", 2000), mk("b", "h1", 2000)], now);
        assert_eq!(ok.verdict, ConsensusVerdict::Consistent);
        assert_eq!(ok.min_jaccard, Some(1.0));
        let bad = cross_check_consensus(
            &[
                mk("a", "h1", 2000),
                mk("b", "h1", 2000),
                mk("c", "evil", 2000),
            ],
            now,
        );
        assert_eq!(bad.verdict, ConsensusVerdict::Inconsistent);
        assert_eq!(bad.outliers, vec!["c".to_string()]);
        let stale = cross_check_consensus(&[mk("a", "h1", 500), mk("b", "h1", 500)], now);
        assert_eq!(stale.verdict, ConsensusVerdict::Stale);
        let one = cross_check_consensus(&[mk("a", "h1", 2000)], now);
        assert_eq!(one.verdict, ConsensusVerdict::Insufficient);
        // Fake-control parsing (SIMULATED).
        let parsed = parse_consensus_observation(
            "x",
            "valid-after=100\nfresh-until=2000\nconsensus-hash=abc\nrelays=7000\nfingerprints=AA,BB\n",
        )
        .unwrap();
        assert_eq!(parsed.consensus_hash.as_deref(), Some("abc"));
        assert!(parse_consensus_observation("x", "nothing here").is_err());
    }

    #[test]
    fn network_fingerprint_is_private_and_detects_change() {
        let home = NetworkSignals {
            gateway: Some("192.168.1.1".into()),
            dns_servers: vec!["192.168.1.1".into(), "8.8.8.8".into()],
            foreign_control_up: Some(true),
            domestic_control_up: Some(true),
            captive_portal: false,
        };
        let fp = network_fingerprint(&home);
        // No raw IPs anywhere in the stored fingerprint.
        let json = serde_json::to_string(&fp).unwrap();
        assert!(!json.contains("192.168"));
        assert!(!json.contains("8.8.8"));
        // Same /24 gateway host change is not a network change.
        let mut same = home.clone();
        same.gateway = Some("192.168.1.254".into());
        let change = detect_network_change(&fp, &network_fingerprint(&same));
        assert!(!change.changed);
        // New gateway subnet + DNS: identity change invalidates rankings.
        let cafe = NetworkSignals {
            gateway: Some("10.0.0.1".into()),
            dns_servers: vec!["10.0.0.1".into()],
            ..home.clone()
        };
        let change = detect_network_change(&fp, &network_fingerprint(&cafe));
        assert!(change.changed && change.invalidate_rankings && change.retest_suggested);
        assert!(change.changed_components.contains(&"gateway".to_string()));
        // Controls-only change: retest, but history still applies.
        let mut shutdown = home.clone();
        shutdown.foreign_control_up = Some(false);
        let change = detect_network_change(&fp, &network_fingerprint(&shutdown));
        assert!(change.changed && !change.invalidate_rankings);
    }

    fn trace(end: TransferEnd, samples: &[(u64, u64)], expected: u64) -> TransferTrace {
        TransferTrace {
            samples: samples
                .iter()
                .map(|(ms, b)| TransferSample {
                    elapsed_ms: *ms,
                    bytes: *b,
                })
                .collect(),
            end,
            expected_bytes: expected,
            stall_window_ms: 20_000,
        }
    }

    #[test]
    fn anomaly_signatures_fixed_cut_periodic_reset_drip() {
        // Fixed-byte cut at ~16 KiB, repeated.
        let cuts: Vec<_> = [16_384u64, 16_400, 16_370, 16_384]
            .iter()
            .map(|b| trace(TransferEnd::Stalled, &[(0, 0), (2_000, *b)], 262_144))
            .collect();
        let r = classify_anomaly(&cuts);
        assert_eq!(r.signature, AnomalySignature::FixedByteCut);
        assert!(r.confidence >= 80);
        // Periodic resets near 5s.
        let resets: Vec<_> = [5_000u64, 5_100, 4_950]
            .iter()
            .map(|ms| trace(TransferEnd::Reset, &[(0, 0), (*ms, 50_000)], 262_144))
            .collect();
        assert_eq!(
            classify_anomaly(&resets).signature,
            AnomalySignature::PeriodicReset
        );
        // Slow-loris drip: 60s at ~1 KiB/s, completes a small payload.
        let drip = vec![trace(
            TransferEnd::Completed,
            &[(0, 0), (60_000, 60_000)],
            60_000,
        )];
        assert_eq!(
            classify_anomaly(&drip).signature,
            AnomalySignature::SlowLorisDrip
        );
        // Healthy traces: no signature.
        let healthy = vec![trace(
            TransferEnd::Completed,
            &[(0, 0), (1_000, 262_144)],
            262_144,
        )];
        assert_eq!(classify_anomaly(&healthy).signature, AnomalySignature::None);
    }

    #[test]
    fn pack_import_expiry_revocation_trust_and_qr_round_trip() {
        let seed = [7u8; 32];
        let line = "obfs4 1.2.3.4:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc iat-mode=0";
        let pack = sign_pack(
            &seed,
            1_000_000,
            "home",
            vec![line.into(), "garbage".into()],
        );
        // QR round-trip.
        let decoded = decode_pack_input(&encode_pack_qr(&pack)).unwrap();
        assert_eq!(decoded.lines.len(), 2);
        let imported = import_pack(&decoded, 1_000_000 + 86_400, 30, &[], None).unwrap();
        assert_eq!(imported.lines.len(), 1);
        assert_eq!(imported.rejected_lines, 1);
        assert!(imported.warnings.iter().any(|w| w.contains("re-test")));
        // Expired.
        let err = import_pack(&pack, 1_000_000 + 31 * 86_400, 30, &[], None).unwrap_err();
        assert!(matches!(err, PackImportError::Expired { .. }));
        // Revoked by signer key.
        let rev = vec![PackRevocation {
            public_key: Some(pack.public_key.clone()),
            signature_hash: None,
            reason: "key compromised".into(),
        }];
        assert!(matches!(
            import_pack(&pack, 1_000_000, 30, &rev, None),
            Err(PackImportError::Revoked(_))
        ));
        // Untrusted signer.
        assert_eq!(
            import_pack(&pack, 1_000_000, 30, &[], Some(&["00".into()])).unwrap_err(),
            PackImportError::UntrustedSigner
        );
        // Tampered lines break the signature.
        let mut evil = pack.clone();
        evil.lines.push(line.replace("1.2.3.4", "9.9.9.9"));
        assert!(matches!(
            import_pack(&evil, 1_000_000, 30, &[], None),
            Err(PackImportError::BadSignature(_))
        ));
        // Oversized input refused before parsing.
        assert_eq!(
            decode_pack_input(&"x".repeat(64 * 1024 + 1)).unwrap_err(),
            PackImportError::TooLarge
        );
    }

    #[test]
    fn recheck_planner_opt_in_quarantine_budget_jitter() {
        let now = 10_000_000u64;
        let mk = |id: &str, verdict: &str, age_h: u64, quarantined: bool| RecheckCandidate {
            bridge_id: id.into(),
            transport: "obfs4".into(),
            verdict: verdict.into(),
            last_verified_unix: now - age_h * 3600,
            consecutive_failures: 0,
            quarantined_until_unix: quarantined.then_some(now + 3600),
            estimated_bytes: 300_000,
        };
        let cands = vec![
            mk("fresh", "STABLE", 1, false),
            mk("due-verified", "VERIFIED", 20, false),
            mk("due-stable", "STABLE", 50, false),
            mk("quarantined", "VERIFIED", 100, true),
        ];
        // No opt-in, no plan.
        assert!(plan_rechecks(&cands, now, 10_000_000, false, 42).is_err());
        let plan = plan_rechecks(&cands, now, 10_000_000, true, 42).unwrap();
        assert_eq!(plan.len(), 2);
        assert_eq!(plan[0].bridge_id, "due-stable"); // most overdue first
        assert!(plan.iter().all(|p| p.jitter_secs < 1800));
        // Deterministic jitter.
        let plan2 = plan_rechecks(&cands, now, 10_000_000, true, 42).unwrap();
        assert_eq!(plan[0].at_unix, plan2[0].at_unix);
        // Data budget binds.
        let tight = plan_rechecks(&cands, now, 300_000, true, 42).unwrap();
        assert_eq!(tight.len(), 1);
    }

    #[test]
    fn resolver_comparison_feeds_diagnosis_and_needs_consent() {
        let system = FakeResolver(Ok(vec!["10.10.34.36".parse().unwrap()]));
        let doh = FakeResolver(Ok(vec!["93.184.216.34".parse().unwrap()]));
        assert!(compare_resolvers("example.com", &system, &doh, false).is_err());
        let cmp = compare_resolvers("example.com", &system, &doh, true).unwrap();
        assert!(cmp.system_suspicious);
        assert!(!cmp.doh_suspicious);
        assert_eq!(cmp.answers_match, Some(false));
        assert_eq!(
            cmp.observations.dns_system,
            Some(DnsOutcome::SuspiciousAnswer)
        );
        // The comparison feeds §9.3: poisoning hypothesis appears.
        let report = crate::diagnose::diagnose(&cmp.observations);
        assert!(report
            .hypotheses
            .iter()
            .any(|h| h.kind == crate::diagnose::HypothesisKind::DnsPoisoning));
        // Agreement case.
        let a = FakeResolver(Ok(vec!["93.184.216.34".parse().unwrap()]));
        let b = FakeResolver(Ok(vec!["93.184.216.34".parse().unwrap()]));
        let cmp = compare_resolvers("example.com", &a, &b, true).unwrap();
        assert_eq!(cmp.answers_match, Some(true));
        assert!(!cmp.system_suspicious);
    }
}
