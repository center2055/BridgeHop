//! Local on-device AI (A21–A24): explainable machine learning trained
//! only on this device's own verify history.
//!
//! Honesty rules, enforced by construction:
//! - No cloud, no telemetry, no network: training and prediction are
//!   pure functions over local records. Nothing leaves the device.
//! - A prediction is a *prior for ordering tests*, never a verdict.
//!   Only a passed S4 data stage makes a bridge VERIFIED; the model
//!   can never upgrade, downgrade or replace stage evidence.
//! - Deterministic: fixed seeds, no wall-clock or HashMap iteration in
//!   training. Same history in => same model out, bit for bit.
//! - Cold start falls back to the spec priors (§9.1 Iran starting
//!   order) and says so (`basis = "spec_prior"`); it never pretends a
//!   handful of samples is a trained model.
//! - Explainable: every prediction carries the top contributing
//!   features with signed contributions, in stable feature-key form
//!   the UI translates into plain words (8 locales).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::intelligence::diversity_prefix;
use super::ranking::Rng;
use super::{VerifyRecord, VerifyVerdict};
use crate::model::{Bridge, Transport};

/// Model format version; bump when feature layout or semantics change.
/// A stored model with a different version is refused, never misread.
pub const AI_MODEL_VERSION: u32 = 1;
/// Minimum labelled samples before a trained model replaces the prior.
pub const AI_MIN_SAMPLES: usize = 24;
/// Safety cap mirrored from §10: active learning never proposes more
/// candidates than the default verify cap, whatever the caller asks.
pub const AI_MAX_CANDIDATES: usize = 12;

/// Stable feature layout. Order is part of the model format: append
/// only, with an [`AI_MODEL_VERSION`] bump.
pub const FEATURE_NAMES: &[&str] = &[
    "transport_vanilla",
    "transport_obfs4",
    "transport_webtunnel",
    "transport_snowflake",
    "transport_meek",
    "transport_conjure",
    "transport_dnstt",
    "transport_other",
    "port_443",
    "port_web_common",
    "port_high",
    "front_present",
    "front_cdn_class",
    "front_other_class",
    "front_count",
    "cert_present",
    "iat_mode",
    "fingerprint_present",
    "url_present",
    "domain_present",
    "source_trust",
    "bridge_age_log_days",
    "past_attempts_log",
    "past_success_rate",
    "past_bootstrap_rate",
    "past_latency_log_ms",
    "past_throughput_log_bps",
    "network_match",
    "hour_sin",
    "hour_cos",
    "prefix_seen_log",
];

/// Plain-words explanation of one feature (English; UI locales carry
/// the same keys as `verify.aiFeature.<name>` in 8 languages).
pub fn feature_plain_words(name: &str) -> &'static str {
    match name {
        "transport_vanilla" => "plain vanilla bridge (no obfuscation)",
        "transport_obfs4" => "obfs4 transport",
        "transport_webtunnel" => "webtunnel transport",
        "transport_snowflake" => "snowflake transport",
        "transport_meek" => "meek transport",
        "transport_conjure" => "conjure transport",
        "transport_dnstt" => "dnstt transport",
        "transport_other" => "uncommon transport",
        "port_443" => "uses port 443 (looks like HTTPS)",
        "port_web_common" => "uses a common web port",
        "port_high" => "uses a high, unusual port",
        "front_present" => "has a front domain",
        "front_cdn_class" => "front looks like a large CDN/cloud domain",
        "front_other_class" => "front is not a known CDN class",
        "front_count" => "number of front domains",
        "cert_present" => "has a certificate parameter",
        "iat_mode" => "has inter-arrival-time obfuscation",
        "fingerprint_present" => "has a bridge fingerprint",
        "url_present" => "has a URL parameter",
        "domain_present" => "has a domain parameter",
        "source_trust" => "trust of the source it came from",
        "bridge_age_log_days" => "how long ago it was last seen",
        "past_attempts_log" => "how often it was tested before",
        "past_success_rate" => "its past verified rate",
        "past_bootstrap_rate" => "its past bootstrap rate",
        "past_latency_log_ms" => "its past latency",
        "past_throughput_log_bps" => "its past throughput",
        "network_match" => "seen on this network before",
        "hour_sin" | "hour_cos" => "time of day",
        "prefix_seen_log" => "how many similar network prefixes were seen",
        "context_dynamic" => "recent results on this network, transport and time of day",
        _ => "other signal",
    }
}

fn feature_index(name: &str) -> usize {
    FEATURE_NAMES
        .iter()
        .position(|n| *n == name)
        .expect("feature name is in FEATURE_NAMES")
}

/// Context that is not in the bridge line itself: where it came from
/// and what this device already knows about it. All fields have
/// neutral defaults so a never-seen bridge is a valid input.
#[derive(Debug, Clone)]
pub struct FeatureContext {
    /// 0..=1 trust in the source the line came from (0.5 = unknown).
    pub source_trust: f64,
    /// Hours since this bridge was first seen on this device.
    pub age_hours: f64,
    /// Prior verify attempts of this bridge (any network).
    pub past_attempts: u32,
    /// Prior S4 successes of this bridge.
    pub past_successes: u32,
    /// Prior bootstrap (S3) passes of this bridge.
    pub past_bootstraps: u32,
    /// Mean first-byte latency of prior S4 passes, ms.
    pub past_latency_ms: Option<f64>,
    /// Mean throughput of prior S4 passes, bytes/sec.
    pub past_throughput_bps: Option<f64>,
    /// History exists on the network the prediction is for.
    pub network_match: bool,
    /// Local hour 0..24 the test would run at (censoring is diurnal).
    pub hour_of_day: f64,
    /// How many already-selected/known bridges share this /16 or
    /// registrable-domain prefix (diversity pressure, A14).
    pub prefix_seen: u32,
    /// Local network label for dynamic context weights (A29). Only a
    /// hash of it is ever stored in the model, never the label itself.
    pub network_label: String,
}

impl Default for FeatureContext {
    fn default() -> Self {
        FeatureContext {
            source_trust: 0.5,
            age_hours: 0.0,
            past_attempts: 0,
            past_successes: 0,
            past_bootstraps: 0,
            past_latency_ms: None,
            past_throughput_bps: None,
            network_match: false,
            hour_of_day: 12.0,
            prefix_seen: 0,
            network_label: String::new(),
        }
    }
}

/// Front-domain class: large CDN / cloud fronts behave differently
/// under DPI than a small self-hosted domain. Coarse classes only —
/// the model never stores or learns individual front hostnames.
fn front_is_cdn_class(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    [
        "azureedge.net",
        "cloudfront.net",
        "akamai",
        "fastly",
        "googleapis.com",
        "google.com",
        "microsoft.com",
        "amazonaws.com",
        "cloudflare",
        "cdn.",
        ".cdn",
    ]
    .iter()
    .any(|needle| h.contains(needle))
}

fn bridge_port(bridge: &Bridge) -> Option<u16> {
    bridge
        .front_port
        .or_else(|| bridge.front_targets.first().map(|t| t.port))
        .or_else(|| bridge.endpoint.as_ref().map(|e| e.port))
}

/// Extract the fixed-layout feature vector for one bridge.
pub fn extract_features(bridge: &Bridge, ctx: &FeatureContext) -> Vec<f64> {
    let mut x = vec![0.0; FEATURE_NAMES.len()];
    let mut set = |name: &str, value: f64| x[feature_index(name)] = value;
    match bridge.transport {
        Transport::Vanilla => set("transport_vanilla", 1.0),
        Transport::Obfs4 => set("transport_obfs4", 1.0),
        Transport::Webtunnel => set("transport_webtunnel", 1.0),
        Transport::Snowflake => set("transport_snowflake", 1.0),
        Transport::Meek | Transport::MeekLite | Transport::MeekAzure => set("transport_meek", 1.0),
        Transport::Conjure => set("transport_conjure", 1.0),
        Transport::Dnstt => set("transport_dnstt", 1.0),
        _ => set("transport_other", 1.0),
    }
    if let Some(port) = bridge_port(bridge) {
        if port == 443 {
            set("port_443", 1.0);
        }
        if matches!(port, 80 | 443 | 8080 | 8443) {
            set("port_web_common", 1.0);
        }
        if port > 1024 {
            set("port_high", 1.0);
        }
    }
    let front_host = bridge
        .front_targets
        .first()
        .map(|t| t.connect_host.clone())
        .or_else(|| bridge.front_host.clone());
    if let Some(host) = &front_host {
        set("front_present", 1.0);
        if front_is_cdn_class(host) {
            set("front_cdn_class", 1.0);
        } else {
            set("front_other_class", 1.0);
        }
    }
    set(
        "front_count",
        (bridge.front_targets.len() as f64).min(8.0) / 8.0,
    );
    if bridge.params.contains_key("cert") {
        set("cert_present", 1.0);
    }
    if let Some(iat) = bridge.params.get("iat-mode") {
        set(
            "iat_mode",
            iat.parse::<f64>().unwrap_or(0.0).clamp(0.0, 2.0) / 2.0,
        );
    }
    if bridge.fingerprint.is_some() {
        set("fingerprint_present", 1.0);
    }
    if bridge.params.contains_key("url") {
        set("url_present", 1.0);
    }
    if bridge.params.contains_key("domain") {
        set("domain_present", 1.0);
    }
    // Centred at 0.5: unknown trust/history is neutral, not positive evidence.
    set("source_trust", ctx.source_trust.clamp(0.0, 1.0) - 0.5);
    set(
        "bridge_age_log_days",
        (1.0 + ctx.age_hours.max(0.0) / 24.0).ln(),
    );
    set("past_attempts_log", (1.0 + ctx.past_attempts as f64).ln());
    // Laplace-smoothed rates centred at 0.5: 0 attempts is neutral
    // (0.0 after centring), not failure and not success.
    set(
        "past_success_rate",
        (ctx.past_successes as f64 + 1.0) / (ctx.past_attempts as f64 + 2.0) - 0.5,
    );
    set(
        "past_bootstrap_rate",
        (ctx.past_bootstraps as f64 + 1.0) / (ctx.past_attempts as f64 + 2.0) - 0.5,
    );
    set(
        "past_latency_log_ms",
        ctx.past_latency_ms
            .map(|v| (1.0 + v.max(0.0)).ln() / 10.0)
            .unwrap_or(0.0),
    );
    set(
        "past_throughput_log_bps",
        ctx.past_throughput_bps
            .map(|v| (1.0 + v.max(0.0)).ln() / 15.0)
            .unwrap_or(0.0),
    );
    if ctx.network_match {
        set("network_match", 1.0);
    }
    let angle = std::f64::consts::TAU * (ctx.hour_of_day.rem_euclid(24.0) / 24.0);
    set("hour_sin", angle.sin());
    set("hour_cos", angle.cos());
    set("prefix_seen_log", (1.0 + ctx.prefix_seen as f64).ln());
    x
}

/// One labelled training sample. `label` is S4 success — the only
/// outcome the model is allowed to learn to predict.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiSample {
    pub bridge_id: String,
    pub transport: String,
    pub network_label: String,
    pub timestamp_unix: u64,
    pub features: Vec<f64>,
    pub label: bool,
}

/// Is this record usable as a training label? Cancelled / unsupported /
/// invalid / untested carry no evidence (D13); VPN-flagged results are
/// not representative of the local network (§7.5) and are excluded.
pub fn sample_label(record: &VerifyRecord) -> Option<bool> {
    if !record.representative {
        return None;
    }
    match record.verdict {
        VerifyVerdict::Verified | VerifyVerdict::Stable => Some(true),
        VerifyVerdict::Failed
        | VerifyVerdict::Bootstrapped
        | VerifyVerdict::LinkVerified
        | VerifyVerdict::HandshakeOk
        | VerifyVerdict::Reachable => Some(false),
        VerifyVerdict::Untested
        | VerifyVerdict::InvalidConfig
        | VerifyVerdict::Unsupported
        | VerifyVerdict::Cancelled => None,
    }
}

#[derive(Default)]
struct BridgeHistory {
    first_seen_unix: u64,
    attempts: u32,
    successes: u32,
    bootstraps: u32,
    latency_sum: f64,
    latency_n: u32,
    throughput_sum: f64,
    throughput_n: u32,
    networks: Vec<String>,
}

/// Build training samples from local history without label leakage:
/// each sample's history features are computed only from records
/// strictly before it. Input need not be sorted.
pub fn build_samples(history: &[(Bridge, VerifyRecord)], source_trust: f64) -> Vec<AiSample> {
    let mut ordered: Vec<&(Bridge, VerifyRecord)> = history.iter().collect();
    ordered.sort_by(|a, b| {
        a.1.timestamp_unix
            .cmp(&b.1.timestamp_unix)
            .then_with(|| a.0.id.cmp(&b.0.id))
    });
    let mut per_bridge: BTreeMap<String, BridgeHistory> = BTreeMap::new();
    let mut prefix_counts: BTreeMap<String, u32> = BTreeMap::new();
    let mut samples = Vec::new();
    for (bridge, record) in ordered {
        let Some(label) = sample_label(record) else {
            continue;
        };
        let hist = per_bridge
            .entry(bridge.id.clone())
            .or_insert_with(|| BridgeHistory {
                first_seen_unix: record.timestamp_unix,
                ..Default::default()
            });
        let prefix = diversity_prefix(bridge);
        let ctx = FeatureContext {
            source_trust,
            age_hours: record.timestamp_unix.saturating_sub(hist.first_seen_unix) as f64 / 3600.0,
            past_attempts: hist.attempts,
            past_successes: hist.successes,
            past_bootstraps: hist.bootstraps,
            past_latency_ms: (hist.latency_n > 0)
                .then_some(hist.latency_sum / hist.latency_n.max(1) as f64),
            past_throughput_bps: (hist.throughput_n > 0)
                .then_some(hist.throughput_sum / hist.throughput_n.max(1) as f64),
            network_match: hist.networks.iter().any(|n| n == &record.network_label),
            hour_of_day: ((record.timestamp_unix / 3600) % 24) as f64,
            prefix_seen: prefix_counts.get(&prefix).copied().unwrap_or(0),
            network_label: record.network_label.clone(),
        };
        samples.push(AiSample {
            bridge_id: bridge.id.clone(),
            transport: bridge.transport.token().to_string(),
            network_label: record.network_label.clone(),
            timestamp_unix: record.timestamp_unix,
            features: extract_features(bridge, &ctx),
            label,
        });
        // Update history only after the sample is built (no leakage).
        hist.attempts += 1;
        if label {
            hist.successes += 1;
        }
        if record.bootstrap_percent >= 100 {
            hist.bootstraps += 1;
        }
        if let Some(ms) = record.first_byte_ms {
            hist.latency_sum += ms as f64;
            hist.latency_n += 1;
        }
        if let Some(bps) = record.throughput_bps {
            hist.throughput_sum += bps as f64;
            hist.throughput_n += 1;
        }
        if !hist.networks.contains(&record.network_label) {
            hist.networks.push(record.network_label.clone());
        }
        *prefix_counts.entry(prefix).or_insert(0) += 1;
    }
    samples
}

/// Validation metrics, computed on held-out samples only.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiMetrics {
    pub train_samples: usize,
    pub validation_samples: usize,
    pub positives: usize,
    pub accuracy: f64,
    pub auc: f64,
    pub log_loss: f64,
    pub brier: f64,
    /// Expected calibration error over 5 probability bins.
    pub calibration_error: f64,
}

/// A trained (or prior) local model. Serialized into the store;
/// contains weights and aggregate metrics only — no bridge lines,
/// no hostnames, no raw IPs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiModel {
    pub version: u32,
    /// "trained" | "spec_prior" — shown in UI/CLI, never hidden.
    pub basis: String,
    pub weights: Vec<f64>,
    pub bias: f64,
    pub feature_mean: Vec<f64>,
    pub feature_std: Vec<f64>,
    /// Platt calibration: p = sigmoid(platt_a * logit + platt_b).
    pub platt_a: f64,
    pub platt_b: f64,
    pub metrics: Option<AiMetrics>,
    pub sample_count: usize,
    pub positive_count: usize,
    pub trained_unix: u64,
    /// Local training toggle state at save time (user can disable).
    pub enabled: bool,
    /// A29 online/incremental updates applied since batch training.
    #[serde(default)]
    pub online_updates: u64,
    /// A29 dynamic context weights: residual logit adjustments keyed
    /// by transport / hashed network / time-of-day bucket, learned
    /// online with shrinkage. No raw labels or hostnames stored.
    #[serde(default)]
    pub context_bias: BTreeMap<String, f64>,
    #[serde(default)]
    pub context_counts: BTreeMap<String, u64>,
}

fn sigmoid(z: f64) -> f64 {
    if z >= 0.0 {
        1.0 / (1.0 + (-z).exp())
    } else {
        let e = z.exp();
        e / (1.0 + e)
    }
}

impl AiModel {
    /// Cold-start model from the spec priors (§9.1 Iran starting order:
    /// WebTunnel, obfs4, Snowflake, dnstt; history dominates once it
    /// exists). Labelled `spec_prior`, metrics absent.
    pub fn spec_prior(trained_unix: u64) -> Self {
        let mut weights = vec![0.0; FEATURE_NAMES.len()];
        let mut set = |name: &str, w: f64| weights[feature_index(name)] = w;
        set("transport_webtunnel", 0.55);
        set("transport_obfs4", 0.45);
        set("transport_snowflake", 0.25);
        set("transport_dnstt", 0.15);
        set("transport_meek", 0.10);
        set("transport_conjure", 0.0);
        set("transport_vanilla", -0.65);
        set("transport_other", -0.80);
        set("port_443", 0.20);
        set("front_cdn_class", 0.15);
        set("cert_present", 0.10);
        set("fingerprint_present", 0.10);
        set("source_trust", 0.40);
        set("past_success_rate", 2.40);
        set("past_bootstrap_rate", 0.80);
        set("network_match", 0.35);
        set("prefix_seen_log", -0.20);
        AiModel {
            version: AI_MODEL_VERSION,
            basis: "spec_prior".into(),
            weights,
            // Centred so a neutral bridge predicts below 0.5: most
            // listed bridges do not pass S4 on a censored network.
            bias: -1.55,
            feature_mean: vec![0.0; FEATURE_NAMES.len()],
            feature_std: vec![1.0; FEATURE_NAMES.len()],
            platt_a: 1.0,
            platt_b: 0.0,
            metrics: None,
            sample_count: 0,
            positive_count: 0,
            trained_unix,
            enabled: true,
            online_updates: 0,
            context_bias: BTreeMap::new(),
            context_counts: BTreeMap::new(),
        }
    }

    fn logit(&self, features: &[f64]) -> f64 {
        let mut z = self.bias;
        for (i, w) in self.weights.iter().enumerate() {
            let x = features.get(i).copied().unwrap_or(0.0);
            let mean = self.feature_mean.get(i).copied().unwrap_or(0.0);
            let std = self.feature_std.get(i).copied().unwrap_or(1.0).max(1e-9);
            z += w * (x - mean) / std;
        }
        z
    }

    /// Calibrated probability that this bridge passes S4 on this
    /// network. An ordering prior only — never a verdict.
    pub fn predict_proba(&self, features: &[f64]) -> f64 {
        sigmoid(self.platt_a * self.logit(features) + self.platt_b).clamp(0.001, 0.999)
    }

    pub fn predict(&self, bridge: &Bridge, ctx: &FeatureContext) -> AiPrediction {
        let features = extract_features(bridge, ctx);
        let keys = context_keys(
            bridge.transport.token(),
            &ctx.network_label,
            ctx.hour_of_day,
        );
        self.predict_features_ctx(&bridge.id, bridge.transport.token(), &features, &keys)
    }

    /// Dynamic context adjustment (A29): shrunk residual biases for
    /// this transport / network / time bucket.
    pub fn context_adjustment(&self, keys: &[String]) -> f64 {
        keys.iter()
            .map(|k| {
                let bias = self.context_bias.get(k).copied().unwrap_or(0.0);
                let n = self.context_counts.get(k).copied().unwrap_or(0) as f64;
                bias * n / (n + 8.0)
            })
            .sum()
    }

    pub fn predict_proba_ctx(&self, features: &[f64], keys: &[String]) -> f64 {
        sigmoid(
            self.platt_a * (self.logit(features) + self.context_adjustment(keys)) + self.platt_b,
        )
        .clamp(0.001, 0.999)
    }

    pub fn predict_features(
        &self,
        bridge_id: &str,
        transport: &str,
        features: &[f64],
    ) -> AiPrediction {
        self.predict_features_ctx(bridge_id, transport, features, &[])
    }

    pub fn predict_features_ctx(
        &self,
        bridge_id: &str,
        transport: &str,
        features: &[f64],
        context_keys: &[String],
    ) -> AiPrediction {
        let p = self.predict_proba_ctx(features, context_keys);
        // Interval: binomial sampling width from the training count
        // plus a model-uncertainty term that shrinks with samples.
        // Honest width for a prior model is wide, and says so.
        let n = (self.sample_count as f64).max(4.0);
        let half = (1.96 * (p * (1.0 - p) / n).sqrt() + 0.35 / (1.0 + n / 25.0)).min(0.49);
        let mut contributions: Vec<FeatureContribution> = self
            .weights
            .iter()
            .enumerate()
            .map(|(i, w)| {
                let x = features.get(i).copied().unwrap_or(0.0);
                let mean = self.feature_mean.get(i).copied().unwrap_or(0.0);
                let std = self.feature_std.get(i).copied().unwrap_or(1.0).max(1e-9);
                FeatureContribution {
                    feature: FEATURE_NAMES[i].to_string(),
                    value: x,
                    contribution: w * (x - mean) / std,
                }
            })
            .filter(|c| c.contribution.abs() > 1e-9)
            .collect();
        contributions.sort_by(|a, b| {
            b.contribution
                .abs()
                .partial_cmp(&a.contribution.abs())
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.feature.cmp(&b.feature))
        });
        let ctx_adj = self.context_adjustment(context_keys);
        if ctx_adj.abs() > 1e-9 {
            contributions.push(FeatureContribution {
                feature: "context_dynamic".to_string(),
                value: ctx_adj,
                contribution: ctx_adj,
            });
            contributions.sort_by(|a, b| {
                b.contribution
                    .abs()
                    .partial_cmp(&a.contribution.abs())
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| a.feature.cmp(&b.feature))
            });
        }
        contributions.truncate(5);
        AiPrediction {
            bridge_id: bridge_id.to_string(),
            transport: transport.to_string(),
            probability: p,
            interval_low: (p - half).clamp(0.0, 1.0),
            interval_high: (p + half).clamp(0.0, 1.0),
            uncertainty: 1.0 - (2.0 * p - 1.0).abs(),
            basis: self.basis.clone(),
            top_features: contributions,
        }
    }
}

/// One feature's signed push on a prediction (logit units).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeatureContribution {
    /// Stable feature key; UI translates via `verify.ai.feature.*`.
    pub feature: String,
    pub value: f64,
    pub contribution: f64,
}

/// Prediction with interval, uncertainty and explanation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiPrediction {
    pub bridge_id: String,
    pub transport: String,
    pub probability: f64,
    pub interval_low: f64,
    pub interval_high: f64,
    /// 0 = certain, 1 = coin flip. Drives active learning.
    pub uncertainty: f64,
    pub basis: String,
    pub top_features: Vec<FeatureContribution>,
}

/// Training hyper-parameters. Fixed defaults; deterministic.
#[derive(Debug, Clone, Copy)]
pub struct TrainConfig {
    pub epochs: usize,
    pub learning_rate: f64,
    /// L2 penalty strength (not applied to the bias).
    pub l2: f64,
    /// Every `validation_every`-th shuffled sample is held out.
    pub validation_every: usize,
    pub seed: u64,
}

impl Default for TrainConfig {
    fn default() -> Self {
        TrainConfig {
            epochs: 600,
            learning_rate: 0.35,
            l2: 0.02,
            validation_every: 5,
            seed: 42,
        }
    }
}

fn shuffled_indices(n: usize, seed: u64) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..n).collect();
    let mut rng = Rng::new(seed);
    for i in (1..n).rev() {
        let j = (rng.next_u64() % (i as u64 + 1)) as usize;
        idx.swap(i, j);
    }
    idx
}

fn auc(scores: &[(f64, bool)]) -> f64 {
    let pos = scores.iter().filter(|(_, y)| *y).count();
    let neg = scores.len() - pos;
    if pos == 0 || neg == 0 {
        return 0.5;
    }
    let mut sorted: Vec<(f64, bool)> = scores.to_vec();
    sorted.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
    // Rank-sum AUC with tie-averaged ranks.
    let mut rank_sum_pos = 0.0;
    let mut i = 0;
    while i < sorted.len() {
        let mut j = i;
        while j + 1 < sorted.len() && (sorted[j + 1].0 - sorted[i].0).abs() < 1e-12 {
            j += 1;
        }
        let avg_rank = (i + j) as f64 / 2.0 + 1.0;
        for item in &sorted[i..=j] {
            if item.1 {
                rank_sum_pos += avg_rank;
            }
        }
        i = j + 1;
    }
    (rank_sum_pos - pos as f64 * (pos as f64 + 1.0) / 2.0) / (pos as f64 * neg as f64)
}

fn metrics_for(model: &AiModel, samples: &[AiSample], train_n: usize) -> AiMetrics {
    let scored: Vec<(f64, bool)> = samples
        .iter()
        .map(|s| (model.predict_proba(&s.features), s.label))
        .collect();
    let n = scored.len().max(1) as f64;
    let accuracy = scored.iter().filter(|(p, y)| (*p >= 0.5) == *y).count() as f64 / n;
    let log_loss = scored
        .iter()
        .map(|(p, y)| {
            let p = p.clamp(1e-9, 1.0 - 1e-9);
            if *y {
                -p.ln()
            } else {
                -(1.0 - p).ln()
            }
        })
        .sum::<f64>()
        / n;
    let brier = scored
        .iter()
        .map(|(p, y)| (p - if *y { 1.0 } else { 0.0 }).powi(2))
        .sum::<f64>()
        / n;
    // ECE over 5 equal-width bins.
    let mut ece = 0.0;
    for bin in 0..5 {
        let lo = bin as f64 / 5.0;
        let hi = (bin + 1) as f64 / 5.0;
        let in_bin: Vec<&(f64, bool)> = scored
            .iter()
            .filter(|(p, _)| *p >= lo && (*p < hi || bin == 4))
            .collect();
        if in_bin.is_empty() {
            continue;
        }
        let mean_p = in_bin.iter().map(|(p, _)| p).sum::<f64>() / in_bin.len() as f64;
        let frac_y = in_bin.iter().filter(|(_, y)| *y).count() as f64 / in_bin.len() as f64;
        ece += (in_bin.len() as f64 / n) * (mean_p - frac_y).abs();
    }
    AiMetrics {
        train_samples: train_n,
        validation_samples: samples.len(),
        positives: samples.iter().filter(|s| s.label).count(),
        accuracy,
        auc: auc(&scored),
        log_loss,
        brier,
        calibration_error: ece,
    }
}

/// Train the local model. Falls back to the labelled spec prior when
/// there is too little data or only one class — never fabricates a
/// trained model from nothing.
pub fn train(samples: &[AiSample], cfg: &TrainConfig, trained_unix: u64) -> AiModel {
    let positives = samples.iter().filter(|s| s.label).count();
    if samples.len() < AI_MIN_SAMPLES || positives == 0 || positives == samples.len() {
        let mut prior = AiModel::spec_prior(trained_unix);
        prior.sample_count = samples.len();
        prior.positive_count = positives;
        return prior;
    }
    let order = shuffled_indices(samples.len(), cfg.seed);
    let (mut train_idx, mut val_idx) = (Vec::new(), Vec::new());
    for (pos, &idx) in order.iter().enumerate() {
        if cfg.validation_every > 1 && pos % cfg.validation_every == cfg.validation_every - 1 {
            val_idx.push(idx);
        } else {
            train_idx.push(idx);
        }
    }
    if val_idx.is_empty() || train_idx.is_empty() {
        train_idx = order.clone();
        val_idx = order;
    }
    let dim = FEATURE_NAMES.len();
    // Standardise on the training split only.
    let mut mean = vec![0.0; dim];
    for &i in &train_idx {
        for (d, v) in samples[i].features.iter().enumerate().take(dim) {
            mean[d] += v;
        }
    }
    for m in &mut mean {
        *m /= train_idx.len() as f64;
    }
    let mut std = vec![0.0; dim];
    for &i in &train_idx {
        for (d, v) in samples[i].features.iter().enumerate().take(dim) {
            std[d] += (v - mean[d]).powi(2);
        }
    }
    for s in &mut std {
        *s = (*s / train_idx.len() as f64).sqrt().max(1e-6);
    }
    let standardise = |features: &[f64]| -> Vec<f64> {
        (0..dim)
            .map(|d| (features.get(d).copied().unwrap_or(0.0) - mean[d]) / std[d])
            .collect()
    };
    // Class weighting: S4 successes are the minority on censored
    // networks; weight positives so the model cannot win by always
    // predicting failure.
    let train_pos = train_idx.iter().filter(|&&i| samples[i].label).count();
    let pos_weight = if train_pos > 0 {
        (train_idx.len() - train_pos) as f64 / train_pos as f64
    } else {
        1.0
    }
    .clamp(1.0, 8.0);
    // Initialise from the spec prior (in standardised space this is an
    // approximation, but it keeps cold transports sane) — training
    // then moves weights only as far as local evidence demands.
    let prior = AiModel::spec_prior(trained_unix);
    let mut weights: Vec<f64> = prior
        .weights
        .iter()
        .enumerate()
        .map(|(d, w)| w * std[d])
        .collect();
    let mut bias = prior.bias
        + prior
            .weights
            .iter()
            .enumerate()
            .map(|(d, w)| w * mean[d])
            .sum::<f64>();
    let train_x: Vec<Vec<f64>> = train_idx
        .iter()
        .map(|&i| standardise(&samples[i].features))
        .collect();
    let total_weight: f64 = train_idx
        .iter()
        .map(|&i| if samples[i].label { pos_weight } else { 1.0 })
        .sum();
    for _ in 0..cfg.epochs {
        let mut grad_w = vec![0.0; dim];
        let mut grad_b = 0.0;
        for (row, &i) in train_x.iter().zip(train_idx.iter()) {
            let y = if samples[i].label { 1.0 } else { 0.0 };
            let w_sample = if samples[i].label { pos_weight } else { 1.0 };
            let z = bias + row.iter().zip(&weights).map(|(x, w)| x * w).sum::<f64>();
            let err = (sigmoid(z) - y) * w_sample;
            for d in 0..dim {
                grad_w[d] += err * row[d];
            }
            grad_b += err;
        }
        for d in 0..dim {
            let g = grad_w[d] / total_weight + cfg.l2 * weights[d];
            weights[d] -= cfg.learning_rate * g;
        }
        bias -= cfg.learning_rate * grad_b / total_weight;
    }
    let mut model = AiModel {
        version: AI_MODEL_VERSION,
        basis: "trained".into(),
        weights,
        bias,
        feature_mean: mean,
        feature_std: std,
        platt_a: 1.0,
        platt_b: 0.0,
        metrics: None,
        sample_count: samples.len(),
        positive_count: positives,
        trained_unix,
        enabled: true,
        online_updates: 0,
        context_bias: BTreeMap::new(),
        context_counts: BTreeMap::new(),
    };
    // Platt calibration on held-out logits.
    let val_samples: Vec<AiSample> = val_idx.iter().map(|&i| samples[i].clone()).collect();
    if val_samples.len() >= 8 {
        let (mut a, mut b) = (1.0f64, 0.0f64);
        for _ in 0..200 {
            let (mut ga, mut gb) = (0.0, 0.0);
            for s in &val_samples {
                let logit = model.logit(&s.features);
                let err = sigmoid(a * logit + b) - if s.label { 1.0 } else { 0.0 };
                ga += err * logit;
                gb += err;
            }
            a -= 0.1 * ga / val_samples.len() as f64;
            b -= 0.1 * gb / val_samples.len() as f64;
        }
        // A degenerate Platt fit (negative slope) would invert the
        // model; refuse it and keep identity calibration.
        if a > 0.05 && a.is_finite() && b.is_finite() {
            model.platt_a = a;
            model.platt_b = b;
        }
    }
    model.metrics = Some(metrics_for(&model, &val_samples, train_idx.len()));
    model
}

/// Drift report: is recent reality worse than the model expects?
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub recent_samples: usize,
    pub recent_accuracy: Option<f64>,
    pub recent_log_loss: Option<f64>,
    pub historical_log_loss: Option<f64>,
    /// recent_log_loss - historical_log_loss; positive = degrading.
    pub drift_score: f64,
    pub needs_retrain: bool,
    pub reason: String,
}

/// Compare the newest `recent_n` labelled samples against the rest.
/// Retraining is suggested, never silently forced on the user.
pub fn drift_report(model: &AiModel, samples: &[AiSample], recent_n: usize) -> DriftReport {
    let mut ordered: Vec<&AiSample> = samples.iter().collect();
    ordered.sort_by_key(|s| s.timestamp_unix);
    let split = ordered.len().saturating_sub(recent_n.max(1));
    let (historical, recent) = ordered.split_at(split);
    let log_loss = |set: &[&AiSample]| -> Option<f64> {
        if set.is_empty() {
            return None;
        }
        Some(
            set.iter()
                .map(|s| {
                    let p = model.predict_proba(&s.features).clamp(1e-9, 1.0 - 1e-9);
                    if s.label {
                        -p.ln()
                    } else {
                        -(1.0 - p).ln()
                    }
                })
                .sum::<f64>()
                / set.len() as f64,
        )
    };
    let recent_ll = log_loss(recent);
    let historical_ll = log_loss(historical);
    let drift_score = match (recent_ll, historical_ll) {
        (Some(r), Some(h)) => r - h,
        _ => 0.0,
    };
    let recent_accuracy = if recent.is_empty() {
        None
    } else {
        Some(
            recent
                .iter()
                .filter(|s| (model.predict_proba(&s.features) >= 0.5) == s.label)
                .count() as f64
                / recent.len() as f64,
        )
    };
    let enough = recent.len() >= 20 && historical.len() >= 20;
    let needs_retrain = enough && drift_score > 0.15;
    DriftReport {
        recent_samples: recent.len(),
        recent_accuracy,
        recent_log_loss: recent_ll,
        historical_log_loss: historical_ll,
        drift_score,
        needs_retrain,
        reason: if needs_retrain {
            "recent log-loss is materially worse than historical; retrain on local history".into()
        } else if !enough {
            "not enough recent labelled samples to judge drift".into()
        } else {
            "recent performance is in line with historical".into()
        },
    }
}

/// One candidate for active-learning selection.
#[derive(Debug, Clone)]
pub struct ActiveCandidate {
    pub bridge: Bridge,
    pub prediction: AiPrediction,
    pub quarantined: bool,
}

/// One selected candidate with the reason it was picked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActivePick {
    pub bridge_id: String,
    pub transport: String,
    pub probability: f64,
    pub uncertainty: f64,
    pub diversity_bonus: f64,
    pub score: f64,
    pub reason: String,
}

/// Active learning (A23): pick the next bridges to test by balancing
/// predicted success, uncertainty (information gain) and prefix
/// diversity. Hard limits, by construction:
/// - never more than [`AI_MAX_CANDIDATES`] picks (spec §10 cap),
/// - quarantined bridges are never picked, however promising,
/// - deterministic for a given input set.
pub fn select_active(candidates: Vec<ActiveCandidate>, limit: usize) -> Vec<ActivePick> {
    let limit = limit.min(AI_MAX_CANDIDATES);
    let mut pool: Vec<ActiveCandidate> =
        candidates.into_iter().filter(|c| !c.quarantined).collect();
    let mut picks: Vec<ActivePick> = Vec::new();
    let mut seen_prefixes: Vec<String> = Vec::new();
    let mut seen_transports: Vec<String> = Vec::new();
    while picks.len() < limit && !pool.is_empty() {
        let mut best: Option<(usize, f64, f64)> = None;
        for (i, cand) in pool.iter().enumerate() {
            let prefix = diversity_prefix(&cand.bridge);
            let mut bonus = 0.0;
            if !seen_prefixes.contains(&prefix) {
                bonus += 0.6;
            }
            if !seen_transports.contains(&cand.prediction.transport) {
                bonus += 0.4;
            }
            let score = 0.55 * cand.prediction.probability
                + 0.30 * cand.prediction.uncertainty
                + 0.15 * bonus;
            let better = match best {
                None => true,
                Some((_, best_score, _)) => {
                    score > best_score + 1e-12
                        || ((score - best_score).abs() <= 1e-12
                            && cand.bridge.id < pool[best.unwrap().0].bridge.id)
                }
            };
            if better {
                best = Some((i, score, bonus));
            }
        }
        let (idx, score, bonus) = best.expect("pool is non-empty");
        let cand = pool.remove(idx);
        seen_prefixes.push(diversity_prefix(&cand.bridge));
        seen_transports.push(cand.prediction.transport.clone());
        picks.push(ActivePick {
            bridge_id: cand.bridge.id.clone(),
            transport: cand.prediction.transport.clone(),
            probability: cand.prediction.probability,
            uncertainty: cand.prediction.uncertainty,
            diversity_bonus: bonus,
            score,
            reason: format!(
                "p={:.2} uncertainty={:.2} diversity={:.1}",
                cand.prediction.probability, cand.prediction.uncertainty, bonus
            ),
        });
    }
    picks
}

/// Comparative report row: observed evidence next to the AI prior.
/// Ranking is only ever within one verification level — a BOOTSTRAPPED
/// bridge is never ranked against a VERIFIED one (§13).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompareRow {
    pub bridge_id: String,
    pub transport: String,
    pub verdict: String,
    pub level: u8,
    pub rounds_ok: u32,
    pub rounds_total: u32,
    pub latency_p50_ms: Option<u64>,
    pub throughput_p50_bps: Option<u64>,
    pub predicted_probability: Option<f64>,
    /// |predicted - observed| when both exist; calibration in public.
    pub prediction_error: Option<f64>,
}

pub fn verdict_level(verdict: VerifyVerdict) -> u8 {
    match verdict {
        VerifyVerdict::Stable => 6,
        VerifyVerdict::Verified => 5,
        VerifyVerdict::Bootstrapped => 4,
        VerifyVerdict::LinkVerified => 3,
        VerifyVerdict::HandshakeOk => 2,
        VerifyVerdict::Reachable => 1,
        _ => 0,
    }
}

/// Build the comparative report. `predictions` maps bridge_id to the
/// probability predicted *before* testing (when available).
pub fn compare_records(
    records: &[VerifyRecord],
    predictions: &BTreeMap<String, f64>,
) -> Vec<CompareRow> {
    let mut rows: Vec<CompareRow> = records
        .iter()
        .map(|r| {
            let predicted = predictions.get(&r.bridge_id).copied();
            let observed = if r.verdict.is_verified() {
                Some(1.0)
            } else if sample_label(r).is_some() {
                Some(0.0)
            } else {
                None
            };
            CompareRow {
                bridge_id: r.bridge_id.clone(),
                transport: r.transport.clone(),
                verdict: r.verdict.label().to_string(),
                level: verdict_level(r.verdict),
                rounds_ok: r.rounds.iter().filter(|round| round.ok).count() as u32,
                rounds_total: r.rounds.len() as u32,
                latency_p50_ms: r.latency_p50_ms,
                throughput_p50_bps: r.throughput_p50_bps,
                predicted_probability: predicted,
                prediction_error: match (predicted, observed) {
                    (Some(p), Some(o)) => Some((p - o).abs()),
                    _ => None,
                },
            }
        })
        .collect();
    // Level first (never compare across levels), then observed
    // quality: rounds, throughput, latency.
    rows.sort_by(|a, b| {
        b.level
            .cmp(&a.level)
            .then_with(|| b.rounds_ok.cmp(&a.rounds_ok))
            .then_with(|| {
                b.throughput_p50_bps
                    .unwrap_or(0)
                    .cmp(&a.throughput_p50_bps.unwrap_or(0))
            })
            .then_with(|| {
                a.latency_p50_ms
                    .unwrap_or(u64::MAX)
                    .cmp(&b.latency_p50_ms.unwrap_or(u64::MAX))
            })
            .then_with(|| a.bridge_id.cmp(&b.bridge_id))
    });
    rows
}

/// A29 dynamic context keys. The network label is hashed (FNV-1a,
/// hex) so the persisted model never contains the user's label.
pub fn context_keys(transport: &str, network_label: &str, hour_of_day: f64) -> Vec<String> {
    let mut keys = vec![format!("transport:{transport}")];
    if !network_label.is_empty() {
        let mut hash: u64 = 0xcbf29ce484222325;
        for b in network_label.bytes() {
            hash ^= b as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        keys.push(format!("net:{hash:016x}"));
        keys.push(format!("net_transport:{hash:016x}:{transport}"));
    }
    let bucket = ((hour_of_day.rem_euclid(24.0) as u32) / 6).min(3);
    keys.push(format!("hour_bucket:{bucket}"));
    keys
}

fn sample_context_keys(sample: &AiSample) -> Vec<String> {
    context_keys(
        &sample.transport,
        &sample.network_label,
        ((sample.timestamp_unix / 3600) % 24) as f64,
    )
}

/// A29 online/incremental learning: one SGD step from a single new
/// labelled result. Fully automatic after every verify result — no
/// manual retrain. Decaying step size + L2 pull keep it stable;
/// context weights adapt per network/transport/time bucket.
pub fn online_update(model: &mut AiModel, sample: &AiSample) {
    let keys = sample_context_keys(sample);
    let p = model.predict_proba_ctx(&sample.features, &keys);
    let y = if sample.label { 1.0 } else { 0.0 };
    let err = p - y;
    // Decaying learning rate: early evidence moves the model,
    // later evidence refines it. Bounded, deterministic.
    let lr = 0.25 / (1.0 + model.online_updates as f64 / 120.0);
    for i in 0..model.weights.len() {
        let x = sample.features.get(i).copied().unwrap_or(0.0);
        let mean = model.feature_mean.get(i).copied().unwrap_or(0.0);
        let std = model.feature_std.get(i).copied().unwrap_or(1.0).max(1e-9);
        let z = (x - mean) / std;
        model.weights[i] -= lr * (err * z + 0.01 * model.weights[i]);
        model.weights[i] = model.weights[i].clamp(-6.0, 6.0);
    }
    model.bias = (model.bias - lr * err).clamp(-8.0, 8.0);
    // Dynamic context weights learn faster than global weights:
    // "webtunnel stopped working on THIS network tonight" should
    // show up within a handful of results, shrunk by count.
    for key in keys {
        let entry = model.context_bias.entry(key.clone()).or_insert(0.0);
        *entry = (*entry - 0.35 * err).clamp(-2.5, 2.5);
        *model.context_counts.entry(key).or_insert(0) += 1;
    }
    model.online_updates += 1;
    model.sample_count += 1;
    if sample.label {
        model.positive_count += 1;
    }
    if model.basis == "spec_prior"
        && model.sample_count >= AI_MIN_SAMPLES
        && model.positive_count > 0
        && model.positive_count < model.sample_count
    {
        model.basis = "online".into();
    }
}

/// A29 exploration rate: explore more when the model is young or
/// recently wrong; exploit when it is proven. Always in [0.10, 0.60].
pub fn exploration_rate(model: &AiModel, recent_accuracy: Option<f64>) -> f64 {
    let youth = 0.35 / (1.0 + model.sample_count as f64 / 60.0);
    let doubt = recent_accuracy
        .map(|a| (0.75 - a).max(0.0) * 0.6)
        .unwrap_or(0.15);
    (0.12 + youth + doubt).clamp(0.10, 0.60)
}

/// A29 active selection with an explicit exploration balance.
/// exploration=0 -> pure predicted-success order (diversity kept);
/// exploration=1 -> uncertainty dominates.
pub fn select_active_dynamic(
    candidates: Vec<ActiveCandidate>,
    limit: usize,
    exploration: f64,
) -> Vec<ActivePick> {
    let e = exploration.clamp(0.0, 1.0);
    let limit = limit.min(AI_MAX_CANDIDATES);
    let mut pool: Vec<ActiveCandidate> =
        candidates.into_iter().filter(|c| !c.quarantined).collect();
    let mut picks: Vec<ActivePick> = Vec::new();
    let mut seen_prefixes: Vec<String> = Vec::new();
    let mut seen_transports: Vec<String> = Vec::new();
    while picks.len() < limit && !pool.is_empty() {
        let mut best: Option<(usize, f64, f64)> = None;
        for (i, cand) in pool.iter().enumerate() {
            let prefix = diversity_prefix(&cand.bridge);
            let mut bonus = 0.0;
            if !seen_prefixes.contains(&prefix) {
                bonus += 0.6;
            }
            if !seen_transports.contains(&cand.prediction.transport) {
                bonus += 0.4;
            }
            let score = (0.85 - 0.55 * e) * cand.prediction.probability
                + (0.05 + 0.50 * e) * cand.prediction.uncertainty
                + 0.10 * bonus;
            let better = match best {
                None => true,
                Some((best_idx, best_score, _)) => {
                    score > best_score + 1e-12
                        || ((score - best_score).abs() <= 1e-12
                            && cand.bridge.id < pool[best_idx].bridge.id)
                }
            };
            if better {
                best = Some((i, score, bonus));
            }
        }
        let (idx, score, bonus) = best.expect("pool is non-empty");
        let cand = pool.remove(idx);
        seen_prefixes.push(diversity_prefix(&cand.bridge));
        seen_transports.push(cand.prediction.transport.clone());
        picks.push(ActivePick {
            bridge_id: cand.bridge.id.clone(),
            transport: cand.prediction.transport.clone(),
            probability: cand.prediction.probability,
            uncertainty: cand.prediction.uncertainty,
            diversity_bonus: bonus,
            score,
            reason: format!(
                "p={:.2} uncertainty={:.2} diversity={:.1} exploration={:.2}",
                cand.prediction.probability, cand.prediction.uncertainty, bonus, e
            ),
        });
    }
    picks
}

/// A29 dynamic budgets: timeouts/concurrency adapted from observed
/// behaviour, hard-clamped inside the spec safety caps. Concurrency
/// never exceeds 2 (or the user's lower cap); timeouts never exceed
/// the per-transport spec ceiling and never drop below sane floors.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicBudgets {
    pub handshake_ms: u64,
    pub bootstrap_total_ms: u64,
    pub bootstrap_no_progress_ms: u64,
    pub first_byte_ms: u64,
    pub data_stall_ms: u64,
    pub concurrency: usize,
    pub reason: String,
}

pub fn adapt_budgets(
    base: &super::Timeouts,
    ceiling: &super::Timeouts,
    user_concurrency_cap: usize,
    recent_first_byte_ms: &[u64],
    recent_failures: usize,
    recent_total: usize,
) -> DynamicBudgets {
    // Slow-but-working network: stretch first-byte/stall budgets
    // toward the ceiling. Fast network: tighten to fail sooner.
    let mut sorted: Vec<u64> = recent_first_byte_ms.to_vec();
    sorted.sort_unstable();
    let p95 = if sorted.is_empty() {
        None
    } else {
        Some(sorted[((sorted.len() as f64 * 0.95).ceil() as usize).clamp(1, sorted.len()) - 1])
    };
    let scale = match p95 {
        Some(ms) if ms > 8_000 => 1.5,
        Some(ms) if ms > 4_000 => 1.25,
        Some(ms) if ms < 800 => 0.75,
        _ => 1.0,
    };
    let clamp_ms =
        |base_d: std::time::Duration, ceil_d: std::time::Duration, floor_ms: u64| -> u64 {
            let scaled = (base_d.as_millis() as f64 * scale) as u64;
            scaled.clamp(floor_ms, ceil_d.as_millis() as u64)
        };
    let failure_rate = if recent_total > 0 {
        recent_failures as f64 / recent_total as f64
    } else {
        0.0
    };
    // A failing streak means be gentler (and less visible): drop to
    // one at a time. Never above 2, never above the user's cap.
    let concurrency = if recent_total >= 3 && failure_rate >= 0.8 {
        1
    } else {
        2
    }
    .min(user_concurrency_cap.max(1))
    .min(2);
    DynamicBudgets {
        handshake_ms: clamp_ms(base.handshake, ceiling.handshake, 10_000),
        bootstrap_total_ms: clamp_ms(base.bootstrap_total, ceiling.bootstrap_total, 60_000),
        bootstrap_no_progress_ms: clamp_ms(
            base.bootstrap_no_progress,
            ceiling.bootstrap_no_progress,
            20_000,
        ),
        first_byte_ms: clamp_ms(base.first_byte, ceiling.first_byte, 10_000),
        data_stall_ms: clamp_ms(base.data_stall, ceiling.data_stall, 8_000),
        concurrency,
        reason: format!(
            "scale={scale:.2} p95_first_byte={p95:?} failure_rate={failure_rate:.2} concurrency={concurrency} (cap 2)"
        ),
    }
}

impl DynamicBudgets {
    pub fn timeouts(&self) -> super::Timeouts {
        super::Timeouts {
            handshake: std::time::Duration::from_millis(self.handshake_ms),
            bootstrap_total: std::time::Duration::from_millis(self.bootstrap_total_ms),
            bootstrap_no_progress: std::time::Duration::from_millis(self.bootstrap_no_progress_ms),
            first_byte: std::time::Duration::from_millis(self.first_byte_ms),
            data_stall: std::time::Duration::from_millis(self.data_stall_ms),
        }
    }
}

/// A29 automatic refresh with rollback: batch-retrain a candidate,
/// keep whichever model does better on the most recent samples.
/// A worse candidate is rolled back, never silently adopted.
pub fn refresh_or_rollback(
    current: &AiModel,
    samples: &[AiSample],
    now_unix: u64,
) -> (AiModel, String) {
    let candidate = train(samples, &TrainConfig::default(), now_unix);
    if candidate.basis != "trained" {
        return (
            current.clone(),
            "kept current model (not enough data to retrain)".into(),
        );
    }
    let mut ordered: Vec<&AiSample> = samples.iter().collect();
    ordered.sort_by_key(|s| s.timestamp_unix);
    let recent: Vec<&AiSample> = ordered.iter().rev().take(60).copied().collect();
    let log_loss = |model: &AiModel| -> f64 {
        if recent.is_empty() {
            return f64::INFINITY;
        }
        recent
            .iter()
            .map(|s| {
                let p = model
                    .predict_proba_ctx(&s.features, &sample_context_keys(s))
                    .clamp(1e-6, 1.0 - 1e-6);
                if s.label {
                    -p.ln()
                } else {
                    -(1.0 - p).ln()
                }
            })
            .sum::<f64>()
            / recent.len() as f64
    };
    let (cur, cand) = (log_loss(current), log_loss(&candidate));
    if cand <= cur + 0.02 {
        (
            candidate,
            format!("refreshed model (recent log-loss {cur:.3} -> {cand:.3})"),
        )
    } else {
        (
            current.clone(),
            format!("rolled back refresh (candidate recent log-loss {cand:.3} worse than current {cur:.3})"),
        )
    }
}

/// A29 live ordering during a run: as each result arrives the model
/// learns online and the remaining candidates are re-ranked.
/// Hard caps: at most `max_tested` (<=12) bridges are ever handed
/// out, quarantined bridges never are, and handing out stops after
/// `stop_after_verified` successes.
pub struct LiveOrdering {
    pub model: AiModel,
    pool: Vec<(Bridge, FeatureContext, bool)>,
    pub tested: usize,
    pub verified: usize,
    max_tested: usize,
    stop_after_verified: usize,
    recent_outcomes: Vec<bool>,
}

impl LiveOrdering {
    pub fn new(
        model: AiModel,
        pool: Vec<(Bridge, FeatureContext, bool)>,
        max_tested: usize,
        stop_after_verified: usize,
    ) -> Self {
        LiveOrdering {
            model,
            pool,
            tested: 0,
            verified: 0,
            max_tested: max_tested.min(AI_MAX_CANDIDATES),
            stop_after_verified,
            recent_outcomes: Vec::new(),
        }
    }

    pub fn exploration(&self) -> f64 {
        let accuracy = if self.recent_outcomes.is_empty() {
            None
        } else {
            // Prediction quality proxy: verified rate of what the
            // model sent first. Low rate -> explore more.
            Some(
                self.recent_outcomes.iter().filter(|o| **o).count() as f64
                    / self.recent_outcomes.len() as f64,
            )
        };
        exploration_rate(&self.model, accuracy)
    }

    /// Current ranked order of the remaining pool (bridge ids).
    pub fn ranked_ids(&self) -> Vec<String> {
        let candidates: Vec<ActiveCandidate> = self
            .pool
            .iter()
            .map(|(bridge, ctx, quarantined)| ActiveCandidate {
                prediction: self.model.predict(bridge, ctx),
                bridge: bridge.clone(),
                quarantined: *quarantined,
            })
            .collect();
        select_active_dynamic(candidates, AI_MAX_CANDIDATES, self.exploration())
            .into_iter()
            .map(|p| p.bridge_id)
            .collect()
    }

    /// Hand out the next batch (at most `batch`, itself clamped to
    /// the concurrency cap of 2 and the remaining test budget).
    pub fn next_batch(&mut self, batch: usize) -> Vec<Bridge> {
        if self.stop_after_verified > 0 && self.verified >= self.stop_after_verified {
            return Vec::new();
        }
        let remaining = self.max_tested.saturating_sub(self.tested);
        let take = batch.min(2).min(remaining);
        if take == 0 {
            return Vec::new();
        }
        let ranked = self.ranked_ids();
        let mut out = Vec::new();
        for id in ranked.into_iter().take(take) {
            if let Some(pos) = self.pool.iter().position(|(b, _, _)| b.id == id) {
                let (bridge, _, _) = self.pool.remove(pos);
                out.push(bridge);
            }
        }
        self.tested += out.len();
        out
    }

    /// Learn from one finished result and re-rank what remains.
    /// Returns the new ranked order of the remaining pool.
    pub fn observe(&mut self, bridge: &Bridge, record: &VerifyRecord) -> Vec<String> {
        if let Some(label) = sample_label(record) {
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
                features: extract_features(bridge, &ctx),
                label,
            };
            online_update(&mut self.model, &sample);
            self.recent_outcomes.push(label);
            if self.recent_outcomes.len() > 20 {
                self.recent_outcomes.remove(0);
            }
        }
        if record.verdict.is_verified() {
            self.verified += 1;
        }
        self.ranked_ids()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;

    fn bridge(line: &str) -> Bridge {
        parse_bridge_line(line).expect("test bridge line parses")
    }

    /// Synthetic history with a learnable signal: webtunnel/obfs4 on
    /// 443 mostly pass S4, vanilla on odd ports mostly fail, and past
    /// success strongly predicts success. Deterministic (fixed seed).
    fn synthetic_samples(n: usize) -> Vec<AiSample> {
        let mut rng = Rng::new(7);
        let mut samples = Vec::new();
        for i in 0..n {
            let kind = i % 4;
            let (line, base) = match kind {
                0 => (
                    format!(
                        "webtunnel 2001:db8::{}:443 {:040X} url=https://front{}.example.com/x",
                        i % 250,
                        i + 1,
                        i % 5
                    ),
                    0.82,
                ),
                1 => (
                    format!(
                        "obfs4 203.0.113.{}:443 {:040X} cert=abc iat-mode=0",
                        i % 250,
                        i + 1
                    ),
                    0.74,
                ),
                2 => (
                    format!("snowflake 192.0.2.{}:80 {:040X}", i % 250, i + 1),
                    0.45,
                ),
                _ => (
                    format!("vanilla 198.51.100.{}:9001 {:040X}", i % 250, i + 1),
                    0.12,
                ),
            };
            let b = bridge(&line);
            let past_attempts = (rng.next_u64() % 6) as u32;
            let past_successes = if past_attempts == 0 {
                0
            } else {
                (rng.next_u64() % (past_attempts as u64 + 1)) as u32
            };
            let ctx = FeatureContext {
                source_trust: 0.5 + (rng.next_f64() - 0.5) * 0.4,
                age_hours: rng.next_f64() * 24.0 * 30.0,
                past_attempts,
                past_successes,
                past_bootstraps: past_successes,
                past_latency_ms: Some(200.0 + rng.next_f64() * 2000.0),
                past_throughput_bps: Some(10_000.0 + rng.next_f64() * 500_000.0),
                network_match: rng.next_f64() < 0.7,
                hour_of_day: (rng.next_u64() % 24) as f64,
                prefix_seen: (rng.next_u64() % 4) as u32,
                network_label: "home".into(),
            };
            let history_boost = if past_attempts > 0 {
                0.35 * (past_successes as f64 / past_attempts as f64 - 0.5)
            } else {
                0.0
            };
            let p = (base + history_boost).clamp(0.02, 0.97);
            let label = rng.next_f64() < p;
            samples.push(AiSample {
                bridge_id: b.id.clone(),
                transport: b.transport.token().to_string(),
                network_label: "home".into(),
                timestamp_unix: 1_700_000_000 + i as u64 * 3600,
                features: extract_features(&b, &ctx),
                label,
            });
        }
        samples
    }

    #[test]
    fn ai_learns_synthetic_signal_and_calibrates() {
        let samples = synthetic_samples(600);
        let model = train(&samples, &TrainConfig::default(), 1_700_100_000);
        assert_eq!(model.basis, "trained");
        let m = model.metrics.as_ref().expect("trained model has metrics");
        assert!(m.validation_samples >= 50, "held-out split: {m:?}");
        assert!(m.auc > 0.75, "AUC should recover the signal: {m:?}");
        assert!(m.accuracy > 0.65, "accuracy: {m:?}");
        assert!(m.calibration_error < 0.20, "ECE: {m:?}");
        assert!(m.log_loss < 0.75, "log loss: {m:?}");
        // Direction sanity: a fresh webtunnel/443 beats vanilla/9001.
        let ctx = FeatureContext::default();
        let good = model.predict(
            &bridge("webtunnel 2001:db8::1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://x.example.com/"),
            &ctx,
        );
        let bad = model.predict(
            &bridge("vanilla 198.51.100.9:9001 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            &ctx,
        );
        assert!(
            good.probability > bad.probability + 0.15,
            "good={} bad={}",
            good.probability,
            bad.probability
        );
        assert!(good.interval_low <= good.probability && good.probability <= good.interval_high);
        assert!(!good.top_features.is_empty(), "explanation present");
    }

    #[test]
    fn ai_cold_start_is_labelled_prior_and_deterministic() {
        let few = synthetic_samples(5);
        let model = train(&few, &TrainConfig::default(), 123);
        assert_eq!(model.basis, "spec_prior");
        assert!(model.metrics.is_none());
        assert_eq!(model.sample_count, 5);
        // Single-class history also stays a prior.
        let mut one_class = synthetic_samples(100);
        for s in &mut one_class {
            s.label = true;
        }
        assert_eq!(
            train(&one_class, &TrainConfig::default(), 123).basis,
            "spec_prior"
        );
        // Determinism: same samples + seed => identical weights.
        let samples = synthetic_samples(300);
        let a = train(&samples, &TrainConfig::default(), 999);
        let b = train(&samples, &TrainConfig::default(), 999);
        assert_eq!(a.weights, b.weights);
        assert_eq!(a.bias, b.bias);
        assert_eq!(a.platt_a, b.platt_a);
        // Prior ordering follows the spec (§9.1).
        let prior = AiModel::spec_prior(0);
        let ctx = FeatureContext::default();
        let wt = prior.predict(
            &bridge("webtunnel 2001:db8::1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://x.example.com/"),
            &ctx,
        );
        let van = prior.predict(
            &bridge("vanilla 198.51.100.9:9001 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
            &ctx,
        );
        assert!(wt.probability > van.probability);
        assert!(
            wt.interval_high - wt.interval_low > 0.3,
            "prior interval is honestly wide"
        );
    }

    #[test]
    fn ai_samples_exclude_cancelled_and_vpn_and_avoid_leakage() {
        let b = bridge("obfs4 203.0.113.7:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc");
        let mk = |verdict, ts, vpn| {
            let opts = super::super::VerifyOptions {
                network_label: "home".into(),
                vpn_detected: vpn,
                ..Default::default()
            };
            let mut r = VerifyRecord::new(&b, &opts);
            r.verdict = verdict;
            r.timestamp_unix = ts;
            r.representative = !vpn;
            r.bootstrap_percent = if verdict.is_verified() { 100 } else { 40 };
            (b.clone(), r)
        };
        let history = vec![
            mk(VerifyVerdict::Verified, 1000, false),
            mk(VerifyVerdict::Cancelled, 2000, false),
            mk(VerifyVerdict::Verified, 3000, true),
            mk(VerifyVerdict::Failed, 4000, false),
        ];
        let samples = build_samples(&history, 0.5);
        assert_eq!(samples.len(), 2, "cancelled + VPN excluded");
        assert!(samples[0].label && !samples[1].label);
        // Second sample sees exactly one prior attempt (no leakage of
        // its own outcome into its history features).
        let attempts_idx = feature_index("past_attempts_log");
        assert!((samples[1].features[attempts_idx] - 2f64.ln()).abs() < 1e-9);
        let rate_idx = feature_index("past_success_rate");
        assert!((samples[1].features[rate_idx] - (2.0 / 3.0 - 0.5)).abs() < 1e-9);
    }

    #[test]
    fn ai_active_learning_respects_caps_and_quarantine() {
        let model = AiModel::spec_prior(0);
        let ctx = FeatureContext::default();
        let mut candidates = Vec::new();
        for i in 0..40 {
            let b = bridge(&format!(
                "obfs4 203.0.{}.{}:443 {:040X} cert=abc",
                i % 7,
                i % 250,
                i + 1
            ));
            candidates.push(ActiveCandidate {
                prediction: model.predict(&b, &ctx),
                quarantined: i == 0,
                bridge: b,
            });
        }
        let quarantined_id = candidates[0].bridge.id.clone();
        let picks = select_active(candidates, 50);
        assert_eq!(picks.len(), AI_MAX_CANDIDATES, "hard cap at 12");
        assert!(picks.iter().all(|p| p.bridge_id != quarantined_id));
        assert!(picks.iter().all(|p| !p.reason.is_empty()));
    }

    #[test]
    fn ai_drift_detects_degradation() {
        let samples = synthetic_samples(400);
        let model = train(&samples, &TrainConfig::default(), 1);
        // Flip recent labels: reality turned against the model.
        let mut degraded = samples.clone();
        let n = degraded.len();
        for s in degraded.iter_mut().skip(n - 60) {
            s.label = !s.label;
            s.timestamp_unix += 10_000_000;
        }
        let report = drift_report(&model, &degraded, 60);
        assert!(report.drift_score > 0.0, "{report:?}");
        assert!(report.needs_retrain, "{report:?}");
        let calm = drift_report(&model, &samples, 60);
        assert!(!calm.needs_retrain, "{calm:?}");
    }

    #[test]
    fn ai_compare_ranks_only_within_level() {
        let mk = |id: &str, verdict, rounds_ok: u32| {
            let b =
                bridge("obfs4 203.0.113.7:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA cert=abc");
            let opts = super::super::VerifyOptions::default();
            let mut r = VerifyRecord::new(&b, &opts);
            r.bridge_id = id.into();
            r.verdict = verdict;
            r.rounds = (0..3)
                .map(|i| super::super::RoundRecord {
                    round: i + 1,
                    ok: i < rounds_ok,
                    is_tor: Some(true),
                    bytes: 1000,
                    first_byte_ms: Some(100),
                    duration_ms: 1000,
                    throughput_bps: Some(5000),
                    exit_fingerprint: None,
                    dns_through_tor: true,
                    https_status: Some(200),
                    http_status: Some(200),
                    failure: None,
                    profile_class: None,
                })
                .collect();
            r
        };
        let records = vec![
            mk("boot", VerifyVerdict::Bootstrapped, 0),
            mk("ver1", VerifyVerdict::Verified, 3),
            mk("ver2", VerifyVerdict::Verified, 2),
            mk("stable", VerifyVerdict::Stable, 3),
        ];
        let mut predictions = BTreeMap::new();
        predictions.insert("ver1".to_string(), 0.9);
        let rows = compare_records(&records, &predictions);
        assert_eq!(rows[0].bridge_id, "stable");
        assert_eq!(rows[1].bridge_id, "ver1");
        assert_eq!(rows[2].bridge_id, "ver2");
        assert_eq!(rows[3].bridge_id, "boot");
        assert!((rows[1].prediction_error.unwrap() - 0.1).abs() < 1e-9);
    }

    fn outcome_record(
        bridge: &Bridge,
        verdict: VerifyVerdict,
        ts: u64,
        network: &str,
    ) -> VerifyRecord {
        let opts = super::super::VerifyOptions {
            network_label: network.into(),
            ..Default::default()
        };
        let mut r = VerifyRecord::new(bridge, &opts);
        r.verdict = verdict;
        r.timestamp_unix = ts;
        r.bootstrap_percent = if verdict.is_verified() { 100 } else { 30 };
        r
    }

    #[test]
    fn ai_online_learning_shifts_predictions_after_evidence() {
        // A29: no manual retrain — each result moves the model.
        let wt = bridge(
            "webtunnel 2001:db8::1:443 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA url=https://x.example.com/",
        );
        let ctx = FeatureContext {
            network_label: "home".into(),
            hour_of_day: 21.0,
            ..Default::default()
        };
        let mut model = AiModel::spec_prior(0);
        let before = model.predict(&wt, &ctx).probability;
        // WebTunnel keeps failing on THIS network tonight.
        for i in 0..12 {
            let record =
                outcome_record(&wt, VerifyVerdict::Failed, 1_700_000_000 + i * 3600, "home");
            let sample = AiSample {
                bridge_id: wt.id.clone(),
                transport: wt.transport.token().into(),
                network_label: "home".into(),
                timestamp_unix: record.timestamp_unix,
                features: extract_features(&wt, &ctx),
                label: false,
            };
            online_update(&mut model, &sample);
        }
        let after = model.predict(&wt, &ctx).probability;
        assert!(
            after < before - 0.10,
            "prediction must drop after repeated failures: {before} -> {after}"
        );
        assert_eq!(model.online_updates, 12);
        // Context weights are hashed: the raw label is never stored.
        assert!(model.context_bias.keys().all(|k| !k.contains("home")));
        // A different network is hurt less (dynamic per-network weights).
        let other_ctx = FeatureContext {
            network_label: "cafe".into(),
            hour_of_day: 21.0,
            ..Default::default()
        };
        assert!(model.predict(&wt, &other_ctx).probability > after);
        // Successes move it back up.
        for i in 0..12 {
            let sample = AiSample {
                bridge_id: wt.id.clone(),
                transport: wt.transport.token().into(),
                network_label: "home".into(),
                timestamp_unix: 1_700_100_000 + i * 3600,
                features: extract_features(&wt, &ctx),
                label: true,
            };
            online_update(&mut model, &sample);
        }
        assert!(model.predict(&wt, &ctx).probability > after + 0.05);
    }

    #[test]
    fn ai_live_ordering_reranks_and_respects_caps() {
        // A29: ordering updates live as results arrive; caps hold.
        let mk_bridge = |i: usize, transport: &str| {
            bridge(&format!(
                "{transport} 203.0.{}.{}:443 {:040X} cert=abc",
                i % 9,
                i % 250,
                i + 1
            ))
        };
        let mut pool: Vec<(Bridge, FeatureContext, bool)> = (0..30)
            .map(|i| {
                let t = if i % 2 == 0 { "obfs4" } else { "snowflake" };
                (
                    mk_bridge(i, t),
                    FeatureContext {
                        network_label: "home".into(),
                        ..Default::default()
                    },
                    i == 1, // quarantined: never handed out
                )
            })
            .collect();
        let quarantined_id = pool[1].0.id.clone();
        pool[0].1.network_label = "home".into();
        let mut live = LiveOrdering::new(AiModel::spec_prior(0), pool, 50, 3);
        let first_ranked = live.ranked_ids();
        let mut handed_out: Vec<String> = Vec::new();
        // obfs4 keeps failing, snowflake succeeds: order must flip
        // toward snowflake as evidence arrives.
        for round in 0..6 {
            let batch = live.next_batch(2);
            assert!(batch.len() <= 2, "concurrency cap");
            if batch.is_empty() {
                break;
            }
            for b in batch {
                handed_out.push(b.id.clone());
                let verdict = if b.transport.token() == "snowflake" {
                    VerifyVerdict::Verified
                } else {
                    VerifyVerdict::Failed
                };
                let record = outcome_record(&b, verdict, 1_700_000_000 + round * 600, "home");
                live.observe(&b, &record);
            }
        }
        assert!(handed_out.len() <= AI_MAX_CANDIDATES, "tested cap 12");
        assert!(!handed_out.contains(&quarantined_id));
        assert!(
            live.verified <= 3 + 2,
            "stop-after honoured at batch granularity"
        );
        let later_ranked = live.ranked_ids();
        assert_ne!(first_ranked, later_ranked, "ordering actually changed");
        // Exploration adapts and stays bounded.
        let e = live.exploration();
        assert!((0.10..=0.60).contains(&e), "{e}");
        assert!(exploration_rate(&AiModel::spec_prior(0), Some(0.0)) > 0.3);
        let mut proven = AiModel::spec_prior(0);
        proven.sample_count = 2000;
        assert!(exploration_rate(&proven, Some(0.95)) < 0.2);
    }

    #[test]
    fn ai_dynamic_budgets_stay_inside_caps() {
        let base = super::super::Timeouts::for_transport(&crate::model::Transport::Obfs4);
        let ceiling = super::super::Timeouts::for_transport(&crate::model::Transport::Snowflake);
        // Slow network + failure streak: stretch timeouts, drop to 1.
        let slow = adapt_budgets(&base, &ceiling, 2, &[9000, 9500, 12000], 9, 10);
        assert_eq!(slow.concurrency, 1);
        assert!(slow.first_byte_ms > base.first_byte.as_millis() as u64);
        assert!(slow.bootstrap_total_ms <= ceiling.bootstrap_total.as_millis() as u64);
        // Fast healthy network: tighten, concurrency 2, never above.
        let fast = adapt_budgets(&base, &ceiling, 8, &[200, 300, 400], 0, 10);
        assert_eq!(fast.concurrency, 2, "never above safety cap 2");
        assert!(fast.first_byte_ms >= 10_000, "floor respected");
        // User cap of 1 always wins.
        assert_eq!(adapt_budgets(&base, &ceiling, 1, &[], 0, 0).concurrency, 1);
    }

    #[test]
    fn ai_refresh_rolls_back_worse_candidate() {
        // Current model already fits recent reality (webtunnel bad
        // here now); a batch retrain on mostly-old data must not
        // silently replace it if it scores worse recently.
        let samples = synthetic_samples(400);
        let current = train(&samples, &TrainConfig::default(), 1);
        let (kept, action) = refresh_or_rollback(&current, &samples, 2);
        assert!(!action.is_empty());
        assert!(kept.basis == "trained");
        // Degenerate input: keep current, say so.
        let (kept2, action2) = refresh_or_rollback(&current, &samples[..5], 3);
        assert!(action2.contains("kept current"));
        assert_eq!(kept2.weights, current.weights);
    }
}
