//! Blocking diagnosis (SPEC §9.3): a pure, opt-in hypothesis classifier.
//!
//! Given observations gathered elsewhere (control-host probes, verify-stage
//! failure codes, or evidence the user supplies), this module ranks
//! *hypotheses* about why bridges are unreachable — DNS poisoning, SNI
//! filtering, TLS reset after ClientHello, address block / bridge down,
//! volume cut, UDP/STUN filtering, shutdown / allow-list — each with the
//! evidence for and against it and a concrete next step.
//!
//! Honesty rules, enforced by construction and by tests:
//! - A hypothesis is never stated as certainty. Confidence wording is
//!   "weakly consistent with" / "consistent with" / "strongly consistent
//!   with — still a hypothesis, not proof".
//! - No observation, no hypothesis: empty or ambiguous evidence yields
//!   [`HypothesisKind::Inconclusive`], never a guessed block type.
//! - A single failed probe cannot distinguish censorship from a dead
//!   bridge or a broken local network, so those rows stay low-confidence
//!   (or inconclusive) until corroborating evidence (controls, a benign
//!   comparison, repetition) is present.
//! - This module performs no network I/O. Probing is opt-in and lives in
//!   the caller (CLI `--consent`); classification itself is pure.

use serde::{Deserialize, Serialize};

use crate::verify::advanced::{ControlReport, ControlVerdict};

/// Outcome of one DNS lookup (system resolver or DNS-over-HTTPS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsOutcome {
    /// Answered with plausible addresses.
    Answered,
    /// Answered with a suspicious address (private/bogon range, known
    /// block-page address, or an address that serves a block page).
    SuspiciousAnswer,
    /// NXDOMAIN / name error.
    NxDomain,
    /// SERVFAIL / REFUSED from the resolver.
    Refused,
    /// No answer within the timeout.
    Timeout,
}

impl DnsOutcome {
    fn answered(self) -> bool {
        matches!(self, DnsOutcome::Answered)
    }
    fn failed(self) -> bool {
        !self.answered()
    }
    fn describe(self) -> &'static str {
        match self {
            DnsOutcome::Answered => "answered with plausible addresses",
            DnsOutcome::SuspiciousAnswer => "answered with a suspicious address",
            DnsOutcome::NxDomain => "returned NXDOMAIN",
            DnsOutcome::Refused => "was refused / SERVFAIL",
            DnsOutcome::Timeout => "timed out",
        }
    }
}

/// Outcome of one TCP connection attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpOutcome {
    Connected,
    Timeout,
    Refused,
    Reset,
    NoRoute,
}

impl TcpOutcome {
    fn describe(self) -> &'static str {
        match self {
            TcpOutcome::Connected => "connected",
            TcpOutcome::Timeout => "timed out (no SYN-ACK, no RST)",
            TcpOutcome::Refused => "was refused (RST on SYN)",
            TcpOutcome::Reset => "was reset",
            TcpOutcome::NoRoute => "had no route",
        }
    }
}

/// Outcome of one TLS handshake attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsOutcome {
    /// Handshake completed.
    Completed,
    /// RST immediately after the ClientHello was sent.
    ResetAfterClientHello,
    /// Silence after the ClientHello (no ServerHello, no RST).
    TimeoutAfterClientHello,
    /// A TLS alert was received.
    Alert,
    /// Certificate did not match the expected name/identity.
    CertMismatch,
}

impl TlsOutcome {
    fn cut_after_hello(self) -> bool {
        matches!(
            self,
            TlsOutcome::ResetAfterClientHello | TlsOutcome::TimeoutAfterClientHello
        )
    }
    fn describe(self) -> &'static str {
        match self {
            TlsOutcome::Completed => "completed the handshake",
            TlsOutcome::ResetAfterClientHello => "was reset right after the ClientHello",
            TlsOutcome::TimeoutAfterClientHello => "went silent right after the ClientHello",
            TlsOutcome::Alert => "received a TLS alert",
            TlsOutcome::CertMismatch => "presented a mismatched certificate",
        }
    }
}

/// Observations fed to the classifier. Every field is optional: absent
/// means "not measured", which is different from "measured and failed".
/// Serializes to/from JSON so the CLI can accept an evidence file and so
/// flight-recorder style exports can be re-classified later.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Observations {
    /// System-resolver lookup of the target name.
    pub dns_system: Option<DnsOutcome>,
    /// DNS-over-HTTPS lookup of the same name (the §9.3 comparison).
    pub dns_doh: Option<DnsOutcome>,
    /// Whether system and DoH answers agreed, when both answered.
    pub dns_answers_match: Option<bool>,
    /// TCP connect to the bridge address:port.
    pub tcp_bridge: Option<TcpOutcome>,
    /// TCP connect to a different port on the same bridge IP.
    pub tcp_same_ip_other_port: Option<TcpOutcome>,
    /// TLS to the bridge/front with the target SNI.
    pub tls_target_sni: Option<TlsOutcome>,
    /// TLS to the *same IP* with a benign, unrelated SNI (the §9.3
    /// comparison that separates SNI filtering from generic TLS cuts).
    pub tls_benign_sni_same_ip: Option<TlsOutcome>,
    /// TLS to the same IP with no SNI at all.
    pub tls_no_sni_same_ip: Option<TlsOutcome>,
    /// Other bridges of the same transport verified/reachable from here.
    pub other_bridges_same_transport_ok: Option<bool>,
    /// Byte counts at which repeated transfers were cut (A4 profiler).
    pub transfer_cut_bytes: Vec<u64>,
    /// A transfer smaller than the smallest cut completed fine.
    pub small_transfer_ok: Option<bool>,
    /// STUN servers tried for UDP binding discovery (Snowflake ICE).
    pub stun_servers_tried: u32,
    /// STUN servers that answered.
    pub stun_servers_answered: u32,
    /// A TCP path to the same service/broker works (UDP-only failure).
    pub tcp_fallback_ok: Option<bool>,
    /// Foreign control host reachable (A5).
    pub foreign_control_up: Option<bool>,
    /// Domestic control host reachable (A5).
    pub domestic_control_up: Option<bool>,
    /// Many unrelated foreign hosts unreachable, not just bridges.
    pub many_foreign_hosts_down: Option<bool>,
    /// Verify-stage failure codes (`FailureCode::code()` strings) seen.
    pub failure_codes: Vec<String>,
}

impl Observations {
    /// Fold an A5 control-host report into the observations (only fills
    /// fields that are not already set, so explicit evidence wins).
    pub fn merge_control_report(&mut self, report: &ControlReport) {
        if self.foreign_control_up.is_none() {
            self.foreign_control_up = Some(report.foreign_up);
        }
        if self.domestic_control_up.is_none() {
            self.domestic_control_up = report.domestic_up;
        }
        if matches!(report.verdict, ControlVerdict::LocalNetworkDown)
            && self.many_foreign_hosts_down.is_none()
        {
            // Both controls down is local-network evidence, recorded as
            // such by the classifier via the two control fields.
        }
    }

    /// Derive observations from verify-stage failure codes. Only codes
    /// with an unambiguous observational meaning are mapped; the rest are
    /// kept in `failure_codes` as context and never upgraded into a
    /// blocking claim on their own.
    pub fn from_failure_codes(codes: &[&str]) -> Self {
        let mut obs = Observations {
            failure_codes: codes.iter().map(|c| c.to_string()).collect(),
            ..Default::default()
        };
        for code in codes {
            match *code {
                "dns_poisoned" => {
                    obs.dns_system = Some(DnsOutcome::SuspiciousAnswer);
                }
                "dns_failure" => {
                    obs.dns_system = Some(DnsOutcome::Timeout);
                }
                "tcp_timeout" => obs.tcp_bridge = Some(TcpOutcome::Timeout),
                "tcp_refused" => obs.tcp_bridge = Some(TcpOutcome::Refused),
                "tcp_reset" => obs.tcp_bridge = Some(TcpOutcome::Reset),
                "no_route" => obs.tcp_bridge = Some(TcpOutcome::NoRoute),
                "tls_reset_after_hello" => {
                    obs.tls_target_sni = Some(TlsOutcome::ResetAfterClientHello);
                    if obs.tcp_bridge.is_none() {
                        // The reset came after a ClientHello, so TCP itself
                        // connected — that distinction is the evidence.
                        obs.tcp_bridge = Some(TcpOutcome::Connected);
                    }
                }
                "tls_cert_mismatch" => {
                    obs.tls_target_sni = Some(TlsOutcome::CertMismatch);
                }
                "local_network_down" => {
                    obs.foreign_control_up = Some(false);
                    obs.domestic_control_up = Some(false);
                }
                _ => {
                    if let Some(bytes) = code
                        .strip_prefix("data_stall(")
                        .and_then(|rest| rest.strip_suffix(')'))
                        .and_then(|n| n.parse::<u64>().ok())
                    {
                        obs.transfer_cut_bytes.push(bytes);
                    }
                }
            }
        }
        obs
    }

    fn controls_healthy(&self) -> bool {
        self.foreign_control_up == Some(true)
    }
}

/// One row of the §9.3 diagnosis table (plus the two honest fallbacks).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisKind {
    DnsPoisoning,
    SniFiltering,
    TlsResetAfterClientHello,
    AddressBlockOrBridgeDown,
    VolumeCut,
    UdpStunFiltering,
    ShutdownOrAllowList,
    LocalNetworkDown,
    NoBlockingObserved,
    Inconclusive,
}

impl HypothesisKind {
    pub fn title(self) -> &'static str {
        match self {
            HypothesisKind::DnsPoisoning => "DNS poisoning / resolver interference",
            HypothesisKind::SniFiltering => "SNI-based filtering",
            HypothesisKind::TlsResetAfterClientHello => "TLS cut after ClientHello",
            HypothesisKind::AddressBlockOrBridgeDown => "Address block or bridge down",
            HypothesisKind::VolumeCut => "Volume-based cut (same byte count)",
            HypothesisKind::UdpStunFiltering => "UDP / STUN filtering",
            HypothesisKind::ShutdownOrAllowList => "Shutdown or allow-list",
            HypothesisKind::LocalNetworkDown => "Local network down",
            HypothesisKind::NoBlockingObserved => "No blocking observed in this evidence",
            HypothesisKind::Inconclusive => "Inconclusive — not enough evidence",
        }
    }
}

/// Confidence in a hypothesis. Deliberately has no "certain" level:
/// middlebox behaviour, dead bridges and local faults can mimic each
/// other, so the strongest wording stays a hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Moderate,
    Strong,
}

impl Confidence {
    /// Wording that never claims certainty (§9.3).
    pub fn wording(self) -> &'static str {
        match self {
            Confidence::Low => "weakly consistent with this hypothesis",
            Confidence::Moderate => "consistent with this hypothesis",
            Confidence::Strong => {
                "strongly consistent with this hypothesis — still a hypothesis, not proof"
            }
        }
    }
    fn score(self) -> u8 {
        match self {
            Confidence::Low => 1,
            Confidence::Moderate => 2,
            Confidence::Strong => 3,
        }
    }
}

/// One ranked hypothesis with its evidence and next step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hypothesis {
    pub kind: HypothesisKind,
    pub title: String,
    pub confidence: Confidence,
    pub confidence_wording: String,
    /// Observations that support this hypothesis.
    pub evidence: Vec<String>,
    /// Observations that argue against it (never hidden).
    pub counter_evidence: Vec<String>,
    /// Concrete next step for the user.
    pub next_step: String,
}

impl Hypothesis {
    fn new(
        kind: HypothesisKind,
        confidence: Confidence,
        evidence: Vec<String>,
        counter_evidence: Vec<String>,
        next_step: &str,
    ) -> Self {
        Hypothesis {
            kind,
            title: kind.title().to_string(),
            confidence,
            confidence_wording: confidence.wording().to_string(),
            evidence,
            counter_evidence,
            next_step: next_step.to_string(),
        }
    }
}

/// The full diagnosis: ranked hypotheses plus the honesty label.
/// `label` is always `HYPOTHESIS_ONLY` — a diagnosis never upgrades a
/// bridge to VERIFIED and never proves censorship.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosisReport {
    pub label: String,
    pub disclaimer: String,
    pub hypotheses: Vec<Hypothesis>,
}

impl DiagnosisReport {
    /// The top-ranked hypothesis, if any.
    pub fn primary(&self) -> Option<&Hypothesis> {
        self.hypotheses.first()
    }
}

/// Classify observations into ranked §9.3 hypotheses. Pure: no I/O, no
/// clock, deterministic for a given input.
pub fn diagnose(obs: &Observations) -> DiagnosisReport {
    let mut out: Vec<Hypothesis> = Vec::new();
    dns_hypothesis(obs, &mut out);
    sni_and_tls_hypotheses(obs, &mut out);
    address_hypothesis(obs, &mut out);
    volume_hypothesis(obs, &mut out);
    udp_hypothesis(obs, &mut out);
    shutdown_hypotheses(obs, &mut out);
    healthy_hypothesis(obs, &mut out);

    if out.is_empty() {
        out.push(inconclusive(obs));
    }
    // Rank by confidence; ties keep §9.3 table order (stable sort).
    out.sort_by_key(|h| std::cmp::Reverse(h.confidence.score()));

    DiagnosisReport {
        label: "HYPOTHESIS_ONLY".to_string(),
        disclaimer: "Blocking diagnosis is a hypothesis from limited probes, not proof of \
                     censorship and not a bridge verdict. A dead bridge, a local fault and a \
                     middlebox can look alike; corroborate before acting on it."
            .to_string(),
        hypotheses: out,
    }
}

fn inconclusive(obs: &Observations) -> Hypothesis {
    let mut evidence = Vec::new();
    if !obs.failure_codes.is_empty() {
        evidence.push(format!(
            "verify failure codes seen: {}",
            obs.failure_codes.join(", ")
        ));
    }
    if obs.transfer_cut_bytes.len() == 1 {
        evidence.push(format!(
            "one transfer cut at {} bytes — a single cut does not establish a volume limit",
            obs.transfer_cut_bytes[0]
        ));
    }
    if evidence.is_empty() {
        evidence.push("no discriminating observations were supplied".to_string());
    }
    Hypothesis::new(
        HypothesisKind::Inconclusive,
        Confidence::Low,
        evidence,
        vec![],
        "Gather discriminating evidence: probe foreign + domestic control hosts, compare \
         system DNS against DNS-over-HTTPS, and compare TLS with the target SNI against a \
         benign SNI on the same IP — then re-run diagnose.",
    )
}

/// §9.3 row: DNS poisoning — system resolver disagrees with DoH.
fn dns_hypothesis(obs: &Observations, out: &mut Vec<Hypothesis>) {
    let (Some(system), Some(doh)) = (obs.dns_system, obs.dns_doh) else {
        // Without the DoH comparison, a DNS failure alone is not poisoning
        // evidence (the name, resolver or network may simply be broken).
        return;
    };
    if doh.answered() && system.failed() {
        let mut evidence = vec![
            format!("system DNS {}", system.describe()),
            format!("DNS-over-HTTPS {}", doh.describe()),
        ];
        let confidence = if system == DnsOutcome::SuspiciousAnswer {
            evidence.push(
                "the system answer itself looks forged (suspicious address), not merely absent"
                    .to_string(),
            );
            Confidence::Strong
        } else {
            Confidence::Moderate
        };
        if obs.dns_answers_match == Some(false) {
            evidence.push("system and DoH answers do not match".to_string());
        }
        out.push(Hypothesis::new(
            HypothesisKind::DnsPoisoning,
            confidence,
            evidence,
            vec![],
            "Use DNS-over-HTTPS (or dnstt / a fronted transport that does not depend on \
             system DNS for the bridge name) and re-test; do not trust system-resolver \
             answers for bridge names on this network.",
        ));
    } else if system.answered() && doh.answered() && obs.dns_answers_match == Some(false) {
        out.push(Hypothesis::new(
            HypothesisKind::DnsPoisoning,
            Confidence::Moderate,
            vec![
                "system DNS and DNS-over-HTTPS both answered but disagree".to_string(),
                "one of the two answer sets is being interfered with or is stale".to_string(),
            ],
            vec!["CDN/anycast names can legitimately return different addresses".to_string()],
            "Compare the answer sets against a known-good network; if the system answers \
             point at block pages or private ranges, switch bridge-name lookups to DoH.",
        ));
    }
    // Both failing the same way is handled by shutdown/local rows, and is
    // explicitly not poisoning evidence.
}

/// §9.3 rows: SNI filtering vs generic TLS reset after ClientHello.
/// The benign-SNI comparison on the same IP is what separates them.
fn sni_and_tls_hypotheses(obs: &Observations, out: &mut Vec<Hypothesis>) {
    let Some(target) = obs.tls_target_sni else {
        return;
    };
    if !target.cut_after_hello() {
        return;
    }
    let benign = obs.tls_benign_sni_same_ip;
    let no_sni = obs.tls_no_sni_same_ip;
    let comparison_ok =
        benign == Some(TlsOutcome::Completed) || no_sni == Some(TlsOutcome::Completed);
    let comparison_also_cut =
        benign.is_some_and(|b| b.cut_after_hello()) || no_sni.is_some_and(|n| n.cut_after_hello());

    if comparison_ok {
        let mut evidence = vec![format!("TLS with the target SNI {}", target.describe())];
        if benign == Some(TlsOutcome::Completed) {
            evidence.push(
                "TLS to the same IP with a benign SNI completed — the IP and port are \
                 reachable, the name is what differs"
                    .to_string(),
            );
        }
        if no_sni == Some(TlsOutcome::Completed) {
            evidence.push("TLS to the same IP with no SNI completed".to_string());
        }
        out.push(Hypothesis::new(
            HypothesisKind::SniFiltering,
            Confidence::Strong,
            evidence,
            vec![],
            "Prefer transports that hide or front the SNI (obfs4, Snowflake, meek, or \
             WebTunnel behind an allowed front); rotating the front/servername \
             (param-lab) may find an unfiltered name.",
        ));
    } else if comparison_also_cut {
        out.push(Hypothesis::new(
            HypothesisKind::TlsResetAfterClientHello,
            Confidence::Moderate,
            vec![
                format!("TLS with the target SNI {}", target.describe()),
                "TLS to the same IP with a benign/no SNI was also cut after the \
                 ClientHello — the cut does not appear to be name-specific"
                    .to_string(),
            ],
            vec![
                "a server that rejects all of these handshakes (misconfiguration, \
                 TLS-fingerprint rules) can look the same"
                    .to_string(),
            ],
            "Try a non-TLS-looking transport (obfs4, dnstt) or a different bridge/front; \
             plain TLS to this address is being cut regardless of name.",
        ));
    } else {
        // No comparison measured: claim only the cut, not SNI filtering.
        out.push(Hypothesis::new(
            HypothesisKind::TlsResetAfterClientHello,
            Confidence::Moderate,
            vec![
                format!("TLS with the target SNI {}", target.describe()),
                "TCP connected first, so this is not a plain address block".to_string(),
            ],
            vec![
                "no benign-SNI comparison was measured, so SNI filtering cannot be \
                 distinguished from a generic TLS cut or a server-side reset"
                    .to_string(),
            ],
            "Re-probe the same IP with a benign SNI and with no SNI: if those complete, \
             it points at SNI filtering; if they are also cut, use obfs4/dnstt or another \
             front.",
        ));
    }
}

/// §9.3 row: address block vs bridge down. One timeout cannot separate
/// them; controls + other bridges + other ports narrow it down.
fn address_hypothesis(obs: &Observations, out: &mut Vec<Hypothesis>) {
    let Some(tcp) = obs.tcp_bridge else {
        return;
    };
    if tcp == TcpOutcome::Connected {
        return;
    }
    // If everything is down, the shutdown/local rows own the explanation;
    // blaming this bridge's address would be a false accusation.
    if obs.foreign_control_up == Some(false) {
        return;
    }
    let mut evidence = vec![format!("TCP to the bridge {}", tcp.describe())];
    let mut counter = Vec::new();
    let mut score = 0u8;
    if obs.controls_healthy() {
        evidence.push("foreign control host is reachable — the local network works".into());
        score += 1;
    }
    if obs.other_bridges_same_transport_ok == Some(true) {
        evidence.push(
            "other bridges of the same transport work from here — this address/port is \
             the outlier"
                .into(),
        );
        score += 1;
    }
    match obs.tcp_same_ip_other_port {
        Some(TcpOutcome::Connected) => {
            evidence.push(
                "another port on the same IP connects — the block, if any, is port-specific, \
                 or the bridge process is down"
                    .into(),
            );
            score += 1;
        }
        Some(other) => {
            evidence.push(format!(
                "another port on the same IP also {} — consistent with the whole address \
                 being unreachable",
                other.describe()
            ));
            score += 1;
        }
        None => {}
    }
    let lean = match tcp {
        TcpOutcome::Refused => {
            "an immediate refusal leans toward 'bridge/port down' (or an RST-injecting \
             middlebox) rather than a silent address block"
        }
        TcpOutcome::Timeout => {
            "a silent timeout leans toward 'address blocked / packets dropped' rather \
             than a clean refusal, but a dead host behind a dropping firewall looks \
             identical"
        }
        _ => "this outcome alone cannot separate an address block from a dead bridge",
    };
    counter.push(lean.to_string());
    let confidence = match score {
        0 => Confidence::Low,
        1 => Confidence::Moderate,
        _ => Confidence::Strong,
    };
    out.push(Hypothesis::new(
        HypothesisKind::AddressBlockOrBridgeDown,
        confidence,
        evidence,
        counter,
        "Try other bridges (ideally other addresses/ASNs) and re-test this one later; \
         if only this address fails while controls and peers work, treat it as blocked \
         or dead here and move on — do not keep hammering it.",
    ));
}

/// §9.3 row: volume cut — repeated transfers cut at the same byte count.
fn volume_hypothesis(obs: &Observations, out: &mut Vec<Hypothesis>) {
    let cuts = &obs.transfer_cut_bytes;
    if cuts.len() < 2 || cuts.contains(&0) {
        return;
    }
    let min = *cuts.iter().min().expect("non-empty");
    let max = *cuts.iter().max().expect("non-empty");
    // Same-count tolerance: within 1% or 1 KiB, whichever is larger —
    // profiler chunking makes exact equality too strict.
    let tolerance = (max / 100).max(1024);
    if max - min > tolerance {
        return;
    }
    let mut evidence = vec![format!(
        "{} transfers were cut between {} and {} bytes (spread {} bytes)",
        cuts.len(),
        min,
        max,
        max - min
    )];
    if obs.small_transfer_ok == Some(true) {
        evidence.push("smaller transfers complete — the cut tracks volume, not time".into());
    }
    let confidence = if cuts.len() >= 3 {
        Confidence::Strong
    } else {
        Confidence::Moderate
    };
    out.push(Hypothesis::new(
        HypothesisKind::VolumeCut,
        confidence,
        evidence,
        vec![
            "a flaky bridge or a per-connection byte cap on the server side can mimic \
             this; repetition across different bridges would strengthen it"
                .into(),
        ],
        "Prefer bridges/transports that survive past the cut point, keep individual \
         transfers small where possible, and re-run the profiler on a different bridge \
         to check whether the cut follows the network or the bridge.",
    ));
}

/// §9.3 row: UDP/STUN filtering (Snowflake ICE never gets a binding).
fn udp_hypothesis(obs: &Observations, out: &mut Vec<Hypothesis>) {
    if obs.stun_servers_tried == 0 || obs.stun_servers_answered > 0 {
        return;
    }
    let mut evidence = vec![format!(
        "0 of {} STUN servers answered UDP binding requests",
        obs.stun_servers_tried
    )];
    let mut counter = Vec::new();
    let confidence = if obs.stun_servers_tried >= 2 && obs.tcp_fallback_ok == Some(true) {
        evidence.push("TCP to the same service/broker works — the failure is UDP-specific".into());
        Confidence::Strong
    } else if obs.stun_servers_tried >= 2 {
        Confidence::Moderate
    } else {
        counter.push("only one STUN server was tried; that server alone may be down".into());
        Confidence::Low
    };
    if obs.tcp_fallback_ok == Some(false) {
        counter.push("the TCP path also fails, so this may not be UDP-specific".into());
    }
    out.push(Hypothesis::new(
        HypothesisKind::UdpStunFiltering,
        confidence,
        evidence,
        counter,
        "Snowflake/WebRTC will struggle here; prefer TCP-based transports (obfs4, \
         WebTunnel, meek) or dnstt, and retry Snowflake — a new proxy is matched per \
         attempt, but UDP filtering affects every attempt.",
    ));
}

/// §9.3 row: shutdown / allow-list, plus the local-network fallback.
/// Foreign down + domestic up is the shutdown signature; everything down
/// must never be blamed on bridges (§7.5).
fn shutdown_hypotheses(obs: &Observations, out: &mut Vec<Hypothesis>) {
    match (obs.foreign_control_up, obs.domestic_control_up) {
        (Some(false), Some(true)) => {
            let mut evidence = vec![
                "foreign control host is unreachable".into(),
                "domestic control host is reachable — local connectivity exists".into(),
            ];
            if obs.many_foreign_hosts_down == Some(true) {
                evidence
                    .push("many unrelated foreign hosts are unreachable, not just bridges".into());
            }
            let confidence = if obs.many_foreign_hosts_down == Some(true) {
                Confidence::Strong
            } else {
                Confidence::Moderate
            };
            out.push(Hypothesis::new(
                HypothesisKind::ShutdownOrAllowList,
                confidence,
                evidence,
                vec![
                    "one foreign control can be down for its own reasons; more foreign \
                     controls would strengthen this"
                        .into(),
                ],
                "Do not mark bridges dead during a suspected shutdown. Try allow-listed \
                 fronts (meek/Snowflake CDN fronts, dnstt) and re-test when foreign \
                 controls recover.",
            ));
        }
        (Some(false), Some(false)) => {
            out.push(Hypothesis::new(
                HypothesisKind::LocalNetworkDown,
                Confidence::Moderate,
                vec![
                    "foreign control host is unreachable".into(),
                    "domestic control host is also unreachable".into(),
                ],
                vec![],
                "Fix local connectivity first (Wi-Fi, captive portal, router); bridge \
                 results gathered now would be meaningless and must not mark bridges dead.",
            ));
        }
        (Some(false), None) => {
            out.push(Hypothesis::new(
                HypothesisKind::ShutdownOrAllowList,
                Confidence::Low,
                vec!["foreign control host is unreachable".into()],
                vec![
                    "no domestic control was measured, so a local outage or a dead \
                     control host cannot be ruled out"
                        .into(),
                ],
                "Configure a domestic control host and re-probe: foreign down + domestic \
                 up is the shutdown signature; both down points at the local network.",
            ));
        }
        _ => {}
    }
}

/// Everything measured works: say so, instead of inventing a block.
fn healthy_hypothesis(obs: &Observations, out: &mut Vec<Hypothesis>) {
    if !out.is_empty() {
        return;
    }
    let tcp_ok = obs.tcp_bridge == Some(TcpOutcome::Connected);
    let tls_ok = obs.tls_target_sni == Some(TlsOutcome::Completed);
    if obs.controls_healthy() && (tcp_ok || tls_ok) {
        let mut evidence = vec!["foreign control host is reachable".into()];
        if tcp_ok {
            evidence.push("TCP to the bridge connected".into());
        }
        if tls_ok {
            evidence.push("TLS with the target SNI completed".into());
        }
        out.push(Hypothesis::new(
            HypothesisKind::NoBlockingObserved,
            Confidence::Moderate,
            evidence,
            vec![
                "reachability is not verification: only a passed S4 data stage earns \
                 VERIFIED"
                    .into(),
            ],
            "Run real verification (S3 bootstrap + S4 data) — a reachable bridge is a \
             candidate, not yet a working bridge.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(report: &DiagnosisReport) -> Vec<HypothesisKind> {
        report.hypotheses.iter().map(|h| h.kind).collect()
    }

    fn assert_never_certain(report: &DiagnosisReport) {
        assert_eq!(report.label, "HYPOTHESIS_ONLY");
        for h in &report.hypotheses {
            let text = format!(
                "{} {} {} {}",
                h.title,
                h.confidence_wording,
                h.evidence.join(" "),
                h.next_step
            )
            .to_ascii_lowercase();
            for banned in [
                "certain",
                "definitely",
                "proven",
                "proof that",
                "guaranteed",
            ] {
                assert!(
                    !text.contains(banned),
                    "hypothesis {:?} must never claim certainty ({banned}): {text}",
                    h.kind
                );
            }
            assert!(!h.evidence.is_empty(), "{:?} needs evidence", h.kind);
            assert!(!h.next_step.is_empty(), "{:?} needs a next step", h.kind);
        }
    }

    // §9.3 row: DNS poisoning vs DoH.
    #[test]
    fn dns_poisoning_when_system_forged_and_doh_answers() {
        let obs = Observations {
            dns_system: Some(DnsOutcome::SuspiciousAnswer),
            dns_doh: Some(DnsOutcome::Answered),
            dns_answers_match: Some(false),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::DnsPoisoning);
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    #[test]
    fn dns_failure_without_doh_comparison_is_not_poisoning() {
        let obs = Observations {
            dns_system: Some(DnsOutcome::NxDomain),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert!(!kinds(&report).contains(&HypothesisKind::DnsPoisoning));
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::Inconclusive);
    }

    #[test]
    fn both_resolvers_failing_is_not_poisoning() {
        let obs = Observations {
            dns_system: Some(DnsOutcome::Timeout),
            dns_doh: Some(DnsOutcome::Timeout),
            foreign_control_up: Some(false),
            domestic_control_up: Some(false),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert!(!kinds(&report).contains(&HypothesisKind::DnsPoisoning));
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::LocalNetworkDown
        );
        assert_never_certain(&report);
    }

    // §9.3 row: SNI filtering (benign SNI on same IP completes).
    #[test]
    fn sni_filtering_when_benign_sni_completes_on_same_ip() {
        let obs = Observations {
            tcp_bridge: Some(TcpOutcome::Connected),
            tls_target_sni: Some(TlsOutcome::ResetAfterClientHello),
            tls_benign_sni_same_ip: Some(TlsOutcome::Completed),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::SniFiltering);
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    // §9.3 row: TLS reset after ClientHello, no comparison measured —
    // must not be upgraded to SNI filtering.
    #[test]
    fn tls_reset_without_comparison_is_not_called_sni_filtering() {
        let obs = Observations::from_failure_codes(&["tls_reset_after_hello"]);
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::TlsResetAfterClientHello
        );
        assert!(!kinds(&report).contains(&HypothesisKind::SniFiltering));
        assert!(!report.primary().unwrap().counter_evidence.is_empty());
        assert_never_certain(&report);
    }

    #[test]
    fn tls_cut_for_every_sni_is_generic_tls_cut() {
        let obs = Observations {
            tls_target_sni: Some(TlsOutcome::TimeoutAfterClientHello),
            tls_benign_sni_same_ip: Some(TlsOutcome::ResetAfterClientHello),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::TlsResetAfterClientHello
        );
        assert!(!kinds(&report).contains(&HypothesisKind::SniFiltering));
    }

    // §9.3 row: address block / bridge down.
    #[test]
    fn address_block_when_controls_and_peers_work_but_bridge_times_out() {
        let obs = Observations {
            tcp_bridge: Some(TcpOutcome::Timeout),
            foreign_control_up: Some(true),
            domestic_control_up: Some(true),
            other_bridges_same_transport_ok: Some(true),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::AddressBlockOrBridgeDown
        );
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    #[test]
    fn single_tcp_timeout_alone_stays_low_confidence() {
        let obs = Observations {
            tcp_bridge: Some(TcpOutcome::Timeout),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::AddressBlockOrBridgeDown
        );
        assert_eq!(report.primary().unwrap().confidence, Confidence::Low);
    }

    #[test]
    fn bridge_not_blamed_when_foreign_control_down() {
        let obs = Observations {
            tcp_bridge: Some(TcpOutcome::Timeout),
            foreign_control_up: Some(false),
            domestic_control_up: Some(true),
            many_foreign_hosts_down: Some(true),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert!(!kinds(&report).contains(&HypothesisKind::AddressBlockOrBridgeDown));
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::ShutdownOrAllowList
        );
    }

    // §9.3 row: volume cut at the same byte count.
    #[test]
    fn volume_cut_when_repeated_cuts_land_on_same_byte_count() {
        let obs = Observations {
            transfer_cut_bytes: vec![1_048_576, 1_048_900, 1_047_800],
            small_transfer_ok: Some(true),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::VolumeCut);
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    #[test]
    fn varied_cut_points_are_not_a_volume_cut() {
        let obs = Observations {
            transfer_cut_bytes: vec![10_000, 900_000, 55_000],
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert!(!kinds(&report).contains(&HypothesisKind::VolumeCut));
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::Inconclusive);
    }

    #[test]
    fn single_data_stall_is_not_a_volume_cut() {
        let obs = Observations::from_failure_codes(&["data_stall(1048576)"]);
        assert_eq!(obs.transfer_cut_bytes, vec![1_048_576]);
        let report = diagnose(&obs);
        assert!(!kinds(&report).contains(&HypothesisKind::VolumeCut));
    }

    // §9.3 row: UDP/STUN filtering.
    #[test]
    fn udp_filtering_when_no_stun_answers_but_tcp_works() {
        let obs = Observations {
            stun_servers_tried: 5,
            stun_servers_answered: 0,
            tcp_fallback_ok: Some(true),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::UdpStunFiltering
        );
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    #[test]
    fn one_silent_stun_server_stays_low_confidence() {
        let obs = Observations {
            stun_servers_tried: 1,
            stun_servers_answered: 0,
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(report.primary().unwrap().confidence, Confidence::Low);
    }

    #[test]
    fn answered_stun_is_not_udp_filtering() {
        let obs = Observations {
            stun_servers_tried: 5,
            stun_servers_answered: 3,
            ..Default::default()
        };
        assert!(!kinds(&diagnose(&obs)).contains(&HypothesisKind::UdpStunFiltering));
    }

    // §9.3 row: shutdown / allow-list.
    #[test]
    fn shutdown_when_foreign_down_domestic_up() {
        let obs = Observations {
            foreign_control_up: Some(false),
            domestic_control_up: Some(true),
            many_foreign_hosts_down: Some(true),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::ShutdownOrAllowList
        );
        assert_eq!(report.primary().unwrap().confidence, Confidence::Strong);
        assert_never_certain(&report);
    }

    #[test]
    fn foreign_down_without_domestic_control_stays_low() {
        let obs = Observations {
            foreign_control_up: Some(false),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::ShutdownOrAllowList
        );
        assert_eq!(report.primary().unwrap().confidence, Confidence::Low);
        assert!(!report.primary().unwrap().counter_evidence.is_empty());
    }

    #[test]
    fn empty_evidence_is_inconclusive_never_a_guess() {
        let report = diagnose(&Observations::default());
        assert_eq!(report.hypotheses.len(), 1);
        assert_eq!(report.primary().unwrap().kind, HypothesisKind::Inconclusive);
        assert_never_certain(&report);
    }

    #[test]
    fn healthy_evidence_reports_no_blocking_observed() {
        let obs = Observations {
            foreign_control_up: Some(true),
            tcp_bridge: Some(TcpOutcome::Connected),
            tls_target_sni: Some(TlsOutcome::Completed),
            ..Default::default()
        };
        let report = diagnose(&obs);
        assert_eq!(
            report.primary().unwrap().kind,
            HypothesisKind::NoBlockingObserved
        );
        assert_never_certain(&report);
    }

    #[test]
    fn control_report_merges_without_overwriting_explicit_evidence() {
        let mut obs = Observations {
            foreign_control_up: Some(true),
            ..Default::default()
        };
        obs.merge_control_report(&ControlReport {
            foreign_up: false,
            domestic_up: Some(true),
            verdict: ControlVerdict::ForeignDownDomesticUp,
        });
        assert_eq!(obs.foreign_control_up, Some(true));
        assert_eq!(obs.domestic_control_up, Some(true));
    }

    #[test]
    fn observations_and_report_roundtrip_json() {
        let obs = Observations {
            dns_system: Some(DnsOutcome::SuspiciousAnswer),
            dns_doh: Some(DnsOutcome::Answered),
            transfer_cut_bytes: vec![100, 100],
            ..Default::default()
        };
        let json = serde_json::to_string(&obs).unwrap();
        let back: Observations = serde_json::from_str(&json).unwrap();
        assert_eq!(back.dns_system, obs.dns_system);
        // Partial evidence files are accepted (missing fields = unmeasured).
        let partial: Observations =
            serde_json::from_str(r#"{"foreign_control_up":false,"domestic_control_up":true}"#)
                .unwrap();
        assert_eq!(
            diagnose(&partial).primary().unwrap().kind,
            HypothesisKind::ShutdownOrAllowList
        );
        let report_json = serde_json::to_string(&diagnose(&obs)).unwrap();
        assert!(report_json.contains("HYPOTHESIS_ONLY"));
        assert!(report_json.contains("dns_poisoning"));
    }
}
