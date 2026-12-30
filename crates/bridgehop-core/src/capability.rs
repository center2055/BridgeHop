//! D25: one capability registry drives CLI, UI copy and docs.
//!
//! The registry states, per transport and verification stage (SPEC §7.1),
//! what this build actually implements. It is deliberately honest: a stage
//! is only `Implemented` when code exists and is exercised by tests; the
//! isolated-Tor stages S2L/S3/S4 are `Partial` (P3 engine in core, needs
//! real tor/lyrebird binaries at runtime) and S5 is `NotImplemented`.
//! A bridge is VERIFIED only by an actual S4 pass, never by this registry.

use serde::Serialize;

use crate::model::Transport;

/// Verification stages from SPEC §7.1, in increasing strength.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// S0 strict parse/validation.
    Parse,
    /// S1 DNS/TCP/TLS reachability to real targets (not verification).
    Reachability,
    /// S2 real transport handshake.
    Handshake,
    /// S2L Tor link handshake through the tunnel, identity checked.
    Link,
    /// S3 isolated tor bootstraps to 100% through this one bridge.
    Bootstrap,
    /// S4 real data over a circuit.
    Data,
    /// S5 S4 again after ≥10 min in a later session.
    Stable,
}

impl Stage {
    pub const ALL: [Stage; 7] = [
        Stage::Parse,
        Stage::Reachability,
        Stage::Handshake,
        Stage::Link,
        Stage::Bootstrap,
        Stage::Data,
        Stage::Stable,
    ];

    pub fn code(&self) -> &'static str {
        match self {
            Stage::Parse => "S0",
            Stage::Reachability => "S1",
            Stage::Handshake => "S2",
            Stage::Link => "S2L",
            Stage::Bootstrap => "S3",
            Stage::Data => "S4",
            Stage::Stable => "S5",
        }
    }

    /// Verdict label earned when this is the highest stage passed (§7.1).
    pub fn verdict_label(&self) -> &'static str {
        match self {
            Stage::Parse => "UNTESTED",
            Stage::Reachability => "REACHABLE (not verified)",
            Stage::Handshake => "HANDSHAKE_OK",
            Stage::Link => "LINK_VERIFIED",
            Stage::Bootstrap => "BOOTSTRAPPED (not verified)",
            Stage::Data => "VERIFIED",
            Stage::Stable => "STABLE",
        }
    }
}

/// Implementation status of one transport×stage cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// Code exists and is covered by tests in this tree.
    Implemented,
    /// Code exists but is feature/platform gated or incomplete.
    Partial,
    /// Recognised, but this build cannot test it at this stage.
    NotImplemented,
    /// Obsolete transport: parse/preserve/export only.
    Obsolete,
}

impl Support {
    pub fn mark(&self) -> &'static str {
        match self {
            Support::Implemented => "yes",
            Support::Partial => "partial",
            Support::NotImplemented => "no",
            Support::Obsolete => "obsolete",
        }
    }
}

/// One registry row: a transport and its per-stage support.
#[derive(Debug, Clone, Serialize)]
pub struct TransportCapability {
    pub transport: &'static str,
    /// How S1 probes this transport (or why it cannot).
    pub s1_probe: &'static str,
    pub stages: [(Stage, Support); 7],
    /// What would count as proof at the highest stages (SPEC §8).
    pub proof: &'static str,
    pub notes: &'static str,
}

impl TransportCapability {
    pub fn support(&self, stage: Stage) -> Support {
        self.stages
            .iter()
            .find(|(s, _)| *s == stage)
            .map(|(_, v)| *v)
            .unwrap_or(Support::NotImplemented)
    }

    /// Highest stage this build can actually reach for the transport.
    pub fn highest_stage(&self) -> Stage {
        Stage::ALL
            .iter()
            .rev()
            .find(|s| matches!(self.support(**s), Support::Implemented | Support::Partial))
            .copied()
            .unwrap_or(Stage::Parse)
    }
}

fn row(
    transport: &'static str,
    s1_probe: &'static str,
    s1: Support,
    s2: Support,
    proof: &'static str,
    notes: &'static str,
) -> TransportCapability {
    use Stage::*;
    use Support::*;
    TransportCapability {
        transport,
        s1_probe,
        stages: [
            (Parse, Implemented),
            (Reachability, s1),
            (Handshake, s2),
            // P3 isolated-Tor engine: S2L/S3/S4 implemented in core but
            // Partial — they need real tor (+ lyrebird for PT transports)
            // binaries at runtime, and live-network proof is recorded
            // separately. S5 (repeat after >=10 min, later session) is
            // not implemented yet.
            (
                Link,
                if matches!(transport, "obfs2" | "obfs3" | "scramblesuit" | "unknown") {
                    NotImplemented
                } else {
                    Partial
                },
            ),
            (
                Bootstrap,
                if matches!(transport, "obfs2" | "obfs3" | "scramblesuit" | "unknown") {
                    NotImplemented
                } else {
                    Partial
                },
            ),
            (
                Data,
                if matches!(transport, "obfs2" | "obfs3" | "scramblesuit" | "unknown") {
                    NotImplemented
                } else {
                    Partial
                },
            ),
            (Stable, NotImplemented),
        ],
        proof,
        notes,
    }
}

/// The registry. Order is the Iran starting order of SPEC §9.1 (assumption;
/// local results override), then the rest.
pub fn registry() -> Vec<TransportCapability> {
    use Support::*;
    vec![
        row(
            "webtunnel",
            "TLS to front targets (addr=/servername= split from url host)",
            Implemented,
            NotImplemented,
            "HTTP upgrade 101 is only a hint; then S2–S4 through isolated tor",
            "An HTTPS page proves nothing; cheap probe may order, never eliminate (T3)",
        ),
        row(
            "obfs4",
            "TCP to bridge endpoint (staggered DNS)",
            Implemented,
            Partial,
            "S2 handshake, then S2L–S4",
            "S2 via real lyrebird/obfs4proxy, deep-verify feature, desktop only",
        ),
        row(
            "snowflake",
            "TLS to broker fronts (fronts= connect+SNI, url host = HTTP Host)",
            Implemented,
            NotImplemented,
            "Broker answered, proxy matched, data channel open, then S2L–S4",
            "SOCKS success is not a handshake (T2); dummy address never dialed (T1)",
        ),
        row(
            "dnstt",
            "TLS to doh=/dot= endpoint, port honoured",
            Implemented,
            NotImplemented,
            "Real tunnel with domain + public key, then S2L–S4",
            "A reachable resolver proves nothing",
        ),
        row(
            "vanilla",
            "TCP to bridge endpoint (staggered DNS)",
            Implemented,
            NotImplemented,
            "S2L, S3, S4",
            "An open port is not a bridge",
        ),
        row(
            "meek_lite",
            "TLS to every front (targets= groups expanded)",
            Implemented,
            NotImplemented,
            "S2L, S3, S4",
            "Multiple url/front pairs; dummy address never dialed (T1)",
        ),
        row(
            "meek",
            "TLS to every front",
            Implemented,
            NotImplemented,
            "S2L, S3, S4",
            "Front error page must end below VERIFIED (trap suite, P3)",
        ),
        row(
            "meek-azure",
            "TLS to every front (meek_azure alias normalised)",
            Implemented,
            NotImplemented,
            "S2L, S3, S4",
            "Alias of meek with Azure fronting",
        ),
        row(
            "conjure",
            "TLS to registration/front targets",
            Implemented,
            NotImplemented,
            "Registration + relay, then S2L–S4 with official client",
            "Registration alone proves nothing",
        ),
        row(
            "obfs3",
            "TCP to bridge endpoint",
            Partial,
            Obsolete,
            "Parse, preserve, export only",
            "Obsolete; S1 TCP says nothing about the transport",
        ),
        row(
            "obfs2",
            "TCP to bridge endpoint",
            Partial,
            Obsolete,
            "Parse, preserve, export only",
            "Obsolete; S1 TCP says nothing about the transport",
        ),
        row(
            "scramblesuit",
            "TCP to bridge endpoint",
            Partial,
            Obsolete,
            "Parse, preserve, export only",
            "Obsolete; S1 TCP says nothing about the transport",
        ),
        row(
            "unknown",
            "never probed (preserved verbatim, verdict Unsupported)",
            NotImplemented,
            NotImplemented,
            "Parse, preserve, export; test only with a real client",
            "Unknown transports are never probed as vanilla (D7)",
        ),
    ]
}

/// Capability row for a parsed transport (Unknown maps to the unknown row).
pub fn capability_for(transport: &Transport) -> TransportCapability {
    let token = match transport {
        Transport::Unknown(_) => "unknown",
        other => other.token(),
    };
    registry()
        .into_iter()
        .find(|r| r.transport == token)
        .expect("registry covers every Transport variant")
}

/// Render the registry as the Markdown matrix used in
/// `docs/TRANSPORT-SUPPORT.md` (generated, never hand-edited).
pub fn matrix_markdown() -> String {
    let mut out = String::new();
    out.push_str("| Transport | S0 parse | S1 reachable | S2 handshake | S2L link | S3 bootstrap | S4 data | S5 stable | Highest verdict this build can earn |\n");
    out.push_str("|---|---|---|---|---|---|---|---|---|\n");
    for r in registry() {
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
            r.transport,
            r.support(Stage::Parse).mark(),
            r.support(Stage::Reachability).mark(),
            r.support(Stage::Handshake).mark(),
            r.support(Stage::Link).mark(),
            r.support(Stage::Bootstrap).mark(),
            r.support(Stage::Data).mark(),
            r.support(Stage::Stable).mark(),
            r.highest_stage().verdict_label(),
        ));
    }
    out.push_str("\n| Transport | S1 probe | What counts as proof | Notes |\n|---|---|---|---|\n");
    for r in registry() {
        out.push_str(&format!(
            "| {} | {} | {} | {} |\n",
            r.transport, r.s1_probe, r.proof, r.notes
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_covers_every_transport_variant() {
        for t in [
            Transport::Vanilla,
            Transport::Obfs4,
            Transport::Obfs3,
            Transport::Obfs2,
            Transport::ScrambleSuit,
            Transport::Webtunnel,
            Transport::Snowflake,
            Transport::MeekLite,
            Transport::MeekAzure,
            Transport::Meek,
            Transport::Conjure,
            Transport::Dnstt,
            Transport::Unknown("fancypt".into()),
        ] {
            let cap = capability_for(&t);
            assert_eq!(cap.support(Stage::Parse), Support::Implemented);
        }
    }

    #[test]
    fn isolated_tor_stages_partial_and_s5_not_claimed() {
        // P3: S2L/S3/S4 engine exists but needs real tor/lyrebird binaries,
        // so supported transports are Partial (never full Implemented
        // without live proof); S5 and obsolete/unknown stay NotImplemented.
        for r in registry() {
            assert_eq!(r.support(Stage::Stable), Support::NotImplemented);
            if matches!(r.transport, "obfs2" | "obfs3" | "scramblesuit" | "unknown") {
                for stage in [Stage::Link, Stage::Bootstrap, Stage::Data] {
                    assert_eq!(r.support(stage), Support::NotImplemented);
                }
                assert_ne!(r.highest_stage().verdict_label(), "VERIFIED");
            } else {
                for stage in [Stage::Link, Stage::Bootstrap, Stage::Data] {
                    assert_eq!(r.support(stage), Support::Partial, "{}", r.transport);
                }
            }
        }
    }

    #[test]
    fn unknown_is_never_probed() {
        let cap = capability_for(&Transport::Unknown("fancypt".into()));
        assert_eq!(cap.support(Stage::Reachability), Support::NotImplemented);
        assert_eq!(cap.highest_stage(), Stage::Parse);
    }

    #[test]
    fn markdown_matrix_lists_every_transport() {
        let md = matrix_markdown();
        for r in registry() {
            assert!(md.contains(r.transport), "missing {}", r.transport);
        }
        assert!(md.contains("REACHABLE (not verified)"));
    }
}
