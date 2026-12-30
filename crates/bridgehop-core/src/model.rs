//! Core data types: transports, bridges, and scan results.
//!
//! These are deliberately UI-agnostic and serialize cleanly to JSON for the Tauri
//! front end, the CLI, and on-disk storage.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A reachable-but-slow handshake takes at least this many milliseconds.
///
/// Ported from OnionHop's `BridgeScanService` (`SlowThresholdMs = 500`).
pub const SLOW_THRESHOLD_MS: u64 = 500;

/// A pluggable-transport type. Unknown tokens are preserved verbatim so nothing is lost.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Transport {
    Vanilla,
    Obfs4,
    Obfs3,
    Obfs2,
    ScrambleSuit,
    Webtunnel,
    Snowflake,
    MeekLite,
    MeekAzure,
    Meek,
    Conjure,
    Dnstt,
    /// An unrecognized transport token, kept as-is.
    Unknown(String),
}

impl Transport {
    /// The canonical lowercase token for this transport (e.g. `"obfs4"`).
    pub fn token(&self) -> &str {
        match self {
            Transport::Vanilla => "vanilla",
            Transport::Obfs4 => "obfs4",
            Transport::Obfs3 => "obfs3",
            Transport::Obfs2 => "obfs2",
            Transport::ScrambleSuit => "scramblesuit",
            Transport::Webtunnel => "webtunnel",
            Transport::Snowflake => "snowflake",
            Transport::MeekLite => "meek_lite",
            Transport::MeekAzure => "meek-azure",
            Transport::Meek => "meek",
            Transport::Conjure => "conjure",
            Transport::Dnstt => "dnstt",
            Transport::Unknown(s) => s,
        }
    }

    /// `true` for transports that do not connect to their bridge line's IP:port directly,
    /// but instead reach a broker / front host (probe that host on `:443` instead).
    pub fn is_fronted(&self) -> bool {
        matches!(
            self,
            Transport::Webtunnel
                | Transport::Snowflake
                | Transport::Meek
                | Transport::MeekLite
                | Transport::MeekAzure
                | Transport::Conjure
                | Transport::Dnstt
        )
    }

    /// `true` if this is a recognized transport (not [`Transport::Unknown`]).
    pub fn is_known(&self) -> bool {
        !matches!(self, Transport::Unknown(_))
    }
}

impl fmt::Display for Transport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.token())
    }
}

impl FromStr for Transport {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let norm = s.trim().to_ascii_lowercase();
        Ok(match norm.as_str() {
            "vanilla" => Transport::Vanilla,
            "obfs4" => Transport::Obfs4,
            "obfs3" => Transport::Obfs3,
            "obfs2" => Transport::Obfs2,
            "scramblesuit" => Transport::ScrambleSuit,
            "webtunnel" => Transport::Webtunnel,
            "snowflake" => Transport::Snowflake,
            "meek_lite" | "meeklite" => Transport::MeekLite,
            "meek-azure" | "meek_azure" | "meekazure" => Transport::MeekAzure,
            "meek" => Transport::Meek,
            "conjure" => Transport::Conjure,
            "dnstt" => Transport::Dnstt,
            "" => Transport::Vanilla,
            _ => Transport::Unknown(norm),
        })
    }
}

impl Serialize for Transport {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.token())
    }
}

impl<'de> Deserialize<'de> for Transport {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Ok(s.parse().expect("Transport::from_str is infallible"))
    }
}

/// A resolved `host:port` endpoint extracted from a bridge line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub is_ipv6: bool,
}

/// One real network target of a fronted bridge, modelled the way the real
/// clients behave (spec D5, checked against snowflake/meek/lyrebird docs):
///
/// - snowflake/meek/conjure: `front=`/`fronts=` is where the client actually
///   connects (DNS + TCP) and the TLS SNI it sends; the `url=` host is only
///   the HTTP `Host` header inside the TLS session.
/// - webtunnel: `addr=` is the TCP endpoint (default: `url=` host:port),
///   `servername=`/`sni-imitation=` is the TLS SNI (default: `url=` host),
///   and the `url=` host is the HTTP host.
/// - dnstt: the `doh=`/`dot=` resolver is the connect host, SNI and HTTP host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrontTarget {
    /// Host the client resolves and dials.
    pub connect_host: String,
    pub port: u16,
    /// TLS Server Name Indication sent in the ClientHello.
    pub sni: String,
    /// HTTP `Host` header / authority inside the TLS session.
    pub http_host: String,
}

/// A fully parsed bridge line. `Debug` is redacted (T14): logs must never
/// contain cert/front/url values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bridge {
    /// The original (normalized) bridge line.
    pub raw: String,
    pub transport: Transport,
    /// The literal IP:port from the line, if present. For fronted transports this is often a
    /// documentation placeholder (RFC 5737 / RFC 3849); the real target is [`Bridge::front_host`].
    pub endpoint: Option<Endpoint>,
    /// The 40-hex relay fingerprint, if present.
    pub fingerprint: Option<String>,
    /// For fronted transports, the broker / front host to probe instead of `endpoint`.
    pub front_host: Option<String>,
    /// Explicit port from `url=`/`doh=`/`dot=` for the front host, if the line carries one.
    /// `None` means the transport default (443 for HTTPS fronts). Never silently forced.
    #[serde(default)]
    pub front_port: Option<u16>,
    /// Every real target of a fronted bridge in client order (D5): all
    /// `fronts=` entries, meek `targets=` groups, or the single webtunnel/
    /// dnstt target. The probe tries each one; a cheap-probe failure on one
    /// front never eliminates the bridge (T3).
    #[serde(default)]
    pub front_targets: Vec<FrontTarget>,
    /// Why this line is not a valid, testable bridge configuration, if it isn't.
    /// The line is preserved (raw/params) but must never be probed or counted as working.
    #[serde(default)]
    pub invalid_reason: Option<String>,
    /// Remaining `key=value` parameters (cert, iat-mode, url, domain, …).
    pub params: BTreeMap<String, String>,
    /// Stable identifier for dedupe and storage (derived from the normalized line).
    pub id: String,
}

/// The outcome of probing a single bridge.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reachability {
    /// Handshake succeeded under [`SLOW_THRESHOLD_MS`].
    Reachable,
    /// Handshake succeeded but was slow.
    Slow,
    /// The endpoint could not be reached.
    Unreachable,
    /// The line could not be parsed into a probe target.
    Unparsed,
    /// A fronted transport whose broker / front host responded.
    Fronted,
    /// The probe was cancelled by the user. Never evidence that a bridge is dead;
    /// excluded from every statistic (spec D13).
    Cancelled,
    /// The transport is unknown/obsolete and no real client can test it here.
    /// Preserved and exportable, never probed as vanilla and never counted dead.
    Unsupported,
}

impl Reachability {
    /// Lowercase token used for storage and display.
    pub fn as_str(self) -> &'static str {
        match self {
            Reachability::Reachable => "reachable",
            Reachability::Slow => "slow",
            Reachability::Unreachable => "unreachable",
            Reachability::Unparsed => "unparsed",
            Reachability::Fronted => "fronted",
            Reachability::Cancelled => "cancelled",
            Reachability::Unsupported => "unsupported",
        }
    }

    /// Whether this outcome counts as a usable bridge at the reachability level (S1).
    /// This is *not* verification: see [`Verdict`]. A failed deep check overrides it
    /// in [`ScanResult::is_working`].
    pub fn is_working(self) -> bool {
        matches!(
            self,
            Reachability::Reachable | Reachability::Slow | Reachability::Fronted
        )
    }

    /// Whether this outcome is eligible evidence for reliability statistics.
    /// Cancelled, unsupported and unparsed results prove nothing about the bridge.
    pub fn is_statistical_evidence(self) -> bool {
        matches!(
            self,
            Reachability::Reachable
                | Reachability::Slow
                | Reachability::Fronted
                | Reachability::Unreachable
        )
    }
}

/// Typed verdict computed from evidence, never set by hand (spec §7.1, D3).
///
/// Levels are honest about what was actually proven: TCP/TLS reachability is
/// `Reachable` (S1, *not verified*), a real PT handshake is `HandshakeOk` (S2).
/// `Verified` (S4, real data through an isolated Tor) is not produced by the
/// current engine and therefore has no variant yet — it must not be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// S1 passed; no transport handshake was proven.
    Reachable,
    /// S2 passed: a real pluggable-transport handshake succeeded.
    HandshakeOk,
    /// A probe ran and failed (including a failed deep check after S1 passed).
    Failed,
    /// Invalid configuration; nothing was probed.
    InvalidConfig,
    /// No real client for this transport here; nothing was probed.
    Unsupported,
    /// Cancelled by the user; no evidence either way.
    Cancelled,
}

/// Result of an optional deep (real pluggable-transport handshake) verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepResult {
    pub ok: bool,
    /// Which transport client performed the verification.
    pub method: String,
    /// Round-trip time of the SOCKS CONNECT through the transport, if measured.
    pub socks_ms: Option<u32>,
    pub detail: String,
}

/// Geo / ASN information for a probed address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GeoInfo {
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub as_org: Option<String>,
}

/// The full result of scanning one bridge. `Debug` is redacted (T14).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResult {
    pub bridge_id: String,
    pub raw: String,
    pub transport: Transport,
    /// The host actually probed (the endpoint host, or the front host for fronted transports).
    pub probed_host: String,
    pub probed_port: u16,
    pub ping_ms: Option<u32>,
    pub reachability: Reachability,
    pub detail: String,
    pub deep: Option<DeepResult>,
    pub geo: Option<GeoInfo>,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge")
            .field("raw", &crate::redact::redact_bridge_line(&self.raw))
            .field("transport", &self.transport)
            .field("id", &self.id)
            .field("invalid_reason", &self.invalid_reason)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ScanResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ScanResult")
            .field("bridge_id", &self.bridge_id)
            .field("raw", &crate::redact::redact_bridge_line(&self.raw))
            .field("transport", &self.transport)
            .field("reachability", &self.reachability)
            .field("detail", &crate::redact::redact_text(&self.detail))
            .finish_non_exhaustive()
    }
}

impl ScanResult {
    /// The typed verdict derived from the evidence in this result (D3).
    ///
    /// A failed deep (real PT handshake) check demotes an S1 pass to `Failed`:
    /// `deep.ok == false` must never count as working anywhere — core, CLI, UI,
    /// store, export or counts.
    pub fn verdict(&self) -> Verdict {
        match self.reachability {
            Reachability::Cancelled => Verdict::Cancelled,
            Reachability::Unsupported => Verdict::Unsupported,
            Reachability::Unparsed => Verdict::InvalidConfig,
            Reachability::Unreachable => Verdict::Failed,
            Reachability::Reachable | Reachability::Slow | Reachability::Fronted => {
                match &self.deep {
                    Some(d) if d.ok => Verdict::HandshakeOk,
                    Some(_) => Verdict::Failed,
                    None => Verdict::Reachable,
                }
            }
        }
    }

    /// `true` if the bridge may be exported/counted as usable at the level actually
    /// tested: S1 passed and, if a deep check ran, it passed too.
    pub fn is_working(&self) -> bool {
        matches!(self.verdict(), Verdict::Reachable | Verdict::HandshakeOk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_roundtrips_through_token() {
        for t in [
            Transport::Vanilla,
            Transport::Obfs4,
            Transport::Webtunnel,
            Transport::Snowflake,
            Transport::MeekLite,
            Transport::MeekAzure,
            Transport::Conjure,
            Transport::Dnstt,
        ] {
            let token = t.token().to_string();
            assert_eq!(token.parse::<Transport>().unwrap(), t);
        }
    }

    #[test]
    fn unknown_transport_is_preserved() {
        let t: Transport = "FancyNewPT".parse().unwrap();
        assert_eq!(t, Transport::Unknown("fancynewpt".to_string()));
        assert!(!t.is_known());
    }

    fn result(reachability: Reachability, deep: Option<DeepResult>) -> ScanResult {
        ScanResult {
            bridge_id: "x".into(),
            raw: "1.2.3.4:443".into(),
            transport: Transport::Vanilla,
            probed_host: "1.2.3.4".into(),
            probed_port: 443,
            ping_ms: Some(10),
            reachability,
            detail: String::new(),
            deep,
            geo: None,
        }
    }

    #[test]
    fn deep_failure_is_never_working() {
        // D3 regression: deep.ok == false must demote an S1 pass everywhere.
        let failed = result(
            Reachability::Reachable,
            Some(DeepResult {
                ok: false,
                method: "obfs4".into(),
                socks_ms: None,
                detail: "handshake failed".into(),
            }),
        );
        assert_eq!(failed.verdict(), Verdict::Failed);
        assert!(!failed.is_working());

        let ok = result(
            Reachability::Fronted,
            Some(DeepResult {
                ok: true,
                method: "obfs4".into(),
                socks_ms: Some(42),
                detail: String::new(),
            }),
        );
        assert_eq!(ok.verdict(), Verdict::HandshakeOk);
        assert!(ok.is_working());

        // S1 alone is Reachable, explicitly not a handshake proof.
        assert_eq!(
            result(Reachability::Slow, None).verdict(),
            Verdict::Reachable
        );
        assert_eq!(
            result(Reachability::Cancelled, None).verdict(),
            Verdict::Cancelled
        );
        assert!(!result(Reachability::Cancelled, None).is_working());
        assert!(!Reachability::Cancelled.is_statistical_evidence());
        assert!(!Reachability::Unsupported.is_statistical_evidence());
    }

    #[test]
    fn debug_output_is_redacted() {
        // T14: {:?} of a bridge/result must not leak cert/front/url values.
        let bridge = crate::parse::parse_bridge_line(
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
             url=https://broker-secret.example/ fronts=front-a.example",
        )
        .unwrap();
        let dbg = format!("{bridge:?}");
        assert!(!dbg.contains("broker-secret"), "{dbg}");
        assert!(!dbg.contains("front-a"), "{dbg}");
        let mut r = result(Reachability::Fronted, None);
        r.raw = bridge.raw.clone();
        let dbg = format!("{r:?}");
        assert!(!dbg.contains("broker-secret"), "{dbg}");
    }

    #[test]
    fn fronted_classification_matches_plan() {
        assert!(Transport::Webtunnel.is_fronted());
        assert!(Transport::Snowflake.is_fronted());
        assert!(!Transport::Obfs4.is_fronted());
        assert!(!Transport::Vanilla.is_fronted());
    }
}
