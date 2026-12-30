//! P4/P5 advanced verification helpers (SPEC §9, T9, A3/A5/A9/A11):
//! S5 STABLE promotion, warm-cache copying, flight-recorder export/replay,
//! control-host preflight, loopback connect-mode forwarding with failover,
//! and Ed25519-signed offline packs. Pure or loopback-only; nothing here
//! can manufacture a VERIFIED verdict — S5 only promotes a record that
//! already passed S4, given an earlier S4 pass in a later session.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::copy_bidirectional;
use tokio::net::{TcpListener, TcpStream};

use super::{Evidence, StageRecord, StageStatus, VerifyRecord, VerifyVerdict};
use crate::capability::Stage;

// ---------------------------------------------------------------- S5 / T9

/// Minimum gap between the first S4 pass and the re-check for STABLE (§7.1).
pub const STABLE_MIN_GAP_SECS: u64 = 600;

/// A previous VERIFIED/STABLE record summary used for S5 promotion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreviousVerified {
    pub timestamp_unix: u64,
    pub session_id: String,
    pub network_label: String,
}

/// Promote a fresh S4 pass to STABLE (S5) iff an earlier S4 pass exists at
/// least 10 minutes before, from a different session. Same-network is
/// required when both labels are non-empty (per-network memory, §9.1/A10);
/// an unlabelled history cannot prove stability on this network.
/// Returns true when promoted. Cold/warm timings are never compared (T9).
pub fn promote_to_stable(record: &mut VerifyRecord, previous: &[PreviousVerified]) -> bool {
    if record.verdict != VerifyVerdict::Verified {
        return false;
    }
    // A25 tightened STABLE: a multi-round record must show repeatable
    // data, not one lucky round — at least 2 successful rounds and a
    // >=2/3 success rate. Single-round (legacy) records keep the
    // classic rule below.
    if record.rounds.len() > 1 {
        let ok = record.rounds.iter().filter(|r| r.ok).count();
        if ok < 2 || (ok as f64) < (2.0 / 3.0) * record.rounds.len() as f64 {
            return false;
        }
    }
    let eligible = previous.iter().any(|p| {
        record.timestamp_unix >= p.timestamp_unix.saturating_add(STABLE_MIN_GAP_SECS)
            && !p.session_id.is_empty()
            && p.session_id != record.session_id
            && (record.network_label.is_empty()
                || p.network_label.is_empty()
                || p.network_label == record.network_label)
    });
    if !eligible {
        return false;
    }
    record.stages.push(StageRecord::new(
        Stage::Stable,
        StageStatus::Passed,
        0,
        None,
        "S4 passed again >=10 min later in a later session (S5)",
    ));
    record.verdict = VerifyVerdict::Stable;
    record.highest_stage = Some(Stage::Stable.code().to_string());
    record.failure = None;
    true
}

/// Files a warm re-check may copy from a previous tor DataDirectory (T9):
/// cached directory data only — never `state`, keys, cookies or locks.
pub const WARM_CACHE_FILES: &[&str] = &[
    "cached-consensus",
    "cached-descriptors",
    "cached-descriptors.new",
    "cached-extrainfo",
    "cached-extrainfo.new",
    "cached-microdesc-consensus",
    "cached-microdescs",
    "cached-microdescs.new",
    "cached-certs",
];

/// Copy allowlisted cached directory files from `src` into the fresh
/// isolated `dst` DataDirectory. Returns the file names copied. Anything
/// not on the allowlist (state, control_auth_cookie, keys, lock) is
/// refused by construction.
pub fn copy_warm_cache(src: &Path, dst: &Path) -> std::io::Result<Vec<String>> {
    let mut copied = Vec::new();
    for name in WARM_CACHE_FILES {
        let from = src.join(name);
        if from.is_file() {
            std::fs::copy(&from, dst.join(name))?;
            copied.push((*name).to_string());
        }
    }
    Ok(copied)
}

// ------------------------------------------------------- A3 flight recorder

/// Export a redacted flight-recorder JSON document for one record (A3).
/// The record's diagnostics/flight lines were redacted at creation (T14);
/// the raw bridge line is never included.
pub fn export_flight(record: &VerifyRecord) -> String {
    #[derive(Serialize)]
    struct Flight<'a> {
        schema: &'static str,
        label: &'static str,
        record: &'a VerifyRecord,
    }
    serde_json::to_string_pretty(&Flight {
        schema: "bridgehop-flight/1",
        label: "redacted; no bridge line, no secrets",
        record,
    })
    .unwrap_or_default()
}

/// A replayed flight case: the verdict/failure/stages a regression test
/// can assert against, turning a field failure into a test (A3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayCase {
    pub verdict: VerifyVerdict,
    pub failure: Option<String>,
    pub highest_stage: Option<String>,
    pub stage_codes: Vec<String>,
}

/// Parse a flight export and verify internal consistency: the stored
/// verdict must equal the verdict recomputed from stage evidence, so a
/// tampered or hand-edited flight file cannot claim VERIFIED.
pub fn replay_flight(json: &str) -> Result<ReplayCase, String> {
    #[derive(Deserialize)]
    struct Flight {
        schema: String,
        record: VerifyRecord,
    }
    let flight: Flight =
        serde_json::from_str(json).map_err(|e| format!("invalid flight JSON: {e}"))?;
    if flight.schema != "bridgehop-flight/1" {
        return Err(format!("unsupported flight schema {:?}", flight.schema));
    }
    let record = flight.record;
    let mut ev = Evidence::default();
    for stage in &record.stages {
        ev.record(stage.clone());
    }
    ev.cancelled = record.verdict == VerifyVerdict::Cancelled;
    ev.invalid_config = record.verdict == VerifyVerdict::InvalidConfig;
    ev.unsupported = record.verdict == VerifyVerdict::Unsupported;
    let recomputed = ev.verdict();
    if recomputed != record.verdict {
        return Err(format!(
            "flight verdict {} contradicts stage evidence ({})",
            record.verdict.label(),
            recomputed.label()
        ));
    }
    Ok(ReplayCase {
        verdict: record.verdict,
        failure: record.failure.clone(),
        highest_stage: record.highest_stage.clone(),
        stage_codes: record.stages.iter().map(|s| s.stage.clone()).collect(),
    })
}

// ------------------------------------------------------------ A5 controls

/// Editable control hosts (A5): one foreign, one domestic. A shutdown or
/// allow-list must not be blamed on bridges.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlHosts {
    pub foreign: String,
    pub domestic: String,
}

impl Default for ControlHosts {
    fn default() -> Self {
        ControlHosts {
            foreign: "https://check.torproject.org/api/ip".into(),
            // No domestic default is invented: the owner sets a host that
            // is domestic on *their* network.
            domestic: String::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlVerdict {
    /// Both controls reachable: bridge failures are bridge/network-path facts.
    Healthy,
    /// Foreign down, domestic up: shutdown/allow-list hypothesis (§9.3).
    ForeignDownDomesticUp,
    /// Everything down: local network problem; mark nothing dead (§7.5).
    LocalNetworkDown,
    /// Domestic control not configured; only the foreign result is known.
    ForeignOnly { foreign_up: bool },
}

pub fn classify_controls(foreign_up: bool, domestic: Option<bool>) -> ControlVerdict {
    match domestic {
        None => ControlVerdict::ForeignOnly { foreign_up },
        Some(true) if foreign_up => ControlVerdict::Healthy,
        Some(true) => ControlVerdict::ForeignDownDomesticUp,
        Some(false) if foreign_up => ControlVerdict::Healthy,
        Some(false) => ControlVerdict::LocalNetworkDown,
    }
}

fn host_port_of(url: &str) -> Option<(String, u16)> {
    let rest = url
        .strip_prefix("https://")
        .map(|r| (r, 443u16))
        .or_else(|| url.strip_prefix("http://").map(|r| (r, 80u16)))
        .unwrap_or((url, 443));
    let authority = rest.0.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit('@').next()?;
    // Bracketed IPv6 authority: [::1] or [::1]:8443 — the generic
    // host:port split would cut inside the brackets.
    if let Some(rest6) = authority.strip_prefix('[') {
        let (host, tail) = rest6.split_once(']')?;
        if host.is_empty() {
            return None;
        }
        return match tail.strip_prefix(':') {
            Some(port) => Some((host.to_string(), port.parse().ok()?)),
            None if tail.is_empty() => Some((host.to_string(), rest.1)),
            None => None,
        };
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if !host.is_empty() {
            return Some((
                host.trim_matches(['[', ']']).to_string(),
                port.parse().ok()?,
            ));
        }
    }
    (!authority.is_empty()).then(|| (authority.to_string(), rest.1))
}

/// TCP reachability of one control host (no payload, no DNS beyond the
/// system resolver for the control itself — controls are not bridges).
pub async fn probe_control(url: &str, timeout: Duration) -> bool {
    let Some((host, port)) = host_port_of(url) else {
        return false;
    };
    matches!(
        tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port))).await,
        Ok(Ok(_))
    )
}

#[derive(Debug, Clone, Serialize)]
pub struct ControlReport {
    pub foreign_up: bool,
    pub domestic_up: Option<bool>,
    pub verdict: ControlVerdict,
}

pub async fn check_controls(hosts: &ControlHosts, timeout: Duration) -> ControlReport {
    let foreign_up = probe_control(&hosts.foreign, timeout).await;
    let domestic_up = if hosts.domestic.trim().is_empty() {
        None
    } else {
        Some(probe_control(&hosts.domestic, timeout).await)
    };
    ControlReport {
        foreign_up,
        domestic_up,
        verdict: classify_controls(foreign_up, domestic_up),
    }
}

// ------------------------------------------------------- A9 connect mode

/// Connect-mode upstream: one running tor's loopback SOCKS endpoint.
#[derive(Debug, Clone)]
pub struct ConnectUpstream {
    pub label: String,
    pub socks_addr: std::net::SocketAddr,
}

/// Failover order for connect mode: healthiest first (caller supplies
/// scores; ties keep input order). Pure and testable.
pub fn failover_order(upstreams: &[ConnectUpstream], healthy: &[bool]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..upstreams.len()).collect();
    idx.sort_by_key(|&i| !healthy.get(i).copied().unwrap_or(false));
    idx
}

/// Health-check one upstream SOCKS endpoint: TCP connect + SOCKS5
/// greeting must answer with a method selection. (SOCKS success here is
/// only a liveness check of *our own* tor, never bridge evidence — T2.)
pub async fn socks_health(addr: std::net::SocketAddr, timeout: Duration) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fut = async {
        let mut stream = TcpStream::connect(addr).await.ok()?;
        stream.write_all(&[0x05, 0x01, 0x00]).await.ok()?;
        let mut buf = [0u8; 2];
        stream.read_exact(&mut buf).await.ok()?;
        (buf[0] == 0x05).then_some(())
    };
    matches!(tokio::time::timeout(timeout, fut).await, Ok(Some(())))
}

/// Run a loopback-only TCP forwarder (the connect-mode SOCKS port) that
/// tries upstreams in failover order per connection. Binding a
/// non-loopback address is refused (§10). Runs until `cancel` fires.
pub async fn run_connect_forwarder(
    bind: std::net::SocketAddr,
    upstreams: Vec<ConnectUpstream>,
    cancel: tokio_util::sync::CancellationToken,
) -> std::io::Result<()> {
    if !bind.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "connect mode binds loopback only",
        ));
    }
    let listener = TcpListener::bind(bind).await?;
    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            accepted = listener.accept() => {
                let (mut client, _) = accepted?;
                let upstreams = upstreams.clone();
                tokio::spawn(async move {
                    // Health order is recomputed per connection so a dead
                    // upstream is skipped after its first failure.
                    let mut healthy = Vec::with_capacity(upstreams.len());
                    for u in &upstreams {
                        healthy.push(socks_health(u.socks_addr, Duration::from_secs(3)).await);
                    }
                    for i in failover_order(&upstreams, &healthy) {
                        if let Ok(mut upstream) =
                            TcpStream::connect(upstreams[i].socks_addr).await
                        {
                            let _ = copy_bidirectional(&mut client, &mut upstream).await;
                            return;
                        }
                    }
                });
            }
        }
    }
}

// ------------------------------------------------- A11 signed offline pack

/// Signed offline pack (A11): VERIFIED/STABLE lines only, with test date
/// and network label, Ed25519-signed. Wide sharing gets bridges blocked —
/// the warning travels inside the pack.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedPack {
    pub schema: String,
    pub created_unix: u64,
    pub network_label: String,
    pub warning: String,
    pub lines: Vec<String>,
    /// Hex Ed25519 public key of the signer.
    pub public_key: String,
    /// Hex Ed25519 signature over the canonical payload below.
    pub signature: String,
}

fn pack_payload(created_unix: u64, network_label: &str, lines: &[String]) -> Vec<u8> {
    let mut out = format!("bridgehop-pack/1\n{created_unix}\n{network_label}\n").into_bytes();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Sign a pack with a 32-byte Ed25519 seed (owner-held key material;
/// never logged). Only lines the caller verified belong in `lines`.
pub fn sign_pack(
    seed: &[u8; 32],
    created_unix: u64,
    network_label: &str,
    lines: Vec<String>,
) -> SignedPack {
    use ed25519_dalek::{Signer, SigningKey};
    let key = SigningKey::from_bytes(seed);
    let payload = pack_payload(created_unix, network_label, &lines);
    let signature = key.sign(&payload);
    SignedPack {
        schema: "bridgehop-pack/1".into(),
        created_unix,
        network_label: network_label.to_string(),
        warning: "Verified bridges are scarce: wide sharing gets them blocked. \
                  Share narrowly, re-test before relying on them."
            .into(),
        lines,
        public_key: hex_encode(key.verifying_key().as_bytes()),
        signature: hex_encode(&signature.to_bytes()),
    }
}

/// Verify a pack's signature. Returns the lines only when the signature
/// is valid for the embedded public key (trust in that key is the
/// receiver's decision, established out of band).
pub fn verify_pack(pack: &SignedPack) -> Result<&[String], String> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    if pack.schema != "bridgehop-pack/1" {
        return Err(format!("unsupported pack schema {:?}", pack.schema));
    }
    let pk_bytes: [u8; 32] = hex_decode(&pack.public_key)
        .and_then(|v| v.try_into().ok())
        .ok_or("invalid public key")?;
    let sig_bytes: [u8; 64] = hex_decode(&pack.signature)
        .and_then(|v| v.try_into().ok())
        .ok_or("invalid signature encoding")?;
    let key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| "invalid public key")?;
    let payload = pack_payload(pack.created_unix, &pack.network_label, &pack.lines);
    key.verify(&payload, &Signature::from_bytes(&sig_bytes))
        .map_err(|_| "signature verification failed".to_string())?;
    Ok(&pack.lines)
}

/// Where a warm-cache source directory would live for a named profile.
pub fn warm_cache_dir(base: &Path, profile: &str) -> PathBuf {
    let safe: String = profile
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    base.join(if safe.is_empty() { "default" } else { &safe })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;
    use crate::verify::VerifyOptions;

    fn verified_record(ts: u64, session: &str, network: &str) -> VerifyRecord {
        let bridge = parse_bridge_line("obfs4 1.2.3.4:443 cert=abc iat-mode=0").unwrap();
        let opts = VerifyOptions {
            network_label: network.into(),
            session_id: session.into(),
            ..Default::default()
        };
        let mut record = VerifyRecord::new(&bridge, &opts);
        record.timestamp_unix = ts;
        record.verdict = VerifyVerdict::Verified;
        record.highest_stage = Some("S4".into());
        record.stages = vec![
            StageRecord::new(Stage::Parse, StageStatus::Passed, 0, None, ""),
            StageRecord::new(Stage::Bootstrap, StageStatus::Passed, 0, None, ""),
            StageRecord::new(Stage::Data, StageStatus::Passed, 0, None, ""),
        ];
        record
    }

    #[test]
    fn stable_requires_ten_minutes_and_later_session() {
        let prev = vec![PreviousVerified {
            timestamp_unix: 1_000,
            session_id: "s1".into(),
            network_label: "home".into(),
        }];
        // Too soon.
        let mut r = verified_record(1_300, "s2", "home");
        assert!(!promote_to_stable(&mut r, &prev));
        assert_eq!(r.verdict, VerifyVerdict::Verified);
        // Same session, even after an hour.
        let mut r = verified_record(5_000, "s1", "home");
        assert!(!promote_to_stable(&mut r, &prev));
        // Different network label: not stability on this network.
        let mut r = verified_record(5_000, "s2", "cafe");
        assert!(!promote_to_stable(&mut r, &prev));
        // Eligible.
        let mut r = verified_record(1_600, "s2", "home");
        assert!(promote_to_stable(&mut r, &prev));
        assert_eq!(r.verdict, VerifyVerdict::Stable);
        assert_eq!(r.highest_stage.as_deref(), Some("S5"));
        // Never promotes a non-VERIFIED record.
        let mut r = verified_record(5_000, "s2", "home");
        r.verdict = VerifyVerdict::Bootstrapped;
        assert!(!promote_to_stable(&mut r, &prev));
        // A25: multi-round records need >=2 ok rounds and >=2/3 rate.
        let round = |n: u32, ok: bool| crate::verify::RoundRecord {
            round: n,
            ok,
            is_tor: Some(true),
            bytes: 1000,
            first_byte_ms: Some(10),
            duration_ms: 100,
            throughput_bps: Some(10_000),
            exit_fingerprint: None,
            dns_through_tor: true,
            https_status: Some(200),
            http_status: None,
            failure: None,
            profile_class: None,
        };
        let mut r = verified_record(5_000, "s2", "home");
        r.rounds = vec![round(1, true), round(2, false), round(3, false)];
        assert!(
            !promote_to_stable(&mut r, &prev),
            "1/3 rounds is not STABLE"
        );
        let mut r = verified_record(5_000, "s2", "home");
        r.rounds = vec![round(1, true), round(2, true), round(3, false)];
        assert!(
            promote_to_stable(&mut r, &prev),
            "2/3 rounds is STABLE-eligible"
        );
    }

    #[test]
    fn warm_cache_copies_only_directory_data() {
        let base = std::env::temp_dir().join(format!(
            "bh-warm-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = base.join("src");
        let dst = base.join("dst");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&dst).unwrap();
        for name in [
            "cached-consensus",
            "cached-descriptors",
            "state",
            "control_auth_cookie",
            "lock",
        ] {
            std::fs::write(src.join(name), b"x").unwrap();
        }
        let copied = copy_warm_cache(&src, &dst).unwrap();
        assert_eq!(copied, vec!["cached-consensus", "cached-descriptors"]);
        assert!(!dst.join("state").exists());
        assert!(!dst.join("control_auth_cookie").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn flight_export_replays_and_rejects_tampering() {
        let record = verified_record(2_000, "s2", "home");
        let json = export_flight(&record);
        assert!(!json.contains("cert=abc"), "raw bridge line must not leak");
        let case = replay_flight(&json).unwrap();
        assert_eq!(case.verdict, VerifyVerdict::Verified);
        assert_eq!(case.stage_codes, vec!["S0", "S3", "S4"]);
        // Tamper: claim VERIFIED without the S4 stage.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value["record"]["stages"] = serde_json::json!([
            {"stage":"S0","status":"passed","duration_ms":0,"diagnostic":""}
        ]);
        let tampered = serde_json::to_string(&value).unwrap();
        assert!(replay_flight(&tampered).is_err());
    }

    #[test]
    fn control_classification() {
        assert_eq!(classify_controls(true, Some(true)), ControlVerdict::Healthy);
        assert_eq!(
            classify_controls(false, Some(true)),
            ControlVerdict::ForeignDownDomesticUp
        );
        assert_eq!(
            classify_controls(false, Some(false)),
            ControlVerdict::LocalNetworkDown
        );
        assert_eq!(
            classify_controls(false, None),
            ControlVerdict::ForeignOnly { foreign_up: false }
        );
        assert_eq!(
            host_port_of("https://check.torproject.org/api/ip"),
            Some(("check.torproject.org".into(), 443))
        );
        assert_eq!(
            host_port_of("example.ir:8443/x"),
            Some(("example.ir".into(), 8443))
        );
        assert_eq!(host_port_of("https://[::1]/x"), Some(("::1".into(), 443)));
        assert_eq!(
            host_port_of("https://[2001:db8::1]:8443/x"),
            Some(("2001:db8::1".into(), 8443))
        );
    }

    #[tokio::test]
    async fn connect_forwarder_loopback_only_and_failover() {
        // Non-loopback bind refused.
        let cancel = tokio_util::sync::CancellationToken::new();
        assert!(
            run_connect_forwarder("0.0.0.0:0".parse().unwrap(), vec![], cancel.clone())
                .await
                .is_err()
        );

        // Fake upstream SOCKS-ish echo server.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = upstream.accept().await {
                let _ = sock.set_nodelay(true);
                tokio::spawn(async move {
                    let mut buf = [0u8; 64];
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    // Answer SOCKS greeting, then echo.
                    if sock.read_exact(&mut buf[..3]).await.is_ok() {
                        let _ = sock.write_all(&[0x05, 0x00]).await;
                    }
                    // Echo whatever follows until the client goes away.
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        assert!(socks_health(upstream_addr, Duration::from_secs(5)).await);
        // Dead upstream: an ephemeral port verified unhealthy (not a
        // well-known port something might actually listen on), bounded
        // retry against ephemeral reuse by a parallel test.
        let mut dead = None;
        for _ in 0..20 {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            drop(l);
            if addr != upstream_addr && !socks_health(addr, Duration::from_secs(5)).await {
                dead = Some(addr);
                break;
            }
        }
        let dead = dead.expect("a closed loopback port must be unhealthy");
        let ups = vec![
            ConnectUpstream {
                label: "dead".into(),
                socks_addr: dead,
            },
            ConnectUpstream {
                label: "live".into(),
                socks_addr: upstream_addr,
            },
        ];
        assert_eq!(failover_order(&ups, &[false, true]), vec![1, 0]);

        // Forwarder passes bytes to the live upstream despite dead first.
        let bind_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bind = bind_listener.local_addr().unwrap();
        drop(bind_listener);
        let cancel2 = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn(run_connect_forwarder(bind, ups, cancel2.clone()));
        // Wait until the forwarder is actually listening (bounded retry)
        // instead of a fixed sleep a loaded Windows runner can outrun.
        let mut client = None;
        for _ in 0..100 {
            match TcpStream::connect(bind).await {
                Ok(stream) => {
                    client = Some(stream);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        let mut client = client.expect("forwarder must start listening");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut reply = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, [0x05, 0x00]);
        cancel2.cancel();
        let _ = task.await;
    }

    #[test]
    fn signed_pack_round_trip_and_tamper_rejection() {
        let seed = [7u8; 32];
        let pack = sign_pack(
            &seed,
            1_700_000_000,
            "home",
            vec!["obfs4 1.2.3.4:443 cert=abc iat-mode=0".into()],
        );
        assert_eq!(verify_pack(&pack).unwrap().len(), 1);
        let mut tampered = pack.clone();
        tampered
            .lines
            .push("obfs4 5.6.7.8:443 cert=evil iat-mode=0".into());
        assert!(verify_pack(&tampered).is_err());
        let mut relabelled = pack;
        relabelled.network_label = "elsewhere".into();
        assert!(verify_pack(&relabelled).is_err());
    }
}
