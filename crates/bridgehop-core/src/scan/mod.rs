//! Reachability scanning engine: a tiered probe pipeline with bounded concurrency,
//! cancellation, and streaming progress.
//!
//! The pipeline mirrors OnionHop's `BridgeScanService.ProbeAsync`:
//!
//! 1. Fronted transports — or any line whose only endpoint is a documentation placeholder —
//!    are probed at their broker/front host on `:443` (tier T2, [`fronted`]).
//! 2. Lines with no usable endpoint are reported as [`Reachability::Unparsed`].
//! 3. Everything else gets a direct TCP probe (tier T1, [`tcp`]).
//!
//! Tier T3 (deep pluggable-transport verification) lands in a later phase behind the
//! `deep-verify` feature.

#[cfg(feature = "deep-verify")]
pub mod deep;
mod fronted;
mod tcp;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::model::{Bridge, Reachability, ScanResult, SLOW_THRESHOLD_MS};
use crate::parse::is_placeholder_host;

const MIN_WORKERS: usize = 1;
const MAX_WORKERS: usize = 64;
const MIN_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_TIMEOUT: Duration = Duration::from_secs(60);

/// Safety caps (spec §10/T11): a scan of every listed bridge is visible to
/// the ISP, so the default run is small, slow and stops early.
pub const DEFAULT_MAX_CANDIDATES: usize = 12;
pub const DEFAULT_WORKERS: usize = 2;
pub const DEFAULT_STOP_AFTER_SUCCESSES: usize = 3;
pub const DEFAULT_JITTER: Duration = Duration::from_millis(250);

/// Options controlling a scan run.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Maximum concurrent probes (clamped to 1..=64). Default 2 (T11).
    pub workers: usize,
    /// Per-probe timeout (clamped to 0.5s..=60s).
    pub timeout: Duration,
    /// Request deep (real pluggable-transport handshake) verification where supported.
    /// Honored only when the `deep-verify` feature is enabled and on desktop.
    pub deep: bool,
    /// Probe at most this many candidates; the rest get a `Cancelled`
    /// outcome labelled as skipped by the safety cap (never "dead").
    pub max_candidates: Option<usize>,
    /// Stop probing after this many successes at the level actually tested
    /// (S1, or S2 when deep ran). Remaining inputs are `Cancelled`.
    pub stop_after_successes: Option<usize>,
    /// Random per-probe start delay in `0..=jitter` so probes do not leave
    /// in a perfectly regular burst.
    pub jitter: Duration,
    /// Explicit user consent to scan the whole list: lifts the candidate
    /// and stop-after caps. Never set implicitly (T11).
    pub full_scan_consent: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            workers: DEFAULT_WORKERS,
            timeout: Duration::from_secs(3),
            deep: false,
            max_candidates: Some(DEFAULT_MAX_CANDIDATES),
            stop_after_successes: Some(DEFAULT_STOP_AFTER_SUCCESSES),
            jitter: DEFAULT_JITTER,
            full_scan_consent: false,
        }
    }
}

/// Scan a batch of parsed bridges, streaming each [`ScanResult`] over `progress` as it completes
/// and returning the full set when finished.
///
/// Concurrency is bounded by `options.workers`; cancelling `cancel` stops further probes promptly
/// and aborts in-flight connects. A dropped `progress` receiver is not an error — the scan still
/// runs to completion and returns its results.
pub async fn scan(
    bridges: Vec<Bridge>,
    options: ScanOptions,
    progress: mpsc::Sender<ScanResult>,
    cancel: CancellationToken,
) -> Vec<ScanResult> {
    let workers = options.workers.clamp(MIN_WORKERS, MAX_WORKERS);
    let timeout = options.timeout.clamp(MIN_TIMEOUT, MAX_TIMEOUT);
    #[cfg_attr(not(feature = "deep-verify"), allow(unused_variables))]
    let deep = options.deep;
    // T11 safety caps, lifted only by explicit full-scan consent.
    let max_candidates = if options.full_scan_consent {
        None
    } else {
        options.max_candidates
    };
    let stop_after = if options.full_scan_consent {
        None
    } else {
        options.stop_after_successes
    };
    let jitter = options.jitter;
    let successes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let semaphore = Arc::new(Semaphore::new(workers));

    let mut handles = Vec::with_capacity(bridges.len());
    for (index, bridge) in bridges.into_iter().enumerate() {
        let semaphore = Arc::clone(&semaphore);
        let successes = Arc::clone(&successes);
        let progress = progress.clone();
        let cancel = cancel.clone();
        handles.push(tokio::spawn(async move {
            // The semaphore is never closed, so acquisition only fails if the Arc is dropped.
            let _permit = semaphore.acquire_owned().await.ok()?;
            let skipped =
                |detail: &str| make_result(&bridge, "?", 0, None, Reachability::Cancelled, detail);
            if cancel.is_cancelled() {
                // Every input gets a final outcome (D22); a cancelled probe is
                // Cancelled evidence-free, never "dead" (D13).
                let result = skipped("cancelled");
                let _ = progress.send(result.clone()).await;
                return Some(result);
            }
            if max_candidates.is_some_and(|cap| index >= cap) {
                let result = skipped(
                    "skipped by safety cap (default 12 candidates); \
                     enable full scan with consent to probe the whole list",
                );
                let _ = progress.send(result.clone()).await;
                return Some(result);
            }
            if stop_after
                .is_some_and(|limit| successes.load(std::sync::atomic::Ordering::SeqCst) >= limit)
            {
                let result = skipped(
                    "stopped after enough working bridges (safety cap); \
                     enable full scan with consent to probe the whole list",
                );
                let _ = progress.send(result.clone()).await;
                return Some(result);
            }
            // T11 jitter: deterministic per bridge, spread over 0..=jitter.
            if !jitter.is_zero() {
                let seed = bridge.id.bytes().fold(0u64, |acc, b| {
                    acc.wrapping_mul(31).wrapping_add(u64::from(b))
                });
                let delay = Duration::from_millis(seed % (jitter.as_millis() as u64 + 1));
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        let result = skipped("cancelled");
                        let _ = progress.send(result.clone()).await;
                        return Some(result);
                    }
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            #[cfg_attr(not(feature = "deep-verify"), allow(unused_mut))]
            let mut result = probe_bridge(&bridge, timeout, &cancel).await;
            // Tier T3: optional real pluggable-transport handshake (desktop, feature-gated).
            // A real PT handshake needs far longer than a TCP probe: enforce the
            // spec §7.4 floor (30 s) instead of reusing the 3 s scan timeout (D8).
            #[cfg(feature = "deep-verify")]
            if deep && result.is_working() {
                let deep_timeout = timeout.max(Duration::from_secs(30));
                let mut deep_result = deep::deep_verify(&bridge, deep_timeout, &cancel).await;
                deep_result.detail = crate::redact::redact_text(&deep_result.detail);
                result.deep = Some(deep_result);
            }
            if result.is_working() {
                successes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            let _ = progress.send(result.clone()).await;
            Some(result)
        }));
    }

    let mut results = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(Some(result)) = handle.await {
            results.push(result);
        }
    }
    results
}

/// Probe a single bridge through the tiered pipeline.
pub async fn probe_bridge(
    bridge: &Bridge,
    timeout: Duration,
    cancel: &CancellationToken,
) -> ScanResult {
    // Invalid configurations and unknown transports are preserved and reported,
    // never probed (and never probed as vanilla).
    if let Some(reason) = &bridge.invalid_reason {
        return make_result(bridge, "?", 0, None, Reachability::Unparsed, reason);
    }
    if !bridge.transport.is_known() {
        return make_result(
            bridge,
            "?",
            0,
            None,
            Reachability::Unsupported,
            &format!("unsupported transport: {}", bridge.transport.token()),
        );
    }
    if cancel.is_cancelled() {
        return make_result(bridge, "?", 0, None, Reachability::Cancelled, "cancelled");
    }
    let placeholder_endpoint = bridge
        .endpoint
        .as_ref()
        .is_some_and(|e| is_placeholder_host(&e.host));

    // D24: one absolute deadline for every stage of this probe.
    let deadline = Instant::now() + timeout;
    if bridge.transport.is_fronted() || placeholder_endpoint {
        return probe_fronted(bridge, deadline, cancel).await;
    }

    match &bridge.endpoint {
        None => make_result(bridge, "?", 0, None, Reachability::Unparsed, "no host:port"),
        Some(ep) => match tcp::probe_tcp(&ep.host, ep.port, deadline, cancel).await {
            Ok(probe) => {
                let ms = probe.ms;
                let reachability = if u64::from(ms) < SLOW_THRESHOLD_MS {
                    Reachability::Reachable
                } else {
                    Reachability::Slow
                };
                make_result(
                    bridge,
                    &ep.host,
                    ep.port,
                    Some(ms),
                    reachability,
                    // D23: record which resolved address won.
                    &format!("{ms} ms via {}", probe.winner),
                )
            }
            Err(detail) => make_result(
                bridge,
                &ep.host,
                ep.port,
                None,
                if detail == "cancelled" {
                    Reachability::Cancelled
                } else {
                    Reachability::Unreachable
                },
                &detail,
            ),
        },
    }
}

async fn probe_fronted(
    bridge: &Bridge,
    deadline: Instant,
    cancel: &CancellationToken,
) -> ScanResult {
    // D5: try every real front target (connect host + SNI), in order. Fall
    // back to the legacy single front_host for bridges deserialized from
    // older data without front_targets.
    let legacy;
    let targets: &[crate::model::FrontTarget] = if bridge.front_targets.is_empty() {
        match &bridge.front_host {
            Some(host) => {
                legacy = vec![crate::model::FrontTarget {
                    connect_host: host.clone(),
                    port: bridge.front_port.unwrap_or(443),
                    sni: host.clone(),
                    http_host: host.clone(),
                }];
                &legacy
            }
            None => {
                return make_result(
                    bridge,
                    "(fronted)",
                    0,
                    None,
                    Reachability::Unparsed,
                    "no broker/front host",
                );
            }
        }
    } else {
        &bridge.front_targets
    };

    let total = targets.len();
    let mut last: Option<ScanResult> = None;
    for (i, target) in targets.iter().enumerate() {
        if cancel.is_cancelled() {
            return make_result(
                bridge,
                &target.connect_host,
                target.port,
                None,
                Reachability::Cancelled,
                "cancelled",
            );
        }
        // D24: remaining fronts share what is left of the one deadline.
        if tcp::remaining(deadline).is_zero() {
            break;
        }
        match fronted::probe_front(
            &target.connect_host,
            target.port,
            &target.sni,
            deadline,
            cancel,
        )
        .await
        {
            Ok((ms, true, winner)) => {
                return make_result(
                    bridge,
                    &target.connect_host,
                    target.port,
                    Some(ms),
                    Reachability::Fronted,
                    &format!("{ms} ms via {winner} (front {}/{total})", i + 1),
                );
            }
            // D4: TCP success with a failed TLS handshake is a TLS failure,
            // not "Fronted"/working. T3: it also does not prove the bridge
            // dead — the real client may use uTLS/SNI lists/pinning — so
            // keep trying the remaining fronts and label the result.
            Ok((ms, false, _winner)) => {
                last = Some(make_result(
                    bridge,
                    &target.connect_host,
                    target.port,
                    Some(ms),
                    Reachability::Unreachable,
                    &format!(
                        "{ms} ms (TLS handshake failed on front {}/{total}; \
                         cheap probe only, real client may still work)",
                        i + 1
                    ),
                ));
            }
            Err(detail) if detail == "cancelled" => {
                return make_result(
                    bridge,
                    &target.connect_host,
                    target.port,
                    None,
                    Reachability::Cancelled,
                    "cancelled",
                );
            }
            Err(detail) => {
                last = Some(make_result(
                    bridge,
                    &target.connect_host,
                    target.port,
                    None,
                    Reachability::Unreachable,
                    &format!(
                        "{detail} (front {}/{total}; cheap probe only, \
                         real client may still work)",
                        i + 1
                    ),
                ));
            }
        }
    }
    // Deadline may expire before the first front is tried; that is a
    // timed-out probe, never a panic on external input (§17 audit).
    last.unwrap_or_else(|| {
        make_result(
            bridge,
            &targets[0].connect_host,
            targets[0].port,
            None,
            Reachability::Unreachable,
            "probe deadline expired before any front was tried",
        )
    })
}

fn make_result(
    bridge: &Bridge,
    probed_host: &str,
    probed_port: u16,
    ping_ms: Option<u32>,
    reachability: Reachability,
    detail: &str,
) -> ScanResult {
    ScanResult {
        bridge_id: bridge.id.clone(),
        raw: bridge.raw.clone(),
        transport: bridge.transport.clone(),
        probed_host: probed_host.to_string(),
        probed_port,
        ping_ms,
        reachability,
        // T14: diagnostics are redacted at creation (winner IPs masked,
        // no front/url/cert values), so every consumer inherits it.
        detail: crate::redact::redact_text(detail),
        deep: None,
        geo: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;
    use tokio::net::TcpListener;

    const FP: &str = "A7E7616C91B2FD83005B986A816EE9365F1360F4";

    /// Accept and immediately close every connection (TLS then fails fast
    /// on EOF/RST). A loop, not a single accept: on Windows a connect left
    /// in the listen backlog completes TCP but then hangs the TLS
    /// handshake until the probe deadline, which made these tests
    /// timing-dependent there.
    fn accept_and_close(listener: TcpListener) {
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
    }

    /// A port nothing listens on, verified refused. After dropping the
    /// listener a parallel test/process may be handed the same ephemeral
    /// port (Windows recycles them fast, no TIME_WAIT reservation), which
    /// would invert "dead target" assertions; retry setup, bounded, until
    /// the port really refuses. Final assertions are unchanged.
    async fn dead_port(exclude: Option<u16>) -> u16 {
        for _ in 0..20 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            if Some(port) == exclude {
                continue;
            }
            drop(listener);
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_err()
            {
                return port;
            }
        }
        panic!("could not obtain a refused loopback port");
    }

    #[tokio::test]
    async fn reachable_local_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bridge = parse_bridge_line(&format!("127.0.0.1:{port} {FP}")).unwrap();

        let cancel = CancellationToken::new();
        let res = probe_bridge(
            &bridge,
            Duration::from_secs(5), /* Windows CI runners are slow to refuse/close loopback */
            &cancel,
        )
        .await;

        assert!(matches!(
            res.reachability,
            Reachability::Reachable | Reachability::Slow
        ));
        assert!(res.ping_ms.is_some());
        assert!(res.is_working());
    }

    #[tokio::test]
    async fn unreachable_closed_port() {
        let port = dead_port(None).await; // nothing listens here now

        let bridge = parse_bridge_line(&format!("127.0.0.1:{port} {FP}")).unwrap();
        let cancel = CancellationToken::new();
        let res = probe_bridge(
            &bridge,
            Duration::from_secs(5), /* Windows CI runners are slow to refuse/close loopback */
            &cancel,
        )
        .await;

        assert_eq!(res.reachability, Reachability::Unreachable);
        assert!(res.ping_ms.is_none());
    }

    #[tokio::test]
    async fn fronted_without_front_host_is_unparsed() {
        let bridge = parse_bridge_line(&format!("snowflake 192.0.2.3:80 {FP}")).unwrap();
        let cancel = CancellationToken::new();
        let res = probe_bridge(&bridge, Duration::from_millis(500), &cancel).await;

        assert_eq!(res.reachability, Reachability::Unparsed);
        assert_eq!(res.detail, "no broker/front host");
    }

    #[tokio::test]
    async fn front_probe_reports_tcp_success_without_tls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        accept_and_close(listener);

        let cancel = CancellationToken::new();
        let (_, tls_ok, _winner) = fronted::probe_front(
            "127.0.0.1",
            port,
            "127.0.0.1",
            Instant::now() + Duration::from_secs(5) /* Windows CI runners are slow to refuse/close loopback */,
            &cancel,
        )
        .await
        .unwrap();
        assert!(!tls_ok);
    }

    #[tokio::test]
    async fn fronted_probe_tries_every_front() {
        // D5: first front refuses, second accepts TCP (TLS then fails on
        // EOF). The result must come from the second front, proving the
        // probe did not stop at — or eliminate on — the first front (T3).
        // Bind the live listener before dropping the dead one so the OS
        // cannot hand the dead port straight back (Windows reuses
        // ephemeral ports aggressively); the two fronts must differ.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let dead_port = dead_port(Some(live_port)).await;
        assert_ne!(dead_port, live_port);
        accept_and_close(listener);
        let bridge = parse_bridge_line(&format!(
            "snowflake 192.0.2.3:80 {FP} url=https://broker.example/ \
             fronts=127.0.0.1:{dead_port},127.0.0.1:{live_port}"
        ))
        .unwrap();
        assert_eq!(bridge.front_targets.len(), 2);
        let cancel = CancellationToken::new();
        // Both fronts share one deadline (D24); give the pair 10 s so a
        // slow Windows refusal on front 1 cannot starve front 2.
        let res = probe_bridge(&bridge, Duration::from_secs(10), &cancel).await;
        assert_eq!(res.probed_port, live_port);
        assert!(res.detail.contains("front 2/2"), "{}", res.detail);
        assert!(res.detail.contains("cheap probe only"), "{}", res.detail);
        assert_eq!(res.reachability, Reachability::Unreachable);
    }

    #[tokio::test]
    async fn scan_streams_and_returns_results() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let bridges = vec![parse_bridge_line(&format!("127.0.0.1:{port} {FP}")).unwrap()];

        let (tx, mut rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        let results = scan(
            bridges,
            ScanOptions {
                workers: 4,
                timeout: Duration::from_secs(5) /* Windows CI runners are slow to refuse/close loopback */,
                jitter: Duration::ZERO,
                ..ScanOptions::default()
            },
            tx,
            cancel,
        )
        .await;

        assert_eq!(results.len(), 1);
        let streamed = rx.recv().await.unwrap();
        assert_eq!(streamed.reachability, results[0].reachability);
    }

    #[tokio::test]
    async fn safety_cap_skips_beyond_twelve_without_consent() {
        // T11: default run probes at most 12; the rest are Cancelled
        // (evidence-free), never dead. Full-scan consent lifts the cap.
        let bridges: Vec<_> = (0..15)
            .map(|i| parse_bridge_line(&format!("fancypt 127.0.0.1:{} {FP}", 9000 + i)).unwrap())
            .collect();
        let (tx, _rx) = mpsc::channel(32);
        let results = scan(
            bridges.clone(),
            ScanOptions {
                jitter: Duration::ZERO,
                ..ScanOptions::default()
            },
            tx,
            CancellationToken::new(),
        )
        .await;
        assert_eq!(results.len(), 15);
        assert!(results[..12]
            .iter()
            .all(|r| r.reachability == Reachability::Unsupported));
        assert!(results[12..].iter().all(|r| {
            r.reachability == Reachability::Cancelled && r.detail.contains("safety cap")
        }));

        let (tx, _rx) = mpsc::channel(32);
        let results = scan(
            bridges,
            ScanOptions {
                jitter: Duration::ZERO,
                full_scan_consent: true,
                ..ScanOptions::default()
            },
            tx,
            CancellationToken::new(),
        )
        .await;
        assert!(results
            .iter()
            .all(|r| r.reachability == Reachability::Unsupported));
    }

    #[tokio::test]
    async fn safety_cap_stops_after_enough_successes() {
        // T11: stop after 3 working by default (2 here for the test).
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        accept_and_close(listener);
        let bridges: Vec<_> = (0..5)
            .map(|i| {
                parse_bridge_line(&format!(
                    "127.0.0.1:{port} A7E7616C91B2FD83005B986A816EE9365F1360F{i}"
                ))
                .unwrap()
            })
            .collect();
        let (tx, _rx) = mpsc::channel(32);
        let results = scan(
            bridges,
            ScanOptions {
                workers: 1,
                timeout: Duration::from_secs(5) /* Windows CI runners are slow to refuse/close loopback */,
                jitter: Duration::ZERO,
                stop_after_successes: Some(2),
                ..ScanOptions::default()
            },
            tx,
            CancellationToken::new(),
        )
        .await;
        assert_eq!(results.iter().filter(|r| r.is_working()).count(), 2);
        assert_eq!(
            results
                .iter()
                .filter(|r| r.reachability == Reachability::Cancelled)
                .count(),
            3
        );
    }

    #[tokio::test]
    async fn cancelled_scan_reports_cancelled_not_dead() {
        // D13/D22: every input gets a final outcome; cancelled is not unreachable.
        let bridges = vec![parse_bridge_line(&format!("10.255.255.1:9 {FP}")).unwrap()];
        let (tx, _rx) = mpsc::channel(8);
        let cancel = CancellationToken::new();
        cancel.cancel(); // cancel before starting

        let results = scan(bridges, ScanOptions::default(), tx, cancel).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].reachability, Reachability::Cancelled);
        assert!(!results[0].is_working());
    }

    #[tokio::test]
    async fn unknown_transport_is_unsupported_not_probed_as_vanilla() {
        let bridge = parse_bridge_line(&format!("fancypt 127.0.0.1:9 {FP}")).unwrap();
        let cancel = CancellationToken::new();
        let res = probe_bridge(&bridge, Duration::from_millis(200), &cancel).await;
        assert_eq!(res.reachability, Reachability::Unsupported);
    }

    #[tokio::test]
    async fn invalid_config_is_not_probed() {
        let bridge =
            parse_bridge_line(&format!("obfs4 999.1.1.1:443 {FP} cert=AbC iat-mode=0")).unwrap();
        let cancel = CancellationToken::new();
        let res = probe_bridge(&bridge, Duration::from_millis(200), &cancel).await;
        assert_eq!(res.reachability, Reachability::Unparsed);
        assert!(res.detail.contains("invalid endpoint"));
    }
}
