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
//! Tier T3 (deep pluggable-transport verification, D8) runs behind the
//! `deep-verify` feature for obfs4/snowflake/meek/webtunnel where an
//! installed PT client announces the transport via CMETHOD discovery.
//!
//! D22: [`scan`] uses a fixed worker pool fed by a bounded queue, and
//! every input yields exactly one final outcome. T1: real targets are
//! dialed only at public addresses after DNS resolution; loopback needs
//! the explicit internal test/simulator allowance.

#[cfg(feature = "deep-verify")]
pub mod deep;
mod fronted;
mod tcp;

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, Mutex};
use tokio_util::sync::CancellationToken;

use crate::model::{Bridge, Reachability, ScanResult, SLOW_THRESHOLD_MS};
use crate::parse::is_placeholder_host;
use tcp::TargetPolicy;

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

/// Capacity of the bounded job/result queues feeding the fixed worker
/// pool (D22): proportional to the worker count, never to the input size,
/// so a 100k-bridge list cannot materialise 100k queued tasks/futures.
fn bounded_queue_capacity(workers: usize) -> usize {
    workers.saturating_mul(2).max(1)
}

/// Shared, immutable-per-run scan state handed to the fixed workers.
struct ScanContext {
    timeout: Duration,
    #[cfg_attr(not(feature = "deep-verify"), allow(dead_code))]
    deep: bool,
    max_candidates: Option<usize>,
    stop_after: Option<usize>,
    jitter: Duration,
    policy: TargetPolicy,
    successes: std::sync::atomic::AtomicUsize,
    cancel: CancellationToken,
}

/// Scan a batch of parsed bridges, streaming each [`ScanResult`] over `progress` as it completes
/// and returning the full set (in input order) when finished.
///
/// D22: a fixed pool of `options.workers` worker tasks (clamped 1..=64)
/// pulls jobs from a bounded queue — never one spawned task per bridge, so
/// memory and task count stay flat however large the input list is.
/// Cancelling `cancel` stops further probes promptly; queued inputs still
/// drain through the workers and each receives a final `Cancelled`
/// outcome. Every input produces exactly one result, including inputs
/// skipped by the safety caps and (defensively) inputs whose worker died.
/// A dropped `progress` receiver is not an error — the scan still runs to
/// completion and returns its results.
///
/// T1: real targets are dialed only at public addresses (see
/// [`tcp::TargetPolicy::PublicOnly`]); a bridge/front resolving to
/// private, loopback or reserved space is reported `Unsupported`
/// (not probed, no evidence), never dialed and never counted dead.
pub async fn scan(
    bridges: Vec<Bridge>,
    options: ScanOptions,
    progress: mpsc::Sender<ScanResult>,
    cancel: CancellationToken,
) -> Vec<ScanResult> {
    scan_with_policy(bridges, options, progress, cancel, TargetPolicy::PublicOnly).await
}

/// [`scan`] with an explicit target policy. Internal only: the
/// `AllowLoopback` variant exists for hermetic tests and the censor
/// simulator (whose servers live on loopback) and must never be selected
/// from bridge-line, DNS, or other untrusted data (T1).
pub(crate) async fn scan_with_policy(
    bridges: Vec<Bridge>,
    options: ScanOptions,
    progress: mpsc::Sender<ScanResult>,
    cancel: CancellationToken,
    policy: TargetPolicy,
) -> Vec<ScanResult> {
    let workers = options.workers.clamp(MIN_WORKERS, MAX_WORKERS);
    let total = bridges.len();
    if total == 0 {
        return Vec::new();
    }
    // T11 safety caps, lifted only by explicit full-scan consent.
    let ctx = Arc::new(ScanContext {
        timeout: options.timeout.clamp(MIN_TIMEOUT, MAX_TIMEOUT),
        deep: options.deep,
        max_candidates: if options.full_scan_consent {
            None
        } else {
            options.max_candidates
        },
        stop_after: if options.full_scan_consent {
            None
        } else {
            options.stop_after_successes
        },
        jitter: options.jitter,
        policy,
        successes: std::sync::atomic::AtomicUsize::new(0),
        cancel,
    });
    // Identity of every input, retained so a dead worker/producer can
    // still yield a final outcome per input instead of a vanished bridge.
    let identities: Vec<(String, String, crate::model::Transport)> = bridges
        .iter()
        .map(|b| (b.id.clone(), b.raw.clone(), b.transport.clone()))
        .collect();

    let capacity = bounded_queue_capacity(workers);
    let (job_tx, job_rx) = mpsc::channel::<(usize, Bridge)>(capacity);
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (result_tx, mut result_rx) = mpsc::channel::<(usize, ScanResult)>(capacity);

    // Fixed worker pool (D22): exactly `workers` tasks for the whole run.
    let mut worker_handles = Vec::with_capacity(workers.min(total));
    for _ in 0..workers.min(total) {
        let ctx = Arc::clone(&ctx);
        let job_rx = Arc::clone(&job_rx);
        let result_tx = result_tx.clone();
        worker_handles.push(tokio::spawn(async move {
            loop {
                // The lock is held only across the receive, so workers
                // queue up for the next job instead of busy-polling; the
                // bounded channel applies backpressure to the producer.
                let job = { job_rx.lock().await.recv().await };
                let Some((index, bridge)) = job else {
                    break; // producer finished and queue drained
                };
                let result = process_job(&ctx, index, &bridge).await;
                if result_tx.send((index, result)).await.is_err() {
                    break; // collector gone; nothing left to report to
                }
            }
        }));
    }
    drop(result_tx);
    drop(job_rx);

    // Producer: feeds the bounded queue, blocking when it is full rather
    // than spawning or buffering a task per remaining bridge.
    let producer = tokio::spawn(async move {
        for (index, bridge) in bridges.into_iter().enumerate() {
            if job_tx.send((index, bridge)).await.is_err() {
                break; // every worker is gone; collector synthesises rest
            }
        }
    });

    // Collector: stream progress as results land, keep input order.
    let mut slots: Vec<Option<ScanResult>> = (0..total).map(|_| None).collect();
    let mut received = 0usize;
    while received < total {
        match result_rx.recv().await {
            Some((index, result)) => {
                let _ = progress.send(result.clone()).await;
                if slots[index].is_none() {
                    received += 1;
                }
                slots[index] = Some(result);
            }
            // All workers exited (panic/abort): fall through and give
            // every missing input a final, evidence-free outcome.
            None => break,
        }
    }
    let _ = producer.await;
    for handle in worker_handles {
        let _ = handle.await;
    }

    slots
        .into_iter()
        .enumerate()
        .map(|(index, slot)| {
            slot.unwrap_or_else(|| {
                let (bridge_id, raw, transport) = &identities[index];
                ScanResult {
                    bridge_id: bridge_id.clone(),
                    raw: raw.clone(),
                    transport: transport.clone(),
                    probed_host: "?".to_string(),
                    probed_port: 0,
                    ping_ms: None,
                    reachability: Reachability::Cancelled,
                    detail: "scan worker stopped before probing; no evidence".to_string(),
                    deep: None,
                    geo: None,
                }
            })
        })
        .collect()
}

/// One worker's unit of work: apply cancellation/safety caps, probe, and
/// optionally deep-verify. Always returns exactly one final outcome.
async fn process_job(ctx: &ScanContext, index: usize, bridge: &Bridge) -> ScanResult {
    let skipped = |detail: &str| make_result(bridge, "?", 0, None, Reachability::Cancelled, detail);
    if ctx.cancel.is_cancelled() {
        // Every input gets a final outcome (D22); a cancelled probe is
        // Cancelled evidence-free, never "dead" (D13).
        return skipped("cancelled");
    }
    if ctx.max_candidates.is_some_and(|cap| index >= cap) {
        return skipped(
            "skipped by safety cap (default 12 candidates); \
             enable full scan with consent to probe the whole list",
        );
    }
    if ctx
        .stop_after
        .is_some_and(|limit| ctx.successes.load(std::sync::atomic::Ordering::SeqCst) >= limit)
    {
        return skipped(
            "stopped after enough working bridges (safety cap); \
             enable full scan with consent to probe the whole list",
        );
    }
    // T11 jitter: deterministic per bridge, spread over 0..=jitter.
    if !ctx.jitter.is_zero() {
        let seed = bridge.id.bytes().fold(0u64, |acc, b| {
            acc.wrapping_mul(31).wrapping_add(u64::from(b))
        });
        let delay = Duration::from_millis(seed % (ctx.jitter.as_millis() as u64 + 1));
        tokio::select! {
            biased;
            _ = ctx.cancel.cancelled() => return skipped("cancelled"),
            _ = tokio::time::sleep(delay) => {}
        }
    }
    #[cfg_attr(not(feature = "deep-verify"), allow(unused_mut))]
    let mut result = probe_bridge_with_policy(bridge, ctx.timeout, &ctx.cancel, ctx.policy).await;
    // Tier T3: optional real pluggable-transport handshake (desktop, feature-gated).
    // A real PT handshake needs far longer than a TCP probe: enforce the
    // spec §7.4 floor (30 s) instead of reusing the 3 s scan timeout (D8).
    // Deep verify inherits the T1 guard: it only runs after a public S1
    // pass, and the PT launcher re-checks literal target addresses.
    #[cfg(feature = "deep-verify")]
    if ctx.deep && result.is_working() {
        let deep_timeout = ctx.timeout.max(Duration::from_secs(30));
        let mut deep_result = deep::deep_verify(bridge, deep_timeout, &ctx.cancel).await;
        deep_result.detail = crate::redact::redact_text(&deep_result.detail);
        result.deep = Some(deep_result);
    }
    if result.is_working() {
        ctx.successes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
    result
}

/// Probe a single bridge through the tiered pipeline. Real targets only:
/// non-public resolved addresses are blocked, never dialed (T1).
pub async fn probe_bridge(
    bridge: &Bridge,
    timeout: Duration,
    cancel: &CancellationToken,
) -> ScanResult {
    probe_bridge_with_policy(bridge, timeout, cancel, TargetPolicy::PublicOnly).await
}

/// [`probe_bridge`] with an explicit target policy (internal/test/
/// simulator use only; see [`scan_with_policy`]).
pub(crate) async fn probe_bridge_with_policy(
    bridge: &Bridge,
    timeout: Duration,
    cancel: &CancellationToken,
    policy: TargetPolicy,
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
        return probe_fronted(bridge, deadline, cancel, policy).await;
    }

    match &bridge.endpoint {
        None => make_result(bridge, "?", 0, None, Reachability::Unparsed, "no host:port"),
        Some(ep) => match tcp::probe_tcp(&ep.host, ep.port, deadline, cancel, policy).await {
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
                reachability_for_probe_error(&detail),
                &detail,
            ),
        },
    }
}

/// Map a probe error detail to its outcome: cancellation and T1 policy
/// blocks are evidence-free (nothing was dialed), everything else is a
/// real reachability failure.
fn reachability_for_probe_error(detail: &str) -> Reachability {
    if detail == "cancelled" {
        Reachability::Cancelled
    } else if detail.starts_with(tcp::BLOCKED_DETAIL) {
        Reachability::Unsupported
    } else {
        Reachability::Unreachable
    }
}

async fn probe_fronted(
    bridge: &Bridge,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: TargetPolicy,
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
            policy,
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
                    // A T1-blocked front is not evidence the bridge is
                    // dead; remaining fronts are still tried.
                    reachability_for_probe_error(&detail),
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
        crate::test_support::install_panic_hook();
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
        crate::test_support::install_panic_hook();
        for _ in 0..20 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            if Some(port) == exclude {
                continue;
            }
            drop(listener);
            // Per-attempt timeout: a reused port whose new owner drops
            // SYNs (or a wedged loopback stack) must not hang setup
            // forever — only a prompt refusal counts as dead.
            let refused = matches!(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    tokio::net::TcpStream::connect(("127.0.0.1", port))
                )
                .await,
                Ok(Err(_))
            );
            if refused {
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
        // Loopback is dialed only under the explicit test allowance (T1).
        let res = probe_bridge_with_policy(
            &bridge,
            Duration::from_secs(5), /* Windows CI runners are slow to refuse/close loopback */
            &cancel,
            TargetPolicy::AllowLoopback,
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
        // Loopback is dialed only under the explicit test allowance (T1).
        let res = probe_bridge_with_policy(
            &bridge,
            Duration::from_secs(5), /* Windows CI runners are slow to refuse/close loopback */
            &cancel,
            TargetPolicy::AllowLoopback,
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
            TargetPolicy::AllowLoopback,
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
        let res = probe_bridge_with_policy(
            &bridge,
            Duration::from_secs(10),
            &cancel,
            TargetPolicy::AllowLoopback,
        )
        .await;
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
        let results = scan_with_policy(
            bridges,
            ScanOptions {
                workers: 4,
                timeout: Duration::from_secs(5) /* Windows CI runners are slow to refuse/close loopback */,
                jitter: Duration::ZERO,
                ..ScanOptions::default()
            },
            tx,
            cancel,
            TargetPolicy::AllowLoopback,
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
        let results = scan_with_policy(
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
            TargetPolicy::AllowLoopback,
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

    #[tokio::test]
    async fn public_probe_blocks_loopback_and_private_targets() {
        // T1: the public entry points never dial loopback/private space,
        // even when something is listening there; the outcome is
        // evidence-free Unsupported, never Reachable and never dead.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        accept_and_close(listener);
        let cancel = CancellationToken::new();
        for line in [
            format!("127.0.0.1:{port} {FP}"),
            format!("192.168.1.10:443 {FP}"),
            format!("10.0.0.7:443 {FP}"),
            format!("[::1]:{port} {FP}"),
            format!("[fd00::5]:443 {FP}"),
            format!("obfs4 172.16.0.9:443 {FP} cert=AbC iat-mode=0"),
        ] {
            let bridge = parse_bridge_line(&line).unwrap();
            let res = probe_bridge(&bridge, Duration::from_secs(5), &cancel).await;
            assert_eq!(res.reachability, Reachability::Unsupported, "{line}");
            assert!(res.detail.contains("SSRF guard"), "{}", res.detail);
            assert!(!res.is_working());
            assert!(!res.reachability.is_statistical_evidence());
        }
        // Fronted: a front resolving to (here: literally) loopback is
        // blocked the same way, dummy endpoint untouched.
        let bridge = parse_bridge_line(&format!(
            "snowflake 192.0.2.3:80 {FP} url=https://broker.example/ fronts=127.0.0.1:{port}"
        ))
        .unwrap();
        let res = probe_bridge(&bridge, Duration::from_secs(5), &cancel).await;
        assert_eq!(res.reachability, Reachability::Unsupported);
        assert!(res.detail.contains("SSRF guard"), "{}", res.detail);
    }

    #[test]
    fn job_queue_is_bounded_by_workers_not_inputs() {
        // D22: queue capacity derives from the fixed worker pool only.
        assert_eq!(bounded_queue_capacity(1), 2);
        assert_eq!(bounded_queue_capacity(2), 4);
        assert_eq!(bounded_queue_capacity(64), 128);
    }

    #[tokio::test]
    async fn bounded_workers_give_every_input_one_outcome_in_order() {
        // D22: far more inputs than workers/queue slots; each input gets
        // exactly one final outcome, streamed and returned in input order.
        let bridges: Vec<_> = (0..300)
            .map(|i| parse_bridge_line(&format!("fancypt 8.8.8.8:{} {i:040X}", 9000 + i)).unwrap())
            .collect();
        let want_ids: Vec<String> = bridges.iter().map(|b| b.id.clone()).collect();
        let (tx, mut rx) = mpsc::channel(512);
        let results = scan(
            bridges,
            ScanOptions {
                workers: 3,
                jitter: Duration::ZERO,
                full_scan_consent: true,
                ..ScanOptions::default()
            },
            tx,
            CancellationToken::new(),
        )
        .await;
        assert_eq!(results.len(), 300);
        let got_ids: Vec<String> = results.iter().map(|r| r.bridge_id.clone()).collect();
        assert_eq!(got_ids, want_ids, "input order preserved");
        assert!(results
            .iter()
            .all(|r| r.reachability == Reachability::Unsupported));
        let mut streamed = 0usize;
        while rx.try_recv().is_ok() {
            streamed += 1;
        }
        assert_eq!(streamed, 300, "every outcome streamed exactly once");
    }

    #[tokio::test]
    async fn cancelled_bounded_scan_still_outcomes_every_input() {
        // D22/D13: cancellation with a full queue still yields one
        // Cancelled (never dead) outcome per input, without probing.
        let bridges: Vec<_> = (0..50)
            .map(|i| parse_bridge_line(&format!("8.8.4.4:{} {FP}", 9000 + i)).unwrap())
            .collect();
        let (tx, _rx) = mpsc::channel(64);
        let cancel = CancellationToken::new();
        cancel.cancel();
        let results = scan(
            bridges,
            ScanOptions {
                workers: 2,
                jitter: Duration::ZERO,
                full_scan_consent: true,
                ..ScanOptions::default()
            },
            tx,
            cancel,
        )
        .await;
        assert_eq!(results.len(), 50);
        assert!(results
            .iter()
            .all(|r| r.reachability == Reachability::Cancelled && !r.is_working()));
    }
}
