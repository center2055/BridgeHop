//! Bridge sources: the OnionHop community collector (with mirror fallback) plus built-in
//! defaults for fronted transports the collector does not host.
//!
//! Ported from OnionHop's `BridgeSourceService`: GitHub raw is tried first, then GitHub Pages;
//! the first mirror that returns a non-empty list wins. `all` aggregates every collector
//! transport plus the built-in pools.
//!
//! §9.2 parallel routes: [`fetch_parallel`] races every route — direct, system
//! proxy, an optional user proxy, the CDN mirrors, and a labelled
//! verified-bridge stub (Unsupported until fetching through a VERIFIED
//! bridge's SOCKS is implemented; it never pretends to have fetched) —
//! under one shared deadline, and reports a per-source
//! success/empty/stale/failure status for every attempt. One dead source
//! never fails the run; an all-empty/all-failed run is a labelled failure,
//! and cached lines are only ever served labelled with their age (D16).

pub mod builtin;
pub mod cache;

use std::collections::HashSet;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Collector mirror base URLs (must end with `/`). All are raced in parallel (see
/// `fetch_collector`), so order doesn't imply priority — the fastest reachable one wins. The
/// GitHub origins plus the jsDelivr and Statically CDNs serve identical files over different
/// infrastructure, so at least one is usually reachable through regional blocks/throttling.
pub const MIRROR_BASES: &[&str] = &[
    "https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/",
    "https://center2055.github.io/OnionHop-Bridges-Collector/bridge/",
    "https://cdn.jsdelivr.net/gh/center2055/OnionHop-Bridges-Collector@main/bridge/",
    "https://cdn.statically.io/gh/center2055/OnionHop-Bridges-Collector@main/bridge/",
];

/// Transports the collector publishes curated, region-tested files for.
pub const COLLECTOR_TRANSPORTS: &[&str] = &["obfs4", "webtunnel", "vanilla"];

/// Transports offered as source choices in the UI/CLI (`all` aggregates everything).
pub const SOURCE_TRANSPORTS: &[&str] = &[
    "all",
    "obfs4",
    "webtunnel",
    "vanilla",
    "snowflake",
    "meek-azure",
    "conjure",
    "dnstt",
];

/// Curation category of a collector list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    /// Region-tested and recently active (`_tested`).
    Tested,
    /// Seen in the last 72 hours (`_72h`).
    Fresh72h,
    /// The complete archive (no suffix).
    FullArchive,
}

impl Category {
    /// Collector file-name suffix for this category.
    pub fn suffix(self) -> &'static str {
        match self {
            Category::Tested => "_tested",
            Category::Fresh72h => "_72h",
            Category::FullArchive => "",
        }
    }
}

/// What to fetch: a transport, a category, and an IP version.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Selection {
    pub transport: String,
    pub category: Category,
    pub ipv6: bool,
}

impl Default for Selection {
    fn default() -> Self {
        Self {
            transport: "all".to_string(),
            category: Category::Tested,
            ipv6: false,
        }
    }
}

/// The outcome of a fetch: the bridge lines, a human-readable source label, and whether the
/// lines came from a stale cache (network unavailable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchResult {
    pub lines: Vec<String>,
    pub source: String,
    /// True when served from cache past its freshness TTL (D16).
    #[serde(default)]
    pub stale: bool,
    /// True when these lines came from the on-disk cache, fresh or stale.
    #[serde(default)]
    pub from_cache: bool,
    /// When the lines were fetched (Unix seconds), if known.
    #[serde(default)]
    pub fetched_unix: Option<u64>,
    /// Age of cached lines in seconds when served from cache (D16: always
    /// shown, never silently presented as current).
    #[serde(default)]
    pub cache_age_secs: Option<u64>,
    /// Per-source statuses (§9.2). Populated by the parallel-route fetch;
    /// empty on the legacy first-mirror-wins path, where only the winning
    /// source (in `source`) is known — never fabricated for losers.
    #[serde(default)]
    pub statuses: Vec<SourceStatus>,
}

impl FetchResult {
    fn fresh(lines: Vec<String>, source: String) -> Self {
        Self {
            lines,
            source,
            stale: false,
            from_cache: false,
            fetched_unix: Some(cache::now_unix()),
            cache_age_secs: None,
            statuses: Vec::new(),
        }
    }
}

/// Build a shared HTTP client (rustls, sensible timeout, BridgeHop user agent).
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("BridgeHop/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(25))
        .build()
        .expect("failed to build HTTP client")
}

/// Collector file name for a transport/category/IP-version combination, e.g.
/// `obfs4.txt`, `obfs4_ipv6.txt`, `obfs4_72h.txt`, `obfs4_ipv6_tested.txt`.
pub fn build_file_name(transport: &str, category: Category, ipv6: bool) -> String {
    let transport = transport.trim().to_ascii_lowercase();
    let ipv6 = if ipv6 { "_ipv6" } else { "" };
    format!("{transport}{ipv6}{}.txt", category.suffix())
}

/// Fetch bridges for the given selection, trying built-ins and collector mirrors as appropriate.
pub async fn fetch(selection: &Selection, client: &reqwest::Client) -> Result<FetchResult> {
    let transport = selection.transport.trim().to_ascii_lowercase();

    if transport == "all" {
        return fetch_all(selection.category, selection.ipv6, client).await;
    }

    // Transports the collector does not host use built-in defaults.
    if !COLLECTOR_TRANSPORTS.contains(&transport.as_str()) {
        if let Some(lines) = builtin::built_in(&transport) {
            return Ok(FetchResult::fresh(
                lines.iter().map(|s| s.to_string()).collect(),
                format!("built-in:{transport}"),
            ));
        }
    }

    fetch_collector(&transport, selection.category, selection.ipv6, client).await
}

/// Race every mirror in parallel; the first to return a non-empty list wins. Racing (rather than
/// trying mirrors one after another) is what makes fetching work on censored networks: which
/// mirrors are reachable varies, and a blocked or slow mirror would otherwise hang the whole fetch
/// until it timed out before the reachable one was even tried.
async fn fetch_collector(
    transport: &str,
    category: Category,
    ipv6: bool,
    client: &reqwest::Client,
) -> Result<FetchResult> {
    let file = build_file_name(transport, category, ipv6);
    let mut set = tokio::task::JoinSet::new();
    for base in MIRROR_BASES {
        let url = format!("{base}{file}");
        let client = client.clone();
        set.spawn(async move {
            let lines = fetch_url_lines(&client, &url, Duration::from_secs(25))
                .await
                .ok()?;
            Some((lines, url))
        });
    }
    // join_next yields in completion order, so this is the fastest reachable mirror with content.
    while let Some(joined) = set.join_next().await {
        if let Ok(Some((lines, source))) = joined {
            set.abort_all();
            return Ok(FetchResult::fresh(lines, source));
        }
    }
    Err(Error::Network(format!(
        "no collector mirror returned bridges for {transport}"
    )))
}

/// Fetch one URL and return only lines that parse as valid bridge
/// configurations. D10: never accept an arbitrary HTTP 200 — cap the body
/// size, and treat a captive-portal/error page (no valid lines) as EMPTY,
/// never as success.
async fn fetch_url_lines(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> std::result::Result<Vec<String>, (SourceOutcome, String)> {
    let classify = |err: reqwest::Error| {
        if err.is_timeout() {
            (SourceOutcome::TimedOut, format!("timed out: {err}"))
        } else {
            (SourceOutcome::Failed, err.to_string())
        }
    };
    let response = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(classify)?;
    if !response.status().is_success() {
        return Err((
            SourceOutcome::Failed,
            format!("HTTP {}", response.status().as_u16()),
        ));
    }
    if response
        .content_length()
        .is_some_and(|len| len > 8 * 1024 * 1024)
    {
        return Err((SourceOutcome::Failed, "body exceeds 8 MiB cap".into()));
    }
    let body = response.text().await.map_err(classify)?;
    if body.len() > 8 * 1024 * 1024 {
        return Err((SourceOutcome::Failed, "body exceeds 8 MiB cap".into()));
    }
    let lines: Vec<String> = parse_lines(&body)
        .into_iter()
        .filter(|line| {
            crate::parse::parse_bridge_line(line).is_some_and(|b| b.invalid_reason.is_none())
        })
        .collect();
    if lines.is_empty() {
        return Err((
            SourceOutcome::Empty,
            "response contained no valid bridge lines — labelled EMPTY, not success".into(),
        ));
    }
    Ok(lines)
}

// ------------------------------------------------- §9.2 parallel routes

/// One network route a source fetch can take (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RouteKind {
    /// Straight to the origin, ignoring any system proxy.
    Direct,
    /// Through the OS/environment proxy configuration.
    SystemProxy,
    /// Through a proxy the user explicitly configured.
    UserProxy,
    /// Via a CDN mirror (jsDelivr / Statically) of the collector repo.
    CdnMirror,
    /// Through a VERIFIED bridge. Labelled stub: returns Unsupported
    /// until fetching via that bridge's SOCKS endpoint is implemented.
    VerifiedBridge,
    /// Built-in default lines shipped with the app (no network).
    BuiltIn,
    /// On-disk cache fallback (always labelled with age, D16).
    Cache,
}

/// Per-source outcome of one fetch attempt (§9.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceOutcome {
    Success,
    /// Reached the source but it returned no valid bridge lines.
    Empty,
    Failed,
    TimedOut,
    /// Route not implemented / not usable in this build (labelled stub).
    Unsupported,
    /// Served from cache past its freshness TTL (labelled, D16).
    Stale,
}

/// Status of one source attempt: which source, which route, what
/// happened, and how stale the data is when that is known.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    pub source: String,
    pub route: RouteKind,
    pub outcome: SourceOutcome,
    /// Valid bridge lines this attempt contributed (0 unless Success/Stale).
    pub lines: usize,
    pub detail: String,
    pub elapsed_ms: u64,
    /// Age of cached lines in seconds, for cache attempts (D16).
    #[serde(default)]
    pub cache_age_secs: Option<u64>,
}

/// Configuration for the §9.2 parallel-route fetch.
#[derive(Debug, Clone)]
pub struct RouteConfig {
    /// One shared deadline for every attempt in the run.
    pub deadline: Duration,
    /// Optional user proxy URL (`http://`/`https://`; SOCKS proxies are
    /// reported Unsupported in this build — reqwest is built without the
    /// socks feature — never silently ignored).
    pub user_proxy: Option<String>,
    pub include_direct: bool,
    pub include_system_proxy: bool,
    /// Include the labelled verified-bridge stub attempt so its
    /// Unsupported status is visible in reports.
    pub include_verified_bridge_route: bool,
    /// SOCKS endpoint of a VERIFIED bridge, reserved for the future
    /// verified-bridge route. Not contacted while the route is a stub.
    pub verified_bridge_socks: Option<String>,
}

impl Default for RouteConfig {
    fn default() -> Self {
        RouteConfig {
            deadline: Duration::from_secs(25),
            user_proxy: None,
            include_direct: true,
            include_system_proxy: true,
            include_verified_bridge_route: true,
            verified_bridge_socks: None,
        }
    }
}

/// Result of a parallel-route fetch. Never an `Err` for dead sources:
/// `ok == false` with a `FAILED …` label and full per-source statuses is
/// the labelled-failure shape (§9.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ParallelFetchResult {
    pub lines: Vec<String>,
    pub source: String,
    pub stale: bool,
    pub from_cache: bool,
    pub fetched_unix: Option<u64>,
    pub cache_age_secs: Option<u64>,
    pub statuses: Vec<SourceStatus>,
    /// True when at least one source (or labelled cache) gave lines.
    pub ok: bool,
    /// Human-readable run label: `OK …`, `STALE CACHE …`, or `FAILED …`.
    pub label: String,
}

impl ParallelFetchResult {
    fn failed(statuses: Vec<SourceStatus>) -> Self {
        ParallelFetchResult {
            lines: Vec::new(),
            source: String::new(),
            stale: false,
            from_cache: false,
            fetched_unix: None,
            cache_age_secs: None,
            statuses,
            ok: false,
            label: "FAILED (empty): no source returned valid bridge lines; \
                    see per-source statuses"
                .to_string(),
        }
    }
}

fn route_client(
    route: RouteKind,
    config: &RouteConfig,
) -> std::result::Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .user_agent(concat!("BridgeHop/", env!("CARGO_PKG_VERSION")))
        .timeout(config.deadline);
    let builder = match route {
        RouteKind::Direct | RouteKind::CdnMirror => builder.no_proxy(),
        RouteKind::SystemProxy => builder,
        RouteKind::UserProxy => {
            let url = config
                .user_proxy
                .as_deref()
                .ok_or("no user proxy configured")?;
            if url.starts_with("socks") {
                return Err(
                    "SOCKS user proxy is Unsupported in this build (reqwest built \
                     without the socks feature); use an http:// proxy"
                        .to_string(),
                );
            }
            let proxy =
                reqwest::Proxy::all(url).map_err(|e| format!("invalid user proxy URL: {e}"))?;
            builder.no_proxy().proxy(proxy)
        }
        RouteKind::VerifiedBridge | RouteKind::BuiltIn | RouteKind::Cache => {
            return Err("route has no HTTP client".to_string())
        }
    };
    builder.build().map_err(|e| e.to_string())
}

fn is_cdn_base(base: &str) -> bool {
    base.contains("cdn.jsdelivr.net") || base.contains("cdn.statically.io")
}

struct Attempt {
    source: String,
    route: RouteKind,
    /// `Err((outcome, detail))` = labelled non-attempt (stub/bad config).
    client: std::result::Result<reqwest::Client, (SourceOutcome, String)>,
}

/// Run every attempt in parallel under one shared deadline; collect all
/// statuses. A dead/slow/empty attempt is a status, never a run failure.
async fn run_attempts(
    attempts: Vec<Attempt>,
    deadline: Instant,
) -> (Vec<String>, Vec<SourceStatus>) {
    let mut set = tokio::task::JoinSet::new();
    for (index, attempt) in attempts.into_iter().enumerate() {
        set.spawn(async move {
            let started = Instant::now();
            let (outcome, detail, lines) = match attempt.client {
                Err((outcome, detail)) => (outcome, detail, Vec::new()),
                Ok(client) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        (
                            SourceOutcome::TimedOut,
                            "shared deadline already exceeded".to_string(),
                            Vec::new(),
                        )
                    } else {
                        match tokio::time::timeout(
                            remaining,
                            fetch_url_lines(&client, &attempt.source, remaining),
                        )
                        .await
                        {
                            Ok(Ok(lines)) => (
                                SourceOutcome::Success,
                                format!("{} valid bridge lines", lines.len()),
                                lines,
                            ),
                            Ok(Err((outcome, detail))) => (outcome, detail, Vec::new()),
                            Err(_) => (
                                SourceOutcome::TimedOut,
                                "shared deadline exceeded".to_string(),
                                Vec::new(),
                            ),
                        }
                    }
                }
            };
            let status = SourceStatus {
                source: attempt.source,
                route: attempt.route,
                outcome,
                lines: lines.len(),
                detail,
                elapsed_ms: started.elapsed().as_millis() as u64,
                cache_age_secs: None,
            };
            (index, lines, status)
        });
    }
    let mut collected: Vec<(usize, Vec<String>, SourceStatus)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            collected.push(item);
        }
    }
    collected.sort_by_key(|(index, _, _)| *index);
    let mut lines = Vec::new();
    let mut statuses = Vec::new();
    for (_, attempt_lines, status) in collected {
        lines.extend(attempt_lines);
        statuses.push(status);
    }
    (dedupe_case_insensitive(lines), statuses)
}

/// Build the §9.2 attempt list for one collector file: direct + system
/// proxy (+ user proxy) to each origin mirror, CDN mirrors via the CDN
/// route, and the labelled verified-bridge stub.
fn collector_attempts(file: &str, bases: &[&str], config: &RouteConfig) -> Vec<Attempt> {
    let mut attempts = Vec::new();
    let direct = route_client(RouteKind::Direct, config);
    let system = route_client(RouteKind::SystemProxy, config);
    let user = config
        .user_proxy
        .as_ref()
        .map(|_| route_client(RouteKind::UserProxy, config));
    for base in bases {
        let url = format!("{base}{file}");
        if is_cdn_base(base) {
            attempts.push(Attempt {
                source: url,
                route: RouteKind::CdnMirror,
                client: direct.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
            continue;
        }
        if config.include_direct {
            attempts.push(Attempt {
                source: url.clone(),
                route: RouteKind::Direct,
                client: direct.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
        }
        if config.include_system_proxy {
            attempts.push(Attempt {
                source: url.clone(),
                route: RouteKind::SystemProxy,
                client: system.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
        }
        if let Some(user) = &user {
            attempts.push(Attempt {
                source: url,
                route: RouteKind::UserProxy,
                client: user.clone().map_err(|e| {
                    let outcome = if e.contains("Unsupported") {
                        SourceOutcome::Unsupported
                    } else {
                        SourceOutcome::Failed
                    };
                    (outcome, e)
                }),
            });
        }
    }
    if config.include_verified_bridge_route {
        attempts.push(Attempt {
            source: format!("verified-bridge:{file}"),
            route: RouteKind::VerifiedBridge,
            client: Err((
                SourceOutcome::Unsupported,
                "verified-bridge route is a labelled stub: fetching through a \
                 VERIFIED bridge's SOCKS endpoint is not implemented yet, so \
                 nothing was fetched this way"
                    .to_string(),
            )),
        });
    }
    attempts
}

async fn fetch_parallel_collector(
    transport: &str,
    category: Category,
    ipv6: bool,
    bases: &[&str],
    config: &RouteConfig,
    deadline: Instant,
) -> (Vec<String>, Vec<SourceStatus>) {
    let file = build_file_name(transport, category, ipv6);
    run_attempts(collector_attempts(&file, bases, config), deadline).await
}

/// §9.2: fetch over every route in parallel under one deadline, with a
/// per-source status for every attempt. Lines from all successful
/// sources are merged and de-duplicated. One dead source never fails
/// the run; if nothing returns valid lines the result is `ok == false`
/// with a `FAILED (empty)` label — never an empty success.
pub async fn fetch_parallel(selection: &Selection, config: &RouteConfig) -> ParallelFetchResult {
    fetch_parallel_from(selection, MIRROR_BASES, config).await
}

async fn fetch_parallel_from(
    selection: &Selection,
    bases: &[&str],
    config: &RouteConfig,
) -> ParallelFetchResult {
    let deadline = Instant::now() + config.deadline;
    let transport = selection.transport.trim().to_ascii_lowercase();

    if transport != "all" && !COLLECTOR_TRANSPORTS.contains(&transport.as_str()) {
        if let Some(lines) = builtin::built_in(&transport) {
            let lines: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
            return ParallelFetchResult {
                source: format!("built-in:{transport}"),
                label: format!("OK: {} built-in lines (no network)", lines.len()),
                statuses: vec![SourceStatus {
                    source: format!("built-in:{transport}"),
                    route: RouteKind::BuiltIn,
                    outcome: SourceOutcome::Success,
                    lines: lines.len(),
                    detail: "built-in defaults shipped with the app".to_string(),
                    elapsed_ms: 0,
                    cache_age_secs: None,
                }],
                lines,
                stale: false,
                from_cache: false,
                fetched_unix: Some(cache::now_unix()),
                cache_age_secs: None,
                ok: true,
            };
        }
    }

    let transports: Vec<&str> = if transport == "all" {
        COLLECTOR_TRANSPORTS.to_vec()
    } else {
        vec![transport.as_str()]
    };
    // All transports share the one deadline and run concurrently.
    let mut set = tokio::task::JoinSet::new();
    for (index, t) in transports.iter().enumerate() {
        let t = (*t).to_string();
        let bases: Vec<String> = bases.iter().map(|b| b.to_string()).collect();
        let config = config.clone();
        let (category, ipv6) = (selection.category, selection.ipv6);
        set.spawn(async move {
            let base_refs: Vec<&str> = bases.iter().map(|b| b.as_str()).collect();
            let result =
                fetch_parallel_collector(&t, category, ipv6, &base_refs, &config, deadline).await;
            (index, t, result)
        });
    }
    type TransportResult = (usize, String, (Vec<String>, Vec<SourceStatus>));
    let mut per_transport: Vec<TransportResult> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            per_transport.push(item);
        }
    }
    per_transport.sort_by_key(|(index, _, _)| *index);

    let mut lines: Vec<String> = Vec::new();
    let mut statuses: Vec<SourceStatus> = Vec::new();
    let mut winning: Vec<String> = Vec::new();
    for (_, t, (t_lines, t_statuses)) in per_transport {
        if !t_lines.is_empty() {
            winning.push(t);
        }
        lines.extend(t_lines);
        statuses.extend(t_statuses);
    }
    if transport == "all" {
        for (name, builtin_lines) in builtin::ALL {
            lines.extend(builtin_lines.iter().map(|s| s.to_string()));
            winning.push((*name).to_string());
            statuses.push(SourceStatus {
                source: format!("built-in:{name}"),
                route: RouteKind::BuiltIn,
                outcome: SourceOutcome::Success,
                lines: builtin_lines.len(),
                detail: "built-in defaults shipped with the app".to_string(),
                elapsed_ms: 0,
                cache_age_secs: None,
            });
        }
    }
    let lines = dedupe_case_insensitive(lines);
    if lines.is_empty() {
        return ParallelFetchResult::failed(statuses);
    }
    let succeeded = statuses
        .iter()
        .filter(|s| s.outcome == SourceOutcome::Success)
        .count();
    ParallelFetchResult {
        label: format!(
            "OK: {} lines merged from {succeeded}/{} source attempts",
            lines.len(),
            statuses.len()
        ),
        source: format!("parallel:{}", winning.join("+")),
        lines,
        stale: false,
        from_cache: false,
        fetched_unix: Some(cache::now_unix()),
        cache_age_secs: None,
        statuses,
        ok: true,
    }
}

/// Apply the labelled cache fallback to a failed parallel fetch (D16):
/// cached lines are served only with their age, marked stale past the
/// freshness TTL; no cache means the labelled failure stands.
fn apply_cache_fallback(
    mut report: ParallelFetchResult,
    entry: Option<cache::CacheEntry>,
    transport: &str,
    now: u64,
) -> ParallelFetchResult {
    if report.ok {
        return report;
    }
    let Some(entry) = entry.filter(|e| !e.lines.is_empty()) else {
        return report;
    };
    let age = entry.age_secs(now);
    let stale = !entry.is_fresh(now);
    report.statuses.push(SourceStatus {
        source: format!("cache:{transport}"),
        route: RouteKind::Cache,
        outcome: if stale {
            SourceOutcome::Stale
        } else {
            SourceOutcome::Success
        },
        lines: entry.lines.len(),
        detail: format!(
            "served from on-disk cache, {age}s old{}",
            if stale {
                " (stale, past freshness TTL)"
            } else {
                ""
            }
        ),
        elapsed_ms: 0,
        cache_age_secs: Some(age),
    });
    report.lines = entry.lines;
    report.source = format!("cache:{transport}");
    report.stale = stale;
    report.from_cache = true;
    report.fetched_unix = Some(entry.updated_unix);
    report.cache_age_secs = Some(age);
    report.ok = true;
    report.label = if stale {
        format!(
            "STALE CACHE: every live source failed; serving {} cached lines, {age}s old",
            report.lines.len()
        )
    } else {
        format!(
            "CACHE: every live source failed; serving {} cached lines, {age}s old",
            report.lines.len()
        )
    };
    report
}

/// Parallel-route fetch with the on-disk cache: success refreshes the
/// cache (never shrinking good data, D2); failure falls back to labelled
/// cached lines or stays a labelled failure.
pub async fn fetch_parallel_with_cache(
    selection: &Selection,
    config: &RouteConfig,
) -> ParallelFetchResult {
    let key = cache_key(selection);
    let report = fetch_parallel(selection, config).await;
    if report.ok && !report.from_cache {
        let mut report = report;
        report.fetched_unix = Some(cache::put(&key, &report.lines));
        return report;
    }
    apply_cache_fallback(
        report,
        cache::get(&key),
        &selection.transport,
        cache::now_unix(),
    )
}

/// Aggregate every collector transport for the chosen category/IP version, plus all built-ins.
/// Transports are fetched concurrently (§9.2); one dead transport never
/// fails the aggregate.
async fn fetch_all(
    category: Category,
    ipv6: bool,
    client: &reqwest::Client,
) -> Result<FetchResult> {
    let mut aggregate: Vec<String> = Vec::new();
    let mut sources: Vec<String> = Vec::new();

    let mut set = tokio::task::JoinSet::new();
    for (index, transport) in COLLECTOR_TRANSPORTS.iter().enumerate() {
        let client = client.clone();
        let transport = *transport;
        set.spawn(async move {
            (
                index,
                transport,
                fetch_collector(transport, category, ipv6, &client).await,
            )
        });
    }
    let mut results: Vec<(usize, &str, Result<FetchResult>)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            results.push(item);
        }
    }
    results.sort_by_key(|(index, _, _)| *index);
    for (_, transport, result) in results {
        if let Ok(result) = result {
            aggregate.extend(result.lines);
            sources.push(transport.to_string());
        }
    }

    for (name, lines) in builtin::ALL {
        aggregate.extend(lines.iter().map(|s| s.to_string()));
        sources.push((*name).to_string());
    }

    let deduped = dedupe_case_insensitive(aggregate);
    if deduped.is_empty() {
        return Err(Error::Network(
            "no bridges available from any source".to_string(),
        ));
    }

    Ok(FetchResult::fresh(
        deduped,
        format!("all:{}", sources.join("+")),
    ))
}

/// Fetch with an on-disk cache: a successful fetch refreshes the cache; a failed fetch falls back
/// to the most recent cached lines (marked `stale`) so bridges remain available offline.
pub async fn fetch_with_cache(
    selection: &Selection,
    client: &reqwest::Client,
) -> Result<FetchResult> {
    let key = cache_key(selection);
    match fetch(selection, client).await {
        Ok(mut result) => {
            result.fetched_unix = Some(cache::put(&key, &result.lines));
            Ok(result)
        }
        Err(err) => match cache::get(&key) {
            Some(entry) if !entry.lines.is_empty() => {
                // D16: cached lines are served with their age, and marked
                // stale once past the freshness TTL — never as current.
                let now = cache::now_unix();
                Ok(FetchResult {
                    lines: entry.lines.clone(),
                    source: format!("cache:{}", selection.transport),
                    stale: !entry.is_fresh(now),
                    from_cache: true,
                    fetched_unix: Some(entry.updated_unix),
                    cache_age_secs: Some(entry.age_secs(now)),
                    statuses: Vec::new(),
                })
            }
            _ => Err(err),
        },
    }
}

/// Stable cache key for a selection.
fn cache_key(selection: &Selection) -> String {
    let category = match selection.category {
        Category::Tested => "tested",
        Category::Fresh72h => "fresh72h",
        Category::FullArchive => "full",
    };
    format!(
        "{}|{}|{}",
        selection.transport.trim().to_ascii_lowercase(),
        category,
        selection.ipv6
    )
}

/// Split fetched text into trimmed, comment-free, de-duplicated lines.
pub fn parse_lines(content: &str) -> Vec<String> {
    let lines = content
        .replace("\r\n", "\n")
        .split('\n')
        .map(|line| line.trim().to_string())
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect();
    dedupe_case_insensitive(lines)
}

/// Order-preserving de-duplication by bridge identity (`stable_id`), which
/// case-normalizes only case-insensitive parts. Lowercasing the whole line
/// would merge distinct bridges whose base64 `cert=` differs only in case
/// (D21). Unparseable lines dedupe on their exact text.
fn dedupe_case_insensitive(lines: Vec<String>) -> Vec<String> {
    let mut seen = HashSet::new();
    lines
        .into_iter()
        .filter(|line| {
            let key = crate::parse::parse_bridge_line(line)
                .map(|b| b.id)
                .unwrap_or_else(|| line.clone());
            seen.insert(key)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_names_match_collector_layout() {
        assert_eq!(
            build_file_name("obfs4", Category::FullArchive, false),
            "obfs4.txt"
        );
        assert_eq!(
            build_file_name("obfs4", Category::FullArchive, true),
            "obfs4_ipv6.txt"
        );
        assert_eq!(
            build_file_name("obfs4", Category::Fresh72h, false),
            "obfs4_72h.txt"
        );
        assert_eq!(
            build_file_name("obfs4", Category::Tested, true),
            "obfs4_ipv6_tested.txt"
        );
        assert_eq!(
            build_file_name("WebTunnel", Category::Tested, false),
            "webtunnel_tested.txt"
        );
    }

    #[test]
    fn parse_lines_trims_dedupes_and_drops_comments() {
        let content =
            "# header\r\nobfs4 1.2.3.4:1\r\n\r\nOBFS4 1.2.3.4:1\n   \n# note\nvanilla 5.6.7.8:9\n";
        let lines = parse_lines(content);
        assert_eq!(
            lines,
            vec![
                "obfs4 1.2.3.4:1".to_string(),
                "vanilla 5.6.7.8:9".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn builtin_transport_resolves_without_network() {
        let client = http_client();
        let selection = Selection {
            transport: "snowflake".to_string(),
            category: Category::Tested,
            ipv6: false,
        };
        let result = fetch(&selection, &client).await.unwrap();
        assert_eq!(result.lines.len(), builtin::SNOWFLAKE.len());
        assert_eq!(result.source, "built-in:snowflake");
    }

    #[tokio::test]
    #[ignore = "requires network access to the collector mirrors"]
    async fn fetch_obfs4_from_collector_live() {
        let client = http_client();
        let selection = Selection {
            transport: "obfs4".to_string(),
            category: Category::FullArchive,
            ipv6: false,
        };
        let result = fetch(&selection, &client).await.unwrap();
        assert!(
            !result.lines.is_empty(),
            "expected obfs4 bridges from collector"
        );
        assert!(result
            .lines
            .iter()
            .any(|l| l.to_ascii_lowercase().starts_with("obfs4")));
        eprintln!(
            "fetched {} obfs4 lines from {}",
            result.lines.len(),
            result.source
        );
    }

    // ---- §9.2 parallel routes: local mock servers only, no live network.

    const LINE_A: &str = "1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4";
    const LINE_B: &str = "5.6.7.8:443 03FB5AF28A45562076CA5520CCAF05D7F15330E8";

    /// One-shot-per-connection HTTP mock: reads the request head, waits
    /// `delay`, replies `status` with `body`. Returns its base URL.
    async fn mock_base(status: u16, body: &'static str, delay: Duration) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let response = format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}/")
    }

    fn test_config() -> RouteConfig {
        RouteConfig {
            deadline: Duration::from_secs(5),
            include_system_proxy: false,
            ..RouteConfig::default()
        }
    }

    fn obfs4_selection() -> Selection {
        Selection {
            transport: "obfs4".to_string(),
            category: Category::Tested,
            ipv6: false,
        }
    }

    #[tokio::test]
    async fn parallel_one_dead_source_never_fails_the_run() {
        let good = mock_base(200, LINE_A, Duration::ZERO).await;
        // A port nothing listens on: connection refused, fast failure.
        let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead = format!("http://{}/", dead_listener.local_addr().unwrap());
        drop(dead_listener);
        let bases: Vec<&str> = vec![dead.as_str(), good.as_str()];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &test_config()).await;
        assert!(result.ok, "label: {}", result.label);
        assert_eq!(result.lines, vec![LINE_A.to_string()]);
        assert!(result
            .statuses
            .iter()
            .any(|s| s.outcome == SourceOutcome::Failed && s.route == RouteKind::Direct));
        assert!(result
            .statuses
            .iter()
            .any(|s| s.outcome == SourceOutcome::Success));
        // The verified-bridge route is present and honestly Unsupported.
        let stub = result
            .statuses
            .iter()
            .find(|s| s.route == RouteKind::VerifiedBridge)
            .expect("verified-bridge stub status");
        assert_eq!(stub.outcome, SourceOutcome::Unsupported);
        assert_eq!(stub.lines, 0);
        assert!(stub.detail.contains("stub"));
    }

    #[tokio::test]
    async fn parallel_empty_source_is_labelled_empty_not_success() {
        // HTTP 200 with a captive-portal-style page: no valid lines.
        let portal = mock_base(200, "<html>sign in</html>", Duration::ZERO).await;
        let bases: Vec<&str> = vec![portal.as_str()];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &test_config()).await;
        assert!(!result.ok);
        assert!(
            result.label.starts_with("FAILED (empty)"),
            "{}",
            result.label
        );
        assert!(result.lines.is_empty());
        assert!(result
            .statuses
            .iter()
            .any(|s| s.outcome == SourceOutcome::Empty));
    }

    #[tokio::test]
    async fn parallel_shared_deadline_bounds_slow_sources() {
        let slow = mock_base(200, LINE_B, Duration::from_secs(30)).await;
        let fast = mock_base(200, LINE_A, Duration::ZERO).await;
        let bases: Vec<&str> = vec![slow.as_str(), fast.as_str()];
        let config = RouteConfig {
            deadline: Duration::from_secs(2),
            ..test_config()
        };
        let started = Instant::now();
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &config).await;
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "deadline must bound the run, took {:?}",
            started.elapsed()
        );
        assert!(result.ok);
        assert_eq!(result.lines, vec![LINE_A.to_string()]);
        assert!(result
            .statuses
            .iter()
            .any(|s| s.outcome == SourceOutcome::TimedOut));
    }

    #[tokio::test]
    async fn parallel_user_proxy_route_fetches_through_proxy() {
        // The mock doubles as an HTTP proxy: it answers any request
        // (reqwest sends the absolute URI to the proxy for http:// URLs).
        let proxy = mock_base(200, LINE_A, Duration::ZERO).await;
        let config = RouteConfig {
            user_proxy: Some(proxy.trim_end_matches('/').to_string()),
            include_direct: false,
            ..test_config()
        };
        // Origin is unroutable; only the proxy route can succeed.
        let bases: Vec<&str> = vec!["http://127.0.0.1:1/"];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &config).await;
        assert!(
            result.ok,
            "label: {} statuses: {:?}",
            result.label, result.statuses
        );
        assert!(result
            .statuses
            .iter()
            .any(|s| { s.route == RouteKind::UserProxy && s.outcome == SourceOutcome::Success }));
    }

    #[tokio::test]
    async fn parallel_socks_user_proxy_is_labelled_unsupported() {
        let good = mock_base(200, LINE_A, Duration::ZERO).await;
        let config = RouteConfig {
            user_proxy: Some("socks5://127.0.0.1:9050".to_string()),
            ..test_config()
        };
        let bases: Vec<&str> = vec![good.as_str()];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &config).await;
        assert!(result.ok, "direct route still succeeds");
        assert!(result.statuses.iter().any(|s| {
            s.route == RouteKind::UserProxy && s.outcome == SourceOutcome::Unsupported
        }));
    }

    #[tokio::test]
    async fn parallel_merges_and_dedupes_across_sources() {
        let a = mock_base(200, LINE_A, Duration::ZERO).await;
        let both = format!("{LINE_A}\n{LINE_B}\n");
        let b = mock_base(200, Box::leak(both.into_boxed_str()), Duration::ZERO).await;
        let bases: Vec<&str> = vec![a.as_str(), b.as_str()];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &test_config()).await;
        assert!(result.ok);
        assert_eq!(result.lines.len(), 2, "duplicate line merged once");
    }

    #[test]
    fn stale_cache_fallback_is_labelled_with_age() {
        let failed = ParallelFetchResult::failed(vec![]);
        let now = 2_000_000;
        let entry = cache::CacheEntry {
            updated_unix: now - cache::FRESH_TTL_SECS - 3600,
            lines: vec![LINE_A.to_string()],
        };
        let report = apply_cache_fallback(failed, Some(entry), "obfs4", now);
        assert!(report.ok);
        assert!(report.stale);
        assert!(report.from_cache);
        assert!(report.label.starts_with("STALE CACHE"), "{}", report.label);
        assert_eq!(report.cache_age_secs, Some(cache::FRESH_TTL_SECS + 3600));
        assert!(report
            .statuses
            .iter()
            .any(|s| s.route == RouteKind::Cache && s.outcome == SourceOutcome::Stale));
    }

    #[test]
    fn no_cache_means_labelled_failure_stands() {
        let failed = ParallelFetchResult::failed(vec![]);
        let report = apply_cache_fallback(failed, None, "obfs4", 2_000_000);
        assert!(!report.ok);
        assert!(report.label.starts_with("FAILED"));
        assert!(report.lines.is_empty());
    }
}
