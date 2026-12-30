//! Bridge sources: the OnionHop community collector (with mirror fallback) plus built-in
//! defaults for fronted transports the collector does not host.
//!
//! §9.2 parallel routes: [`fetch_parallel`] races every route — direct, system
//! proxy, an optional user proxy, the CDN mirrors, and a labelled
//! verified-bridge stub (Unsupported until fetching through a VERIFIED
//! bridge's SOCKS is implemented; it never pretends to have fetched) —
//! under one shared deadline, and reports a per-source
//! success/empty/stale/failure status for every attempt. One dead source
//! never fails the run; an all-empty/all-failed run is a labelled failure,
//! and cached lines are only ever served labelled with their age (D16).
//!
//! D2 (per-transport success): every fetch is tracked per transport group
//! ([`TransportFetchStatus`]). Cache updates apply only to transports that
//! succeeded; a failed transport keeps its cached group, served labelled
//! stale with its own age, instead of being overwritten by another
//! transport's success or silently dropped. See [`cache`].
//!
//! D10 (freshest valid): mirrors are validated (size cap, only parseable
//! bridge lines, captive-portal pages are EMPTY), redirects are limited
//! and https→http downgrades refused, and mirror selection prefers the
//! freshest valid response by `Last-Modified` over the merely fastest — a
//! fast stale CDN no longer wins. The legacy single-selection fetch waits
//! a bounded grace window ([`MIRROR_FRESHNESS_GRACE`]) after the first
//! valid mirror so a fresher one can arrive, without letting a hanging
//! mirror stall the fetch; the parallel fetch already awaits every route
//! under its deadline and excludes known-stale mirrors from the merge.
//!
//! D21 (concurrent groups, refreshed built-ins): transport groups fetch
//! concurrently under one deadline, and built-in pools use the refreshed
//! groups from [`builtin::refresh_builtins`] when a consented refresh has
//! stored them, falling back to the shipped static lines labelled as such.

pub mod builtin;
pub mod cache;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Collector mirror base URLs (must end with `/`). All are raced in parallel (see
/// `fetch_collector`), so order doesn't imply priority — the freshest valid
/// response wins (D10), with mirror order only as a tie-break. The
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

/// Maximum redirects a source fetch follows (D10). The reqwest default is
/// 10; source documents need at most a CDN hop or two.
pub const MAX_REDIRECTS: usize = 5;

/// How long the legacy mirror race waits, after the first valid response,
/// for a fresher mirror to arrive before selecting (D10). Bounds the cost
/// of freshest-valid selection when a mirror hangs: the fetch is delayed
/// by at most this much beyond the first valid response.
pub const MIRROR_FRESHNESS_GRACE: Duration = Duration::from_secs(2);

/// Body-size cap for a collector list (D10): the full archive is ~125 KiB;
/// anything near this is not a bridge list.
pub const MAX_SOURCE_BODY_BYTES: usize = 8 * 1024 * 1024;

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

/// Per-transport fetch status (D2): whether this transport group succeeded
/// live, was served from cache (and how stale that cache is), or failed —
/// independently of every other transport in the same run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransportFetchStatus {
    pub transport: String,
    pub outcome: SourceOutcome,
    /// Valid bridge lines this transport contributed.
    pub lines: usize,
    /// True when served from the on-disk cache rather than fetched live.
    #[serde(default)]
    pub from_cache: bool,
    /// True when the contributing lines are past the freshness TTL (D16).
    #[serde(default)]
    pub stale: bool,
    /// Age of cached lines in seconds, when served from cache.
    #[serde(default)]
    pub cache_age_secs: Option<u64>,
    /// When this transport's lines were fetched (Unix seconds), if known.
    #[serde(default)]
    pub fetched_unix: Option<u64>,
    pub detail: String,
}

/// The outcome of a fetch: the bridge lines, a human-readable source label, and whether the
/// lines came from a stale cache (network unavailable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FetchResult {
    pub lines: Vec<String>,
    pub source: String,
    /// True when any contributing transport was served past its freshness
    /// TTL (D16); see `transports` for which.
    #[serde(default)]
    pub stale: bool,
    /// True when any contributing transport came from the on-disk cache.
    #[serde(default)]
    pub from_cache: bool,
    /// When the lines were fetched (Unix seconds): the oldest contributing
    /// transport fetch, if known.
    #[serde(default)]
    pub fetched_unix: Option<u64>,
    /// Age of the oldest cached lines in seconds when any transport was
    /// served from cache (D16: always shown, never silently current).
    #[serde(default)]
    pub cache_age_secs: Option<u64>,
    /// Per-source statuses (§9.2), each tagged with its transport (D2).
    #[serde(default)]
    pub statuses: Vec<SourceStatus>,
    /// Per-transport statuses (D2).
    #[serde(default)]
    pub transports: Vec<TransportFetchStatus>,
}

/// Redirect decision (D10): at most [`MAX_REDIRECTS`] hops, http(s) only,
/// and never an https→http downgrade (a censored network must not be able
/// to bounce a source fetch onto plaintext). `previous` is the chain so
/// far, whose first entry is the initial URL.
fn redirect_decision(
    previous: &[reqwest::Url],
    next: &reqwest::Url,
) -> std::result::Result<(), String> {
    if !matches!(next.scheme(), "http" | "https") {
        return Err(format!(
            "redirect to non-http(s) scheme refused: {}",
            next.scheme()
        ));
    }
    if previous.iter().any(|url| url.scheme() == "https") && next.scheme() == "http" {
        return Err("https to http redirect downgrade refused".to_string());
    }
    // `previous` includes the initial URL, so following `next` would be
    // redirect number `previous.len()`; refuse beyond the cap. This
    // matches reqwest's own `Policy::limited` counting.
    if previous.len() > MAX_REDIRECTS {
        return Err(format!("too many redirects (limit {MAX_REDIRECTS})"));
    }
    Ok(())
}

fn redirect_policy() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|attempt| {
        match redirect_decision(attempt.previous(), attempt.url()) {
            Ok(()) => attempt.follow(),
            Err(reason) => attempt.error(reason),
        }
    })
}

/// Build a shared HTTP client (rustls, sensible timeout, BridgeHop user
/// agent, D10 redirect policy: limited hops, no https downgrade).
pub fn http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(concat!("BridgeHop/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(25))
        .redirect(redirect_policy())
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

/// One transport group's fetch outcome, before cache merging (D2).
struct TransportOutcome {
    transport: String,
    source: String,
    lines: Vec<String>,
    statuses: Vec<SourceStatus>,
    /// Fetched live this run (or a built-in pool is available). Only live
    /// collector successes update the cache; only non-live groups fall
    /// back to it.
    live_success: bool,
    builtin: bool,
    from_cache: bool,
    stale: bool,
    cache_age_secs: Option<u64>,
    fetched_unix: Option<u64>,
    detail: String,
}

impl TransportOutcome {
    fn transport_status(&self) -> TransportFetchStatus {
        let outcome = if self.live_success && !self.stale {
            SourceOutcome::Success
        } else if self.from_cache || self.stale {
            if self.stale {
                SourceOutcome::Stale
            } else {
                SourceOutcome::Success
            }
        } else if self
            .statuses
            .iter()
            .any(|s| s.outcome == SourceOutcome::Empty)
            && !self
                .statuses
                .iter()
                .any(|s| matches!(s.outcome, SourceOutcome::Failed | SourceOutcome::TimedOut))
        {
            SourceOutcome::Empty
        } else {
            SourceOutcome::Failed
        };
        TransportFetchStatus {
            transport: self.transport.clone(),
            outcome,
            lines: self.lines.len(),
            from_cache: self.from_cache,
            stale: self.stale,
            cache_age_secs: self.cache_age_secs,
            fetched_unix: self.fetched_unix,
            detail: self.detail.clone(),
        }
    }
}

fn builtin_outcome(transport: &str) -> Option<TransportOutcome> {
    let effective = builtin::effective_builtin(transport)?;
    let detail = if effective.from_cache {
        format!(
            "refreshed built-ins from cache, {}s old{}",
            effective.cache_age_secs.unwrap_or(0),
            if effective.stale {
                " (stale, past freshness TTL)"
            } else {
                ""
            }
        )
    } else {
        "built-in defaults shipped with the app (not refreshed)".to_string()
    };
    let status = SourceStatus {
        source: effective.source.clone(),
        route: RouteKind::BuiltIn,
        outcome: if effective.stale {
            SourceOutcome::Stale
        } else {
            SourceOutcome::Success
        },
        lines: effective.lines.len(),
        detail: detail.clone(),
        elapsed_ms: 0,
        cache_age_secs: effective.cache_age_secs,
        transport: transport.to_string(),
        last_modified_unix: None,
    };
    Some(TransportOutcome {
        transport: transport.to_string(),
        source: effective.source,
        lines: effective.lines,
        statuses: vec![status],
        live_success: true,
        builtin: true,
        from_cache: effective.from_cache,
        stale: effective.stale,
        cache_age_secs: effective.cache_age_secs,
        fetched_unix: effective.fetched_unix,
        detail,
    })
}

/// Fetch every transport group in the selection concurrently (D21), one
/// outcome per group (D2). Never fails as a whole: a dead group is a
/// failed outcome, and the caller decides what an empty aggregate means.
async fn fetch_outcomes(selection: &Selection, client: &reqwest::Client) -> Vec<TransportOutcome> {
    let transport = selection.transport.trim().to_ascii_lowercase();
    if transport != "all" {
        if let Some(outcome) = builtin_outcome(&transport) {
            return vec![outcome];
        }
        return vec![
            fetch_collector_outcome(
                &transport,
                selection.category,
                selection.ipv6,
                MIRROR_BASES,
                client,
                MIRROR_FRESHNESS_GRACE,
                Duration::from_secs(25),
            )
            .await,
        ];
    }
    // `all`: collector transports and built-in groups concurrently under
    // the same race; one dead group never fails the aggregate.
    let mut set = tokio::task::JoinSet::new();
    for (index, transport) in COLLECTOR_TRANSPORTS.iter().enumerate() {
        let client = client.clone();
        let transport = *transport;
        let (category, ipv6) = (selection.category, selection.ipv6);
        set.spawn(async move {
            (
                index,
                fetch_collector_outcome(
                    transport,
                    category,
                    ipv6,
                    MIRROR_BASES,
                    &client,
                    MIRROR_FRESHNESS_GRACE,
                    Duration::from_secs(25),
                )
                .await,
            )
        });
    }
    for (offset, (name, _)) in builtin::ALL.iter().enumerate() {
        let index = COLLECTOR_TRANSPORTS.len() + offset;
        let name = *name;
        set.spawn(async move {
            (
                index,
                builtin_outcome(name).expect("shipped built-in pool always resolves"),
            )
        });
    }
    let mut outcomes: Vec<(usize, TransportOutcome)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            outcomes.push(item);
        }
    }
    outcomes.sort_by_key(|(index, _)| *index);
    outcomes.into_iter().map(|(_, outcome)| outcome).collect()
}

fn outcomes_lines(outcomes: &[TransportOutcome]) -> Vec<String> {
    let mut lines = Vec::new();
    for outcome in outcomes {
        lines.extend(outcome.lines.iter().cloned());
    }
    dedupe_case_insensitive(lines)
}

fn build_fetch_result(selection: &Selection, outcomes: Vec<TransportOutcome>) -> FetchResult {
    let lines = outcomes_lines(&outcomes);
    let transport = selection.transport.trim().to_ascii_lowercase();
    let source = if transport == "all" {
        let succeeded: Vec<&str> = outcomes
            .iter()
            .filter(|o| !o.lines.is_empty())
            .map(|o| o.transport.as_str())
            .collect();
        format!("all:{}", succeeded.join("+"))
    } else {
        outcomes
            .first()
            .map(|o| o.source.clone())
            .unwrap_or_default()
    };
    FetchResult {
        stale: outcomes.iter().any(|o| o.stale && !o.lines.is_empty()),
        from_cache: outcomes.iter().any(|o| o.from_cache && !o.lines.is_empty()),
        fetched_unix: outcomes.iter().filter_map(|o| o.fetched_unix).min(),
        cache_age_secs: outcomes.iter().filter_map(|o| o.cache_age_secs).max(),
        statuses: outcomes.iter().flat_map(|o| o.statuses.clone()).collect(),
        transports: outcomes.iter().map(|o| o.transport_status()).collect(),
        lines,
        source,
    }
}

/// Fetch bridges for the given selection, trying built-ins and collector mirrors as appropriate.
pub async fn fetch(selection: &Selection, client: &reqwest::Client) -> Result<FetchResult> {
    let outcomes = fetch_outcomes(selection, client).await;
    let result = build_fetch_result(selection, outcomes);
    if result.lines.is_empty() {
        return Err(Error::Network(format!(
            "no source returned bridges for {}",
            selection.transport.trim().to_ascii_lowercase()
        )));
    }
    Ok(result)
}

/// A validated mirror response: only parseable bridge lines, plus the
/// response's `Last-Modified` for freshest-valid selection (D10).
struct ValidatedLines {
    lines: Vec<String>,
    last_modified_unix: Option<u64>,
}

struct MirrorCandidate {
    index: usize,
    source: String,
    lines: Vec<String>,
    last_modified_unix: Option<u64>,
    elapsed_ms: u64,
}

/// Race every mirror in parallel and select the freshest valid response
/// (D10), not merely the fastest: after the first valid response, wait up
/// to `grace` for the remaining mirrors, then rank by `Last-Modified`
/// (a response with a known timestamp outranks one without — freshness
/// that cannot be proven does not beat freshness that can), then by line
/// count, then by mirror order. Mirrors still hanging when the grace
/// window expires are reported TimedOut with that reason, never silently
/// dropped from the statuses.
async fn fetch_collector_outcome(
    transport: &str,
    category: Category,
    ipv6: bool,
    bases: &[&str],
    client: &reqwest::Client,
    grace: Duration,
    per_mirror_timeout: Duration,
) -> TransportOutcome {
    let file = build_file_name(transport, category, ipv6);
    let started = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    let mut pending: HashMap<usize, String> = HashMap::new();
    for (index, base) in bases.iter().enumerate() {
        let url = format!("{base}{file}");
        pending.insert(index, url.clone());
        let client = client.clone();
        set.spawn(async move {
            let attempt_started = Instant::now();
            let result = fetch_url_lines(&client, &url, per_mirror_timeout).await;
            (index, url, attempt_started.elapsed(), result)
        });
    }
    let mut candidates: Vec<MirrorCandidate> = Vec::new();
    let mut statuses: Vec<(usize, SourceStatus)> = Vec::new();
    let mut first_valid_at: Option<Instant> = None;
    loop {
        if set.is_empty() {
            break;
        }
        let joined = match first_valid_at {
            None => set.join_next().await,
            Some(at) => {
                let remaining = grace.saturating_sub(at.elapsed());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, set.join_next()).await {
                    Ok(joined) => joined,
                    Err(_) => break, // grace window expired
                }
            }
        };
        let Some(joined) = joined else { break };
        let Ok((index, url, elapsed, result)) = joined else {
            continue;
        };
        pending.remove(&index);
        match result {
            Ok(validated) => {
                if first_valid_at.is_none() {
                    first_valid_at = Some(Instant::now());
                }
                candidates.push(MirrorCandidate {
                    index,
                    source: url,
                    lines: validated.lines,
                    last_modified_unix: validated.last_modified_unix,
                    elapsed_ms: elapsed.as_millis() as u64,
                });
            }
            Err((outcome, detail)) => {
                statuses.push((
                    index,
                    SourceStatus {
                        source: url,
                        route: RouteKind::Direct,
                        outcome,
                        lines: 0,
                        detail,
                        elapsed_ms: elapsed.as_millis() as u64,
                        cache_age_secs: None,
                        transport: transport.to_string(),
                        last_modified_unix: None,
                    },
                ));
            }
        }
    }
    if !pending.is_empty() {
        set.abort_all();
        for (index, url) in pending {
            statuses.push((
                index,
                SourceStatus {
                    source: url,
                    route: RouteKind::Direct,
                    outcome: SourceOutcome::TimedOut,
                    lines: 0,
                    detail: format!(
                        "exceeded the {grace:?} freshness grace window after the \
                         first valid mirror; outcome unknown, not awaited"
                    ),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    cache_age_secs: None,
                    transport: transport.to_string(),
                    last_modified_unix: None,
                },
            ));
        }
    }
    // Freshest valid wins (D10).
    let winner = candidates.iter().enumerate().max_by_key(|(_, candidate)| {
        (
            candidate.last_modified_unix.is_some(),
            candidate.last_modified_unix.unwrap_or(0),
            candidate.lines.len(),
            std::cmp::Reverse(candidate.index),
        )
    });
    let Some((winner_pos, _)) = winner else {
        statuses.sort_by_key(|(index, _)| *index);
        return TransportOutcome {
            transport: transport.to_string(),
            source: String::new(),
            lines: Vec::new(),
            statuses: statuses.into_iter().map(|(_, s)| s).collect(),
            live_success: false,
            builtin: false,
            from_cache: false,
            stale: false,
            cache_age_secs: None,
            fetched_unix: None,
            detail: format!("no collector mirror returned bridges for {transport}"),
        };
    };
    let winner = candidates.remove(winner_pos);
    let winner_detail = match winner.last_modified_unix {
        Some(modified) => format!(
            "{} valid bridge lines, freshest valid mirror (Last-Modified unix {modified})",
            winner.lines.len()
        ),
        None => format!(
            "{} valid bridge lines (no Last-Modified; selected by line count/mirror order)",
            winner.lines.len()
        ),
    };
    statuses.push((
        winner.index,
        SourceStatus {
            source: winner.source.clone(),
            route: RouteKind::Direct,
            outcome: SourceOutcome::Success,
            lines: winner.lines.len(),
            detail: winner_detail.clone(),
            elapsed_ms: winner.elapsed_ms,
            cache_age_secs: None,
            transport: transport.to_string(),
            last_modified_unix: winner.last_modified_unix,
        },
    ));
    for candidate in candidates {
        statuses.push((
            candidate.index,
            SourceStatus {
                source: candidate.source,
                route: RouteKind::Direct,
                outcome: SourceOutcome::Stale,
                lines: 0,
                detail: format!(
                    "valid but superseded by a fresher mirror (this mirror \
                     Last-Modified {:?}, winner {:?}); lines not used",
                    candidate.last_modified_unix, winner.last_modified_unix
                ),
                elapsed_ms: candidate.elapsed_ms,
                cache_age_secs: None,
                transport: transport.to_string(),
                last_modified_unix: candidate.last_modified_unix,
            },
        ));
    }
    statuses.sort_by_key(|(index, _)| *index);
    TransportOutcome {
        transport: transport.to_string(),
        source: winner.source,
        lines: winner.lines,
        statuses: statuses.into_iter().map(|(_, s)| s).collect(),
        live_success: true,
        builtin: false,
        from_cache: false,
        stale: false,
        cache_age_secs: None,
        fetched_unix: Some(cache::now_unix()),
        detail: winner_detail,
    }
}

fn classify_reqwest(err: reqwest::Error) -> (SourceOutcome, String) {
    if err.is_timeout() {
        (SourceOutcome::TimedOut, format!("timed out: {err}"))
    } else {
        (SourceOutcome::Failed, err.to_string())
    }
}

/// Read a response body with a hard size cap (D10): streamed chunk by
/// chunk, so a chunked response without `Content-Length` cannot exceed
/// the cap in memory either.
pub(crate) async fn read_body_capped(
    mut response: reqwest::Response,
    cap: usize,
) -> std::result::Result<String, (SourceOutcome, String)> {
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_reqwest)? {
        if body.len() + chunk.len() > cap {
            return Err((
                SourceOutcome::Failed,
                format!("body exceeds {cap} byte cap"),
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// Fetch one URL and return only lines that parse as valid bridge
/// configurations. D10: never accept an arbitrary HTTP 200 — cap the body
/// size, refuse https→http downgrades even if the caller's client has a
/// laxer redirect policy than [`http_client`], and treat a
/// captive-portal/error page (no valid lines) as EMPTY, never as success.
async fn fetch_url_lines(
    client: &reqwest::Client,
    url: &str,
    timeout: Duration,
) -> std::result::Result<ValidatedLines, (SourceOutcome, String)> {
    let initial = reqwest::Url::parse(url)
        .map_err(|e| (SourceOutcome::Failed, format!("invalid source URL: {e}")))?;
    if !matches!(initial.scheme(), "http" | "https") {
        return Err((
            SourceOutcome::Failed,
            format!("non-http(s) source URL refused: {}", initial.scheme()),
        ));
    }
    let response = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .map_err(classify_reqwest)?;
    // Defence in depth behind the redirect policy: whatever client the
    // caller supplied, a downgraded final URL is refused, not read.
    if initial.scheme() == "https" && response.url().scheme() == "http" {
        return Err((
            SourceOutcome::Failed,
            "https to http redirect downgrade refused".into(),
        ));
    }
    if !response.status().is_success() {
        return Err((
            SourceOutcome::Failed,
            format!("HTTP {}", response.status().as_u16()),
        ));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_SOURCE_BODY_BYTES as u64)
    {
        return Err((
            SourceOutcome::Failed,
            format!("body exceeds {MAX_SOURCE_BODY_BYTES} byte cap"),
        ));
    }
    let last_modified_unix = response
        .headers()
        .get(reqwest::header::LAST_MODIFIED)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_http_date);
    let body = read_body_capped(response, MAX_SOURCE_BODY_BYTES).await?;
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
    Ok(ValidatedLines {
        lines,
        last_modified_unix,
    })
}

/// Parse an IMF-fixdate `Last-Modified` value
/// (`Wed, 21 Oct 2015 07:28:00 GMT`) to Unix seconds. Invalid or
/// non-IMF values return `None` (freshness unknown, never guessed).
fn parse_http_date(value: &str) -> Option<u64> {
    let mut parts = value.split_whitespace();
    let _weekday = parts.next()?; // e.g. "Wed,"
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    let mut time = parts.next()?.split(':');
    let hour: u32 = time.next()?.parse().ok()?;
    let minute: u32 = time.next()?.parse().ok()?;
    let second: u32 = time.next()?.parse().ok()?;
    if parts.next() != Some("GMT") || parts.next().is_some() {
        return None;
    }
    if !(1970..=9999).contains(&year)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let secs = days.checked_mul(86_400)?
        + i64::from(hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second.min(59));
    u64::try_from(secs).ok()
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days since 1970-01-01 for a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let yoe = year - era * 400;
    let mp = i64::from((month + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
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
    /// until fetching through that bridge's SOCKS endpoint is implemented.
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
    /// Served from cache past its freshness TTL, or a valid mirror
    /// superseded by a fresher one (D10/D16, labelled either way).
    Stale,
}

/// Status of one source attempt: which source, which route, what
/// happened, and how stale the data is when that is known.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceStatus {
    pub source: String,
    pub route: RouteKind,
    pub outcome: SourceOutcome,
    /// Valid bridge lines this attempt contributed (0 unless Success, or
    /// a cache attempt serving lines).
    pub lines: usize,
    pub detail: String,
    pub elapsed_ms: u64,
    /// Age of cached lines in seconds, for cache attempts (D16).
    #[serde(default)]
    pub cache_age_secs: Option<u64>,
    /// Transport group this attempt belonged to (D2).
    #[serde(default)]
    pub transport: String,
    /// The response's `Last-Modified` (Unix seconds), when the mirror
    /// sent one — the evidence behind freshest-valid selection (D10).
    #[serde(default)]
    pub last_modified_unix: Option<u64>,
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
    /// Per-transport statuses (D2): which groups succeeded live, which
    /// were served from cache (stale or fresh), and which failed.
    #[serde(default)]
    pub transports: Vec<TransportFetchStatus>,
    /// True when at least one source (or labelled cache) gave lines.
    pub ok: bool,
    /// Human-readable run label: `OK …`, `PARTIAL …`, `STALE CACHE …`,
    /// or `FAILED …`.
    pub label: String,
}

fn route_client(
    route: RouteKind,
    config: &RouteConfig,
) -> std::result::Result<reqwest::Client, String> {
    let builder = reqwest::Client::builder()
        .user_agent(concat!("BridgeHop/", env!("CARGO_PKG_VERSION")))
        .timeout(config.deadline)
        .redirect(redirect_policy());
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
    transport: String,
    /// `Err((outcome, detail))` = labelled non-attempt (stub/bad config).
    client: std::result::Result<reqwest::Client, (SourceOutcome, String)>,
}

struct AttemptCandidate {
    index: usize,
    lines: Vec<String>,
    status: SourceStatus,
    last_modified_unix: Option<u64>,
}

/// Run every attempt in parallel under one shared deadline; collect all
/// candidates and statuses. A dead/slow/empty attempt is a status, never
/// a run failure.
async fn run_attempts(attempts: Vec<Attempt>, deadline: Instant) -> Vec<AttemptCandidate> {
    let mut set = tokio::task::JoinSet::new();
    for (index, attempt) in attempts.into_iter().enumerate() {
        set.spawn(async move {
            let started = Instant::now();
            let (outcome, detail, lines, last_modified_unix) = match attempt.client {
                Err((outcome, detail)) => (outcome, detail, Vec::new(), None),
                Ok(client) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        (
                            SourceOutcome::TimedOut,
                            "shared deadline already exceeded".to_string(),
                            Vec::new(),
                            None,
                        )
                    } else {
                        match tokio::time::timeout(
                            remaining,
                            fetch_url_lines(&client, &attempt.source, remaining),
                        )
                        .await
                        {
                            Ok(Ok(validated)) => (
                                SourceOutcome::Success,
                                format!("{} valid bridge lines", validated.lines.len()),
                                validated.lines,
                                validated.last_modified_unix,
                            ),
                            Ok(Err((outcome, detail))) => (outcome, detail, Vec::new(), None),
                            Err(_) => (
                                SourceOutcome::TimedOut,
                                "shared deadline exceeded".to_string(),
                                Vec::new(),
                                None,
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
                transport: attempt.transport,
                last_modified_unix,
            };
            AttemptCandidate {
                index,
                lines,
                status,
                last_modified_unix,
            }
        });
    }
    let mut collected: Vec<AttemptCandidate> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            collected.push(item);
        }
    }
    collected.sort_by_key(|candidate| candidate.index);
    collected
}

/// Freshest-valid merge filter (D10): when mirrors disagree on
/// `Last-Modified`, attempts known to be older than the freshest valid
/// response are labelled Stale and their lines are not merged — a stale
/// CDN must not reintroduce rotated-out bridges. Attempts without a
/// timestamp are kept (their freshness is unknown, not disproven; the
/// legacy single-mirror race is stricter because it must pick one).
/// Returns the merged, de-duplicated lines.
fn merge_freshest(candidates: &mut [AttemptCandidate]) -> Vec<String> {
    let freshest = candidates
        .iter()
        .filter(|c| c.status.outcome == SourceOutcome::Success)
        .filter_map(|c| c.last_modified_unix)
        .max();
    let mut lines = Vec::new();
    for candidate in candidates.iter_mut() {
        if candidate.status.outcome != SourceOutcome::Success {
            continue;
        }
        if let (Some(modified), Some(freshest)) = (candidate.last_modified_unix, freshest) {
            if modified < freshest {
                candidate.status.outcome = SourceOutcome::Stale;
                candidate.status.lines = 0;
                candidate.status.detail = format!(
                    "valid but stale mirror (Last-Modified unix {modified}, \
                     freshest valid {freshest}); lines not merged"
                );
                candidate.lines.clear();
                continue;
            }
        }
        lines.extend(candidate.lines.iter().cloned());
    }
    dedupe_case_insensitive(lines)
}

/// Build the §9.2 attempt list for one collector file: direct + system
/// proxy (+ user proxy) to each origin mirror, CDN mirrors via the CDN
/// route, and the labelled verified-bridge stub.
fn collector_attempts(
    transport: &str,
    file: &str,
    bases: &[&str],
    config: &RouteConfig,
) -> Vec<Attempt> {
    let mut attempts = Vec::new();
    let direct = route_client(RouteKind::Direct, config);
    // Built lazily: constructing a system-proxy client reads the OS proxy
    // configuration (SystemConfiguration on macOS), which a direct-only
    // run must not pay for — or block on — at all.
    let system = config
        .include_system_proxy
        .then(|| route_client(RouteKind::SystemProxy, config));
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
                transport: transport.to_string(),
                client: direct.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
            continue;
        }
        if config.include_direct {
            attempts.push(Attempt {
                source: url.clone(),
                route: RouteKind::Direct,
                transport: transport.to_string(),
                client: direct.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
        }
        if let Some(system) = &system {
            attempts.push(Attempt {
                source: url.clone(),
                route: RouteKind::SystemProxy,
                transport: transport.to_string(),
                client: system.clone().map_err(|e| (SourceOutcome::Failed, e)),
            });
        }
        if let Some(user) = &user {
            attempts.push(Attempt {
                source: url,
                route: RouteKind::UserProxy,
                transport: transport.to_string(),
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
            transport: transport.to_string(),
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

async fn fetch_parallel_collector_outcome(
    transport: &str,
    category: Category,
    ipv6: bool,
    bases: &[&str],
    config: &RouteConfig,
    deadline: Instant,
) -> TransportOutcome {
    let file = build_file_name(transport, category, ipv6);
    let mut candidates = run_attempts(
        collector_attempts(transport, &file, bases, config),
        deadline,
    )
    .await;
    let lines = merge_freshest(&mut candidates);
    let live_success = candidates
        .iter()
        .any(|c| c.status.outcome == SourceOutcome::Success);
    let source = candidates
        .iter()
        .find(|c| c.status.outcome == SourceOutcome::Success)
        .map(|c| c.status.source.clone())
        .unwrap_or_default();
    let detail = if live_success {
        format!(
            "{} valid bridge lines merged from freshest valid mirrors",
            lines.len()
        )
    } else {
        format!("no source returned valid {transport} bridge lines")
    };
    TransportOutcome {
        transport: transport.to_string(),
        source,
        lines,
        statuses: candidates.into_iter().map(|c| c.status).collect(),
        live_success,
        builtin: false,
        from_cache: false,
        stale: false,
        cache_age_secs: None,
        fetched_unix: live_success.then(cache::now_unix),
        detail,
    }
}

/// Fetch every transport group in the selection over every route,
/// concurrently under one shared deadline (D21), one outcome per group.
async fn fetch_parallel_outcomes(
    selection: &Selection,
    bases: &[&str],
    config: &RouteConfig,
) -> Vec<TransportOutcome> {
    let deadline = Instant::now() + config.deadline;
    let transport = selection.transport.trim().to_ascii_lowercase();
    if transport != "all" {
        if let Some(outcome) = builtin_outcome(&transport) {
            return vec![outcome];
        }
        return vec![
            fetch_parallel_collector_outcome(
                &transport,
                selection.category,
                selection.ipv6,
                bases,
                config,
                deadline,
            )
            .await,
        ];
    }
    let mut set = tokio::task::JoinSet::new();
    for (index, transport) in COLLECTOR_TRANSPORTS.iter().enumerate() {
        let transport = (*transport).to_string();
        let bases: Vec<String> = bases.iter().map(|b| b.to_string()).collect();
        let config = config.clone();
        let (category, ipv6) = (selection.category, selection.ipv6);
        set.spawn(async move {
            let base_refs: Vec<&str> = bases.iter().map(|b| b.as_str()).collect();
            (
                index,
                fetch_parallel_collector_outcome(
                    &transport, category, ipv6, &base_refs, &config, deadline,
                )
                .await,
            )
        });
    }
    for (offset, (name, _)) in builtin::ALL.iter().enumerate() {
        let index = COLLECTOR_TRANSPORTS.len() + offset;
        let name = *name;
        set.spawn(async move {
            (
                index,
                builtin_outcome(name).expect("shipped built-in pool always resolves"),
            )
        });
    }
    let mut outcomes: Vec<(usize, TransportOutcome)> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(item) = joined {
            outcomes.push(item);
        }
    }
    outcomes.sort_by_key(|(index, _)| *index);
    outcomes.into_iter().map(|(_, outcome)| outcome).collect()
}

/// Honest run label from per-transport outcomes (D2): partial success and
/// cache-served groups are named, never folded into a plain OK.
fn outcomes_label(outcomes: &[TransportOutcome], lines_len: usize) -> (bool, String) {
    if lines_len == 0 {
        return (
            false,
            "FAILED (empty): no source returned valid bridge lines; \
             see per-source statuses"
                .to_string(),
        );
    }
    let live: Vec<&str> = outcomes
        .iter()
        .filter(|o| o.live_success && !o.lines.is_empty())
        .map(|o| o.transport.as_str())
        .collect();
    let cached: Vec<&TransportOutcome> = outcomes
        .iter()
        .filter(|o| !o.live_success && o.from_cache && !o.lines.is_empty())
        .collect();
    let failed: Vec<&str> = outcomes
        .iter()
        .filter(|o| o.lines.is_empty())
        .map(|o| o.transport.as_str())
        .collect();
    let stale_names: Vec<&str> = outcomes
        .iter()
        .filter(|o| o.stale && !o.lines.is_empty())
        .map(|o| o.transport.as_str())
        .collect();
    let stale_suffix = if stale_names.is_empty() {
        String::new()
    } else {
        format!("; stale: {}", stale_names.join(", "))
    };
    if cached.is_empty() && failed.is_empty() {
        let succeeded = outcomes
            .iter()
            .flat_map(|o| o.statuses.iter())
            .filter(|s| s.outcome == SourceOutcome::Success)
            .count();
        let attempts: usize = outcomes.iter().map(|o| o.statuses.len()).sum();
        return (
            true,
            format!(
                "OK: {lines_len} lines merged from {succeeded}/{attempts} source attempts{stale_suffix}"
            ),
        );
    }
    if live.is_empty() && !cached.is_empty() {
        let age = cached
            .iter()
            .filter_map(|o| o.cache_age_secs)
            .max()
            .unwrap_or(0);
        let any_stale = cached.iter().any(|o| o.stale);
        return (
            true,
            format!(
                "{}: every live source failed; serving {lines_len} cached lines, {age}s old{stale_suffix}",
                if any_stale { "STALE CACHE" } else { "CACHE" }
            ),
        );
    }
    let mut parts = vec![format!(
        "PARTIAL: {lines_len} lines; live: {}",
        if live.is_empty() {
            "none".to_string()
        } else {
            live.join(", ")
        }
    )];
    if !cached.is_empty() {
        let names: Vec<String> = cached
            .iter()
            .map(|o| {
                format!(
                    "{} ({}s old{})",
                    o.transport,
                    o.cache_age_secs.unwrap_or(0),
                    if o.stale { ", stale" } else { "" }
                )
            })
            .collect();
        parts.push(format!("from cache: {}", names.join(", ")));
    }
    if !failed.is_empty() {
        parts.push(format!("failed: {}", failed.join(", ")));
    }
    (true, format!("{}{stale_suffix}", parts.join("; ")))
}

fn build_parallel_result(
    selection: &Selection,
    outcomes: Vec<TransportOutcome>,
) -> ParallelFetchResult {
    let lines = outcomes_lines(&outcomes);
    let (ok, label) = outcomes_label(&outcomes, lines.len());
    let transport = selection.transport.trim().to_ascii_lowercase();
    let source = if transport != "all" {
        outcomes
            .first()
            .map(|o| o.source.clone())
            .unwrap_or_default()
    } else {
        let winning: Vec<&str> = outcomes
            .iter()
            .filter(|o| !o.lines.is_empty())
            .map(|o| o.transport.as_str())
            .collect();
        format!("parallel:{}", winning.join("+"))
    };
    // A single built-in pool keeps its explicit no-network label.
    let label = if transport != "all" && outcomes.len() == 1 && outcomes[0].builtin && ok {
        if outcomes[0].from_cache {
            format!(
                "OK: {} refreshed built-in lines from cache, {}s old{} (no network)",
                lines.len(),
                outcomes[0].cache_age_secs.unwrap_or(0),
                if outcomes[0].stale { ", stale" } else { "" }
            )
        } else {
            format!("OK: {} built-in lines (no network)", lines.len())
        }
    } else {
        label
    };
    ParallelFetchResult {
        stale: outcomes.iter().any(|o| o.stale && !o.lines.is_empty()),
        from_cache: outcomes.iter().any(|o| o.from_cache && !o.lines.is_empty()),
        fetched_unix: outcomes.iter().filter_map(|o| o.fetched_unix).min(),
        cache_age_secs: outcomes.iter().filter_map(|o| o.cache_age_secs).max(),
        statuses: outcomes.iter().flat_map(|o| o.statuses.clone()).collect(),
        transports: outcomes.iter().map(|o| o.transport_status()).collect(),
        lines,
        source,
        ok,
        label,
    }
}

/// §9.2: fetch over every route in parallel under one deadline, with a
/// per-source status for every attempt and a per-transport status for
/// every group (D2). Lines from the freshest valid sources are merged
/// and de-duplicated (D10). One dead source never fails the run; if
/// nothing returns valid lines the result is `ok == false` with a
/// `FAILED (empty)` label — never an empty success.
pub async fn fetch_parallel(selection: &Selection, config: &RouteConfig) -> ParallelFetchResult {
    let outcomes = fetch_parallel_outcomes(selection, MIRROR_BASES, config).await;
    build_parallel_result(selection, outcomes)
}

#[cfg(test)]
async fn fetch_parallel_from(
    selection: &Selection,
    bases: &[&str],
    config: &RouteConfig,
) -> ParallelFetchResult {
    let outcomes = fetch_parallel_outcomes(selection, bases, config).await;
    build_parallel_result(selection, outcomes)
}

/// Merge fetch outcomes with the cache, per transport (D2): live
/// collector successes become cache updates; failed groups are served
/// from their cached group, labelled with age/staleness (D16); built-in
/// pools are never written to the collector cache (refreshed built-ins
/// have their own cache entry). Returns the updates to persist.
fn merge_outcomes_with_cache(
    outcomes: &mut [TransportOutcome],
    cached_groups: &BTreeMap<String, cache::TransportCacheEntry>,
    now: u64,
) -> Vec<(String, Vec<String>)> {
    let mut updates = Vec::new();
    for outcome in outcomes.iter_mut() {
        if outcome.live_success {
            if !outcome.builtin && !outcome.lines.is_empty() {
                updates.push((outcome.transport.clone(), outcome.lines.clone()));
            }
            continue;
        }
        let Some(group) = cached_groups
            .get(&outcome.transport)
            .filter(|group| !group.lines.is_empty())
        else {
            continue;
        };
        let age = group.age_secs(now);
        let stale = !group.is_fresh(now);
        outcome.statuses.push(SourceStatus {
            source: format!("cache:{}", outcome.transport),
            route: RouteKind::Cache,
            outcome: if stale {
                SourceOutcome::Stale
            } else {
                SourceOutcome::Success
            },
            lines: group.lines.len(),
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
            transport: outcome.transport.clone(),
            last_modified_unix: None,
        });
        outcome.lines = group.lines.clone();
        outcome.source = format!("cache:{}", outcome.transport);
        outcome.from_cache = true;
        outcome.stale = stale;
        outcome.cache_age_secs = Some(age);
        outcome.fetched_unix = Some(group.updated_unix);
        outcome.detail = format!(
            "live fetch failed; served from cache, {age}s old{}",
            if stale { " (stale)" } else { "" }
        );
    }
    updates
}

/// Cached groups available to a selection: its own cache entry's groups,
/// plus — for `all` — each collector transport's single-selection entry,
/// so a transport fetched alone can still rescue an `all` run (D2).
fn cached_groups_for(selection: &Selection) -> BTreeMap<String, cache::TransportCacheEntry> {
    let mut groups = cache::get(&cache_key(selection))
        .map(|entry| entry.transport_entries())
        .unwrap_or_default();
    if selection.transport.trim().eq_ignore_ascii_case("all") {
        for transport in COLLECTOR_TRANSPORTS {
            if !groups.contains_key(*transport) {
                let single = Selection {
                    transport: transport.to_string(),
                    category: selection.category,
                    ipv6: selection.ipv6,
                };
                if let Some(group) =
                    cache::get(&cache_key(&single)).and_then(|e| e.transport_entry(transport))
                {
                    groups.insert(transport.to_string(), group);
                }
            }
        }
    }
    groups
}

/// Parallel-route fetch with the on-disk cache: per transport, success
/// refreshes that group (never shrinking good data, D2) and failure
/// falls back to that group's labelled cached lines — a partial failure
/// yields a labelled PARTIAL result, not a wholesale stale aggregate.
pub async fn fetch_parallel_with_cache(
    selection: &Selection,
    config: &RouteConfig,
) -> ParallelFetchResult {
    let mut outcomes = fetch_parallel_outcomes(selection, MIRROR_BASES, config).await;
    let updates = merge_outcomes_with_cache(
        &mut outcomes,
        &cached_groups_for(selection),
        cache::now_unix(),
    );
    if !updates.is_empty() {
        cache::put_transports(&cache_key(selection), &updates);
    }
    build_parallel_result(selection, outcomes)
}

/// Fetch with an on-disk cache, per transport (D2): successful groups
/// refresh their cache entry; failed groups fall back to their cached
/// lines, marked stale past the freshness TTL with their age (D16), so
/// bridges remain available offline without one transport's failure
/// discarding another's success.
pub async fn fetch_with_cache(
    selection: &Selection,
    client: &reqwest::Client,
) -> Result<FetchResult> {
    let mut outcomes = fetch_outcomes(selection, client).await;
    let updates = merge_outcomes_with_cache(
        &mut outcomes,
        &cached_groups_for(selection),
        cache::now_unix(),
    );
    if !updates.is_empty() {
        cache::put_transports(&cache_key(selection), &updates);
    }
    let result = build_fetch_result(selection, outcomes);
    if result.lines.is_empty() {
        return Err(Error::Network(format!(
            "no bridges available from any source for {}",
            selection.transport.trim().to_ascii_lowercase()
        )));
    }
    Ok(result)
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
        let client = test_client();
        let selection = Selection {
            transport: "snowflake".to_string(),
            category: Category::Tested,
            ipv6: false,
        };
        let result = fetch(&selection, &client).await.unwrap();
        assert!(!result.lines.is_empty());
        // Shipped static lines, or a previously refreshed group labelled
        // as such (D21) — either way the source names the transport.
        assert!(
            result.source == "built-in:snowflake"
                || result.source == "built-in-refreshed:snowflake",
            "{}",
            result.source
        );
        assert_eq!(result.transports.len(), 1);
        assert_eq!(result.transports[0].transport, "snowflake");
    }

    #[tokio::test]
    #[ignore = "requires network access to the collector mirrors"]
    async fn fetch_obfs4_from_collector_live() {
        let client = test_client();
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

    // ---- D10: redirect policy + Last-Modified parsing (pure, offline).

    #[test]
    fn redirect_decision_refuses_downgrade_excess_and_bad_schemes() {
        let https = reqwest::Url::parse("https://example.com/list.txt").unwrap();
        let https2 = reqwest::Url::parse("https://cdn.example.com/list.txt").unwrap();
        let http = reqwest::Url::parse("http://example.com/list.txt").unwrap();
        let ftp = reqwest::Url::parse("ftp://example.com/list.txt").unwrap();
        // https -> https within the limit follows.
        assert!(redirect_decision(std::slice::from_ref(&https), &https2).is_ok());
        // https -> http is a downgrade, refused even as the first hop.
        let err = redirect_decision(std::slice::from_ref(&https), &http).unwrap_err();
        assert!(err.contains("downgrade"), "{err}");
        // A downgrade later in the chain is refused too.
        assert!(redirect_decision(&[https.clone(), https2.clone()], &http).is_err());
        // http -> https upgrade is fine (localhost mocks, captive portals).
        assert!(redirect_decision(std::slice::from_ref(&http), &https).is_ok());
        // Non-http(s) schemes never follow.
        assert!(redirect_decision(std::slice::from_ref(&https), &ftp).is_err());
        // The limit: MAX_REDIRECTS hops follow, one more is refused.
        // `previous` includes the initial URL.
        let chain: Vec<reqwest::Url> = (0..=MAX_REDIRECTS)
            .map(|i| reqwest::Url::parse(&format!("https://example.com/{i}")).unwrap())
            .collect();
        assert!(redirect_decision(&chain[..MAX_REDIRECTS], &https2).is_ok());
        let err = redirect_decision(&chain, &https2).unwrap_err();
        assert!(err.contains("too many redirects"), "{err}");
    }

    #[test]
    fn http_date_parser_reads_last_modified() {
        assert_eq!(
            parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1_445_412_480)
        );
        assert_eq!(parse_http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            parse_http_date("Sat, 29 Feb 2020 12:00:00 GMT"),
            Some(1_582_977_600)
        );
        // Invalid dates are unknown freshness, never a guessed timestamp.
        assert_eq!(parse_http_date("Wed, 32 Oct 2015 07:28:00 GMT"), None);
        assert_eq!(parse_http_date("Wed, 29 Feb 2019 07:28:00 GMT"), None);
        assert_eq!(parse_http_date("Wed, 21 Foo 2015 07:28:00 GMT"), None);
        assert_eq!(parse_http_date("21 Oct 2015"), None);
        assert_eq!(parse_http_date(""), None);
    }

    // ---- §9.2 parallel routes: local mock servers only, no live network.

    const LINE_A: &str = "1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4";
    const LINE_B: &str = "5.6.7.8:443 03FB5AF28A45562076CA5520CCAF05D7F15330E8";
    const LM_OLD: &str = "last-modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n";
    const LM_NEW: &str = "last-modified: Wed, 21 Oct 2026 07:28:00 GMT\r\n";

    /// One-shot-per-connection HTTP mock: reads the request head, waits
    /// `delay`, replies `status` with extra `headers` and `body`.
    /// Returns its base URL.
    /// Read until the end of the HTTP request head. A single `read` may
    /// return a partial head (segment boundaries differ by OS/scheduler);
    /// replying and closing then can RST the client mid-request and flake
    /// the test, so consume the whole head, bounded.
    async fn read_request_head(sock: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;
        let mut seen: Vec<u8> = Vec::new();
        let mut buf = [0u8; 1024];
        let _ = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match sock.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        if seen.windows(4).any(|w| w == b"\r\n\r\n") || seen.len() > 64 * 1024 {
                            break;
                        }
                    }
                }
            }
        })
        .await;
    }

    async fn mock_base_headers(
        status: u16,
        body: &'static str,
        delay: Duration,
        headers: &'static str,
    ) -> String {
        use tokio::io::AsyncWriteExt;
        crate::test_support::install_panic_hook();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    read_request_head(&mut sock).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let response = format!(
                        "HTTP/1.1 {status} X\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}/")
    }

    async fn mock_base(status: u16, body: &'static str, delay: Duration) -> String {
        mock_base_headers(status, body, delay, "").await
    }

    fn test_config() -> RouteConfig {
        crate::test_support::install_panic_hook();
        RouteConfig {
            // Generous: slow Intel CI runners under full parallel test
            // load must not turn a healthy mock fetch into a deadline
            // miss. Tests that assert deadline behaviour override this.
            deadline: Duration::from_secs(15),
            include_system_proxy: false,
            ..RouteConfig::default()
        }
    }

    /// Client for mock-server tests: identical policy to [`http_client`]
    /// but never routed through an environment/OS proxy — a proxy set on
    /// the runner (env vars, macOS system configuration) must not divert
    /// loopback mock traffic or add a proxy lookup to every request.
    fn test_client() -> reqwest::Client {
        crate::test_support::install_panic_hook();
        reqwest::Client::builder()
            .user_agent(concat!("BridgeHop/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(25))
            .redirect(redirect_policy())
            .no_proxy()
            .build()
            .expect("failed to build test HTTP client")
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
        // Verified refused (bounded retries, per-attempt timeout): a
        // parallel test may be handed the freed ephemeral port, which
        // would silently turn the "dead" source live.
        let mut dead = String::new();
        for _ in 0..20 {
            let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = dead_listener.local_addr().unwrap();
            drop(dead_listener);
            let refused = matches!(
                tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(addr))
                    .await,
                Ok(Err(_))
            );
            if refused {
                dead = format!("http://{addr}/");
                break;
            }
        }
        assert!(!dead.is_empty(), "could not obtain a refused loopback port");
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
        // D2: every status is tagged with its transport group.
        assert!(result.statuses.iter().all(|s| s.transport == "obfs4"));
        assert_eq!(result.transports.len(), 1);
        assert_eq!(result.transports[0].outcome, SourceOutcome::Success);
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
        assert_eq!(result.transports[0].outcome, SourceOutcome::Empty);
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
        // Well under the slow mock's 30 s delay (proves the deadline
        // bounded the run), with slack for a loaded runner's scheduling.
        assert!(
            started.elapsed() < Duration::from_secs(10),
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

    #[tokio::test]
    async fn parallel_stale_mirror_is_superseded_not_merged() {
        // D10: the fast stale CDN must not reintroduce its rotated-out
        // line when a fresher mirror answered in the same run.
        let stale = mock_base_headers(200, LINE_A, Duration::ZERO, LM_OLD).await;
        let fresh = mock_base_headers(200, LINE_B, Duration::from_millis(100), LM_NEW).await;
        let bases: Vec<&str> = vec![stale.as_str(), fresh.as_str()];
        let result = fetch_parallel_from(&obfs4_selection(), &bases, &test_config()).await;
        assert!(result.ok, "label: {}", result.label);
        assert_eq!(result.lines, vec![LINE_B.to_string()]);
        let stale_status = result
            .statuses
            .iter()
            .find(|s| s.source.starts_with(&stale))
            .expect("stale mirror status");
        assert_eq!(stale_status.outcome, SourceOutcome::Stale);
        assert_eq!(stale_status.lines, 0);
        assert!(stale_status.last_modified_unix.is_some());
        let fresh_status = result
            .statuses
            .iter()
            .find(|s| s.source.starts_with(&fresh))
            .expect("fresh mirror status");
        assert_eq!(fresh_status.outcome, SourceOutcome::Success);
        assert!(fresh_status.last_modified_unix > stale_status.last_modified_unix);
    }

    #[tokio::test]
    async fn legacy_freshest_valid_mirror_wins_over_fast_stale() {
        // D10: first-to-answer is stale; a fresher mirror answers inside
        // the grace window and must win. A hanging mirror is reported
        // TimedOut after the grace window, not awaited for 30 s.
        let stale = mock_base_headers(200, LINE_A, Duration::ZERO, LM_OLD).await;
        let fresh = mock_base_headers(200, LINE_B, Duration::from_millis(200), LM_NEW).await;
        let hanging = mock_base(200, LINE_A, Duration::from_secs(30)).await;
        let bases: Vec<&str> = vec![stale.as_str(), fresh.as_str(), hanging.as_str()];
        let client = test_client();
        let started = Instant::now();
        let outcome = fetch_collector_outcome(
            "obfs4",
            Category::Tested,
            false,
            &bases,
            &client,
            // Production grace (MIRROR_FRESHNESS_GRACE): the fresh mirror
            // answers 200 ms after the stale one, so 2 s leaves an order
            // of magnitude for slow-runner scheduling before the grace
            // window could cut it off.
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_secs(8),
            "grace window must bound the race, took {:?}",
            started.elapsed()
        );
        assert!(outcome.live_success);
        assert_eq!(outcome.lines, vec![LINE_B.to_string()]);
        assert!(outcome.source.starts_with(&fresh));
        let stale_status = outcome
            .statuses
            .iter()
            .find(|s| s.source.starts_with(&stale))
            .expect("stale mirror status");
        assert_eq!(stale_status.outcome, SourceOutcome::Stale);
        assert_eq!(stale_status.lines, 0);
        let hanging_status = outcome
            .statuses
            .iter()
            .find(|s| s.source.starts_with(&hanging))
            .expect("hanging mirror status");
        assert_eq!(hanging_status.outcome, SourceOutcome::TimedOut);
        assert!(
            hanging_status.detail.contains("grace"),
            "{}",
            hanging_status.detail
        );
        assert!(outcome.statuses.iter().all(|s| s.transport == "obfs4"));
    }

    #[tokio::test]
    async fn legacy_redirect_is_followed_and_loop_is_refused() {
        // D10: one redirect hop to a valid list follows; a redirect loop
        // hits the limit and is a labelled failure, not a hang.
        let good = mock_base(200, LINE_A, Duration::ZERO).await;
        let location: &'static str =
            Box::leak(format!("location: {good}obfs4_tested.txt\r\n").into_boxed_str());
        let redirecting = mock_base_headers(302, "", Duration::ZERO, location).await;
        let client = test_client();
        let outcome = fetch_collector_outcome(
            "obfs4",
            Category::Tested,
            false,
            &[redirecting.as_str()],
            &client,
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .await;
        assert!(outcome.live_success, "statuses: {:?}", outcome.statuses);
        assert_eq!(outcome.lines, vec![LINE_A.to_string()]);

        // Self-redirecting mock: Location points at itself.
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    read_request_head(&mut sock).await;
                    let response = format!(
                        "HTTP/1.1 302 X\r\nlocation: http://{addr}/loop.txt\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                    );
                    let _ = sock.write_all(response.as_bytes()).await;
                });
            }
        });
        let looping = format!("http://{addr}/");
        let started = Instant::now();
        let outcome = fetch_collector_outcome(
            "obfs4",
            Category::Tested,
            false,
            &[looping.as_str()],
            &client,
            Duration::from_secs(2),
            Duration::from_secs(10),
        )
        .await;
        assert!(started.elapsed() < Duration::from_secs(10));
        assert!(!outcome.live_success);
        assert!(outcome.lines.is_empty());
        assert!(
            outcome
                .statuses
                .iter()
                .any(|s| s.outcome == SourceOutcome::Failed
                    && s.detail.to_ascii_lowercase().contains("redirect")),
            "statuses: {:?}",
            outcome.statuses
        );
    }

    #[tokio::test]
    async fn parallel_all_transport_groups_fetch_concurrently() {
        // D21: obfs4+webtunnel+vanilla groups (plus built-ins) run
        // concurrently under one deadline, not sequentially per group.
        // Deterministic synchronisation instead of a wall-clock race
        // (which a loaded Intel mac runner loses): the mock holds every
        // collector request until all three groups are in flight at
        // once, so a sequential implementation can never release the
        // barrier and fails on the bounded wait / in-flight count.
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncWriteExt;
        crate::test_support::install_panic_hook();
        let groups = COLLECTOR_TRANSPORTS.len();
        let in_flight = std::sync::Arc::new(AtomicUsize::new(0));
        let max_in_flight = std::sync::Arc::new(AtomicUsize::new(0));
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(groups));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        {
            let in_flight = in_flight.clone();
            let max_in_flight = max_in_flight.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                while let Ok((mut sock, _)) = listener.accept().await {
                    let in_flight = in_flight.clone();
                    let max_in_flight = max_in_flight.clone();
                    let barrier = barrier.clone();
                    tokio::spawn(async move {
                        read_request_head(&mut sock).await;
                        let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        max_in_flight.fetch_max(now, Ordering::SeqCst);
                        // Bounded: a sequential caller releases nobody,
                        // so after the bound we still answer (the test
                        // then fails on max_in_flight, with evidence,
                        // instead of hanging until the deadline).
                        let _ = tokio::time::timeout(Duration::from_secs(10), barrier.wait()).await;
                        in_flight.fetch_sub(1, Ordering::SeqCst);
                        let response = format!(
                            "HTTP/1.1 200 X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{LINE_A}",
                            LINE_A.len()
                        );
                        let _ = sock.write_all(response.as_bytes()).await;
                    });
                }
            });
        }
        let base = format!("http://{addr}/");
        let selection = Selection {
            transport: "all".to_string(),
            category: Category::Tested,
            ipv6: false,
        };
        let result = fetch_parallel_from(&selection, &[base.as_str()], &test_config()).await;
        assert_eq!(
            max_in_flight.load(Ordering::SeqCst),
            groups,
            "all collector groups must be in flight simultaneously"
        );
        assert!(result.ok, "label: {}", result.label);
        for transport in ["obfs4", "webtunnel", "vanilla", "snowflake", "meek-azure"] {
            let status = result
                .transports
                .iter()
                .find(|t| t.transport == transport)
                .unwrap_or_else(|| panic!("missing transport status for {transport}"));
            assert_eq!(
                status.outcome,
                SourceOutcome::Success,
                "{transport}: {}",
                status.detail
            );
            assert!(status.lines > 0);
        }
    }

    // ---- D2: per-transport cache merge (pure, offline).

    fn outcome(transport: &str, lines: Vec<String>, live_success: bool) -> TransportOutcome {
        TransportOutcome {
            transport: transport.to_string(),
            source: if live_success {
                format!("https://mirror.example/{transport}.txt")
            } else {
                String::new()
            },
            lines,
            statuses: vec![SourceStatus {
                source: format!("https://mirror.example/{transport}.txt"),
                route: RouteKind::Direct,
                outcome: if live_success {
                    SourceOutcome::Success
                } else {
                    SourceOutcome::Failed
                },
                lines: 0,
                detail: String::new(),
                elapsed_ms: 0,
                cache_age_secs: None,
                transport: transport.to_string(),
                last_modified_unix: None,
            }],
            live_success,
            builtin: false,
            from_cache: false,
            stale: false,
            cache_age_secs: None,
            fetched_unix: live_success.then_some(2_000_000),
            detail: String::new(),
        }
    }

    #[test]
    fn partial_failure_serves_failed_transport_from_its_own_cache() {
        // D2: obfs4 succeeds live, webtunnel fails. Webtunnel's cached
        // group is served labelled stale; only obfs4 becomes a cache
        // update. The run is PARTIAL, never a plain OK or wholesale stale.
        let now = 2_000_000 + cache::FRESH_TTL_SECS + 3600;
        let mut outcomes = vec![
            outcome("obfs4", vec![LINE_A.to_string()], true),
            outcome("webtunnel", Vec::new(), false),
        ];
        let mut cached = BTreeMap::new();
        cached.insert(
            "webtunnel".to_string(),
            cache::TransportCacheEntry {
                updated_unix: 2_000_000,
                lines: vec![LINE_B.to_string()],
            },
        );
        let updates = merge_outcomes_with_cache(&mut outcomes, &cached, now);
        assert_eq!(updates.len(), 1, "only the live success updates the cache");
        assert_eq!(updates[0].0, "obfs4");
        let selection = Selection {
            transport: "all".to_string(),
            category: Category::Tested,
            ipv6: false,
        };
        let result = build_parallel_result(&selection, outcomes);
        assert!(result.ok);
        assert!(result.label.starts_with("PARTIAL"), "{}", result.label);
        assert!(result.label.contains("webtunnel"), "{}", result.label);
        assert!(result.stale && result.from_cache);
        assert_eq!(result.lines.len(), 2, "live + cached lines both served");
        let webtunnel = result
            .transports
            .iter()
            .find(|t| t.transport == "webtunnel")
            .unwrap();
        assert_eq!(webtunnel.outcome, SourceOutcome::Stale);
        assert!(webtunnel.from_cache && webtunnel.stale);
        assert_eq!(webtunnel.cache_age_secs, Some(cache::FRESH_TTL_SECS + 3600));
        let obfs4 = result
            .transports
            .iter()
            .find(|t| t.transport == "obfs4")
            .unwrap();
        assert_eq!(obfs4.outcome, SourceOutcome::Success);
        assert!(!obfs4.from_cache && !obfs4.stale);
        assert!(result
            .statuses
            .iter()
            .any(|s| s.route == RouteKind::Cache && s.transport == "webtunnel"));
    }

    #[test]
    fn all_failed_serves_stale_cache_labelled_with_age() {
        let now = 2_000_000 + cache::FRESH_TTL_SECS + 3600;
        let mut outcomes = vec![outcome("obfs4", Vec::new(), false)];
        let mut cached = BTreeMap::new();
        cached.insert(
            "obfs4".to_string(),
            cache::TransportCacheEntry {
                updated_unix: 2_000_000,
                lines: vec![LINE_A.to_string()],
            },
        );
        let updates = merge_outcomes_with_cache(&mut outcomes, &cached, now);
        assert!(updates.is_empty(), "failure writes nothing to the cache");
        let result = build_parallel_result(&obfs4_selection(), outcomes);
        assert!(result.ok);
        assert!(result.stale && result.from_cache);
        assert!(result.label.starts_with("STALE CACHE"), "{}", result.label);
        assert_eq!(result.cache_age_secs, Some(cache::FRESH_TTL_SECS + 3600));
        assert_eq!(result.source, "cache:obfs4");
    }

    #[test]
    fn no_cache_means_labelled_failure_stands() {
        let mut outcomes = vec![outcome("obfs4", Vec::new(), false)];
        let updates = merge_outcomes_with_cache(&mut outcomes, &BTreeMap::new(), 2_000_000);
        assert!(updates.is_empty());
        let result = build_parallel_result(&obfs4_selection(), outcomes);
        assert!(!result.ok);
        assert!(result.label.starts_with("FAILED"), "{}", result.label);
        assert!(result.lines.is_empty());
        assert_eq!(result.transports[0].outcome, SourceOutcome::Failed);
    }
}
