//! Built-in default bridge lines for transports the collector does not host.
//!
//! These mirror the bridges shipped with Tor Browser. The listed IP is a documentation
//! placeholder; the transport reaches Tor via a broker / domain fronting, so the scanner probes
//! the broker/front host. Ported verbatim from OnionHop's `BridgeSourceService.BuiltInBridges`.

pub const SNOWFLAKE: &[&str] = &[
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 fingerprint=2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478 utls-imitate=hellorandomizedalpn",
    "snowflake 192.0.2.4:80 8838024498816A039FCBBAB14E6F40A0843051FA fingerprint=8838024498816A039FCBBAB14E6F40A0843051FA url=https://1098762253.rsc.cdn77.org/ fronts=www.cdn77.com,www.phpmyadmin.net ice=stun:stun.l.google.com:19302,stun:stun.antisip.com:3478,stun:stun.bluesip.net:3478,stun:stun.dus.net:3478,stun:stun.epygi.com:3478 utls-imitate=hellorandomizedalpn",
];

pub const MEEK_AZURE: &[&str] = &[
    "meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com",
];

pub const CONJURE: &[&str] = &[
    "conjure 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://registration.refraction.network/api fronts=cdn.sstatic.net,assets.cloud.censys.io transport=min",
];

pub const DNSTT: &[&str] = &[
    "dnstt 192.0.2.4:1 A998F319ADB60EE344540EC4B21524CC484F96BE doh=https://dns.google/dns-query pubkey=241169008830694749fe96bb070c4855c5bb5b9c47b3833ed7d88521ba30a43f domain=t.ruhnama.net",
    "dnstt 192.0.2.4:2 80EEFA4F4875ED2B7B5A86DF2D7588AD32E29F15 doh=https://dns.google/dns-query pubkey=a2fb71077eeaa54a02cda7a90be306af5d299ab21822a8b277d4eacbc9168631 domain=t2.bypasscensorship.org",
    "dnstt 192.0.2.4:3 74D409BED3E2F881F365543A72C8F079CB84FFEB doh=https://dns.google/dns-query pubkey=c596c458fc3453dc40903ab235f5854a2609831075640c4c5584f76de05b8271 domain=t.arkadag.org",
];

/// All built-in fronted-transport pools, in a stable order.
pub const ALL: &[(&str, &[&str])] = &[
    ("snowflake", SNOWFLAKE),
    ("meek-azure", MEEK_AZURE),
    ("conjure", CONJURE),
    ("dnstt", DNSTT),
];

/// Built-in lines for a transport token, if any.
pub fn built_in(transport: &str) -> Option<&'static [&'static str]> {
    match transport {
        "snowflake" => Some(SNOWFLAKE),
        "meek-azure" | "meek_azure" | "meek_lite" | "meek" => Some(MEEK_AZURE),
        "conjure" => Some(CONJURE),
        "dnstt" => Some(DNSTT),
        _ => None,
    }
}

// ------------------------------------------------------- D21 refresh
//
// The shipped lines above go stale (Snowflake fronts/STUN servers rotate
// when blocked). The official refresh source is the Circumvention Settings
// API's built-in bridges endpoint: Tor Browser's Moat module requests
// `circumvention/builtin` with `{transports: [...]}` and receives a map of
// transport -> bridge strings (the same data Tor Browser periodically uses
// to update its built-in bridges; the anti-censorship team recommends this
// API over scraping tor-browser-build's `pt_config.json`, whose generated
// `bridges` map has the same per-transport shape). Verified 2026-12-30
// against Tor Browser's Moat module documentation of
// `circumvention_builtin()` and the rdsys moat types already used by
// `verify::lab` for `circumvention/settings`. The parser below accepts all
// three official shapes (builtin map, `pt_config.json` `bridges` map, and
// circumvention `settings` list) so recorded fixtures and a locally
// supplied pt_config.json work offline; the network refresh uses the API.
//
// Consent/cache semantics: refreshing reveals the client IP to
// bridges.torproject.org, so it refuses without explicit consent (same rule
// as the A7 country hints). A validated refresh replaces the cached group
// for each transport it contains (upstream removals apply) and retains
// groups it does not mention; a failed, empty, or invalid refresh never
// shrinks anything — the previously refreshed groups are served labelled
// with their age/staleness, or the shipped static lines labelled as such.
// Reading the refreshed cache needs no consent and no network, so the
// normal fetch paths use refreshed lines when present.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::cache;
use super::{SourceOutcome, TransportFetchStatus};

/// Official built-in bridges endpoint (Circumvention Settings API / Moat).
pub const BUILTIN_REFRESH_URL: &str = "https://bridges.torproject.org/moat/circumvention/builtin";

/// Source-cache key holding refreshed built-in groups, per transport (D2).
pub const BUILTIN_CACHE_KEY: &str = "builtin-refresh";

/// Body cap for a refresh response: the builtin map is a few KiB; anything
/// near this is not the official document (D10 size validation).
const MAX_REFRESH_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Sanity caps so a hostile/broken document cannot flood the pool.
const MAX_REFRESH_GROUPS: usize = 32;
const MAX_REFRESH_LINES_PER_GROUP: usize = 1024;

/// Outcome of a built-in refresh attempt. `refreshed` is true only when a
/// validated official document was fetched and stored; otherwise `groups`
/// is the labelled fallback (cached refresh, or shipped static lines) and
/// `label` says exactly which.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuiltinRefreshResult {
    /// Effective built-in pool per transport after the attempt: refreshed
    /// groups where available, shipped static lines elsewhere.
    pub groups: BTreeMap<String, Vec<String>>,
    /// Per-transport status (refreshed / cached-stale / static) (D2).
    pub transports: Vec<TransportFetchStatus>,
    pub refreshed: bool,
    pub from_cache: bool,
    pub stale: bool,
    pub cache_age_secs: Option<u64>,
    pub fetched_unix: Option<u64>,
    pub label: String,
}

/// Lines for one built-in transport from the freshest available source:
/// a previously refreshed cached group if present (labelled with age and
/// staleness), else the shipped static lines. No network, no consent
/// needed — this only reads what a consented refresh already stored.
#[derive(Debug, Clone)]
pub struct EffectiveBuiltin {
    pub lines: Vec<String>,
    /// `built-in:<transport>` or `built-in-refreshed:<transport>`.
    pub source: String,
    pub from_cache: bool,
    pub stale: bool,
    pub cache_age_secs: Option<u64>,
    pub fetched_unix: Option<u64>,
}

/// Canonical built-in transport token, if this token names a shipped pool.
pub fn canonical_builtin_transport(transport: &str) -> Option<&'static str> {
    match transport.trim().to_ascii_lowercase().as_str() {
        "snowflake" => Some("snowflake"),
        "meek-azure" | "meek_azure" | "meek_lite" | "meek" => Some("meek-azure"),
        "conjure" => Some("conjure"),
        "dnstt" => Some("dnstt"),
        _ => None,
    }
}

pub fn effective_builtin(transport: &str) -> Option<EffectiveBuiltin> {
    let canonical = canonical_builtin_transport(transport)?;
    let now = cache::now_unix();
    if let Some(group) = cache::get(BUILTIN_CACHE_KEY)
        .and_then(|entry| entry.transport_entry(canonical))
        .filter(|group| !group.lines.is_empty())
    {
        return Some(EffectiveBuiltin {
            source: format!("built-in-refreshed:{canonical}"),
            from_cache: true,
            stale: !group.is_fresh(now),
            cache_age_secs: Some(group.age_secs(now)),
            fetched_unix: Some(group.updated_unix),
            lines: group.lines,
        });
    }
    built_in(canonical).map(|lines| EffectiveBuiltin {
        lines: lines.iter().map(|s| s.to_string()).collect(),
        source: format!("built-in:{canonical}"),
        from_cache: false,
        stale: false,
        cache_age_secs: None,
        fetched_unix: None,
    })
}

/// Parse an official built-in bridges document into validated per-transport
/// groups. Accepts the Circumvention API builtin map
/// (`{"snowflake": [...], "meek-azure": [...]}`), a `pt_config.json`
/// document (`{"bridges": {...}, ...}`), and a circumvention settings
/// response (`{"settings": [{"bridges": {"type": ..., "bridge_strings":
/// [...]}}]}`); Moat error documents (`{"errors": [...]}`) are errors.
///
/// Every line must parse as a valid bridge configuration *of the group it
/// claims* (meek aliases match the `meek-azure` group); invalid or
/// mismatched lines are dropped, never trusted (D10). Meek alias groups
/// (`meek` + `meek-azure`, both served for compatibility) are unioned.
/// A document with no valid group at all is an error, not an empty success.
pub fn parse_builtin_bridges(body: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let value: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| format!("invalid built-in bridges document: {e}"))?;
    if let Some(errors) = value.get("errors").and_then(|v| v.as_array()) {
        if let Some(first) = errors.first() {
            let code = first.get("code").and_then(|v| v.as_i64()).unwrap_or(0);
            let detail = first
                .get("detail")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            return Err(format!(
                "moat error {code}: {}",
                crate::redact::redact_text(detail)
            ));
        }
    }
    // Raw (transport, lines) pairs from whichever official shape this is.
    let mut raw: Vec<(String, Vec<String>)> = Vec::new();
    if let Some(settings) = value.get("settings").and_then(|v| v.as_array()) {
        for setting in settings {
            let Some(bridges) = setting.get("bridges") else {
                continue;
            };
            let Some(transport) = bridges.get("type").and_then(|v| v.as_str()) else {
                continue;
            };
            let lines = bridges
                .get("bridge_strings")
                .and_then(|v| v.as_array())
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_default();
            raw.push((transport.to_string(), lines));
        }
    } else {
        let map = value
            .get("bridges")
            .and_then(|v| v.as_object())
            .or_else(|| value.as_object())
            .ok_or("built-in bridges document is not a transport map")?;
        for (transport, lines) in map {
            // pt_config.json also carries non-bridge keys at the top level;
            // only array values can be bridge groups.
            let Some(items) = lines.as_array() else {
                continue;
            };
            raw.push((
                transport.clone(),
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(|s| s.to_string()))
                    .collect(),
            ));
        }
    }
    if raw.len() > MAX_REFRESH_GROUPS {
        return Err(format!(
            "built-in bridges document has {} groups, over the {MAX_REFRESH_GROUPS} cap",
            raw.len()
        ));
    }
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (transport, lines) in raw {
        let canonical = cache::canonical_transport(&transport);
        let valid: Vec<String> = lines
            .into_iter()
            .take(MAX_REFRESH_LINES_PER_GROUP)
            .filter(|line| line_matches_group(line, &canonical))
            .collect();
        if valid.is_empty() {
            continue;
        }
        let group = groups.entry(canonical).or_default();
        for line in valid {
            if !group.contains(&line) {
                group.push(line);
            }
        }
    }
    if groups.is_empty() {
        return Err(
            "built-in bridges document contained no valid bridge lines — \
             labelled EMPTY, not success"
                .to_string(),
        );
    }
    Ok(groups)
}

/// A refreshed line is trusted only if it parses as a valid bridge of the
/// transport group it arrived under (D10 validation).
fn line_matches_group(line: &str, canonical_group: &str) -> bool {
    crate::parse::parse_bridge_line(line).is_some_and(|bridge| {
        bridge.invalid_reason.is_none()
            && cache::canonical_transport(bridge.transport.token()) == canonical_group
    })
}

/// Build the effective pool + per-transport statuses from a cached refresh
/// entry (if any): refreshed groups where present, shipped static lines
/// for the rest, each labelled honestly (D2/D16).
fn effective_groups(
    cached: Option<&cache::CacheEntry>,
    now: u64,
) -> (BTreeMap<String, Vec<String>>, Vec<TransportFetchStatus>) {
    let refreshed = cached
        .map(|entry| entry.transport_entries())
        .unwrap_or_default();
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut statuses: Vec<TransportFetchStatus> = Vec::new();
    // Shipped pools first (stable order), then any extra refreshed groups
    // the official document carries (e.g. obfs4) in map order.
    let mut names: Vec<String> = ALL.iter().map(|(name, _)| name.to_string()).collect();
    for name in refreshed.keys() {
        if !names.contains(name) {
            names.push(name.clone());
        }
    }
    for name in names {
        if let Some(group) = refreshed.get(&name).filter(|g| !g.lines.is_empty()) {
            let stale = !group.is_fresh(now);
            statuses.push(TransportFetchStatus {
                transport: name.clone(),
                outcome: if stale {
                    SourceOutcome::Stale
                } else {
                    SourceOutcome::Success
                },
                lines: group.lines.len(),
                from_cache: true,
                stale,
                cache_age_secs: Some(group.age_secs(now)),
                fetched_unix: Some(group.updated_unix),
                detail: format!(
                    "refreshed built-ins from cache, {}s old{}",
                    group.age_secs(now),
                    if stale {
                        " (stale, past freshness TTL)"
                    } else {
                        ""
                    }
                ),
            });
            groups.insert(name, group.lines.clone());
        } else if let Some(lines) = built_in(&name) {
            statuses.push(TransportFetchStatus {
                transport: name.clone(),
                outcome: SourceOutcome::Success,
                lines: lines.len(),
                from_cache: false,
                stale: false,
                cache_age_secs: None,
                fetched_unix: None,
                detail: "built-in defaults shipped with the app (not refreshed)".to_string(),
            });
            groups.insert(name, lines.iter().map(|s| s.to_string()).collect());
        }
    }
    (groups, statuses)
}

fn refresh_result(
    cached: Option<&cache::CacheEntry>,
    refreshed: bool,
    label: String,
    now: u64,
) -> BuiltinRefreshResult {
    let (groups, transports) = effective_groups(cached, now);
    let from_cache = transports.iter().any(|t| t.from_cache);
    let stale = transports.iter().any(|t| t.stale);
    let cache_age_secs = transports.iter().filter_map(|t| t.cache_age_secs).max();
    let fetched_unix = transports.iter().filter_map(|t| t.fetched_unix).min();
    BuiltinRefreshResult {
        groups,
        transports,
        refreshed,
        from_cache,
        stale,
        cache_age_secs,
        fetched_unix,
        label,
    }
}

/// Per-transport groups to persist after a validated refresh.
type RefreshUpdates = Vec<(String, Vec<String>)>;

/// Pure refresh decision (offline-testable): given the fetch outcome and
/// the previously cached refresh, produce the result and — only on a
/// validated success — the cache entry to store. Failure, emptiness, and
/// invalid documents all fall back labelled and store nothing, so good
/// data never shrinks (D2).
fn apply_builtin_refresh(
    body: Result<String, String>,
    cached: Option<&cache::CacheEntry>,
    now: u64,
) -> (BuiltinRefreshResult, Option<RefreshUpdates>) {
    match body.and_then(|text| parse_builtin_bridges(&text)) {
        Ok(groups) => {
            let updates: Vec<(String, Vec<String>)> = groups.into_iter().collect();
            let entry = cache::merge_entry(
                cached,
                &updates,
                now,
                cache::MergeMode::ReplaceAuthoritative,
            );
            let refreshed_names: Vec<&str> =
                updates.iter().map(|(name, _)| name.as_str()).collect();
            let label = format!(
                "OK: built-ins refreshed from the Circumvention Settings API ({})",
                refreshed_names.join(", ")
            );
            let result = refresh_result(Some(&entry), true, label, now);
            // Only the refreshed groups are persisted; retained groups
            // must keep their own timestamps (D2), so they are not
            // rewritten as if freshly fetched.
            (result, Some(updates))
        }
        Err(reason) => {
            let has_cache = cached.is_some_and(|entry| {
                entry
                    .transport_entries()
                    .values()
                    .any(|group| !group.lines.is_empty())
            });
            let label = if has_cache {
                format!(
                    "FAILED refresh ({reason}); serving previously refreshed \
                     built-ins from cache, labelled with age"
                )
            } else {
                format!(
                    "FAILED refresh ({reason}); serving built-in defaults \
                     shipped with the app (not refreshed)"
                )
            };
            (refresh_result(cached, false, label, now), None)
        }
    }
}

/// Refresh the built-in pools from the official Circumvention Settings API.
///
/// Refuses without explicit consent: the request reveals the client IP to
/// bridges.torproject.org (same rule as the A7 country hints). All
/// transport groups arrive in one document, so there is no per-group
/// sequential fetching to serialise (D21); groups the document omits keep
/// their cached/static lines. Never an `Err`: failure is a labelled
/// fallback result.
pub async fn refresh_builtins(consent: bool) -> BuiltinRefreshResult {
    refresh_builtins_from(BUILTIN_REFRESH_URL, consent).await
}

async fn refresh_builtins_from(url: &str, consent: bool) -> BuiltinRefreshResult {
    let now = cache::now_unix();
    let cached = cache::get(BUILTIN_CACHE_KEY);
    if !consent {
        return refresh_result(
            cached.as_ref(),
            false,
            "REFUSED: built-in refresh needs explicit consent — the request \
             reveals your IP to bridges.torproject.org; serving cached/static \
             built-ins"
                .to_string(),
            now,
        );
    }
    let body = fetch_builtin_document(url).await;
    let (result, updates) = apply_builtin_refresh(body, cached.as_ref(), now);
    if let Some(updates) = updates {
        // Persist through the locked per-transport store (D2/D10). The
        // stored entry may merge with a concurrent refresh; rebuild the
        // result from what is actually on disk so labels stay honest.
        let stored = cache::replace_transports(BUILTIN_CACHE_KEY, &updates);
        return refresh_result(Some(&stored), true, result.label, cache::now_unix());
    }
    result
}

/// POST `{transports: []}` (all groups) to the builtin endpoint, with the
/// shared client's redirect policy (limit + https-downgrade refusal, D10)
/// and a bounded body read.
async fn fetch_builtin_document(url: &str) -> Result<String, String> {
    let client = super::http_client();
    let response = client
        .post(url)
        .header("Content-Type", "application/vnd.api+json")
        .body(r#"{"transports":[]}"#)
        .send()
        .await
        .map_err(|e| format!("built-in refresh fetch failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!(
            "built-in refresh fetch failed: HTTP {}",
            response.status().as_u16()
        ));
    }
    super::read_body_capped(response, MAX_REFRESH_BODY_BYTES)
        .await
        .map_err(|(_, detail)| detail)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBFS4_LINE: &str =
        "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC iat-mode=0";

    #[test]
    fn parse_circumvention_builtin_map_validates_and_unions_meek_aliases() {
        // Official builtin shape: transport -> bridge strings. `meek` and
        // `meek-azure` are both served during the rename; they union into
        // one group. Invalid and transport-mismatched lines are dropped.
        let body = serde_json::json!({
            "snowflake": [SNOWFLAKE[0], OBFS4_LINE, "snowflake 999.999.999.999:80 A7E7616C91B2FD83005B986A816EE9365F1360F4"],
            "meek": [MEEK_AZURE[0]],
            "meek-azure": [MEEK_AZURE[0]],
            "conjure": [CONJURE[0]],
        })
        .to_string();
        let groups = parse_builtin_bridges(&body).unwrap();
        assert_eq!(groups["snowflake"], vec![SNOWFLAKE[0].to_string()]);
        assert_eq!(groups["meek-azure"], vec![MEEK_AZURE[0].to_string()]);
        assert_eq!(groups["conjure"], vec![CONJURE[0].to_string()]);
        assert!(!groups.contains_key("meek"));
    }

    #[test]
    fn parse_pt_config_shape() {
        // pt_config.json: bridges map plus unrelated top-level keys.
        let body = serde_json::json!({
            "recommendedDefault": "obfs4",
            "pluggableTransports": {"lyrebird": "ClientTransportPlugin ..."},
            "bridges": {
                "obfs4": [OBFS4_LINE],
                "snowflake": [SNOWFLAKE[1]],
                "meek-azure": [MEEK_AZURE[0]],
            }
        })
        .to_string();
        let groups = parse_builtin_bridges(&body).unwrap();
        assert_eq!(groups["obfs4"], vec![OBFS4_LINE.to_string()]);
        assert_eq!(groups["snowflake"], vec![SNOWFLAKE[1].to_string()]);
        assert_eq!(groups["meek-azure"].len(), 1);
    }

    #[test]
    fn parse_circumvention_settings_shape_and_moat_errors() {
        let body = serde_json::json!({
            "settings": [
                {"bridges": {"type": "snowflake", "source": "builtin",
                             "bridge_strings": [SNOWFLAKE[0]]}},
                {"bridges": {"type": "meek-azure", "source": "builtin",
                             "bridge_strings": [MEEK_AZURE[0]]}},
            ],
            "country": "ir"
        })
        .to_string();
        let groups = parse_builtin_bridges(&body).unwrap();
        assert_eq!(groups["snowflake"].len(), 1);
        assert_eq!(groups["meek-azure"].len(), 1);

        let errors = r#"{"errors":[{"code":406,"detail":"country undetermined"}]}"#;
        let err = parse_builtin_bridges(errors).unwrap_err();
        assert!(err.contains("406"), "{err}");

        // No valid lines anywhere is EMPTY, never an empty success (D10).
        let empty = r#"{"snowflake":["<html>captive portal</html>"]}"#;
        assert!(parse_builtin_bridges(empty).is_err());
        assert!(parse_builtin_bridges("not json").is_err());
    }

    #[test]
    fn refresh_success_replaces_present_groups_and_retains_absent() {
        let now = 2_000_000;
        let cached = cache::merge_entry(
            None,
            &[
                ("snowflake".to_string(), vec!["snowflake-old".to_string()]),
                ("dnstt".to_string(), vec![DNSTT[0].to_string()]),
            ],
            now - 3600,
            cache::MergeMode::ReplaceAuthoritative,
        );
        let body = serde_json::json!({"snowflake": [SNOWFLAKE[0]]}).to_string();
        let (result, updates) = apply_builtin_refresh(Ok(body), Some(&cached), now);
        assert!(result.refreshed);
        assert!(result.label.starts_with("OK"), "{}", result.label);
        assert_eq!(result.groups["snowflake"], vec![SNOWFLAKE[0].to_string()]);
        // Absent from the document: cached dnstt retained, static conjure.
        assert_eq!(result.groups["dnstt"], vec![DNSTT[0].to_string()]);
        assert_eq!(result.groups["conjure"], vec![CONJURE[0].to_string()]);
        let updates = updates.expect("validated refresh is stored");
        assert_eq!(updates.len(), 1, "only refreshed groups are persisted");
        assert_eq!(updates[0].0, "snowflake");
        let snowflake = result
            .transports
            .iter()
            .find(|t| t.transport == "snowflake")
            .unwrap();
        assert_eq!(snowflake.fetched_unix, Some(now), "replaced group is fresh");
        let dnstt = result
            .transports
            .iter()
            .find(|t| t.transport == "dnstt")
            .unwrap();
        assert_eq!(
            dnstt.fetched_unix,
            Some(now - 3600),
            "retained group keeps its own age (D2)"
        );
    }

    #[test]
    fn refresh_failure_falls_back_labelled_and_stores_nothing() {
        let now = 2_000_000 + cache::FRESH_TTL_SECS + 60;
        let cached = cache::merge_entry(
            None,
            &[("snowflake".to_string(), vec![SNOWFLAKE[0].to_string()])],
            2_000_000,
            cache::MergeMode::ReplaceAuthoritative,
        );
        let (result, updates) =
            apply_builtin_refresh(Err("HTTP 503".to_string()), Some(&cached), now);
        assert!(!result.refreshed);
        assert!(updates.is_none(), "failure never overwrites good data (D2)");
        assert!(result.from_cache && result.stale);
        assert!(
            result.label.starts_with("FAILED refresh"),
            "{}",
            result.label
        );
        let snowflake = result
            .transports
            .iter()
            .find(|t| t.transport == "snowflake")
            .unwrap();
        assert_eq!(snowflake.outcome, SourceOutcome::Stale);
        assert_eq!(snowflake.cache_age_secs, Some(cache::FRESH_TTL_SECS + 60));
        // No cache at all: shipped static lines, labelled not refreshed.
        let (result, updates) = apply_builtin_refresh(Err("HTTP 503".to_string()), None, now);
        assert!(!result.refreshed && updates.is_none());
        assert!(!result.from_cache && !result.stale);
        assert_eq!(result.groups["snowflake"].len(), SNOWFLAKE.len());
        assert!(result.label.contains("not refreshed"), "{}", result.label);
    }

    #[tokio::test]
    async fn refresh_refuses_without_consent() {
        // No consent, no request: the result is the labelled fallback.
        let result = refresh_builtins(false).await;
        assert!(!result.refreshed);
        assert!(result.label.starts_with("REFUSED"), "{}", result.label);
        assert!(result.groups.contains_key("snowflake"));
    }
}
