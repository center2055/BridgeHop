//! Bridge-line parsing.
//!
//! Strict, token-based parsing (spec D7/D14/D15/D21, traps T1/T5):
//!
//! - The endpoint is the exact token after the transport token and must parse as a
//!   whole `IPv4:port` / `[IPv6]:port` with `std::net` validation and a `u16` port.
//!   Nothing is substring-matched or truncated: `999.1.1.1:80`, `1234.5.6.7:80` and
//!   `1.2.3.4:443999` are invalid, never silently rewritten to a different endpoint.
//! - An unrecognized first token is preserved as [`Transport::Unknown`], never
//!   silently treated as vanilla. A line starting with an endpoint is vanilla.
//! - Persian/Arabic-Indic digits, bidi/zero-width marks, BOM, tabs, fullwidth
//!   `:`/`=` and Telegram backticks are normalized before parsing, so pastes from
//!   Persian keyboards and Telegram parse to the same bridge as the ASCII original.
//! - `stable_id` preserves the case of parameter values (base64 `cert=` is
//!   case-sensitive); only the transport token, parameter keys and the hex
//!   fingerprint are case-normalized.
//! - Invalid configurations are kept (raw line preserved for export/inspection)
//!   with `invalid_reason` set; the scan engine must not probe them.

use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::model::{Bridge, Endpoint, FrontTarget, Transport};

mod placeholder;
pub use placeholder::is_placeholder_host;

/// Recognized transport tokens, including documented aliases (`meek_azure`, …).
const KNOWN_TRANSPORTS: &[&str] = &[
    "obfs4",
    "webtunnel",
    "snowflake",
    "meek_lite",
    "meeklite",
    "meek-azure",
    "meek_azure",
    "meekazure",
    "meek",
    "conjure",
    "scramblesuit",
    "obfs3",
    "obfs2",
    "vanilla",
    "dnstt",
];

/// Parse a single bridge line into a typed [`Bridge`].
///
/// Returns `None` only for blank lines and `#` comments. A leading `Bridge `
/// (torrc) prefix is stripped. Unknown transports are preserved as
/// [`Transport::Unknown`]; invalid endpoints/parameters set `invalid_reason`.
pub fn parse_bridge_line(line: &str) -> Option<Bridge> {
    let normalized = normalize_line(line)?;
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    let first = tokens.first().copied().unwrap_or("");

    let (transport, endpoint_idx) = if is_known_token(first) {
        (
            first.parse().expect("Transport::from_str is infallible"),
            1usize,
        )
    } else if looks_like_endpoint(first) {
        (Transport::Vanilla, 0usize)
    } else {
        // Preserve the unknown token verbatim (lowercased by Transport::from_str);
        // never guess vanilla for a transport we do not know.
        (
            first.parse().expect("Transport::from_str is infallible"),
            1usize,
        )
    };

    let mut invalid_reason: Option<String> = None;
    let endpoint = match tokens.get(endpoint_idx) {
        Some(tok) if !tok.contains('=') => match parse_endpoint_token(tok) {
            Some(ep) => Some(ep),
            None => {
                invalid_reason = Some(format!("invalid endpoint token: {tok}"));
                None
            }
        },
        _ => None,
    };

    let (params, param_error) = extract_params(&tokens);
    if invalid_reason.is_none() {
        invalid_reason = param_error;
    }
    if invalid_reason.is_none() {
        invalid_reason = validate_params(&transport, &params);
    }

    let fingerprint = extract_fingerprint(&tokens);
    if invalid_reason.is_none() {
        // The token after the endpoint, when present and not a parameter, is the
        // fingerprint slot: it must be exactly 40 hex digits.
        if let Some(tok) = tokens.get(endpoint_idx + 1) {
            if !tok.contains('=') && fingerprint.is_none() {
                invalid_reason = Some(format!("invalid fingerprint token: {tok}"));
            }
        }
    }

    let front_targets = build_front_targets(&transport, &params);
    // Compat fields mirror the first real connect target (never the url=
    // HTTP host when a front exists — that was the D5 bug).
    let front_host = front_targets.first().map(|t| t.connect_host.clone());
    let front_port = front_targets.first().map(|t| t.port);
    let id = stable_id(&normalized);

    Some(Bridge {
        raw: normalized,
        transport,
        endpoint,
        fingerprint,
        front_host,
        front_port,
        front_targets,
        invalid_reason,
        params,
        id,
    })
}

/// Parse many lines, skipping blanks/comments and exact duplicates (same
/// `stable_id`), preserving first-seen order. Duplicates must not be scanned,
/// exported or counted twice (T5).
pub fn parse_bridge_lines<'a, I>(lines: I) -> Vec<Bridge>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut seen = HashSet::new();
    lines
        .into_iter()
        .filter_map(parse_bridge_line)
        .filter(|b| seen.insert(b.id.clone()))
        .collect()
}

/// Normalize a pasted line: strip BOM/bidi/zero-width marks, convert
/// Persian/Arabic-Indic digits and fullwidth punctuation to ASCII, drop
/// Telegram backticks, collapse tabs, drop blank/comment lines and strip a
/// leading `Bridge ` prefix.
fn normalize_line(line: &str) -> Option<String> {
    let mut out = String::with_capacity(line.len());
    for ch in line.chars() {
        match ch {
            // BOM, zero-width and bidi controls (U+200B–U+200F, U+202A–U+202E,
            // U+2066–U+2069), soft hyphen: invisible paste artifacts, drop them.
            '\u{feff}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
            | '\u{00ad}' => {}
            // Persian digits ۰-۹ and Arabic-Indic digits ٠-٩.
            '\u{06f0}'..='\u{06f9}' => out.push(char::from_digit(ch as u32 - 0x06f0, 10).unwrap()),
            '\u{0660}'..='\u{0669}' => out.push(char::from_digit(ch as u32 - 0x0660, 10).unwrap()),
            '\u{ff1a}' => out.push(':'), // fullwidth colon
            '\u{ff1d}' => out.push('='), // fullwidth equals
            '\t' | '\u{00a0}' => out.push(' '),
            // Telegram code formatting around pasted lines.
            '`' => {}
            _ => out.push(ch),
        }
    }
    let trimmed = out.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    // Strip repeated torrc prefixes (`Bridge Bridge …` from a double
    // paste) and re-check for a comment afterwards (`Bridge #…`), so
    // normalisation is idempotent: the stored raw line always re-parses
    // to the same bridge (property-found).
    let mut stripped = trimmed;
    while let Some(rest) = strip_bridge_prefix(stripped) {
        stripped = rest.trim_start();
    }
    if stripped.is_empty() || stripped.starts_with('#') {
        return None;
    }
    Some(stripped.to_string())
}

/// Strip a case-insensitive leading `Bridge ` token (torrc form).
fn strip_bridge_prefix(s: &str) -> Option<&str> {
    let head = s.get(..7)?;
    head.eq_ignore_ascii_case("Bridge ").then(|| &s[7..])
}

fn is_known_token(token: &str) -> bool {
    KNOWN_TRANSPORTS
        .iter()
        .any(|k| k.eq_ignore_ascii_case(token))
}

/// A token that can only be an endpoint: bracketed IPv6 or containing a colon.
/// (A bare word is a transport token, known or unknown — never vanilla.)
fn looks_like_endpoint(token: &str) -> bool {
    token.starts_with('[') || token.contains(':')
}

/// Parse an exact endpoint token. The whole token must be a valid IP and port;
/// no substring matching, no truncation.
fn parse_endpoint_token(token: &str) -> Option<Endpoint> {
    if let Some(rest) = token.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        let ip: Ipv6Addr = host.parse().ok()?;
        return Some(Endpoint {
            host: ip.to_string(),
            port: parse_port(port)?,
            is_ipv6: true,
        });
    }
    let (host, port) = token.rsplit_once(':')?;
    let ip: Ipv4Addr = host.parse().ok()?;
    Some(Endpoint {
        host: ip.to_string(),
        port: parse_port(port)?,
        is_ipv6: false,
    })
}

fn parse_port(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match s.parse::<u32>() {
        Ok(p) if (1..=65535).contains(&p) => Some(p as u16),
        _ => None,
    }
}

/// Collect `key=value` parameters (keys lowercased, values verbatim).
/// Duplicate keys are an invalid configuration, not last-wins.
fn extract_params(tokens: &[&str]) -> (BTreeMap<String, String>, Option<String>) {
    let mut params = BTreeMap::new();
    let mut error = None;
    for tok in tokens {
        let Some((key, value)) = tok.split_once('=') else {
            continue;
        };
        if key.is_empty()
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            continue;
        }
        let key = key.to_ascii_lowercase();
        if params.contains_key(&key) && error.is_none() {
            error = Some(format!("duplicate parameter: {key}"));
        }
        params.entry(key).or_insert_with(|| value.to_string());
    }
    (params, error)
}

/// Validate parameter values whose grammar is fixed by the transport spec.
fn validate_params(transport: &Transport, params: &BTreeMap<String, String>) -> Option<String> {
    if let Some(iat) = params.get("iat-mode") {
        if !matches!(iat.as_str(), "0" | "1" | "2") {
            return Some(format!("invalid iat-mode: {iat}"));
        }
    }
    if matches!(transport, Transport::Obfs4) {
        if let Some(cert) = params.get("cert") {
            let valid = !cert.is_empty()
                && cert
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
            if !valid {
                return Some("invalid obfs4 cert encoding".to_string());
            }
        }
    }
    None
}

/// The relay fingerprint: a standalone 40-hex-digit token, normalized to uppercase.
fn extract_fingerprint(tokens: &[&str]) -> Option<String> {
    tokens
        .iter()
        .find(|tok| tok.len() == 40 && tok.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|s| s.to_ascii_uppercase())
}

/// Build every real target of a fronted bridge the way the real client
/// connects (spec D5). Checked 2026-12-30 against official client docs:
/// snowflake client (url=broker, fronts=front domains, one chosen per
/// rendezvous; request Host stays the broker), meek-client (front= replaces
/// url host for DNS/TCP/TLS SNI, Host header keeps url host; lyrebird
/// meek_lite also supports `targets=url|front+front,url|front`), and
/// webtunnel (url=HTTP host/path, addr=TCP endpoint, servername=TLS SNI).
fn build_front_targets(
    transport: &Transport,
    params: &BTreeMap<String, String>,
) -> Vec<FrontTarget> {
    let url = params.get("url").and_then(|u| host_port_from_url(u));
    let mut targets = Vec::new();

    // meek_lite multi-target form: targets=<url>|<front>+<front>,<url>|<front>
    if let Some(groups) = params.get("targets") {
        for group in groups.split(',') {
            let Some((group_url, fronts)) = group.split_once('|') else {
                continue;
            };
            let Some((http_host, url_port)) = host_port_from_url(group_url) else {
                continue;
            };
            for front in fronts.split('+').map(str::trim).filter(|s| !s.is_empty()) {
                if let Some((connect_host, front_port)) = host_port_from_authority(front) {
                    targets.push(FrontTarget {
                        sni: connect_host.clone(),
                        connect_host,
                        port: front_port.or(url_port).unwrap_or(443),
                        http_host: http_host.clone(),
                    });
                }
            }
        }
        if !targets.is_empty() {
            return targets;
        }
    }

    match transport {
        Transport::Webtunnel => {
            if let Some((http_host, url_port)) = url {
                let (connect_host, addr_port) = params
                    .get("addr")
                    .and_then(|a| host_port_from_authority(a))
                    .unwrap_or_else(|| (http_host.clone(), None));
                let sni = params
                    .get("servername")
                    .or_else(|| params.get("sni-imitation"))
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| http_host.clone());
                targets.push(FrontTarget {
                    connect_host,
                    port: addr_port.or(url_port).unwrap_or(443),
                    sni,
                    http_host,
                });
            }
        }
        Transport::Dnstt => {
            // The resolver is the real target; domain= is the tunnel name,
            // never dialed. dot= port is honoured (D6), doh= is a URL.
            let resolver = params
                .get("doh")
                .and_then(|u| host_port_from_url(u))
                .or_else(|| params.get("dot").and_then(|d| host_port_from_authority(d)));
            if let Some((host, port)) = resolver {
                targets.push(FrontTarget {
                    connect_host: host.clone(),
                    port: port.unwrap_or(443),
                    sni: host.clone(),
                    http_host: host,
                });
            }
        }
        _ => {
            // snowflake / meek / meek_lite / meek-azure / conjure (and any
            // placeholder-endpoint line): every front is a connect+SNI
            // target; url= host is only the HTTP Host. Without fronts the
            // client connects to the url host directly.
            let fronts: Vec<&str> = params
                .get("fronts")
                .map(|f| f.split(',').collect())
                .unwrap_or_default();
            let mut front_list: Vec<&str> = fronts
                .into_iter()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            if let Some(front) = params.get("front") {
                let front = front.trim();
                if !front.is_empty() && !front_list.contains(&front) {
                    front_list.push(front);
                }
            }
            if let Some((http_host, url_port)) = url {
                if front_list.is_empty() {
                    targets.push(FrontTarget {
                        connect_host: http_host.clone(),
                        port: url_port.unwrap_or(443),
                        sni: http_host.clone(),
                        http_host,
                    });
                } else {
                    for front in front_list {
                        if let Some((connect_host, front_port)) = host_port_from_authority(front) {
                            targets.push(FrontTarget {
                                sni: connect_host.clone(),
                                connect_host,
                                port: front_port.or(url_port).unwrap_or(443),
                                http_host: http_host.clone(),
                            });
                        }
                    }
                }
            } else {
                // Fronts without url=: still probe the fronts themselves.
                for front in front_list {
                    if let Some((connect_host, front_port)) = host_port_from_authority(front) {
                        targets.push(FrontTarget {
                            sni: connect_host.clone(),
                            http_host: connect_host.clone(),
                            connect_host,
                            port: front_port.unwrap_or(443),
                        });
                    }
                }
            }
        }
    }
    targets
}

/// Host and optional explicit port from a URL authority.
fn host_port_from_url(url: &str) -> Option<(String, Option<u16>)> {
    let s = url.trim();
    let after_scheme = s.split_once("://").map(|(_, rest)| rest).unwrap_or(s);
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or(after_scheme);
    let authority = authority
        .rsplit_once('@')
        .map(|(_, rest)| rest)
        .unwrap_or(authority);
    host_port_from_authority(authority)
}

fn host_port_from_authority(authority: &str) -> Option<(String, Option<u16>)> {
    let authority = authority.trim();
    if authority.is_empty() {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = match tail.strip_prefix(':') {
            Some(p) => Some(parse_port(p)?),
            None if tail.is_empty() => None,
            None => return None,
        };
        return (!host.is_empty()).then(|| (host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => {
            parse_port(port).map(|p| (host.to_string(), Some(p)))
        }
        _ => Some((authority.to_string(), None)),
    }
}

/// Deterministic, dependency-free id (FNV-1a 64) over a canonical form that
/// case-normalizes only case-insensitive parts: the transport token, parameter
/// keys and the hex fingerprint. Parameter *values* (e.g. base64 `cert=`) keep
/// their case, so bridges differing only in cert case never collide (D21).
fn stable_id(normalized: &str) -> String {
    let canon = normalized
        .split_whitespace()
        .enumerate()
        .map(|(i, tok)| {
            if i == 0 && is_known_token(tok) {
                tok.to_ascii_lowercase()
            } else if tok.len() == 40 && tok.bytes().all(|b| b.is_ascii_hexdigit()) {
                tok.to_ascii_uppercase()
            } else if let Some((key, value)) = tok.split_once('=') {
                format!("{}={value}", key.to_ascii_lowercase())
            } else {
                tok.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");

    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in canon.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_blank_and_comment_lines() {
        assert!(parse_bridge_line("").is_none());
        assert!(parse_bridge_line("   ").is_none());
        assert!(parse_bridge_line("# a comment").is_none());
    }

    #[test]
    fn strips_utf8_bom_before_comment_and_data() {
        // A file with a UTF-8 BOM must not turn its first comment line into a phantom bridge.
        assert!(parse_bridge_line("\u{feff}# a comment").is_none());
        let b = parse_bridge_line("\u{feff}1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4")
            .unwrap();
        assert_eq!(b.endpoint.unwrap().port, 8080);
    }

    #[test]
    fn parses_vanilla_line() {
        let b = parse_bridge_line("1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4").unwrap();
        assert_eq!(b.transport, Transport::Vanilla);
        let ep = b.endpoint.unwrap();
        assert_eq!(ep.host, "1.2.3.4");
        assert_eq!(ep.port, 8080);
        assert!(!ep.is_ipv6);
        assert_eq!(
            b.fingerprint.as_deref(),
            Some("A7E7616C91B2FD83005B986A816EE9365F1360F4")
        );
        assert!(b.front_host.is_none());
    }

    #[test]
    fn strips_torrc_bridge_prefix() {
        let b = parse_bridge_line("Bridge 1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4")
            .unwrap();
        assert_eq!(b.transport, Transport::Vanilla);
        assert_eq!(b.endpoint.unwrap().port, 8080);
        assert!(!b.raw.to_ascii_lowercase().starts_with("bridge "));
    }

    #[test]
    fn parses_obfs4_with_params() {
        let line = "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 \
                    cert=wPwENUtgpTzI+6JzuF8fUdhnJu0gEtLQTutuTOgULnFs4G1rZtY1Byg38ra0mXMjwaovZA \
                    iat-mode=0";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::Obfs4);
        let ep = b.endpoint.unwrap();
        assert_eq!(ep.host, "5.102.61.223");
        assert_eq!(ep.port, 2133);
        assert_eq!(b.params.get("iat-mode").map(String::as_str), Some("0"));
        assert!(b.params.contains_key("cert"));
        assert!(b.front_host.is_none());
    }

    #[test]
    fn webtunnel_uses_url_host_and_placeholder_endpoint() {
        let line = "webtunnel [2001:db8:1d30:ff54:bba:de27:3861:ff8c]:443 \
                    0123456789ABCDEF0123456789ABCDEF01234567 \
                    url=https://rabbithole2.net/4kHLbQ ver=0.0.1";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::Webtunnel);
        assert!(b.transport.is_fronted());
        let ep = b.endpoint.unwrap();
        assert!(ep.is_ipv6);
        assert!(is_placeholder_host(&ep.host));
        assert_eq!(b.front_host.as_deref(), Some("rabbithole2.net"));
    }

    #[test]
    fn snowflake_fronts_are_connect_and_sni_url_is_http_host() {
        // D5 regression (rewrites the legacy test that encoded the bug):
        // the real client dials a front and sends it as SNI; url= host is
        // only the HTTP Host. Every front is a target, in order.
        let line = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
                    url=https://1098762253.rsc.cdn77.org/ fronts=foursquare.com,github.githubassets.com";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::Snowflake);
        assert_eq!(b.front_host.as_deref(), Some("foursquare.com"));
        assert_eq!(b.front_targets.len(), 2);
        assert_eq!(b.front_targets[0].connect_host, "foursquare.com");
        assert_eq!(b.front_targets[0].sni, "foursquare.com");
        assert_eq!(b.front_targets[0].http_host, "1098762253.rsc.cdn77.org");
        assert_eq!(b.front_targets[0].port, 443);
        assert_eq!(b.front_targets[1].connect_host, "github.githubassets.com");
    }

    #[test]
    fn meek_lite_front_is_connect_and_sni_url_is_http_host() {
        // D5 regression (legacy test encoded url-over-front).
        let line = "meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE \
                    url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::MeekLite);
        assert_eq!(b.front_host.as_deref(), Some("ajax.aspnetcdn.com"));
        assert_eq!(b.front_targets.len(), 1);
        assert_eq!(b.front_targets[0].sni, "ajax.aspnetcdn.com");
        assert_eq!(b.front_targets[0].http_host, "meek.azureedge.net");
    }

    #[test]
    fn meek_targets_groups_expand_to_every_front() {
        // lyrebird meek_lite targets=url|front+front,url|front (D5).
        let line = "meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE \
                    targets=https://a.example.net|front1.example+front2.example,https://b.example.net:8443|front3.example";
        let b = parse_bridge_line(line).unwrap();
        let got: Vec<(&str, &str, u16)> = b
            .front_targets
            .iter()
            .map(|t| (t.connect_host.as_str(), t.http_host.as_str(), t.port))
            .collect();
        assert_eq!(
            got,
            vec![
                ("front1.example", "a.example.net", 443),
                ("front2.example", "a.example.net", 443),
                ("front3.example", "b.example.net", 8443),
            ]
        );
    }

    #[test]
    fn webtunnel_addr_and_servername_split_from_url_host() {
        // D5: addr= is the TCP endpoint, servername= the SNI, url= the
        // HTTP host — three different values, none conflated.
        let line = "webtunnel [2001:db8::1]:443 \
                    0123456789ABCDEF0123456789ABCDEF01234567 \
                    url=https://hidden.example.net:8443/path addr=203.0.113.9:443 \
                    servername=allowed.example ver=0.0.1";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.front_targets.len(), 1);
        let t = &b.front_targets[0];
        assert_eq!(t.connect_host, "203.0.113.9");
        assert_eq!(t.port, 443);
        assert_eq!(t.sni, "allowed.example");
        assert_eq!(t.http_host, "hidden.example.net");
    }

    #[test]
    fn conjure_fronts_are_connect_targets_url_is_http_host() {
        let line = "conjure 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
                    url=https://registration.refraction.network/api \
                    fronts=cdn.sstatic.net,assets.cloud.censys.io transport=min";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::Conjure);
        assert_eq!(b.front_host.as_deref(), Some("cdn.sstatic.net"));
        assert_eq!(b.front_targets.len(), 2);
        assert_eq!(
            b.front_targets[0].http_host,
            "registration.refraction.network"
        );
        assert_eq!(b.params.get("transport").map(String::as_str), Some("min"));
    }

    #[test]
    fn dnstt_uses_doh_resolver_host() {
        let line = "dnstt 192.0.2.4:1 A998F319AABBCCDDEEFF00112233445566778899AA \
                    doh=https://dns.google/dns-query pubkey=2411deadbeef domain=t.ruhnama.net";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.transport, Transport::Dnstt);
        assert_eq!(b.front_host.as_deref(), Some("dns.google"));
    }

    #[test]
    fn dnstt_dot_keeps_port() {
        // D6 regression: the dot= port must be honoured, not dropped/forcing 443.
        let line = "dnstt 192.0.2.4:1 A998F319AABBCCDDEEFF00112233445566778899AA \
                    dot=dns.example:853 pubkey=2411deadbeef domain=t.example.net";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.front_host.as_deref(), Some("dns.example"));
        assert_eq!(b.front_port, Some(853));
    }

    #[test]
    fn webtunnel_url_port_is_kept() {
        // D6 regression: an explicit url= port must not be forced to 443.
        let line = "webtunnel [2001:db8::1]:443 \
                    0123456789ABCDEF0123456789ABCDEF01234567 \
                    url=https://example.net:8443/path ver=0.0.1";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.front_host.as_deref(), Some("example.net"));
        assert_eq!(b.front_port, Some(8443));
    }

    #[test]
    fn fronts_only_keeps_every_entry() {
        // D5: no front is dropped; the probe tries each one.
        let line = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
                    fronts=cdn.example.com,backup.example.com";
        let b = parse_bridge_line(line).unwrap();
        assert_eq!(b.front_host.as_deref(), Some("cdn.example.com"));
        assert_eq!(b.front_targets.len(), 2);
        assert_eq!(b.front_targets[1].connect_host, "backup.example.com");
    }

    #[test]
    fn stable_id_is_whitespace_and_case_insensitive() {
        let a = parse_bridge_line(
            "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=AbC iat-mode=0",
        )
        .unwrap();
        let b = parse_bridge_line("OBFS4   5.102.61.223:2133   03fb5af28a45562076ca5520ccaf05d7f15330e8   cert=AbC   iat-mode=0").unwrap();
        assert_eq!(a.id, b.id);
    }

    #[test]
    fn stable_id_preserves_cert_case() {
        // D21 regression: base64 cert= is case-sensitive; differing only in cert
        // case must not collide into one identity.
        let a = parse_bridge_line(
            "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=AbC iat-mode=0",
        )
        .unwrap();
        let b = parse_bridge_line(
            "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=aBc iat-mode=0",
        )
        .unwrap();
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn unknown_transport_is_preserved_not_vanilla() {
        // D7 regression.
        let b = parse_bridge_line("fancypt 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4")
            .unwrap();
        assert_eq!(b.transport, Transport::Unknown("fancypt".to_string()));
        assert_eq!(b.endpoint.unwrap().host, "1.2.3.4");
        let garbage = parse_bridge_line("hello").unwrap();
        assert!(matches!(garbage.transport, Transport::Unknown(_)));
    }

    #[test]
    fn meek_azure_alias_is_recognized() {
        // D15: meek_azure must not fall through to vanilla.
        let b = parse_bridge_line(
            "meek_azure 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE \
             url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com",
        )
        .unwrap();
        assert_eq!(b.transport, Transport::MeekAzure);
    }

    #[test]
    fn invalid_endpoints_are_rejected_not_truncated() {
        // D7/D14 regressions: no substring matching, no port truncation.
        for line in [
            "999.999.999.999:80 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "1234.5.6.7:80 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "1.2.3.4:443999 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "1.2.3.4:0 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "[:::]:443 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "[12345::]:443 A7E7616C91B2FD83005B986A816EE9365F1360F4",
            "obfs4 1.2.3.4:65536 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC",
        ] {
            let b = parse_bridge_line(line).unwrap();
            assert!(b.endpoint.is_none(), "{line}");
            assert!(b.invalid_reason.is_some(), "{line}");
        }
    }

    #[test]
    fn persian_and_telegram_pastes_normalize() {
        // D15: Persian digits, bidi marks, ZWNJ, fullwidth colon, backticks.
        let ascii = parse_bridge_line(
            "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=AbC iat-mode=0",
        )
        .unwrap();
        let pasted = parse_bridge_line(
            "`obfs4\u{200f} ۵.۱۰۲.۶۱.۲۲۳\u{ff1a}۲۱۳۳\u{200c} 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=AbC iat-mode=۰`",
        )
        .unwrap();
        assert_eq!(pasted.transport, Transport::Obfs4);
        assert_eq!(pasted.endpoint, ascii.endpoint);
        assert_eq!(pasted.id, ascii.id);
        assert!(pasted.invalid_reason.is_none());
    }

    #[test]
    fn invalid_iat_mode_and_duplicate_params_are_flagged() {
        let b = parse_bridge_line(
            "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC iat-mode=9",
        )
        .unwrap();
        assert!(b.invalid_reason.unwrap().contains("iat-mode"));
        let dup = parse_bridge_line(
            "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC cert=DeF",
        )
        .unwrap();
        assert!(dup.invalid_reason.unwrap().contains("duplicate"));
    }

    #[test]
    fn duplicate_lines_are_deduped() {
        // T5: exact duplicates are scanned/exported/counted once.
        let line = "1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4";
        let bridges = parse_bridge_lines([line, line, line]);
        assert_eq!(bridges.len(), 1);
    }
}
