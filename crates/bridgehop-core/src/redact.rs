//! Redaction for diagnostics, logs and shared reports (spec T14).
//!
//! Every item of a server-name/front list, every URL and every secret path
//! is redacted individually — not only whole strings — so a diagnostic can
//! keep its shape (how many fronts, which transport, which stage failed)
//! without leaking the values a censor could harvest. Explicit user exports
//! (plain/torrc/JSON/QR/SlipNet) are *not* redacted: sharing a bridge is the
//! user's explicit action.

/// Parameter keys whose values must never appear in diagnostics.
const SENSITIVE_KEYS: &[&str] = &[
    "cert",
    "pubkey",
    "url",
    "front",
    "fronts",
    "targets",
    "servername",
    "sni-imitation",
    "utls-authority",
    "addr",
    "domain",
    "doh",
    "dot",
    "ice",
    "fingerprint",
];

/// Redact one bridge line, preserving transport, parameter keys, list
/// lengths and non-sensitive parameters (`iat-mode`, `ver`, …).
pub fn redact_bridge_line(line: &str) -> String {
    line.split_whitespace()
        .map(redact_token)
        .collect::<Vec<_>>()
        .join(" ")
}

fn redact_token(token: &str) -> String {
    if let Some((key, value)) = token.split_once('=') {
        let lower = key.to_ascii_lowercase();
        if SENSITIVE_KEYS.contains(&lower.as_str()) {
            return format!("{key}={}", redact_value(&lower, value));
        }
        return token.to_string();
    }
    if token.len() == 40 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return format!("{}…{}", &token[..4], &token[36..]);
    }
    if let Some(masked) = mask_endpoint(token) {
        return masked;
    }
    token.to_string()
}

fn redact_value(key: &str, value: &str) -> String {
    match key {
        // Keep the number of fronts/targets, redact every item (T14).
        "fronts" | "ice" => value
            .split(',')
            .map(|_| "[redacted]")
            .collect::<Vec<_>>()
            .join(","),
        "targets" => value
            .split(',')
            .map(|group| match group.split_once('|') {
                Some((url, fronts)) => format!(
                    "{}|{}",
                    redact_value("url", url),
                    fronts
                        .split('+')
                        .map(|_| "[redacted]")
                        .collect::<Vec<_>>()
                        .join("+")
                ),
                None => "[redacted]".to_string(),
            })
            .collect::<Vec<_>>()
            .join(","),
        "url" | "doh" => match value.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://[redacted]"),
            None => "[redacted]".to_string(),
        },
        _ => "[redacted]".to_string(),
    }
}

/// Mask an `IPv4:port` / `[IPv6]:port` endpoint token, keeping the first
/// octet/group and the port for shape.
fn mask_endpoint(token: &str) -> Option<String> {
    if let Some(rest) = token.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.parse::<std::net::Ipv6Addr>().is_ok() {
            let first = host.split(':').next().unwrap_or("");
            return Some(format!("[{first}:…]{tail}"));
        }
        return None;
    }
    let (host, port) = token.rsplit_once(':')?;
    if host.parse::<std::net::Ipv4Addr>().is_ok() && port.bytes().all(|b| b.is_ascii_digit()) {
        let first = host.split('.').next().unwrap_or("");
        return Some(format!("{first}.x.x.x:{port}"));
    }
    None
}

/// Redact free-form diagnostic text: embedded bridge parameters, URLs, IP
/// addresses, fingerprints and filesystem paths.
pub fn redact_text(text: &str) -> String {
    text.split_whitespace()
        .map(|word| {
            let trimmed = word.trim_matches(|c: char| matches!(c, '(' | ')' | ',' | ';'));
            let prefix_len = word.len() - word.trim_start_matches(['(', '[']).len();
            let (prefix, rest) = word.split_at(prefix_len.min(word.len()));
            let suffix_len = rest.len() - rest.trim_end_matches([')', ']', ',', ';']).len();
            let (core, suffix) = rest.split_at(rest.len() - suffix_len);
            let _ = trimmed;
            format!("{prefix}{}{suffix}", redact_word(core))
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn is_windows_path(s: &str) -> bool {
    let b = s.as_bytes();
    // Drive path with either separator: C:\… or C:/…
    (b.len() > 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/'))
        // UNC path: \\server\share\…
        || s.starts_with("\\\\")
}

fn redact_word(word: &str) -> String {
    if word.contains("://") {
        return match word.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://[redacted]"),
            None => word.to_string(),
        };
    }
    // KEY="C:\…\control_auth_cookie" (PROTOCOLINFO shape): the value is a
    // path even when the key is not in SENSITIVE_KEYS.
    if let Some((key, value)) = word.split_once('=') {
        let value = value.trim_matches('"');
        if is_windows_path(value) || value.starts_with('/') {
            return format!("{key}=[path]");
        }
    }
    if word.starts_with('/')
        || word.starts_with("~/")
        || is_windows_path(word)
        // Tail of a spaced Windows path split by whitespace
        // (C:\Users\John Doe\pt.exe -> "Doe\pt.exe"): any backslash in a
        // diagnostic word is path-shaped; bridge params never contain one.
        || word.contains('\\')
    {
        return "[path]".to_string();
    }
    redact_token(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snowflake_fronts_and_url_redacted_item_by_item() {
        // T14: every front item and the url host/path disappear; the shape
        // (2 fronts) survives.
        let line = "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
                    url=https://broker-secret.example/secret-path \
                    fronts=front-a.example,front-b.example ice=stun:stun.example:3478";
        let out = redact_bridge_line(line);
        for leaked in [
            "broker-secret",
            "secret-path",
            "front-a",
            "front-b",
            "stun.example",
            "2B280B23E1107BB62ABFC40DDCC8824814F80A72",
        ] {
            assert!(!out.contains(leaked), "{leaked} leaked in {out}");
        }
        assert!(out.contains("fronts=[redacted],[redacted]"), "{out}");
        assert!(out.contains("url=https://[redacted]"), "{out}");
        assert!(out.starts_with("snowflake 192.x.x.x:80 2B28…0A72"), "{out}");
    }

    #[test]
    fn webtunnel_and_obfs4_secrets_redacted() {
        let wt = redact_bridge_line(
            "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 \
             url=https://hidden.example/secret addr=203.0.113.9:443 \
             servername=allowed.example ver=0.0.1",
        );
        for leaked in ["hidden.example", "secret", "203.0.113.9", "allowed.example"] {
            assert!(!wt.contains(leaked), "{leaked} leaked in {wt}");
        }
        assert!(wt.contains("ver=0.0.1"), "{wt}");

        let obfs4 = redact_bridge_line(
            "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 \
             cert=AbCdEfSecret iat-mode=0",
        );
        assert!(!obfs4.contains("AbCdEfSecret"), "{obfs4}");
        assert!(!obfs4.contains("5.102.61.223"), "{obfs4}");
        assert!(obfs4.contains("cert=[redacted] iat-mode=0"), "{obfs4}");
    }

    #[test]
    fn diagnostic_text_redacts_paths_ips_and_urls() {
        let out = redact_text(
            "connect to 203.0.113.9:443 failed via https://front.example/x \
             state /home/user/.local/share/bridgehop/pt fingerprint \
             2B280B23E1107BB62ABFC40DDCC8824814F80A72",
        );
        for leaked in ["203.0.113.9", "front.example", "/home/user"] {
            assert!(!out.contains(leaked), "{leaked} leaked in {out}");
        }
        assert!(out.contains("[path]"), "{out}");

        // Windows path shapes (T14): drive with either separator, UNC,
        // quoted KEY="…" value, and the tail of a spaced path.
        let out = redact_text(
            "cookie C:/Users/secret-name/control_auth_cookie unc \
             \\\\server\\share\\secret COOKIEFILE=\"C:\\Users\\secret-name\\cookie\" \
             spaced C:\\Users\\John Doe\\pt.exe end",
        );
        for leaked in ["secret-name", "server", "share", "John", "Doe", "pt.exe"] {
            assert!(!out.contains(leaked), "{leaked} leaked in {out}");
        }
        assert!(out.contains("COOKIEFILE=[path]"), "{out}");
    }
}
