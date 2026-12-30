//! Import and export of bridge lines in plain, torrc, and JSON formats, plus QR encoding.
//!
//! Every import funnels through the same parser as the rest of the app, so torrc `Bridge `
//! prefixes, comments, BOMs, and duplicates are handled consistently.

use serde::{Deserialize, Serialize};

use crate::model::Bridge;
use crate::parse::{parse_bridge_line, parse_bridge_lines};

/// Output format for [`export`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExportFormat {
    /// One bridge line per row.
    Plain,
    /// One `Bridge <line>` per row (torrc form).
    Torrc,
    /// A JSON object `{ "bridges": [ ... ] }` with full parsed metadata.
    Json,
}

#[derive(Serialize)]
struct ExportEnvelope<'a> {
    bridges: &'a [Bridge],
}

#[derive(Deserialize)]
struct ImportEnvelope {
    bridges: Vec<Bridge>,
}

/// Result of an export plus the warnings a caller should surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportReport {
    /// The rendered export text.
    pub text: String,
    /// Human-readable warnings (also embedded as a comment in torrc text).
    pub warnings: Vec<String>,
    /// T5: how many torrc lines were omitted because an earlier line
    /// shared the same non-fronted `addr:port` (Tor keeps only the last
    /// such `Bridge` line, so emitting both would silently drop one).
    pub omitted_addr_port_duplicates: usize,
}

/// Render bridge lines in the requested format.
///
/// T5: torrc export emits at most one line per non-fronted `addr:port`
/// (the last one, mirroring Tor, which keeps only the last `Bridge` line
/// sharing an `addr:port`), preceded by a `#` warning comment with the
/// omitted count when any line was collapsed. Fronted transports are
/// exempt — their endpoint is a shared documentation placeholder, so
/// distinct snowflake/meek/webtunnel lines legitimately share it and all
/// are kept. Plain and JSON export preserve every distinct line exactly
/// as given; use [`export_with_report`] to surface the warning count in
/// the UI/CLI instead of only inside the torrc text.
pub fn export(lines: &[String], format: ExportFormat) -> String {
    export_with_report(lines, format).text
}

/// [`export`] plus structured warnings (T5 collapse count for torrc).
pub fn export_with_report(lines: &[String], format: ExportFormat) -> ExportReport {
    match format {
        ExportFormat::Plain => ExportReport {
            text: lines.join("\n"),
            warnings: Vec::new(),
            omitted_addr_port_duplicates: 0,
        },
        ExportFormat::Torrc => export_torrc(lines),
        ExportFormat::Json => {
            let bridges: Vec<Bridge> = lines.iter().filter_map(|l| parse_bridge_line(l)).collect();
            ExportReport {
                text: serde_json::to_string_pretty(&ExportEnvelope { bridges: &bridges })
                    .unwrap_or_default(),
                warnings: Vec::new(),
                omitted_addr_port_duplicates: 0,
            }
        }
    }
}

/// Torrc rendering with T5 `addr:port` collapse (see [`export`]).
fn export_torrc(lines: &[String]) -> ExportReport {
    use std::collections::HashMap;

    // Last index per non-fronted addr:port — Tor keeps the last Bridge
    // line for an addr:port, so earlier distinct lines at the same
    // addr:port (different cert/fingerprint/transport) would be silently
    // ignored by Tor; omit them here and say how many. Unparseable lines
    // and fronted placeholder endpoints are never collapsed.
    let mut last_at_addr_port: HashMap<(String, u16), usize> = HashMap::new();
    for (index, line) in lines.iter().enumerate() {
        if let Some(key) = torrc_collapse_key(line) {
            last_at_addr_port.insert(key, index);
        }
    }
    let mut omitted = 0usize;
    let mut rows: Vec<String> = Vec::with_capacity(lines.len());
    for (index, line) in lines.iter().enumerate() {
        if let Some(key) = torrc_collapse_key(line) {
            if last_at_addr_port.get(&key) != Some(&index) {
                omitted += 1;
                continue;
            }
        }
        rows.push(format!("Bridge {line}"));
    }
    let mut warnings = Vec::new();
    if omitted > 0 {
        let warning = format!(
            "{omitted} duplicate addr:port bridge line(s) omitted: Tor keeps only \
             the last Bridge line per addr:port; the omitted line(s) remain in \
             plain/JSON export"
        );
        rows.insert(0, format!("# BridgeHop warning: {warning}"));
        warnings.push(warning);
    }
    ExportReport {
        text: rows.join("\n"),
        warnings,
        omitted_addr_port_duplicates: omitted,
    }
}

/// T5 collapse key for a line: its endpoint `addr:port` for non-fronted
/// transports. Fronted lines (shared placeholder endpoint) and lines that
/// do not parse to an endpoint have no key and are always kept.
fn torrc_collapse_key(line: &str) -> Option<(String, u16)> {
    let bridge = parse_bridge_line(line)?;
    if bridge.transport.is_fronted() {
        return None;
    }
    let endpoint = bridge.endpoint?;
    Some((endpoint.host, endpoint.port))
}

/// Parse bridges from arbitrary imported text: JSON (from a previous export) or plain/torrc lines.
pub fn import(text: &str) -> Vec<Bridge> {
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Some(raws) = import_json(trimmed) {
            return parse_bridge_lines(raws.iter().map(String::as_str));
        }
    }
    // Normalize line endings before splitting. `str::lines()` only splits on `\n`/`\r\n`, so a
    // file saved with bare CR (or mixed) endings would collapse many bridges into a single line
    // and only the first would be parsed — exactly the "only a few got scanned" symptom.
    let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
    parse_bridge_lines(normalized.lines())
}

fn import_json(text: &str) -> Option<Vec<String>> {
    if let Ok(env) = serde_json::from_str::<ImportEnvelope>(text) {
        return Some(env.bridges.into_iter().map(|b| b.raw).collect());
    }
    if let Ok(bridges) = serde_json::from_str::<Vec<Bridge>>(text) {
        return Some(bridges.into_iter().map(|b| b.raw).collect());
    }
    if let Ok(raws) = serde_json::from_str::<Vec<String>>(text) {
        return Some(raws);
    }
    None
}

/// Render `text` as a scalable QR code (SVG string). Fails if the text is too large for a QR code.
#[cfg(feature = "qr")]
pub fn qr_svg(text: &str) -> crate::Result<String> {
    use qrcode::render::svg;
    use qrcode::QrCode;

    let code = QrCode::new(text.as_bytes())
        .map_err(|e| crate::Error::Other(format!("could not build QR code: {e}")))?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .build();
    Ok(image)
}

/// Encode a bridge line as a SlipNet `slipnet://` config URI for import into SlipNet
/// (<https://github.com/anonvector/SlipNet>). Returns `None` if the line doesn't parse.
///
/// SlipNet's "Tor" profiles are the `snowflake` tunnel type carrying the bridge in a
/// `torBridgeLines` field; transport is auto-detected from the line prefix. The wire format is
/// `slipnet://` + base64 of a `28|`-pipe-delimited v28 profile (mirrors SlipNet's `ConfigExporter`).
/// SlipNet's importer requires a non-blank domain and at least one resolver even for Tor profiles,
/// so inert placeholders are supplied; the Tor tunnel ignores them at runtime.
pub fn to_slipnet_uri(line: &str) -> Option<String> {
    let bridge = parse_bridge_line(line)?;
    Some(build_slipnet_uri(&bridge))
}

fn build_slipnet_uri(bridge: &Bridge) -> String {
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    // "|" delimits fields, so strip it from any free-text values.
    let sanitize = |s: &str| s.replace('|', "");
    let name = match &bridge.endpoint {
        Some(ep) => sanitize(&format!("{} {}", bridge.transport.token(), ep.host)),
        None => sanitize(&format!("{} bridge", bridge.transport.token())),
    };
    let bridge_b64 = STANDARD.encode(bridge.raw.as_bytes());

    // SlipNet ConfigExporter v28 field order. Only name (3), torBridgeLines (27), and the inert
    // domain/resolver placeholders (4/5) vary; everything else is the ServerProfile default.
    let fields: Vec<String> = vec![
        "28".into(),           // 1  version
        "snowflake".into(),    // 2  tunnelType (displayed as "Tor")
        name,                  // 3  name
        "tor".into(),          // 4  domain (placeholder; ignored for Tor)
        "1.1.1.1:53:0".into(), // 5  resolvers host:port:auth (placeholder; ignored for Tor)
        "0".into(),            // 6  authoritativeMode
        "5000".into(),         // 7  keepAliveInterval
        "bbr".into(),          // 8  congestionControl
        "1080".into(),         // 9  tcpListenPort
        "127.0.0.1".into(),    // 10 tcpListenHost
        "0".into(),            // 11 gsoEnabled
        "".into(),             // 12 dnsttPublicKey
        "".into(),             // 13 socksUsername
        "".into(),             // 14 socksPassword
        "0".into(),            // 15 sshEnabled
        "".into(),             // 16 sshUsername
        "".into(),             // 17 sshPassword
        "22".into(),           // 18 sshPort
        "0".into(),            // 19 (reserved)
        "127.0.0.1".into(),    // 20 sshHost
        "0".into(),            // 21 (reserved: useServerDns)
        "".into(),             // 22 dohUrl
        "udp".into(),          // 23 dnsTransport
        "password".into(),     // 24 sshAuthType
        "".into(),             // 25 sshPrivateKey (b64)
        "".into(),             // 26 sshKeyPassphrase (b64)
        bridge_b64,            // 27 torBridgeLines (b64) — the bridge
        "0".into(),            // 28 dnsttAuthoritative
        "443".into(),          // 29 naivePort
        "".into(),             // 30 naiveUsername
        "".into(),             // 31 naivePassword (b64)
        "0".into(),            // 32 isLocked
        "".into(),             // 33 lockPasswordHash
        "0".into(),            // 34 expirationDate
        "0".into(),            // 35 allowSharing
        "".into(),             // 36 boundDeviceId
        "0".into(),            // 37 hideResolvers
        "".into(),             // 38 hiddenResolvers
        "0".into(),            // 39 noizdnsStealth
        "0".into(),            // 40 dnsPayloadSize
        "1080".into(),         // 41 socks5ServerPort
        "0".into(),            // 42 vaydnsDnsttCompat
        "txt".into(),          // 43 vaydnsRecordType
        "101".into(),          // 44 vaydnsMaxQnameLen
        "0.0".into(),          // 45 vaydnsRps
        "0".into(),            // 46 vaydnsIdleTimeout
        "0".into(),            // 47 vaydnsKeepalive
        "0".into(),            // 48 vaydnsUdpTimeout
        "0".into(),            // 49 vaydnsMaxNumLabels
        "0".into(),            // 50 vaydnsClientIdSize
        "0".into(),            // 51 sshTlsEnabled
        "".into(),             // 52 sshTlsSni
        "".into(),             // 53 sshHttpProxyHost
        "8080".into(),         // 54 sshHttpProxyPort
        "".into(),             // 55 sshHttpProxyCustomHost
        "0".into(),            // 56 sshWsEnabled
        "/".into(),            // 57 sshWsPath
        "1".into(),            // 58 sshWsUseTls
        "".into(),             // 59 sshWsCustomHost
        "".into(),             // 60 sshPayload (b64)
        "roundrobin".into(),   // 61 resolverMode
        "3".into(),            // 62 rrSpreadCount
        "".into(),             // 63 vlessUuid
        "tls".into(),          // 64 vlessSecurity
        "ws".into(),           // 65 vlessTransport
        "/".into(),            // 66 vlessWsPath
        "".into(),             // 67 cdnIp
        "443".into(),          // 68 cdnPort
        "1".into(),            // 69 sniFragmentEnabled
        "micro".into(),        // 70 sniFragmentStrategy
        "300".into(),          // 71 sniFragmentDelayMs
        "".into(),             // 72 (reserved: legacy SNI)
        "0".into(),            // 73 chPaddingEnabled
        "1".into(),            // 74 wsHeaderObfuscation
        "0".into(),            // 75 wsPaddingEnabled
        "8".into(),            // 76 sniSpoofTtl
        "".into(),             // 77 fakeDecoyHost
        "0".into(),            // 78 tcpMaxSeg
        "".into(),             // 79 vlessSni
    ];
    format!("slipnet://{}", STANDARD.encode(fields.join("|").as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str =
        "obfs4 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=abc iat-mode=0";

    #[test]
    fn plain_and_torrc_roundtrip() {
        let lines = vec![LINE.to_string()];
        let torrc = export(&lines, ExportFormat::Torrc);
        assert_eq!(torrc, format!("Bridge {LINE}"));
        // Importing the torrc form yields the same bridge back (prefix stripped).
        let back = import(&torrc);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].raw, LINE);
    }

    #[test]
    fn json_export_imports_back() {
        let lines = vec![LINE.to_string()];
        let json = export(&lines, ExportFormat::Json);
        assert!(json.contains("\"bridges\""));
        let back = import(&json);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].raw, LINE);
    }

    #[test]
    fn import_plain_lines_with_comments() {
        let text = "# a list\n1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4\n\n";
        let back = import(text);
        assert_eq!(back.len(), 1);
    }

    #[test]
    fn import_handles_cr_and_crlf_line_endings() {
        let fp = "A7E7616C91B2FD83005B986A816EE9365F1360F4";
        // Bare CR (old/odd editors) and CRLF must both split into separate bridges, not collapse.
        let cr = format!("1.1.1.1:443 {fp}\r2.2.2.2:443 {fp}\r3.3.3.3:443 {fp}");
        assert_eq!(import(&cr).len(), 3);
        let crlf = format!("1.1.1.1:443 {fp}\r\n2.2.2.2:443 {fp}\r\n3.3.3.3:443 {fp}");
        assert_eq!(import(&crlf).len(), 3);
    }

    #[test]
    fn slipnet_uri_has_v28_tor_layout() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;

        let uri = to_slipnet_uri(LINE).unwrap();
        assert!(uri.starts_with("slipnet://"));
        let decoded =
            String::from_utf8(STANDARD.decode(&uri["slipnet://".len()..]).unwrap()).unwrap();
        let fields: Vec<&str> = decoded.split('|').collect();
        assert_eq!(fields.len(), 79, "v28 profile must have 79 fields");
        assert_eq!(fields[0], "28");
        assert_eq!(fields[1], "snowflake"); // SlipNet's Tor tunnel type
        assert!(
            !fields[3].is_empty(),
            "importer requires a non-blank domain"
        );
        assert!(!fields[4].is_empty(), "importer requires a resolver");
        // Field 27 (index 26) carries the base64 bridge line.
        let back = String::from_utf8(STANDARD.decode(fields[26]).unwrap()).unwrap();
        assert_eq!(back, LINE);
    }

    #[cfg(feature = "qr")]
    #[test]
    fn qr_svg_produces_svg() {
        let svg = qr_svg(LINE).unwrap();
        assert!(svg.contains("<svg"));
    }

    #[test]
    fn torrc_export_collapses_same_addr_port_keeping_last() {
        // T5: Tor keeps only the last Bridge line per addr:port, so torrc
        // export must emit one per addr:port with a warning count, while
        // plain/JSON preserve every distinct line.
        let fp = "A7E7616C91B2FD83005B986A816EE9365F1360F4";
        let lines = vec![
            format!("obfs4 1.2.3.4:443 {fp} cert=AAA iat-mode=0"),
            format!("obfs4 5.6.7.8:443 {fp} cert=BBB iat-mode=0"),
            // Same addr:port as the first, different cert: Tor would keep
            // only this one.
            format!("obfs4 1.2.3.4:443 {fp} cert=CCC iat-mode=1"),
            // Same addr, different port: distinct, kept.
            format!("obfs4 1.2.3.4:8443 {fp} cert=DDD iat-mode=0"),
        ];
        let report = export_with_report(&lines, ExportFormat::Torrc);
        assert_eq!(report.omitted_addr_port_duplicates, 1);
        assert_eq!(report.warnings.len(), 1);
        assert!(
            report.warnings[0].contains("1 duplicate"),
            "{}",
            report.warnings[0]
        );
        let bridge_rows: Vec<&str> = report
            .text
            .lines()
            .filter(|l| l.starts_with("Bridge "))
            .collect();
        assert_eq!(bridge_rows.len(), 3, "{}", report.text);
        assert!(
            report.text.contains("cert=CCC"),
            "last wins: {}",
            report.text
        );
        assert!(!report.text.contains("cert=AAA"), "{}", report.text);
        assert!(report.text.contains("cert=BBB"));
        assert!(report.text.contains("cert=DDD"));
        assert!(
            report.text.starts_with("# BridgeHop warning: 1 duplicate"),
            "{}",
            report.text
        );
        // The plain export() API carries the same collapse + warning.
        assert_eq!(export(&lines, ExportFormat::Torrc), report.text);
        // Distinct lines are preserved elsewhere.
        let plain = export_with_report(&lines, ExportFormat::Plain);
        assert_eq!(plain.omitted_addr_port_duplicates, 0);
        assert_eq!(plain.text.lines().count(), 4);
        assert!(plain.text.contains("cert=AAA") && plain.text.contains("cert=CCC"));
        let json = export_with_report(&lines, ExportFormat::Json);
        assert_eq!(json.omitted_addr_port_duplicates, 0);
        assert_eq!(import(&json.text).len(), 4);
        // Importing the collapsed torrc yields exactly the kept bridges.
        assert_eq!(import(&report.text).len(), 3);
    }

    #[test]
    fn torrc_export_keeps_fronted_placeholder_duplicates() {
        // T5 exemption: fronted lines share a documentation placeholder
        // addr:port by design; collapsing them would destroy the list.
        let fp = "2B280B23E1107BB62ABFC40DDCC8824814F80A72";
        let lines = vec![
            format!(
                "snowflake 192.0.2.3:80 {fp} url=https://broker-a.example/ fronts=front-a.example"
            ),
            format!(
                "snowflake 192.0.2.3:80 {fp} url=https://broker-b.example/ fronts=front-b.example"
            ),
            format!("webtunnel [2001:db8::1]:443 {fp} url=https://wt-a.example/"),
            format!("webtunnel [2001:db8::1]:443 {fp} url=https://wt-b.example/"),
        ];
        let report = export_with_report(&lines, ExportFormat::Torrc);
        assert_eq!(report.omitted_addr_port_duplicates, 0);
        assert!(report.warnings.is_empty());
        assert_eq!(report.text.lines().count(), 4);
        assert!(!report.text.contains("warning"));
    }

    #[test]
    fn torrc_export_without_duplicates_has_no_warning() {
        let lines = vec![LINE.to_string()];
        let report = export_with_report(&lines, ExportFormat::Torrc);
        assert_eq!(report.omitted_addr_port_duplicates, 0);
        assert_eq!(report.text, format!("Bridge {LINE}"));
    }
}
