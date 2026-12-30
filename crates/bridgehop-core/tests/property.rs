//! Deterministic seeded property / fuzz-style tests (SPEC §15).
//!
//! Zero new dependencies: a hand-rolled xorshift64* PRNG with fixed seeds
//! drives arbitrary-input, mutational and structured generators over the
//! public parsers — bridge lines, the importer/normaliser (Persian digits,
//! bidi marks), JSON import and Tor control-reply parsing. PT IPC message
//! parsing and SOCKS reply parsing live behind the `deep-verify` feature
//! with private parsers, so their property tests are `#[cfg(test)]` modules
//! inside `src/scan/deep/pt.rs` and `src/scan/deep/socks.rs` (run with
//! `--all-features`).
//!
//! Properties asserted: parsers never panic on arbitrary strings or on
//! lossy-decoded arbitrary bytes (invalid UTF-8 can never reach a `&str`
//! parser, so it is exercised through `String::from_utf8_lossy`, the same
//! boundary paste/import code crosses), outputs stay bounded by input
//! size, and round-trips hold where the format has one. Every seed is a
//! constant: a failure reproduces byte-for-byte on every machine.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;

use bridgehop_core::io::{export, import, to_slipnet_uri, ExportFormat};
use bridgehop_core::model::{Bridge, Transport};
use bridgehop_core::parse::{parse_bridge_line, parse_bridge_lines};
use bridgehop_core::verify::control::{
    circuit_first_hop, hex, hmac_sha256, parse_bootstrap, parse_control_port_file, parse_kv_tokens,
    parse_orconn, parse_socks_listener, split_reply_line, unhex,
};

/// xorshift64* — same construction as `verify::ranking::Rng`, duplicated
/// here so the integration test needs no new dependency and no test-only
/// public API. Deterministic for a given seed on every platform.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in `0..n` (n > 0). Modulo bias is irrelevant for fuzzing.
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
    fn range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        lo + self.next_u64() % (hi_inclusive - lo + 1)
    }
    fn chance(&mut self, num: u32, den: u32) -> bool {
        self.below(den as usize) < num as usize
    }
    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len())]
    }
    fn byte(&mut self) -> u8 {
        self.next_u64() as u8
    }
    fn bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.below(max_len + 1);
        (0..len).map(|_| self.byte()).collect()
    }
    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

/// Character pool for arbitrary strings: ASCII structure characters,
/// controls, Persian/Arabic-Indic digits, bidi/zero-width marks, BOM,
/// fullwidth punctuation, RTL text and multi-byte characters whose
/// UTF-8 boundaries naive byte slicing would split.
const POOL: &str = "abzAZ09 :=.,/+-_#[]@|\\\"'<>!?*~`;$%\n\r\t\u{0}\
    ۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩\u{200b}\u{200c}\u{200f}\u{202a}\u{202e}\u{2066}\u{2069}\
    \u{feff}\u{00ad}\u{00a0}\u{ff1a}\u{ff1d}é€😀\u{301}سلام";

fn pool() -> &'static [char] {
    static POOL_CHARS: std::sync::OnceLock<Vec<char>> = std::sync::OnceLock::new();
    POOL_CHARS.get_or_init(|| POOL.chars().collect())
}

fn arbitrary_string(rng: &mut Rng, max_chars: usize) -> String {
    let len = rng.below(max_chars + 1);
    (0..len).map(|_| *rng.pick(pool())).collect()
}

const SEED_LINES: &[&str] = &[
    "obfs4 5.102.61.223:2133 03FB5AF28A45562076CA5520CCAF05D7F15330E8 cert=wPwENUtgpTzI+6JzuF8fUdhnJu0gEtLQTutuTOgULnFs4G1rZtY1Byg38ra0mXMjwaovZA iat-mode=0",
    "1.2.3.4:8080 A7E7616C91B2FD83005B986A816EE9365F1360F4",
    "[2001:db8::1]:443 A7E7616C91B2FD83005B986A816EE9365F1360F4",
    "webtunnel [2001:db8:1d30:ff54:bba:de27:3861:ff8c]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://rabbithole2.net/4kHLbQ ver=0.0.1",
    "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 url=https://1098762253.rsc.cdn77.org/ fronts=foursquare.com,github.githubassets.com",
    "meek_lite 192.0.2.20:80 97700DFE9F483596DDA6264C4D7DF7641E1E39CE url=https://meek.azureedge.net/ front=ajax.aspnetcdn.com",
    "dnstt 192.0.2.4:1 A998F319AABBCCDDEEFF00112233445566778899AA doh=https://dns.google/dns-query pubkey=2411deadbeef domain=t.ruhnama.net",
    "Bridge obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=ABCDEF iat-mode=1",
    "fancypt 1.2.3.4:443 A7E7616C91B2FD83005B986A816EE9365F1360F4",
];

/// Mutate a seed string: insert/delete/replace/duplicate/truncate chars.
fn mutate(rng: &mut Rng, seed: &str) -> String {
    let pool = pool();
    let mut chars: Vec<char> = seed.chars().collect();
    for _ in 0..rng.range(1, 8) {
        if chars.is_empty() {
            chars.push(*rng.pick(pool));
            continue;
        }
        let i = rng.below(chars.len());
        match rng.below(5) {
            0 => chars.insert(i, *rng.pick(pool)),
            1 => {
                chars.remove(i);
            }
            2 => chars[i] = *rng.pick(pool),
            3 => {
                let c = chars[i];
                chars.insert(i, c);
            }
            _ => chars.truncate(i),
        }
    }
    chars.into_iter().collect()
}

fn fingerprint(rng: &mut Rng) -> String {
    const HEX: &[u8] = b"0123456789abcdefABCDEF";
    (0..40).map(|_| *rng.pick(HEX) as char).collect()
}

fn ipv4(rng: &mut Rng) -> String {
    format!(
        "{}.{}.{}.{}",
        rng.below(256),
        rng.below(256),
        rng.below(256),
        rng.below(256)
    )
}

/// A structured, valid bridge line plus its fingerprint (uppercase form).
fn valid_line(rng: &mut Rng) -> (String, String) {
    let fp = fingerprint(rng);
    let ip = ipv4(rng);
    let port = rng.range(1, 65535);
    let line = match rng.below(7) {
        0 => format!("{ip}:{port} {fp}"),
        1 => format!(
            "obfs4 {ip}:{port} {fp} cert={} iat-mode={}",
            (0..rng.range(4, 40))
                .map(|_| *rng.pick(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") as char)
                .collect::<String>(),
            rng.below(3)
        ),
        2 => format!(
            "snowflake 192.0.2.3:80 {fp} url=https://broker{}.example.net/ fronts=front{}.example.com,backup{}.example.com",
            rng.below(1000),
            rng.below(1000),
            rng.below(1000)
        ),
        3 => format!(
            "webtunnel [2001:db8::{:x}]:443 {fp} url=https://host{}.example.net/path ver=0.0.1",
            rng.below(0xffff),
            rng.below(1000)
        ),
        4 => format!(
            "meek_lite 192.0.2.20:80 {fp} url=https://meek{}.example.net/ front=front{}.example.com",
            rng.below(1000),
            rng.below(1000)
        ),
        5 => format!(
            "dnstt 192.0.2.4:1 {fp} doh=https://dns{}.example.net/dns-query pubkey={:x} domain=t{}.example.net",
            rng.below(1000),
            rng.next_u64(),
            rng.below(1000)
        ),
        _ => format!("[2001:db8::{:x}]:{port} {fp}", rng.below(0xffff)),
    };
    (line, fp.to_ascii_uppercase())
}

/// Invariants every parsed bridge must satisfy, whatever the input was.
fn check_bridge_invariants(bridge: &Bridge, input_len: usize) {
    assert_eq!(bridge.id.len(), 16, "id must be 16 hex chars: {bridge:?}");
    assert!(
        bridge
            .id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "id must be lowercase hex: {}",
        bridge.id
    );
    assert!(
        bridge.raw.len() <= input_len,
        "normalised raw ({} B) must not exceed input ({input_len} B)",
        bridge.raw.len()
    );
    // Normalisation really removed the paste artifacts it promises to.
    for ch in bridge.raw.chars() {
        assert!(
            !matches!(ch,
                '\u{feff}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2066}'..='\u{2069}' | '\u{00ad}' | '\u{06f0}'..='\u{06f9}'
                | '\u{0660}'..='\u{0669}' | '\u{ff1a}' | '\u{ff1d}' | '`' | '\t' | '\u{00a0}'),
            "raw still contains un-normalised {ch:?}: {:?}",
            bridge.raw
        );
    }
    if let Some(ep) = &bridge.endpoint {
        assert!((1..=65535).contains(&ep.port));
        let ip: IpAddr = ep
            .host
            .parse()
            .unwrap_or_else(|_| panic!("endpoint host must be an IP: {}", ep.host));
        assert_eq!(ip.is_ipv6(), ep.is_ipv6);
    }
    if let Some(fp) = &bridge.fingerprint {
        assert_eq!(fp.len(), 40);
        assert!(fp
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase()));
    }
    for key in bridge.params.keys() {
        assert!(
            !key.is_empty()
                && key.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || b == b'-'
                    || b == b'_'),
            "param key not normalised: {key}"
        );
    }
    for target in &bridge.front_targets {
        assert_ne!(target.port, 0);
        assert!(!target.connect_host.is_empty());
    }
    // Compat fields mirror the first front target (never a different host).
    assert_eq!(
        bridge.front_host,
        bridge.front_targets.first().map(|t| t.connect_host.clone())
    );
    assert_eq!(
        bridge.front_port,
        bridge.front_targets.first().map(|t| t.port)
    );
    // Round-trip: the stored raw line re-parses to the identical bridge.
    // (This caught `Bridge Bridge …` / `Bridge #…` non-idempotence.)
    let reparsed = parse_bridge_line(&bridge.raw)
        .unwrap_or_else(|| panic!("raw must re-parse: {:?}", bridge.raw));
    assert_eq!(&reparsed, bridge, "raw round-trip changed the bridge");
}

#[test]
fn bridge_line_never_panics_on_arbitrary_strings() {
    let mut rng = Rng::new(0xB21D_6E01);
    for i in 0..15_000 {
        let input = arbitrary_string(&mut rng, 120);
        if let Some(bridge) = parse_bridge_line(&input) {
            check_bridge_invariants(&bridge, input.len());
        }
        // Deterministic: same input, same output (sampled).
        if i % 10 == 0 {
            assert_eq!(parse_bridge_line(&input), parse_bridge_line(&input));
        }
    }
}

#[test]
fn bridge_line_never_panics_on_arbitrary_bytes() {
    // Parsers take &str, so invalid UTF-8 is exercised at the lossy
    // boundary import/paste code crosses; valid UTF-8 is fed verbatim.
    let mut rng = Rng::new(0xB21D_6E02);
    let mut invalid = 0usize;
    for _ in 0..6_000 {
        let bytes = rng.bytes(200);
        match std::str::from_utf8(&bytes) {
            Ok(s) => {
                if let Some(bridge) = parse_bridge_line(s) {
                    check_bridge_invariants(&bridge, s.len());
                }
            }
            Err(_) => {
                invalid += 1;
                let lossy = String::from_utf8_lossy(&bytes);
                if let Some(bridge) = parse_bridge_line(&lossy) {
                    check_bridge_invariants(&bridge, lossy.len());
                }
                let _ = import(&lossy);
            }
        }
    }
    assert!(
        invalid > 1_000,
        "generator must hit invalid UTF-8: {invalid}"
    );
}

#[test]
fn bridge_line_mutational_fuzz_from_seed_corpus() {
    let mut rng = Rng::new(0xB21D_6E03);
    for _ in 0..8_000 {
        let seed = *rng.pick(SEED_LINES);
        let input = mutate(&mut rng, seed);
        if let Some(bridge) = parse_bridge_line(&input) {
            check_bridge_invariants(&bridge, input.len());
        }
        let _ = to_slipnet_uri(&input);
    }
}

#[test]
fn structured_valid_lines_round_trip() {
    let mut rng = Rng::new(0xB21D_6E04);
    for _ in 0..3_000 {
        let (line, fp) = valid_line(&mut rng);
        let bridge = parse_bridge_line(&line).expect("valid line parses");
        assert_eq!(bridge.fingerprint.as_deref(), Some(fp.as_str()), "{line}");
        assert!(bridge.endpoint.is_some(), "{line}");
        assert!(bridge.invalid_reason.is_none(), "{line}: {bridge:?}");
        check_bridge_invariants(&bridge, line.len());
        // torrc form and SlipNet form both derive from the same parse.
        let torrc = format!("Bridge {line}");
        assert_eq!(parse_bridge_line(&torrc).unwrap().id, bridge.id);
        let uri = to_slipnet_uri(&line).expect("valid line encodes");
        assert!(uri.starts_with("slipnet://"));
    }
}

#[test]
fn structured_invalid_endpoints_are_flagged_never_rewritten() {
    let mut rng = Rng::new(0xB21D_6E05);
    for _ in 0..2_000 {
        let fp = fingerprint(&mut rng);
        let line = match rng.below(4) {
            0 => format!(
                "{}.{}.{}.{}:{} {fp}",
                rng.range(256, 9999),
                rng.below(256),
                rng.below(256),
                rng.below(256),
                rng.range(1, 65535)
            ),
            1 => format!(
                "{}:{} {fp}",
                ipv4(&mut rng),
                rng.pick(&[0u64, 65536, 443999, 999999999])
            ),
            2 => format!(
                "obfs4 {}:{} {fp} cert=AbC",
                ipv4(&mut rng),
                rng.range(65536, 999999)
            ),
            _ => format!("[{}::]:443 {fp}", rng.range(0x10000, 0xfffff)),
        };
        let bridge = parse_bridge_line(&line).expect("invalid line is preserved");
        assert!(bridge.endpoint.is_none(), "{line}");
        assert!(bridge.invalid_reason.is_some(), "{line}");
        check_bridge_invariants(&bridge, line.len());
    }
}

/// Rewrite an ASCII line the way a Persian keyboard / Telegram paste
/// would: Persian or Arabic-Indic digits, fullwidth `:`/`=`, tabs/NBSP,
/// bidi and zero-width marks sprinkled inside tokens, backticks, BOM.
fn persian_paste(rng: &mut Rng, line: &str) -> String {
    let mut out = String::new();
    if rng.chance(1, 3) {
        out.push('\u{feff}');
    }
    if rng.chance(1, 3) {
        out.push('`');
    }
    for ch in line.chars() {
        if rng.chance(1, 6) {
            out.push(*rng.pick(&['\u{200f}', '\u{200c}', '\u{202a}', '\u{2066}', '\u{200b}']));
        }
        match ch {
            '0'..='9' => {
                let d = ch as u32 - '0' as u32;
                match rng.below(3) {
                    0 => out.push(char::from_u32(0x06f0 + d).unwrap()),
                    1 => out.push(char::from_u32(0x0660 + d).unwrap()),
                    _ => out.push(ch),
                }
            }
            ':' if rng.chance(1, 2) => out.push('\u{ff1a}'),
            '=' if rng.chance(1, 2) => out.push('\u{ff1d}'),
            ' ' => out.push_str(rng.pick(&[" ", "  ", "\t", "\u{00a0}", " \t "])),
            _ => out.push(ch),
        }
    }
    if rng.chance(1, 3) {
        out.push('`');
    }
    out
}

#[test]
fn persian_arabic_bidi_pastes_normalise_to_the_ascii_bridge() {
    let mut rng = Rng::new(0xB21D_6E06);
    for _ in 0..3_000 {
        // obfs4/vanilla only: fullwidth ':' inside a url= value is not a
        // paste artifact any keyboard produces for the scheme separator.
        let fp = fingerprint(&mut rng);
        let line = if rng.chance(1, 2) {
            format!(
                "obfs4 {}:{} {fp} cert=AbC123+/= iat-mode={}",
                ipv4(&mut rng),
                rng.range(1, 65535),
                rng.below(3)
            )
        } else {
            format!("{}:{} {fp}", ipv4(&mut rng), rng.range(1, 65535))
        };
        let ascii = parse_bridge_line(&line).unwrap();
        let pasted = persian_paste(&mut rng, &line);
        let parsed = parse_bridge_line(&pasted)
            .unwrap_or_else(|| panic!("paste must parse: {pasted:?} (from {line:?})"));
        assert_eq!(parsed.id, ascii.id, "{pasted:?} vs {line:?}");
        assert_eq!(parsed.transport, ascii.transport);
        assert_eq!(parsed.endpoint, ascii.endpoint);
        assert_eq!(parsed.fingerprint, ascii.fingerprint);
        assert_eq!(parsed.params, ascii.params);
        assert!(parsed.invalid_reason.is_none(), "{pasted:?}");
    }
}

#[test]
fn dedupe_keeps_first_seen_order_and_unique_ids() {
    let mut rng = Rng::new(0xB21D_6E07);
    for _ in 0..300 {
        let mut lines: Vec<String> = (0..rng.range(0, 30))
            .map(|_| {
                if rng.chance(1, 4) {
                    arbitrary_string(&mut rng, 60)
                } else {
                    valid_line(&mut rng).0
                }
            })
            .collect();
        // Inject exact duplicates, then shuffle: dedupe is by stable_id.
        let dupes: Vec<String> = lines.iter().step_by(3).cloned().collect();
        lines.extend(dupes);
        rng.shuffle(&mut lines);

        let parsed = parse_bridge_lines(lines.iter().map(String::as_str));
        assert!(parsed.len() <= lines.len());
        let ids: HashSet<&str> = parsed.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids.len(), parsed.len(), "ids must be unique");

        // Exactly the first-seen dedupe of the individual parses.
        let mut seen = HashSet::new();
        let expected: Vec<String> = lines
            .iter()
            .filter_map(|l| parse_bridge_line(l))
            .filter(|b| seen.insert(b.id.clone()))
            .map(|b| b.id)
            .collect();
        let got: Vec<String> = parsed.iter().map(|b| b.id.clone()).collect();
        assert_eq!(got, expected);
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[test]
fn import_never_panics_and_ids_are_unique() {
    let mut rng = Rng::new(0xB21D_6E08);
    for _ in 0..4_000 {
        let input = match rng.below(4) {
            0 => arbitrary_string(&mut rng, 300),
            1 => mutate(&mut rng, SEED_LINES[0]),
            2 => {
                // Mutated JSON export.
                let json = export(&[SEED_LINES[0].to_string()], ExportFormat::Json);
                mutate(&mut rng, &json)
            }
            _ => {
                // JSON-shaped garbage.
                let inner = arbitrary_string(&mut rng, 80);
                format!("{{\"bridges\": [{}]}}", json_escape(&inner))
            }
        };
        let bridges = import(&input);
        assert!(bridges.len() <= input.len().max(1));
        let ids: HashSet<&str> = bridges.iter().map(|b| b.id.as_str()).collect();
        assert_eq!(ids.len(), bridges.len());
        for bridge in &bridges {
            check_bridge_invariants(bridge, bridge.raw.len());
        }
    }
}

#[test]
fn export_import_round_trip_all_formats() {
    let mut rng = Rng::new(0xB21D_6E09);
    for _ in 0..300 {
        let lines: Vec<String> = (0..rng.range(1, 12))
            .map(|_| valid_line(&mut rng).0)
            .collect();
        let expected: Vec<String> = parse_bridge_lines(lines.iter().map(String::as_str))
            .iter()
            .map(|b| b.id.clone())
            .collect();
        for format in [ExportFormat::Plain, ExportFormat::Torrc, ExportFormat::Json] {
            let text = export(&lines, format);
            let back: Vec<String> = import(&text).iter().map(|b| b.id.clone()).collect();
            assert_eq!(back, expected, "format {format:?}");
        }
        // JSON array-of-strings and array-of-objects import forms.
        let array = format!(
            "[{}]",
            lines
                .iter()
                .map(|l| json_escape(l))
                .collect::<Vec<_>>()
                .join(",")
        );
        let back: Vec<String> = import(&array).iter().map(|b| b.id.clone()).collect();
        assert_eq!(back, expected, "json array of strings");
        let objects = format!(
            "[{}]",
            lines
                .iter()
                .map(|l| format!(
                    "{{\"raw\":{},\"transport\":\"obfs4\",\"endpoint\":null,\"fingerprint\":null,\"front_host\":null,\"params\":{{}},\"id\":\"x\"}}",
                    json_escape(l)
                ))
                .collect::<Vec<_>>()
                .join(",")
        );
        let back: Vec<String> = import(&objects).iter().map(|b| b.id.clone()).collect();
        assert_eq!(back, expected, "json array of objects");
        // CRLF / CR line endings import identically to LF.
        let crlf = lines.join("\r\n");
        let back: Vec<String> = import(&crlf).iter().map(|b| b.id.clone()).collect();
        assert_eq!(back, expected, "crlf");
        let cr = lines.join("\r");
        let back: Vec<String> = import(&cr).iter().map(|b| b.id.clone()).collect();
        assert_eq!(back, expected, "cr");
    }
}

#[test]
fn transport_token_round_trip() {
    let mut rng = Rng::new(0xB21D_6E0A);
    for _ in 0..2_000 {
        let token = arbitrary_string(&mut rng, 24);
        let transport: Transport = token.parse().unwrap();
        let reparsed: Transport = transport.token().parse().unwrap();
        assert_eq!(reparsed, transport, "{token:?}");
    }
}

#[test]
fn control_reply_line_round_trip_and_rejection() {
    let mut rng = Rng::new(0xC047_2011);
    for _ in 0..10_000 {
        let code = rng.range(0, 999) as u16;
        let sep = *rng.pick(&[' ', '-', '+']);
        let rest = arbitrary_string(&mut rng, 60).replace(['\n', '\r'], " ");
        let line = format!("{code:03}{sep}{rest}");
        assert_eq!(
            split_reply_line(&line),
            Some((code, sep, rest.as_str())),
            "{line:?}"
        );
        // Bad separator or non-digit code is rejected, never guessed.
        let bad_sep = format!("{code:03}{}{rest}", rng.pick(&['x', ':', '=', '0']));
        assert_eq!(split_reply_line(&bad_sep), None, "{bad_sep:?}");
        let bad_code = format!(
            "{}{sep}{rest}",
            arbitrary_string(&mut rng, 3).replace(|c: char| c.is_ascii_digit(), "x")
        );
        if bad_code.len() >= 4 {
            assert_eq!(split_reply_line(&bad_code), None, "{bad_code:?}");
        }
        // Arbitrary input never panics; a Some result is well-formed.
        let input = arbitrary_string(&mut rng, 80);
        if let Some((c, s, r)) = split_reply_line(&input) {
            assert!(c <= 999 && matches!(s, ' ' | '-' | '+'));
            assert_eq!(input, format!("{c:03}{s}{r}"));
        }
    }
}

#[test]
fn control_kv_tokens_round_trip_any_order() {
    let mut rng = Rng::new(0xC047_2012);
    for _ in 0..3_000 {
        let mut expected: BTreeMap<String, String> = BTreeMap::new();
        let mut tokens: Vec<String> = Vec::new();
        for i in 0..rng.range(0, 8) {
            let key = format!("KEY{i}_{}", rng.below(1000));
            match rng.below(3) {
                0 => {
                    // Bare value.
                    let value: String = (0..rng.range(1, 12))
                        .map(|_| *rng.pick(b"abcXYZ019._/-") as char)
                        .collect();
                    tokens.push(format!("{key}={value}"));
                    expected.insert(key, value);
                }
                1 => {
                    // Quoted value with spaces, quotes and backslashes.
                    let value: String = (0..rng.range(0, 16))
                        .map(|_| *rng.pick(&['a', ' ', '"', '\\', '=', 'é', 'س']))
                        .collect();
                    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
                    tokens.push(format!("{key}=\"{escaped}\""));
                    expected.insert(key, value);
                }
                _ => {
                    // Bare flag token.
                    tokens.push(key.clone());
                    expected.insert(key, String::new());
                }
            }
        }
        rng.shuffle(&mut tokens);
        let line = tokens.join(" ");
        assert_eq!(parse_kv_tokens(&line), expected, "{line:?}");
    }
    // Arbitrary input: never panics, output bounded by input size
    // (adjacent quoted pairs like a="x"b="y" are two entries, so the
    // bound is characters, not whitespace tokens).
    for _ in 0..5_000 {
        let input = arbitrary_string(&mut rng, 200);
        let map = parse_kv_tokens(&input);
        assert!(map.len() <= input.chars().count().max(1));
    }
}

#[test]
fn control_bootstrap_orconn_circuit_listeners_round_trip() {
    let mut rng = Rng::new(0xC047_2013);
    for _ in 0..3_000 {
        // Bootstrap: keys shuffled, parsed by key never by position (T6).
        let progress = rng.below(101);
        let tag = format!("tag{}", rng.below(1000));
        let summary = format!("Summary number {} done", rng.below(1000));
        let count = rng.below(20);
        let mut parts = vec![
            format!("PROGRESS={progress}"),
            format!("TAG={tag}"),
            format!("SUMMARY=\"{summary}\""),
            format!("COUNT={count}"),
        ];
        rng.shuffle(&mut parts);
        let line = format!("650 STATUS_CLIENT NOTICE BOOTSTRAP {}", parts.join(" "));
        let info = parse_bootstrap(&line).expect("bootstrap line parses");
        assert_eq!(info.progress as usize, progress);
        assert_eq!(info.tag, tag);
        assert_eq!(info.summary, summary);
        assert_eq!(info.count, Some(count as u32));

        // ORCONN with optional REASON.
        let target = format!("${}~bridge{}", fingerprint(&mut rng), rng.below(100));
        let status = *rng.pick(&["CONNECTED", "FAILED", "LAUNCHED"]);
        let with_reason = rng.chance(1, 2);
        let line = if with_reason {
            format!("ORCONN {target} {status} REASON=TIMEOUT")
        } else {
            format!("ORCONN {target} {status}")
        };
        let orconn = parse_orconn(&line).expect("orconn parses");
        assert_eq!(orconn.target, target);
        assert_eq!(orconn.status, status);
        assert_eq!(orconn.reason.as_deref(), with_reason.then_some("TIMEOUT"));

        // Circuit first hop: only a BUILT circuit's first $FP counts.
        let fp = fingerprint(&mut rng).to_ascii_uppercase();
        let lines = vec![
            format!(
                "{} LAUNCHED ${}~x PURPOSE=GENERAL",
                rng.below(100),
                fingerprint(&mut rng)
            ),
            format!(
                "{} BUILT ${fp}~bridge,${}~relay PURPOSE=GENERAL",
                rng.below(100),
                fingerprint(&mut rng)
            ),
        ];
        assert_eq!(circuit_first_hop(&lines).as_deref(), Some(fp.as_str()));

        // Listeners / control-port file: loopback only, ever.
        let port = rng.range(1024, 65535);
        let loopback = format!("127.0.0.1:{port}");
        assert_eq!(
            parse_socks_listener(&format!("\"{loopback}\"")).map(|a| a.to_string()),
            Some(loopback.clone())
        );
        assert_eq!(
            parse_control_port_file(&format!("PORT={loopback}\n")).map(|a| a.to_string()),
            Some(loopback)
        );
        let public = format!(
            "{}.{}.{}.{}:{port}",
            rng.range(1, 223),
            rng.below(256),
            rng.below(256),
            rng.range(1, 254)
        );
        if !public.starts_with("127.") {
            assert_eq!(parse_socks_listener(&format!("\"{public}\"")), None);
            assert_eq!(parse_control_port_file(&format!("PORT={public}\n")), None);
        }
    }
    // Arbitrary input to every control parser: never panics.
    for _ in 0..5_000 {
        let input = arbitrary_string(&mut rng, 200);
        let _ = parse_bootstrap(&input);
        let _ = parse_orconn(&input);
        let _ = parse_socks_listener(&input);
        let _ = parse_control_port_file(&input);
        let lines: Vec<String> = (0..rng.below(4))
            .map(|_| arbitrary_string(&mut rng, 80))
            .collect();
        if let Some(fp) = circuit_first_hop(&lines) {
            assert_eq!(fp.len(), 40);
            assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
        }
    }
}

#[test]
fn hex_unhex_round_trip_and_arbitrary_rejection() {
    let mut rng = Rng::new(0xC047_2014);
    for _ in 0..5_000 {
        let bytes = rng.bytes(64);
        let encoded = hex(&bytes);
        assert_eq!(encoded.len(), bytes.len() * 2);
        assert_eq!(unhex(&encoded).unwrap(), bytes);
        assert_eq!(unhex(&encoded.to_ascii_uppercase()).unwrap(), bytes);
        // HMAC is deterministic and key-sensitive (shape only; the RFC
        // 4231 vector is unit-tested in control.rs).
        let mac = hmac_sha256(&bytes, b"msg");
        assert_eq!(mac, hmac_sha256(&bytes, b"msg"));
    }
    for _ in 0..10_000 {
        let input = arbitrary_string(&mut rng, 40);
        if let Ok(bytes) = unhex(&input) {
            assert_eq!(input.len() % 2, 0);
            assert_eq!(hex(&bytes), input.to_ascii_lowercase());
        }
    }
    // Regression: multi-byte chars must be an error, never a slicing
    // panic on a non-char-boundary (found by this property).
    assert!(unhex("€€").is_err());
    assert!(unhex("😀😀").is_err());
}

#[test]
fn normalisation_edge_cases_are_idempotent() {
    // Regression (property-found): repeated torrc prefixes and a comment
    // hiding behind the prefix must normalise to a raw line that
    // re-parses to the same bridge (or to no bridge).
    let line = "obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC iat-mode=0";
    let plain = parse_bridge_line(line).unwrap();
    for variant in [
        format!("Bridge {line}"),
        format!("Bridge Bridge {line}"),
        format!("bridge BRIDGE  {line}"),
    ] {
        let parsed = parse_bridge_line(&variant).unwrap();
        assert_eq!(parsed.id, plain.id, "{variant}");
        check_bridge_invariants(&parsed, variant.len());
    }
    assert!(parse_bridge_line("Bridge # a comment").is_none());
    assert!(parse_bridge_line("Bridge Bridge # a comment").is_none());
    // A bare "Bridge" is a garbage line preserved as an unknown
    // transport (like "hello"), and must still round-trip.
    let bare = parse_bridge_line("Bridge").unwrap();
    check_bridge_invariants(&bare, "Bridge".len());
}

#[test]
fn huge_inputs_are_bounded_by_input_size() {
    // 1 MiB single token.
    let huge = "a".repeat(1024 * 1024);
    let bridge = parse_bridge_line(&huge).expect("huge token preserved");
    assert_eq!(bridge.raw.len(), huge.len());
    check_bridge_invariants(&bridge, huge.len());

    // 20k duplicate params collapse to one entry + a duplicate error.
    let line = format!(
        "obfs4 1.2.3.4:443 {} {}",
        fingerprint(&mut Rng::new(1)),
        "x=1 ".repeat(20_000)
    );
    let bridge = parse_bridge_line(&line).unwrap();
    assert_eq!(bridge.params.len(), 1);
    assert!(bridge.invalid_reason.unwrap().contains("duplicate"));

    // 10k fronts produce exactly 10k targets (linear, no blow-up).
    let fronts = (0..10_000)
        .map(|i| format!("f{i}.example.com"))
        .collect::<Vec<_>>()
        .join(",");
    let line = format!(
        "snowflake 192.0.2.3:80 {} url=https://broker.example.net/ fronts={fronts}",
        fingerprint(&mut Rng::new(2))
    );
    let bridge = parse_bridge_line(&line).unwrap();
    assert_eq!(bridge.front_targets.len(), 10_000);

    // Deeply nested JSON: serde_json's recursion limit rejects it and the
    // line fallback yields at most one bridge — no stack overflow.
    let nested = "[".repeat(20_000) + &"]".repeat(20_000);
    assert!(import(&nested).len() <= 1);

    // 5k-entry JSON array imports at most 5k bridges.
    let mut rng = Rng::new(3);
    let lines: Vec<String> = (0..5_000).map(|_| valid_line(&mut rng).0).collect();
    let array = format!(
        "[{}]",
        lines
            .iter()
            .map(|l| json_escape(l))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(import(&array).len() <= 5_000);

    // 10k lines, half exact duplicates: exactly the unique half survives.
    let unique: Vec<String> = (0..5_000)
        .map(|i| {
            format!(
                "10.{}.{}.{}:443 {}",
                i / 65536,
                (i / 256) % 256,
                i % 256,
                fingerprint(&mut Rng::new(i as u64 + 7))
            )
        })
        .collect();
    let mut doubled = unique.clone();
    doubled.extend(unique.iter().cloned());
    assert_eq!(
        parse_bridge_lines(doubled.iter().map(String::as_str)).len(),
        5_000
    );

    // 10k control kv tokens: map bounded by token count.
    let kv = (0..10_000)
        .map(|i| format!("K{i}=v{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(parse_kv_tokens(&kv).len(), 10_000);
}
