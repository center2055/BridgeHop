//! Tor control-port client (§7.2): PROTOCOLINFO, SAFECOOKIE auth,
//! TAKEOWNERSHIP, SETEVENTS, GETINFO. Events/replies are parsed **by key,
//! never by position** (trap T6, E1).
//!
//! Checked 2026-12-30 against the Tor control specification
//! (spec.torproject.org/control-spec): SETEVENTS event codes include
//! STATUS_CLIENT, ORCONN, CIRC, BW, WARN, PT_LOG (§4.1.28) and
//! PT_STATUS (§4.1.29); an unrecognized event yields 552, so subscription
//! falls back to the core set. SAFECOOKIE uses HMAC-SHA256 with the
//! documented server/controller hash strings.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;

pub const EVENTS_FULL: &str = "STATUS_CLIENT ORCONN CIRC BW WARN PT_LOG PT_STATUS";
pub const EVENTS_CORE: &str = "STATUS_CLIENT ORCONN CIRC BW WARN";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub code: u16,
    pub lines: Vec<String>,
}

impl Reply {
    pub fn ok(&self) -> bool {
        self.code == 250
    }
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }
}

pub struct ControlClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    /// 650 events that arrived while waiting for a sync reply.
    pub pending_events: Vec<String>,
}

impl ControlClient {
    pub async fn connect(addr: SocketAddr, timeout: Duration) -> Result<Self, String> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| "control port connect timed out".to_string())?
            .map_err(|e| format!("control port connect: {e}"))?;
        let (r, w) = stream.into_split();
        Ok(ControlClient {
            reader: BufReader::new(r),
            writer: w,
            pending_events: Vec::new(),
        })
    }

    async fn read_line(&mut self, timeout: Duration) -> Result<String, String> {
        let mut line = String::new();
        let n = tokio::time::timeout(timeout, self.reader.read_line(&mut line))
            .await
            .map_err(|_| "control port read timed out".to_string())?
            .map_err(|e| format!("control port read: {e}"))?;
        if n == 0 {
            return Err("control port closed".to_string());
        }
        Ok(line.trim_end_matches(['\r', '\n']).to_string())
    }

    /// Read one reply (sync) or event (650). Multi-line `250-`/`250+`
    /// continuations are folded; data blocks end with a lone `.`.
    pub async fn read_reply(&mut self, timeout: Duration) -> Result<Reply, String> {
        let first = self.read_line(timeout).await?;
        let (code, sep, rest) = split_reply_line(&first)
            .ok_or_else(|| format!("malformed control reply: {}", redact(&first)))?;
        let mut lines = vec![rest.to_string()];
        if sep == ' ' {
            return Ok(Reply { code, lines });
        }
        loop {
            let line = self.read_line(timeout).await?;
            if sep == '+' {
                if line == "." {
                    // End of data block; final status line follows.
                    let last = self.read_line(timeout).await?;
                    if let Some((c, ' ', r)) = split_reply_line(&last) {
                        if c == code && !r.is_empty() && r != "OK" {
                            lines.push(r.to_string());
                        }
                    }
                    return Ok(Reply { code, lines });
                }
                lines.push(line);
                continue;
            }
            match split_reply_line(&line) {
                Some((c, ' ', r)) if c == code => {
                    if !r.is_empty() && r != "OK" {
                        lines.push(r.to_string());
                    }
                    return Ok(Reply { code, lines });
                }
                Some((c, '-', r)) if c == code => lines.push(r.to_string()),
                Some((c, '+', r)) if c == code => {
                    lines.push(r.to_string());
                    // switch to data-block mode
                    loop {
                        let l = self.read_line(timeout).await?;
                        if l == "." {
                            break;
                        }
                        lines.push(l);
                    }
                }
                _ => lines.push(line),
            }
        }
    }

    pub async fn command(&mut self, cmd: &str, timeout: Duration) -> Result<Reply, String> {
        self.writer
            .write_all(format!("{cmd}\r\n").as_bytes())
            .await
            .map_err(|e| format!("control write: {e}"))?;
        loop {
            let reply = self.read_reply(timeout).await?;
            if reply.code == 650 {
                self.pending_events.push(reply.text());
                continue;
            }
            return Ok(reply);
        }
    }

    /// PROTOCOLINFO 1 → (auth methods, cookie file, tor version).
    pub async fn protocolinfo(
        &mut self,
        timeout: Duration,
    ) -> Result<(Vec<String>, Option<String>, Option<String>), String> {
        let reply = self.command("PROTOCOLINFO 1", timeout).await?;
        if !reply.ok() {
            return Err(format!("PROTOCOLINFO failed: {}", reply.code));
        }
        let mut methods = Vec::new();
        let mut cookie = None;
        let mut version = None;
        for line in &reply.lines {
            let kv = parse_kv_tokens(line);
            if line.starts_with("AUTH") {
                if let Some(m) = kv.get("METHODS") {
                    methods = m.split(',').map(|s| s.to_string()).collect();
                }
                cookie = kv.get("COOKIEFILE").cloned();
            }
            if line.starts_with("VERSION") {
                version = kv.get("Tor").cloned();
            }
        }
        Ok((methods, cookie, version))
    }

    /// SAFECOOKIE authentication; verifies the server hash before
    /// revealing the client hash (control-spec §3.24).
    pub async fn safecookie_auth(
        &mut self,
        cookie_path: &Path,
        timeout: Duration,
    ) -> Result<(), String> {
        let cookie =
            std::fs::read(cookie_path).map_err(|e| format!("cannot read control cookie: {e}"))?;
        if cookie.len() != 32 {
            return Err(format!(
                "control cookie is {} bytes, expected 32",
                cookie.len()
            ));
        }
        let client_nonce = random_32();
        let reply = self
            .command(
                &format!("AUTHCHALLENGE SAFECOOKIE {}", hex(&client_nonce)),
                timeout,
            )
            .await?;
        if !reply.ok() {
            return Err(format!("AUTHCHALLENGE rejected: {}", reply.code));
        }
        let kv = parse_kv_tokens(&reply.text());
        let server_hash = kv
            .get("SERVERHASH")
            .ok_or("AUTHCHALLENGE reply missing SERVERHASH")?;
        let server_nonce_hex = kv
            .get("SERVERNONCE")
            .ok_or("AUTHCHALLENGE reply missing SERVERNONCE")?;
        let server_nonce = unhex(server_nonce_hex)?;
        let expected = safecookie_hash(
            &cookie,
            b"Tor safe cookie authentication server-to-controller hash",
            &client_nonce,
            &server_nonce,
        );
        if !constant_time_eq(&hex(&expected), &server_hash.to_ascii_lowercase()) {
            return Err("SAFECOOKIE server hash mismatch (possible impostor control port)".into());
        }
        let client_hash = safecookie_hash(
            &cookie,
            b"Tor safe cookie authentication controller-to-server hash",
            &client_nonce,
            &server_nonce,
        );
        let reply = self
            .command(&format!("AUTHENTICATE {}", hex(&client_hash)), timeout)
            .await?;
        if !reply.ok() {
            return Err(format!("AUTHENTICATE rejected: {}", reply.code));
        }
        Ok(())
    }

    pub async fn getinfo(&mut self, key: &str, timeout: Duration) -> Result<Reply, String> {
        self.command(&format!("GETINFO {key}"), timeout).await
    }
}

fn redact(s: &str) -> String {
    crate::redact::redact_text(s)
}

/// Split `250-...` / `250 ...` / `650+...` reply lines.
pub fn split_reply_line(line: &str) -> Option<(u16, char, &str)> {
    let bytes = line.as_bytes();
    if bytes.len() < 4 || !bytes[..3].iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = line[..3].parse().ok()?;
    let sep = bytes[3] as char;
    if !matches!(sep, ' ' | '-' | '+') {
        return None;
    }
    Some((code, sep, &line[4..]))
}

/// Parse `KEY=value KEY="quoted value" FLAG` tokens **by key** (T6):
/// order in the line must never matter.
pub fn parse_kv_tokens(line: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut chars = line.chars().peekable();
    loop {
        while matches!(chars.peek(), Some(c) if c.is_whitespace()) {
            chars.next();
        }
        let mut key = String::new();
        while let Some(&c) = chars.peek() {
            if c == '=' || c.is_whitespace() {
                break;
            }
            key.push(c);
            chars.next();
        }
        if key.is_empty() {
            break;
        }
        if chars.peek() == Some(&'=') {
            chars.next();
            let mut value = String::new();
            if chars.peek() == Some(&'"') {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        if let Some(n) = chars.next() {
                            value.push(n);
                        }
                    } else if c == '"' {
                        break;
                    } else {
                        value.push(c);
                    }
                }
            } else {
                while let Some(&c) = chars.peek() {
                    if c.is_whitespace() {
                        break;
                    }
                    value.push(c);
                    chars.next();
                }
            }
            map.insert(key, value);
        } else {
            map.insert(key, String::new());
        }
    }
    map
}

/// Bootstrap phase info parsed by key from STATUS_CLIENT / GETINFO
/// `status/bootstrap-phase` lines, in any key order (T6).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BootstrapInfo {
    pub progress: u8,
    pub tag: String,
    pub summary: String,
    pub warning: Option<String>,
    pub reason: Option<String>,
    pub count: Option<u32>,
}

pub fn parse_bootstrap(line: &str) -> Option<BootstrapInfo> {
    if !line.contains("BOOTSTRAP") {
        return None;
    }
    let kv = parse_kv_tokens(line);
    Some(BootstrapInfo {
        progress: kv.get("PROGRESS").and_then(|v| v.parse().ok()).unwrap_or(0),
        tag: kv.get("TAG").cloned().unwrap_or_default(),
        summary: kv.get("SUMMARY").cloned().unwrap_or_default(),
        warning: kv.get("WARNING").cloned(),
        reason: kv.get("REASON").cloned(),
        count: kv.get("COUNT").and_then(|v| v.parse().ok()),
    })
}

/// ORCONN event: target, status, optional REASON (by key).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Orconn {
    pub target: String,
    pub status: String,
    pub reason: Option<String>,
}

pub fn parse_orconn(line: &str) -> Option<Orconn> {
    let rest = line.strip_prefix("ORCONN ")?;
    let mut parts = rest.splitn(3, ' ');
    let target = parts.next()?.to_string();
    let status = parts.next()?.to_string();
    let kv = parse_kv_tokens(parts.next().unwrap_or(""));
    Some(Orconn {
        target,
        status,
        reason: kv.get("REASON").cloned(),
    })
}

/// Extract a 40-hex relay fingerprint from a `$FP~name` / `$FP=name`
/// token, upper-cased. Anything else is not identity evidence.
pub fn fingerprint_of(token: &str) -> Option<String> {
    let fp = token
        .trim_start_matches('$')
        .split(['~', '='])
        .next()
        .unwrap_or("");
    (fp.len() == 40 && fp.chars().all(|c| c.is_ascii_hexdigit())).then(|| fp.to_ascii_uppercase())
}

/// First-hop fingerprint of one circuit-status / CIRC line body
/// (`12 BUILT $ABC~name,$DEF~name PURPOSE=GENERAL`), if BUILT.
fn built_first_hop(line: &str) -> Option<String> {
    let mut parts = line.split_whitespace();
    let _id = parts.next()?;
    if parts.next() != Some("BUILT") {
        return None;
    }
    fingerprint_of(parts.next()?.split(',').next()?)
}

/// First-hop fingerprint from GETINFO circuit-status lines: the first
/// `$FP~name` of a BUILT circuit, if any.
pub fn circuit_first_hop(lines: &[String]) -> Option<String> {
    lines.iter().find_map(|line| built_first_hop(line))
}

/// All distinct first-hop fingerprints of BUILT circuits in GETINFO
/// circuit-status lines (A1/S2L: identity is checked against every
/// built circuit, not just whichever happens to be listed first).
pub fn circuit_first_hops(lines: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in lines {
        if let Some(fp) = built_first_hop(line) {
            if !out.contains(&fp) {
                out.push(fp);
            }
        }
    }
    out
}

/// First-hop fingerprint from a `CIRC` event line
/// (`CIRC 12 BUILT $ABC~name,... PURPOSE=GENERAL`), if BUILT. Events
/// are captured during bootstrap so S2L evidence survives circuits
/// that close before the post-bootstrap circuit-status snapshot.
pub fn circ_event_first_hop(line: &str) -> Option<String> {
    built_first_hop(line.strip_prefix("CIRC ")?)
}

/// Full circuit path (guard..exit fingerprints) of one BUILT
/// circuit-status / CIRC line body (A26). Non-BUILT or malformed
/// lines yield None; a path with fewer than 2 hops is not evidence.
pub fn parse_circ_path(line: &str) -> Option<Vec<String>> {
    let body = line.strip_prefix("CIRC ").unwrap_or(line);
    let mut parts = body.split_whitespace();
    let _id = parts.next()?;
    if parts.next() != Some("BUILT") {
        return None;
    }
    let hops: Vec<String> = parts
        .next()?
        .split(',')
        .filter_map(fingerprint_of)
        .collect();
    (hops.len() >= 2).then_some(hops)
}

/// All distinct BUILT circuit paths in GETINFO circuit-status lines.
pub fn circuit_paths(lines: &[String]) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for line in lines {
        if let Some(path) = parse_circ_path(line) {
            if !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// S2L link-identity outcome from observed first-hop fingerprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkIdentity {
    /// An observed first hop matches the bridge-line fingerprint.
    Match,
    /// First hops were observed and none matches: wrong relay.
    Mismatch,
    /// No fingerprint in the bridge line, or no first hop observed:
    /// identity is unproven (never upgraded to a pass).
    Unproven,
}

/// Pure S2L decision (A1). `expected` is the bridge-line fingerprint.
pub fn link_identity(expected: Option<&str>, observed: &[String]) -> LinkIdentity {
    let Some(expected) = expected.filter(|fp| !fp.is_empty()) else {
        return LinkIdentity::Unproven;
    };
    if observed.is_empty() {
        return LinkIdentity::Unproven;
    }
    if observed.iter().any(|fp| fp.eq_ignore_ascii_case(expected)) {
        LinkIdentity::Match
    } else {
        LinkIdentity::Mismatch
    }
}

/// T7: parse GETINFO net/listeners/socks value, e.g.
/// `"127.0.0.1:9150" "127.0.0.1:9151"` or `127.0.0.1:9150`.
pub fn parse_socks_listener(value: &str) -> Option<SocketAddr> {
    for token in value.split_whitespace() {
        let t = token.trim_matches('"');
        if let Ok(addr) = t.parse::<SocketAddr>() {
            if addr.ip().is_loopback() {
                return Some(addr);
            }
        }
    }
    None
}

/// Parse ControlPortWriteToFile contents: `PORT=127.0.0.1:9051`.
pub fn parse_control_port_file(contents: &str) -> Option<SocketAddr> {
    for line in contents.lines() {
        if let Some(v) = line.trim().strip_prefix("PORT=") {
            if let Ok(addr) = v.trim().parse::<SocketAddr>() {
                if addr.ip().is_loopback() {
                    return Some(addr);
                }
            }
        }
    }
    None
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(key_block.iter().map(|b| b ^ 0x36).collect::<Vec<_>>());
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(key_block.iter().map(|b| b ^ 0x5c).collect::<Vec<_>>());
    outer.update(inner_hash);
    outer.finalize().into()
}

fn safecookie_hash(
    cookie: &[u8],
    label: &[u8],
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> [u8; 32] {
    // Control-spec §3.24: HMAC-SHA256(key = label string,
    // msg = CookieString | ClientNonce | ServerNonce). Verified against
    // real tor 0.4.9.18 (the reversed construction is rejected).
    let mut msg = Vec::with_capacity(cookie.len() + client_nonce.len() + server_nonce.len());
    msg.extend_from_slice(cookie);
    msg.extend_from_slice(client_nonce);
    msg.extend_from_slice(server_nonce);
    hmac_sha256(label, &msg)
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd-length hex".into());
    }
    // Reject non-ASCII up front: byte-pair slicing of a multi-byte
    // character would panic on a non-char-boundary (property-found).
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad hex".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "bad hex".to_string()))
        .collect()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// 32 random bytes from the OS where available; never a fixed nonce.
pub fn random_32() -> [u8; 32] {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut buf = [0u8; 32];
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut buf).is_ok() {
                return buf;
            }
        }
    }
    // Fallback (Windows / no urandom): hash time+pid+counter. Weaker, but a
    // nonce only needs uniqueness; the cookie remains the secret.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}-{}-{}", std::process::id(), nanos, seq);
    Sha256::digest(seed.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_parsed_by_key_not_position() {
        // T6/E1 regression: keys in scrambled order, quoted summary.
        let line = "STATUS_CLIENT NOTICE BOOTSTRAP TAG=conn_done COUNT=3 \
                    SUMMARY=\"Connected to a relay\" PROGRESS=45";
        let info = parse_bootstrap(line).unwrap();
        assert_eq!(info.progress, 45);
        assert_eq!(info.tag, "conn_done");
        assert_eq!(info.summary, "Connected to a relay");
        assert_eq!(info.count, Some(3));
        let warn = "NOTICE BOOTSTRAP PROGRESS=10 TAG=starting \
                    WARNING=\"Connection refused\" REASON=CONNECTREFUSED COUNT=1";
        let info = parse_bootstrap(warn).unwrap();
        assert_eq!(info.reason.as_deref(), Some("CONNECTREFUSED"));
        assert_eq!(info.warning.as_deref(), Some("Connection refused"));
    }

    #[test]
    fn orconn_and_listeners_and_circuit_parsed() {
        let o = parse_orconn("ORCONN $ABC~bridge FAILED REASON=TIMEOUT").unwrap();
        assert_eq!(o.status, "FAILED");
        assert_eq!(o.reason.as_deref(), Some("TIMEOUT"));
        assert_eq!(
            parse_socks_listener("\"127.0.0.1:9150\""),
            Some("127.0.0.1:9150".parse().unwrap())
        );
        // Non-loopback listeners are never used (loopback-only rule).
        assert_eq!(parse_socks_listener("\"0.0.0.0:9050\""), None);
        assert_eq!(
            parse_control_port_file("PORT=127.0.0.1:9051\n"),
            Some("127.0.0.1:9051".parse().unwrap())
        );
        let fp = "A".repeat(40);
        let lines = vec![format!("7 BUILT ${fp}~bridge,$BBBB~relay PURPOSE=GENERAL")];
        assert_eq!(circuit_first_hop(&lines).as_deref(), Some(fp.as_str()));
    }

    #[test]
    fn link_identity_uses_all_built_circuits_and_circ_events() {
        let bridge_fp = "A".repeat(40);
        let other_fp = "B".repeat(40);
        // First BUILT circuit is another relay; a later one is the
        // bridge. Checking only the first would false-fail S2L.
        let lines = vec![
            format!("7 BUILT ${other_fp}~relay PURPOSE=GENERAL"),
            format!("8 BUILT ${bridge_fp}~bridge,${other_fp}~relay PURPOSE=GENERAL"),
            format!("9 LAUNCHED ${other_fp}~relay PURPOSE=GENERAL"),
            format!("10 BUILT ${bridge_fp}~bridge PURPOSE=GENERAL"),
        ];
        let observed = circuit_first_hops(&lines);
        assert_eq!(observed, vec![other_fp.clone(), bridge_fp.clone()]);
        assert_eq!(
            link_identity(Some(&bridge_fp.to_lowercase()), &observed),
            LinkIdentity::Match
        );
        assert_eq!(
            link_identity(Some(&"C".repeat(40)), &observed),
            LinkIdentity::Mismatch
        );
        // No fingerprint in line / nothing observed: unproven, never pass.
        assert_eq!(link_identity(None, &observed), LinkIdentity::Unproven);
        assert_eq!(link_identity(Some(&bridge_fp), &[]), LinkIdentity::Unproven);
        // CIRC events during bootstrap carry the same evidence.
        assert_eq!(
            circ_event_first_hop(&format!(
                "CIRC 12 BUILT ${bridge_fp}~bridge PURPOSE=GENERAL"
            ))
            .as_deref(),
            Some(bridge_fp.as_str())
        );
        assert_eq!(
            circ_event_first_hop(&format!("CIRC 12 LAUNCHED ${bridge_fp}~bridge")),
            None
        );
        // ORCONN target token parses to the same fingerprint form.
        assert_eq!(
            fingerprint_of(&format!("${bridge_fp}~bridge")).as_deref(),
            Some(bridge_fp.as_str())
        );
        assert_eq!(fingerprint_of("$not-a-fingerprint~x"), None);
    }

    #[test]
    fn circuit_paths_parse_full_guard_middle_exit() {
        let g = "A".repeat(40);
        let m = "B".repeat(40);
        let e = "C".repeat(40);
        let lines = vec![
            format!("7 BUILT ${g}~guard,${m}~middle,${e}~exit PURPOSE=GENERAL"),
            format!("8 LAUNCHED ${g}~guard PURPOSE=GENERAL"),
            format!("9 BUILT ${g}~guard,${m}~middle,${e}~exit PURPOSE=GENERAL"),
            "10 BUILT $short~x PURPOSE=GENERAL".to_string(),
        ];
        let paths = circuit_paths(&lines);
        assert_eq!(paths, vec![vec![g.clone(), m, e]]);
        assert_eq!(
            parse_circ_path(&format!("CIRC 7 BUILT ${g}~guard,${}~exit", "D".repeat(40))),
            Some(vec![g, "D".repeat(40)])
        );
        assert_eq!(parse_circ_path("CIRC 7 FAILED PURPOSE=GENERAL"), None);
    }

    #[test]
    fn hmac_sha256_rfc4231_vector() {
        // RFC 4231 test case 1.
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }
}
