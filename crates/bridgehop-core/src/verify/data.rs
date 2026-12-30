//! S4 data stage (§7.3): real bytes over a Tor circuit.
//!
//! - Hostnames are sent **inside** SOCKS (socks5h, trap T8): no local DNS
//!   lookup for the test target ever happens, and system proxies are never
//!   consulted (this client speaks SOCKS to the isolated tor directly).
//! - Unique SOCKS credentials per attempt give circuit isolation.
//! - check.torproject.org confirms Tor use (`IsTor`), then a configurable
//!   payload is downloaded with TTFB / throughput / stall-offset recording.
//!   One retry on a new circuit against the fallback target.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[allow(deprecated)] // deliberate ring provider, same as scan::fronted
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use super::{FailureCode, Timeouts, VerifyOptions};
use crate::verify::control::hex;

trait ReadWrite: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite> ReadWrite for T {}

#[allow(deprecated)]
static TLS_CONFIG: Lazy<Arc<ClientConfig>> = Lazy::new(|| {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring provider supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
});

/// Unique per-attempt SOCKS credentials (circuit isolation, §7.3).
pub fn unique_socks_credentials() -> (String, String) {
    let a = super::control::random_32();
    let b = super::control::random_32();
    (format!("bh-{}", &hex(&a)[..24]), hex(&b)[..32].to_string())
}

/// SOCKS5 CONNECT with hostname-in-SOCKS (socks5h). Returns the open stream.
/// Username/password auth is always offered so Tor isolates the circuit.
pub async fn socks5h_connect(
    proxy: SocketAddr,
    host: &str,
    port: u16,
    user: &str,
    pass: &str,
    timeout: Duration,
) -> Result<TcpStream, FailureCode> {
    let fut = async {
        let mut stream = TcpStream::connect(proxy)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        stream
            .write_all(&[0x05, 0x01, 0x02])
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        let mut sel = [0u8; 2];
        stream
            .read_exact(&mut sel)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        if sel[0] != 0x05 || sel[1] != 0x02 {
            return Err(FailureCode::CircuitFailed);
        }
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        stream
            .write_all(&auth)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        let mut resp = [0u8; 2];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        if resp != [0x01, 0x00] {
            return Err(FailureCode::CircuitFailed);
        }
        // CONNECT with domain name (ATYP=3): DNS happens at the exit, never
        // locally (T8). IP literals are also sent as names so Tor resolves.
        let host_bytes = host.as_bytes();
        if host_bytes.len() > 255 {
            return Err(FailureCode::InvalidConfig);
        }
        let mut req = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
        req.extend_from_slice(host_bytes);
        req.extend_from_slice(&port.to_be_bytes());
        stream
            .write_all(&req)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        let mut head = [0u8; 4];
        stream
            .read_exact(&mut head)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        if head[0] != 0x05 || head[1] != 0x00 {
            return Err(FailureCode::CircuitFailed);
        }
        let bound = match head[3] {
            0x01 => 6,
            0x04 => 18,
            0x03 => {
                let mut len = [0u8; 1];
                stream
                    .read_exact(&mut len)
                    .await
                    .map_err(|_| FailureCode::CircuitFailed)?;
                len[0] as usize + 2
            }
            _ => return Err(FailureCode::CircuitFailed),
        };
        let mut rest = vec![0u8; bound];
        stream
            .read_exact(&mut rest)
            .await
            .map_err(|_| FailureCode::CircuitFailed)?;
        Ok(stream)
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| FailureCode::CircuitFailed)?
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_url(url: &str) -> Option<ParsedUrl> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        let r = url.strip_prefix("http://")?;
        (false, r)
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !h.is_empty() => {
            (h.to_string(), p.parse().ok()?)
        }
        _ => (authority.to_string(), if https { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some(ParsedUrl {
        https,
        host,
        port,
        path: path.to_string(),
    })
}

#[derive(Debug, Clone, Default)]
pub struct FetchOutcome {
    pub status: u16,
    pub body: Vec<u8>,
    pub bytes: u64,
    pub first_byte_ms: Option<u64>,
    pub duration_ms: u64,
}

/// HTTP(S) GET through the isolated tor's SOCKS port. Reads at most
/// `max_bytes` of body; a stall (no bytes for `stall` duration) fails with
/// `data_stall(bytes_so_far)` — the cut/throttle signal (§9 A4).
pub async fn fetch_via_tor(
    socks: SocketAddr,
    url: &str,
    max_bytes: u64,
    timeouts: &Timeouts,
    cancel: &CancellationToken,
) -> Result<FetchOutcome, FailureCode> {
    let parsed = parse_url(url).ok_or(FailureCode::InvalidConfig)?;
    let (user, pass) = unique_socks_credentials();
    let started = Instant::now();
    let stream = tokio::select! {
        biased;
        _ = cancel.cancelled() => return Err(FailureCode::Cancelled),
        s = socks5h_connect(socks, &parsed.host, parsed.port, &user, &pass, timeouts.first_byte) => s?,
    };

    // Box the two stream flavours behind one AsyncRead+Write.
    let mut io: Box<dyn ReadWrite + Unpin + Send> = if parsed.https {
        let server_name =
            ServerName::try_from(parsed.host.clone()).map_err(|_| FailureCode::InvalidConfig)?;
        let connector = TlsConnector::from(Arc::clone(&TLS_CONFIG));
        let tls = tokio::time::timeout(timeouts.first_byte, connector.connect(server_name, stream))
            .await
            .map_err(|_| FailureCode::TlsResetAfterHello)?
            .map_err(|_| FailureCode::TlsCertMismatch)?;
        Box::new(tls)
    } else {
        Box::new(stream)
    };

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: BridgeHop-verify\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        parsed.path, parsed.host
    );
    io.write_all(request.as_bytes())
        .await
        .map_err(|_| FailureCode::CircuitFailed)?;

    let mut buf: Vec<u8> = Vec::new();
    let mut first_byte_ms = None;
    let mut header_end: Option<usize> = None;
    let mut content_length: Option<u64> = None;
    let mut status = 0u16;
    loop {
        let mut chunk = [0u8; 16384];
        let read = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(FailureCode::Cancelled),
            r = tokio::time::timeout(timeouts.data_stall, io.read(&mut chunk)) => r,
        };
        let n = match read {
            Err(_) => {
                // No bytes for the whole stall window.
                let body_bytes = body_len(&buf, header_end);
                return Err(FailureCode::DataStall { bytes: body_bytes });
            }
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(_)) => break,
        };
        if first_byte_ms.is_none() {
            first_byte_ms = Some(started.elapsed().as_millis() as u64);
            if started.elapsed() > timeouts.first_byte {
                return Err(FailureCode::DataStall { bytes: 0 });
            }
        }
        buf.extend_from_slice(&chunk[..n]);
        if header_end.is_none() {
            if let Some(pos) = find(&buf, b"\r\n\r\n") {
                header_end = Some(pos + 4);
                status = parse_status(&buf[..pos]).unwrap_or(0);
                content_length = parse_content_length(&buf[..pos]);
            }
        }
        if body_len(&buf, header_end) >= max_bytes {
            break;
        }
        // A complete body per Content-Length ends the fetch even if the
        // server keeps the connection open; waiting for EOF would
        // misclassify a finished transfer as a data stall.
        if let Some(cl) = content_length {
            if body_len(&buf, header_end) >= cl {
                break;
            }
        }
        if buf.len() as u64 > max_bytes + 65536 {
            break;
        }
    }
    let body_start = header_end.unwrap_or(buf.len());
    let body = buf[body_start..].to_vec();
    Ok(FetchOutcome {
        status,
        bytes: body.len() as u64,
        body,
        first_byte_ms,
        duration_ms: started.elapsed().as_millis() as u64,
    })
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn body_len(buf: &[u8], header_end: Option<usize>) -> u64 {
    match header_end {
        Some(end) => buf.len().saturating_sub(end) as u64,
        None => 0,
    }
}

fn parse_content_length(headers: &[u8]) -> Option<u64> {
    let text = std::str::from_utf8(headers).ok()?;
    text.lines().skip(1).find_map(|line| {
        let (name, value) = line.split_once(':')?;
        if name.trim().eq_ignore_ascii_case("content-length") {
            value.trim().parse().ok()
        } else {
            None
        }
    })
}

fn parse_status(headers: &[u8]) -> Option<u16> {
    let text = std::str::from_utf8(headers).ok()?;
    let first = text.lines().next()?;
    first.split_whitespace().nth(1)?.parse().ok()
}

/// Result of the full S4 stage.
#[derive(Debug, Clone, Default)]
pub struct DataStageOutcome {
    pub is_tor: Option<bool>,
    pub bytes: u64,
    pub first_byte_ms: Option<u64>,
    pub throughput_bps: Option<u64>,
    pub attempts: u32,
}

/// S4: confirm Tor use, then download the payload; one retry on a new
/// circuit (fresh credentials) against the fallback target (§7.3).
pub async fn run_data_stage(
    socks: SocketAddr,
    opts: &VerifyOptions,
    timeouts: &Timeouts,
    cancel: &CancellationToken,
) -> Result<DataStageOutcome, FailureCode> {
    let mut outcome = DataStageOutcome::default();
    // Tor-use confirmation (best effort: a check-endpoint failure alone
    // does not fail S4 if payload bytes flow, but IsTor=false does).
    if let Ok(check) = fetch_via_tor(socks, &opts.check_url, 65536, timeouts, cancel).await {
        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&check.body) {
            outcome.is_tor = v.get("IsTor").and_then(|x| x.as_bool());
        }
    }
    if outcome.is_tor == Some(false) {
        return Err(FailureCode::CircuitFailed);
    }
    let mut last_err = FailureCode::CircuitFailed;
    for (attempt, url) in [&opts.payload_url, &opts.fallback_url].iter().enumerate() {
        outcome.attempts = attempt as u32 + 1;
        match fetch_via_tor(socks, url, opts.payload_bytes, timeouts, cancel).await {
            Ok(fetch) if fetch.status == 200 && fetch.bytes > 0 => {
                outcome.bytes = fetch.bytes;
                outcome.first_byte_ms = fetch.first_byte_ms;
                outcome.throughput_bps =
                    Some(fetch.bytes.saturating_mul(1000) / fetch.duration_ms.max(1));
                return Ok(outcome);
            }
            Ok(fetch) => {
                last_err = if fetch.bytes == 0 {
                    FailureCode::DataStall { bytes: 0 }
                } else {
                    FailureCode::CircuitFailed
                };
            }
            Err(e) => {
                if e == FailureCode::Cancelled {
                    return Err(e);
                }
                last_err = e;
            }
        }
    }
    Err(last_err)
}
