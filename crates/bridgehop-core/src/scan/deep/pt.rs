//! Pluggable-transport launcher for deep verification.
//!
//! Runs a PT client as a Tor "managed transport" (the standard PT spec handshake over env vars +
//! stdout), reads the `CMETHOD` line announcing its local SOCKS proxy, then performs a SOCKS5
//! CONNECT through it to the bridge's real endpoint — proving an actual transport handshake, not
//! just TCP reachability.
//!
//! This first version verifies **obfs4** (via `lyrebird` or `obfs4proxy`), the most common direct
//! transport. Binaries are located in BridgeHop's `pt` directory or an existing Tor Browser
//! install; when none is found the result degrades gracefully to "not installed".
//!
//! NOTE: the live handshake path requires a real PT binary and a reachable bridge, so it is
//! validated outside CI. The protocol pieces (CMETHOD parsing, SOCKS arg encoding) are unit-tested.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use super::socks::socks5_connect;
use crate::model::{Bridge, DeepResult, Transport};
use crate::paths;

/// Perform deep verification of a single bridge.
pub async fn deep_verify(
    bridge: &Bridge,
    timeout: Duration,
    cancel: &CancellationToken,
) -> DeepResult {
    let method = bridge.transport.token().to_string();

    if !matches!(bridge.transport, Transport::Obfs4) {
        return fail(
            &method,
            format!("deep verify not yet supported for {method}"),
        );
    }
    let Some(endpoint) = &bridge.endpoint else {
        return fail(&method, "no endpoint to verify".to_string());
    };
    let Some(binary) = locate(&["lyrebird", "obfs4proxy"]) else {
        return fail(
            &method,
            "obfs4 client (lyrebird/obfs4proxy) not installed — install it or Tor Browser"
                .to_string(),
        );
    };

    match run_obfs4(
        &binary,
        bridge,
        &endpoint.host,
        endpoint.port,
        timeout,
        cancel,
    )
    .await
    {
        Ok(ms) => DeepResult {
            ok: true,
            method,
            socks_ms: Some(ms),
            detail: format!("obfs4 handshake ok in {ms} ms"),
        },
        Err(detail) => fail(&method, detail),
    }
}

fn fail(method: &str, detail: String) -> DeepResult {
    DeepResult {
        ok: false,
        method: method.to_string(),
        socks_ms: None,
        detail,
    }
}

async fn run_obfs4(
    binary: &PathBuf,
    bridge: &Bridge,
    host: &str,
    port: u16,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<u32, String> {
    // Unique, owner-only state directory per test (D8): a shared predictable
    // path lets concurrent tests collide and other local users pre-create it.
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let state = std::env::temp_dir().join(format!(
        "bridgehop-pt-{}-{}-{seq}-{nanos}",
        bridge.id,
        std::process::id()
    ));
    std::fs::create_dir(&state).map_err(|e| format!("could not create PT state dir: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700));
    }

    let spawned = Command::new(binary)
        .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", "obfs4")
        .env("TOR_PT_STATE_LOCATION", &state)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&state);
            return Err(format!("could not start PT client: {e}"));
        }
    };

    // Drain stderr with a bound so a flooding PT cannot block on a full pipe
    // (and diagnostics are not silently discarded into /dev/null).
    if let Some(mut stderr) = child.stderr.take() {
        tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 4096];
            let mut total = 0usize;
            loop {
                match stderr.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        total += n;
                        if total > 64 * 1024 {
                            break;
                        }
                    }
                }
            }
        });
    }

    let outcome = async {
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "PT client produced no stdout".to_string())?;
        let socks = read_cmethod(stdout, "obfs4", timeout, cancel).await?;
        let (user, pass) = obfs4_socks_args(bridge)?;
        socks5_connect(socks, host, port, Some((&user, &pass)), timeout, cancel).await
    }
    .await;

    let _ = child.kill().await;
    let _ = child.wait().await;
    let _ = std::fs::remove_dir_all(&state);
    outcome
}

/// Read the PT's stdout until it announces a SOCKS proxy for `want`, or
/// errors / times out. A background task keeps draining stdout afterwards so
/// the PT never blocks on (or dies from) a closed/full stdout pipe (D8).
async fn read_cmethod(
    stdout: tokio::process::ChildStdout,
    want: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SocketAddr, String> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<SocketAddr, String>>();
    let want = want.to_string();
    tokio::spawn(async move {
        let mut lines = BufReader::new(stdout).lines();
        let mut tx = Some(tx);
        let mut drained = 0usize;
        loop {
            match lines.next_line().await {
                Ok(Some(line)) => {
                    drained += line.len();
                    if drained > 1024 * 1024 {
                        break;
                    }
                    if tx.is_none() {
                        continue; // keep draining after CMETHOD
                    }
                    let result = if let Some(addr) = parse_cmethod(&line, &want) {
                        Some(Ok(addr))
                    } else if line.starts_with("CMETHOD-ERROR")
                        || line.starts_with("ENV-ERROR")
                        || line.starts_with("VERSION-ERROR")
                    {
                        Some(Err(line))
                    } else if line.starts_with("CMETHODS DONE") {
                        Some(Err(format!("PT client did not provide {want}")))
                    } else {
                        None
                    };
                    if let Some(result) = result {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(result);
                        }
                    }
                }
                Ok(None) => {
                    if let Some(tx) = tx.take() {
                        let _ =
                            tx.send(Err("PT client exited before announcing a proxy".to_string()));
                    }
                    break;
                }
                Err(e) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(format!("reading PT client output: {e}")));
                    }
                    break;
                }
            }
        }
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("cancelled".to_string()),
        result = tokio::time::timeout(timeout, rx) => match result {
            Ok(Ok(addr)) => addr,
            Ok(Err(_)) => Err("PT client output reader stopped".to_string()),
            Err(_) => Err("PT client did not report a SOCKS proxy in time".to_string()),
        }
    }
}

/// Parse a `CMETHOD <transport> socks5|socks5h <addr>` line, returning the
/// SOCKS address for `want`. The proxy must be loopback: a PT announcing a
/// non-loopback SOCKS address is never connected to.
fn parse_cmethod(line: &str, want: &str) -> Option<SocketAddr> {
    let mut it = line.split_whitespace();
    if it.next()? != "CMETHOD" {
        return None;
    }
    if it.next()? != want {
        return None;
    }
    if !matches!(it.next()?, "socks5" | "socks5h") {
        return None;
    }
    let addr: SocketAddr = it.next()?.parse().ok()?;
    addr.ip().is_loopback().then_some(addr)
}

/// Escape a PT argument value per the PT spec: `\`, `;` and `=` are
/// backslash-escaped so a value can never inject extra arguments (T13).
fn escape_pt_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Build the SOCKS5 username/password carrying obfs4's per-bridge arguments
/// (cert, iat-mode). A missing cert is an error, never an empty argument.
fn obfs4_socks_args(bridge: &Bridge) -> Result<(String, String), String> {
    let cert = bridge
        .params
        .get("cert")
        .filter(|c| !c.is_empty())
        .ok_or_else(|| "obfs4 bridge line has no cert= parameter".to_string())?;
    let iat = bridge
        .params
        .get("iat-mode")
        .map(String::as_str)
        .unwrap_or("0");
    if !matches!(iat, "0" | "1" | "2") {
        return Err(format!("invalid iat-mode: {iat}"));
    }
    split_socks_args(&format!(
        "cert={};iat-mode={}",
        escape_pt_value(cert),
        escape_pt_value(iat)
    ))
}

/// Split a PT args string across SOCKS5 username/password (each ≤255 bytes),
/// per the PT spec. Splits on a UTF-8 boundary (never `split_at(255)` blindly,
/// which panics inside a multi-byte character) and rejects args that cannot
/// fit in the two fields instead of truncating them.
fn split_socks_args(args: &str) -> Result<(String, String), String> {
    if args.len() <= 255 {
        // A non-empty password is required by RFC 1929; a single NUL is the conventional filler.
        return Ok((args.to_string(), "\0".to_string()));
    }
    if args.len() > 510 {
        return Err(format!(
            "PT arguments are {} bytes; SOCKS username+password hold at most 510",
            args.len()
        ));
    }
    let mut split = 255;
    while !args.is_char_boundary(split) {
        split -= 1;
    }
    let (head, tail) = args.split_at(split);
    Ok((head.to_string(), tail.to_string()))
}

/// Whether an obfs4 client (lyrebird or obfs4proxy) is installed and locatable.
pub fn obfs4_available() -> bool {
    locate(&["lyrebird", "obfs4proxy"]).is_some()
}

/// The directory BridgeHop looks in for pluggable-transport binaries.
pub fn pt_dir() -> PathBuf {
    paths::data_dir().join("pt")
}

/// The platform executable name for a PT base name.
fn exe_name(base: &str) -> String {
    if cfg!(windows) {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

/// Find the first existing PT binary among `names`, searching BridgeHop's `pt` dir then Tor Browser.
fn locate(names: &[&str]) -> Option<PathBuf> {
    let mut dirs = vec![pt_dir()];
    dirs.extend(tor_browser_pt_dirs());
    for dir in dirs {
        for name in names {
            let candidate = dir.join(exe_name(name));
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Best-effort Tor Browser PluggableTransports directories per OS.
fn tor_browser_pt_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let home = directories::BaseDirs::new().map(|d| d.home_dir().to_path_buf());

    if cfg!(target_os = "windows") {
        if let Some(home) = &home {
            dirs.push(home.join(r"Desktop\Tor Browser\Browser\TorBrowser\Tor\PluggableTransports"));
        }
    } else if cfg!(target_os = "macos") {
        dirs.push(PathBuf::from(
            "/Applications/Tor Browser.app/Contents/MacOS/Tor/PluggableTransports",
        ));
        if let Some(home) = &home {
            dirs.push(
                home.join("Applications/Tor Browser.app/Contents/MacOS/Tor/PluggableTransports"),
            );
        }
    } else if let Some(home) = &home {
        dirs.push(home.join(
            ".local/share/torbrowser/tbb/x86_64/tor-browser/Browser/TorBrowser/Tor/PluggableTransports",
        ));
        dirs.push(home.join("Desktop/Tor Browser/Browser/TorBrowser/Tor/PluggableTransports"));
    }
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;

    #[test]
    fn parses_cmethod_line() {
        let addr = parse_cmethod("CMETHOD obfs4 socks5 127.0.0.1:41000", "obfs4").unwrap();
        assert_eq!(addr.port(), 41000);
        assert!(parse_cmethod("CMETHOD obfs4 socks5 127.0.0.1:41000", "snowflake").is_none());
        assert!(parse_cmethod("CMETHODS DONE", "obfs4").is_none());
        // socks5h is a valid PT announcement; non-loopback proxies are refused.
        assert!(parse_cmethod("CMETHOD obfs4 socks5h 127.0.0.1:41000", "obfs4").is_some());
        assert!(parse_cmethod("CMETHOD obfs4 socks5 192.168.1.5:41000", "obfs4").is_none());
    }

    #[test]
    fn obfs4_args_encode_cert_and_iat() {
        let bridge = parse_bridge_line(
            "obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=ABCDEF iat-mode=1",
        )
        .unwrap();
        let (user, pass) = obfs4_socks_args(&bridge).unwrap();
        assert_eq!(user, "cert=ABCDEF;iat-mode=1");
        assert_eq!(pass, "\0");
    }

    #[test]
    fn obfs4_args_escape_and_require_cert() {
        // T13: ; = \ inside a value must be escaped, never inject arguments.
        assert_eq!(escape_pt_value("a;b=c\\d"), "a\\;b\\=c\\\\d");
        let bridge = parse_bridge_line(
            "obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 iat-mode=0",
        )
        .unwrap();
        assert!(obfs4_socks_args(&bridge).is_err());
    }

    #[test]
    fn long_args_split_across_fields() {
        let long = "cert=".to_string() + &"A".repeat(300);
        let (user, pass) = split_socks_args(&long).unwrap();
        assert_eq!(user.len(), 255);
        assert_eq!(pass.len(), long.len() - 255);
    }

    #[test]
    fn split_never_panics_on_utf8_boundary() {
        // D8 regression: byte 255 falls inside a multi-byte character.
        let args = "A".repeat(254) + "é" + &"B".repeat(100);
        let (user, pass) = split_socks_args(&args).unwrap();
        assert!(user.len() <= 255 && pass.len() <= 255);
        assert_eq!(format!("{user}{pass}"), args);
        // Too long for both fields: error, never truncation.
        assert!(split_socks_args(&"A".repeat(511)).is_err());
    }
}
