//! Pluggable-transport launcher for deep verification (spec D8).
//!
//! Runs a PT client as a Tor "managed transport" (the standard PT spec handshake over env vars +
//! stdout), reads the `CMETHOD` line announcing its local SOCKS proxy, then performs a SOCKS5
//! CONNECT through it to the bridge's endpoint — proving the transport client accepted a real
//! connection attempt, not just TCP reachability.
//!
//! Supported transports are discovered by CMETHOD, not assumed: the candidate binary
//! (`lyrebird` first, then the transport's dedicated client where one exists) is launched with
//! `TOR_PT_CLIENT_TRANSPORTS=<name>` and must announce `CMETHOD <name> socks5 <loopback>`.
//! A binary answering `CMETHODS DONE` without the transport, or no binary installed at all,
//! yields a typed `unsupported:` result — never a fake handshake and never "bridge dead".
//! Transports with no PT-client integration here (vanilla, dnstt, conjure, obsolete obfs2/3,
//! scramblesuit, unknown) are likewise typed unsupported without launching anything.
//!
//! Honesty (T2): for snowflake/meek a SOCKS CONNECT success can be granted before a data
//! channel exists, so the success detail says exactly that; it is S2-level evidence at most,
//! never S4 verification.
//!
//! Cleanup kills the whole process tree (see [`kill_process_tree`]): PT clients spawn helpers
//! (snowflake's WebRTC stack, lyrebird children), and killing only the direct child would leak
//! them holding the state directory and network sockets.
//!
//! NOTE: the live handshake path requires a real PT binary and a reachable bridge, so it is
//! validated outside CI. The protocol pieces (CMETHOD parsing/discovery classification, SOCKS
//! arg encoding, target guard, process-tree kill) are unit-tested.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use tokio_util::sync::CancellationToken;

use super::super::tcp::is_public_ip;
use super::socks::socks5_connect;
use crate::model::{Bridge, DeepResult, Transport};
use crate::paths;

/// How one candidate PT binary's run ended. `Unsupported` (CMETHOD
/// discovery said this binary cannot provide the transport) is the only
/// outcome that falls through to the next candidate binary; a real
/// handshake failure is reported as-is rather than retried against
/// another client, which would double the network footprint.
enum PtRunOutcome {
    Connected(u32),
    Unsupported(String),
    Failed(String),
}

/// CMETHOD discovery plan for a transport: the transport name requested
/// via `TOR_PT_CLIENT_TRANSPORTS` / expected in the `CMETHOD` line, and
/// candidate client binaries in preference order. `lyrebird` provides
/// obfs4, meek_lite and webtunnel; snowflake's client is the separate
/// `snowflake-client` (lyrebird is still asked first and will answer
/// `CMETHODS DONE`, which discovery treats as typed unsupported for that
/// binary, not as a bridge failure).
struct PtPlan {
    cmethod_name: &'static str,
    binaries: &'static [&'static str],
}

fn pt_plan(transport: &Transport) -> Option<PtPlan> {
    Some(match transport {
        Transport::Obfs4 => PtPlan {
            cmethod_name: "obfs4",
            binaries: &["lyrebird", "obfs4proxy"],
        },
        Transport::Snowflake => PtPlan {
            cmethod_name: "snowflake",
            binaries: &["lyrebird", "snowflake-client"],
        },
        // Bridge lines say meek / meek-azure / meek_lite; the PT client
        // registers the transport as meek_lite.
        Transport::MeekLite | Transport::Meek | Transport::MeekAzure => PtPlan {
            cmethod_name: "meek_lite",
            binaries: &["lyrebird", "meek-client"],
        },
        Transport::Webtunnel => PtPlan {
            cmethod_name: "webtunnel",
            binaries: &["lyrebird"],
        },
        _ => return None,
    })
}

/// Perform deep verification of a single bridge.
pub async fn deep_verify(
    bridge: &Bridge,
    timeout: Duration,
    cancel: &CancellationToken,
) -> DeepResult {
    let method = bridge.transport.token().to_string();

    let Some(plan) = pt_plan(&bridge.transport) else {
        return unsupported(
            &method,
            format!("deep verify not supported for {method}: no PT client integration"),
        );
    };
    let Some(endpoint) = &bridge.endpoint else {
        return unsupported(&method, "no endpoint to verify".to_string());
    };
    // T1: never hand a PT a private/reserved literal target to dial.
    if let Err(detail) = guard_pt_targets(bridge) {
        return unsupported(&method, detail);
    }
    let args = match pt_socks_args(bridge) {
        Ok(args) => args,
        Err(detail) => return fail(&method, detail),
    };

    // Locate candidate binaries (deduplicated by path: lyrebird found in
    // both the pt dir and Tor Browser is still one candidate).
    let mut candidates: Vec<(&'static str, PathBuf)> = Vec::new();
    for name in plan.binaries {
        if let Some(path) = locate(&[name]) {
            if !candidates.iter().any(|(_, p)| p == &path) {
                candidates.push((name, path));
            }
        }
    }
    if candidates.is_empty() {
        return unsupported(
            &method,
            format!(
                "deep verify for {method} needs {} (not installed) — install lyrebird or Tor Browser",
                plan.binaries.join("/")
            ),
        );
    }

    let mut last_unsupported: Option<String> = None;
    for (name, binary) in &candidates {
        match run_pt(
            name,
            binary,
            bridge,
            &plan,
            &endpoint.host,
            endpoint.port,
            &args,
            timeout,
            cancel,
        )
        .await
        {
            PtRunOutcome::Connected(ms) => {
                // T2 honesty: snowflake/meek may grant SOCKS before a
                // data channel exists; label the evidence level exactly.
                let caveat = if matches!(
                    bridge.transport,
                    Transport::Snowflake
                        | Transport::MeekLite
                        | Transport::Meek
                        | Transport::MeekAzure
                ) {
                    " (SOCKS CONNECT accepted by PT client; early-grant transport, not S4 verification)"
                } else {
                    ""
                };
                return DeepResult {
                    ok: true,
                    method: method.clone(),
                    socks_ms: Some(ms),
                    detail: format!("{method} PT handshake ok in {ms} ms{caveat}"),
                };
            }
            PtRunOutcome::Unsupported(detail) => last_unsupported = Some(detail),
            PtRunOutcome::Failed(detail) => return fail(&method, detail),
        }
    }
    unsupported(
        &method,
        last_unsupported.unwrap_or_else(|| format!("no installed PT client provides {method}")),
    )
}

fn fail(method: &str, detail: String) -> DeepResult {
    DeepResult {
        ok: false,
        method: method.to_string(),
        socks_ms: None,
        detail,
    }
}

/// Typed unsupported result: `ok == false` with an `unsupported:` detail
/// prefix, so consumers can distinguish "cannot test this here" (no
/// evidence about the bridge) from a handshake that ran and failed.
fn unsupported(method: &str, detail: String) -> DeepResult {
    fail(method, format!("unsupported: {detail}"))
}

/// SOCKS username/password carrying the bridge's PT arguments. obfs4
/// keeps its strict cert/iat-mode encoding; fronted transports forward
/// every bridge-line parameter (`url=`, `fronts=`, `ice=`, `addr=`, …)
/// exactly as Tor passes them to the PT, each value escaped (T13) so no
/// value can inject extra arguments.
fn pt_socks_args(bridge: &Bridge) -> Result<(String, String), String> {
    if matches!(bridge.transport, Transport::Obfs4) {
        return obfs4_socks_args(bridge);
    }
    // snowflake/meek/webtunnel are meaningless without their broker/front
    // URL; a missing url= is an invalid configuration, not an empty arg.
    match bridge.params.get("url") {
        Some(url) if !url.is_empty() => {}
        _ => {
            return Err(format!(
                "{} bridge line has no url= parameter",
                bridge.transport.token()
            ))
        }
    }
    let args = bridge
        .params
        .iter()
        .map(|(key, value)| format!("{key}={}", escape_pt_value(value)))
        .collect::<Vec<_>>()
        .join(";");
    split_socks_args(&args)
}

/// T1 guard for targets a PT client would dial on our behalf. The PT
/// resolves hostnames internally, so post-resolution filtering (as in
/// the S1 probe) is impossible here; what we can and do refuse is any
/// *literal* non-public target: a direct transport's endpoint, and any
/// `url=`/`front(s)=`/`addr=`/`targets=`/`ice=` host that is a private,
/// loopback or reserved IP literal. Fronted placeholder endpoints are
/// exempt — the PT never dials them (the real targets are the params).
/// In the scan pipeline deep verify additionally only runs after an S1
/// pass, whose resolved front addresses were already policy-filtered.
fn guard_pt_targets(bridge: &Bridge) -> Result<(), String> {
    if !bridge.transport.is_fronted() {
        if let Some(endpoint) = &bridge.endpoint {
            if let Ok(ip) = endpoint.host.parse::<std::net::IpAddr>() {
                if !is_public_ip(ip) {
                    return Err(
                        "blocked non-public target address (SSRF guard); not probed".to_string()
                    );
                }
            }
        }
    }
    for key in [
        "url", "front", "fronts", "addr", "targets", "ice", "doh", "dot",
    ] {
        if let Some(value) = bridge.params.get(key) {
            for host in param_hosts(value) {
                if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                    if !is_public_ip(ip) {
                        return Err(format!(
                            "blocked non-public {key}= target address (SSRF guard); not probed"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

/// Extract the dialed hosts from a PT parameter value: URL authorities,
/// comma/plus/pipe-separated front lists, `targets=url|front+front`
/// groups, and `ice=stun:host:port` servers. Best-effort and purely
/// syntactic — used only to spot non-public IP literals (T1).
fn param_hosts(value: &str) -> Vec<String> {
    let mut hosts = Vec::new();
    for part in value.split([',', '+', '|']) {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let part = part
            .strip_prefix("stun:")
            .or_else(|| part.strip_prefix("turn:"))
            .unwrap_or(part);
        let authority = part.split_once("://").map(|(_, rest)| rest).unwrap_or(part);
        let authority = authority.split('/').next().unwrap_or(authority);
        let authority = authority
            .rsplit_once('@')
            .map(|(_, rest)| rest)
            .unwrap_or(authority);
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest)
        } else {
            authority.split(':').next().unwrap_or(authority)
        };
        if !host.is_empty() {
            hosts.push(host.to_string());
        }
    }
    hosts
}

/// Put a PT child in its own process group (Unix) / windowless console
/// (Windows) so the whole tree can be killed at cleanup. Std-only: no
/// libc/windows-sys dependency is added for this.
fn configure_process_tree(cmd: &mut Command) {
    #[cfg(unix)]
    {
        // New process group with pgid == child pid; grandchildren
        // inherit it unless they explicitly setsid() away.
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        // CREATE_NO_WINDOW: no console flash for the PT client.
        cmd.creation_flags(0x0800_0000);
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = cmd;
    }
}

/// Kill a PT client and its whole process tree, then reap it.
///
/// - Unix: the child was spawned in its own process group
///   ([`configure_process_tree`]), so `kill(-pgid, SIGKILL)` reaches
///   helpers/grandchildren too. Called via the libc `kill` symbol std
///   already links — no new dependency. A grandchild that called
///   `setsid()` escapes the group; that residual risk is accepted and
///   documented here (PT clients do not normally do this).
/// - Windows: `taskkill /PID <pid> /T /F` (std `Command` only) walks
///   and force-kills the tree.
/// - Everywhere: stdin is closed first (`TOR_PT_EXIT_ON_STDIN_CLOSE`),
///   the direct child is reaped with a bounded wait, and a plain
///   `child.kill()` is the fallback. `kill_on_drop` at spawn remains a
///   last-resort backstop for the direct child only.
async fn kill_process_tree(child: &mut tokio::process::Child) {
    drop(child.stdin.take());
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        kill_process_group(pid);
    }
    #[cfg(windows)]
    if let Some(pid) = child.id() {
        taskkill_tree(pid).await;
    }
    // Reap with a bound; SIGKILL/taskkill should land immediately.
    if tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .is_err()
    {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
}

/// `kill(-pid, SIGKILL)`: signal the child's whole process group.
#[cfg(unix)]
fn kill_process_group(pid: u32) {
    // SAFETY: `kill` is a plain libc syscall wrapper taking two ints;
    // std links libc on every Unix target we build for. A negative pid
    // targets the process group whose id is the PT child's pid (set at
    // spawn). Errors (ESRCH: already gone) are intentionally ignored.
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    if let Ok(pid) = i32::try_from(pid) {
        if pid > 1 {
            // SAFETY: see above; SIGKILL == 9 on all supported Unixes.
            unsafe { kill(-pid, 9) };
        }
    }
}

/// `taskkill /PID <pid> /T /F`: force-kill the Windows process tree.
#[cfg(windows)]
async fn taskkill_tree(pid: u32) {
    let mut cmd = Command::new("taskkill");
    cmd.args(["/PID", &pid.to_string(), "/T", "/F"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000); // CREATE_NO_WINDOW
                                      // Bounded: a hung taskkill must not hang cleanup; the caller's
                                      // child.kill() fallback still runs.
    let _ = tokio::time::timeout(Duration::from_secs(5), cmd.status()).await;
}

#[allow(clippy::too_many_arguments)]
async fn run_pt(
    binary_name: &str,
    binary: &PathBuf,
    bridge: &Bridge,
    plan: &PtPlan,
    host: &str,
    port: u16,
    args: &(String, String),
    timeout: Duration,
    cancel: &CancellationToken,
) -> PtRunOutcome {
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
    if let Err(e) = std::fs::create_dir(&state) {
        return PtRunOutcome::Failed(format!("could not create PT state dir: {e}"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o700));
    }

    let mut cmd = Command::new(binary);
    cmd.env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", plan.cmethod_name)
        .env("TOR_PT_STATE_LOCATION", &state)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    configure_process_tree(&mut cmd);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&state);
            return PtRunOutcome::Failed(format!("could not start PT client: {e}"));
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
            .ok_or_else(|| PtRunOutcome::Failed("PT client produced no stdout".to_string()))?;
        let socks = read_cmethod(stdout, plan.cmethod_name, binary_name, timeout, cancel).await?;
        socks5_connect(socks, host, port, Some((&args.0, &args.1)), timeout, cancel)
            .await
            .map(PtRunOutcome::Connected)
            .map_err(PtRunOutcome::Failed)
    }
    .await;
    let outcome = outcome.unwrap_or_else(|outcome| outcome);

    kill_process_tree(&mut child).await;
    let _ = std::fs::remove_dir_all(&state);
    outcome
}

/// Read the PT's stdout until it announces a SOCKS proxy for `want`, or
/// errors / times out. A background task keeps draining stdout afterwards so
/// the PT never blocks on (or dies from) a closed/full stdout pipe (D8).
async fn read_cmethod(
    stdout: tokio::process::ChildStdout,
    want: &str,
    binary_name: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<SocketAddr, PtRunOutcome> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Result<SocketAddr, PtRunOutcome>>();
    let want = want.to_string();
    let binary_name = binary_name.to_string();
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
                    let result = match classify_pt_line(&line, &want) {
                        PtLine::Cmethod(addr) => Some(Ok(addr)),
                        PtLine::Error => Some(Err(PtRunOutcome::Failed(line))),
                        // CMETHOD discovery: this binary cannot provide
                        // the transport — typed unsupported, and the
                        // caller may try the next candidate binary.
                        PtLine::Done => Some(Err(PtRunOutcome::Unsupported(format!(
                            "installed PT client {binary_name} does not provide {want} \
                             (CMETHODS DONE)"
                        )))),
                        PtLine::Other => None,
                    };
                    if let Some(result) = result {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(result);
                        }
                    }
                }
                Ok(None) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(PtRunOutcome::Failed(
                            "PT client exited before announcing a proxy".to_string(),
                        )));
                    }
                    break;
                }
                Err(e) => {
                    if let Some(tx) = tx.take() {
                        let _ = tx.send(Err(PtRunOutcome::Failed(format!(
                            "reading PT client output: {e}"
                        ))));
                    }
                    break;
                }
            }
        }
    });
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(PtRunOutcome::Failed("cancelled".to_string())),
        result = tokio::time::timeout(timeout, rx) => match result {
            Ok(Ok(addr)) => addr,
            Ok(Err(_)) => Err(PtRunOutcome::Failed(
                "PT client output reader stopped".to_string(),
            )),
            Err(_) => Err(PtRunOutcome::Failed(
                "PT client did not report a SOCKS proxy in time".to_string(),
            )),
        }
    }
}

/// One line of PT managed-transport IPC (stdout), classified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PtLine {
    /// `CMETHOD <want> socks5|socks5h <loopback addr>`: proxy announced.
    Cmethod(SocketAddr),
    /// `CMETHOD-ERROR` / `ENV-ERROR` / `VERSION-ERROR`: fatal PT error.
    Error,
    /// `CMETHODS DONE` without our transport: PT cannot provide it.
    Done,
    /// Anything else (VERSION, STATUS, log noise): keep reading.
    Other,
}

fn classify_pt_line(line: &str, want: &str) -> PtLine {
    if let Some(addr) = parse_cmethod(line, want) {
        PtLine::Cmethod(addr)
    } else if line.starts_with("CMETHOD-ERROR")
        || line.starts_with("ENV-ERROR")
        || line.starts_with("VERSION-ERROR")
    {
        PtLine::Error
    } else if line.starts_with("CMETHODS DONE") {
        PtLine::Done
    } else {
        PtLine::Other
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
    // The split must satisfy both fields: head <= 255 and tail <= 255,
    // i.e. split in [len-255, 255], on a char boundary. Backing up from
    // 255 alone can leave a >255 tail when a multi-byte character
    // straddles byte 255 of a near-510-byte string (property-found);
    // if no boundary exists inside the window the args cannot be
    // delivered intact, so error instead of emitting an oversized field.
    let lo = args.len() - 255;
    let mut split = 255;
    while split >= lo && !args.is_char_boundary(split) {
        split -= 1;
    }
    if split < lo {
        return Err(
            "PT arguments cannot split across SOCKS fields on a character boundary".to_string(),
        );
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
        // Property-found: near-510 args whose only in-window split points
        // fall inside a multi-byte character must error, never emit a
        // >255-byte SOCKS field. 252 + 4-byte char + 254 = 510 bytes;
        // the sole candidate split (255) is inside the character.
        let args = "A".repeat(252) + "😀" + &"B".repeat(254);
        assert_eq!(args.len(), 510);
        assert!(split_socks_args(&args).is_err());
    }

    #[test]
    fn pt_plan_covers_beyond_obfs4_and_rejects_unsupported() {
        // D8: snowflake/meek/webtunnel get CMETHOD discovery plans;
        // transports without a PT integration stay typed unsupported.
        let plan = pt_plan(&Transport::Obfs4).unwrap();
        assert_eq!(plan.cmethod_name, "obfs4");
        assert_eq!(plan.binaries, &["lyrebird", "obfs4proxy"]);
        let plan = pt_plan(&Transport::Snowflake).unwrap();
        assert_eq!(plan.cmethod_name, "snowflake");
        assert_eq!(plan.binaries, &["lyrebird", "snowflake-client"]);
        for meek in [Transport::MeekLite, Transport::Meek, Transport::MeekAzure] {
            let plan = pt_plan(&meek).unwrap();
            assert_eq!(plan.cmethod_name, "meek_lite");
            assert_eq!(plan.binaries[0], "lyrebird");
        }
        let plan = pt_plan(&Transport::Webtunnel).unwrap();
        assert_eq!(plan.cmethod_name, "webtunnel");
        assert_eq!(plan.binaries, &["lyrebird"]);
        for unsupported_t in [
            Transport::Vanilla,
            Transport::Dnstt,
            Transport::Conjure,
            Transport::Obfs3,
            Transport::Obfs2,
            Transport::ScrambleSuit,
            Transport::Unknown("fancypt".to_string()),
        ] {
            assert!(pt_plan(&unsupported_t).is_none(), "{unsupported_t}");
        }
    }

    #[tokio::test]
    async fn deep_verify_unsupported_transport_is_typed() {
        // No binary is launched for a transport with no PT integration;
        // the result is typed unsupported, never a handshake failure.
        let bridge =
            parse_bridge_line("5.6.7.8:443 A7E7616C91B2FD83005B986A816EE9365F1360F4").unwrap();
        let cancel = CancellationToken::new();
        let result = deep_verify(&bridge, Duration::from_secs(1), &cancel).await;
        assert!(!result.ok);
        assert_eq!(result.method, "vanilla");
        assert!(
            result.detail.starts_with("unsupported:"),
            "{}",
            result.detail
        );
        assert!(result.socks_ms.is_none());
    }

    #[test]
    fn fronted_pt_args_forward_all_params_escaped() {
        let bridge = parse_bridge_line(
            "snowflake 192.0.2.3:80 2B280B23E1107BB62ABFC40DDCC8824814F80A72 \
             url=https://broker.example/ fronts=front-a.example,front-b.example \
             ice=stun:stun.example:19302 utls-imitate=hellorandomizedalpn",
        )
        .unwrap();
        let (user, pass) = pt_socks_args(&bridge).unwrap();
        let joined = if pass == "\0" {
            user
        } else {
            format!("{user}{pass}")
        };
        // BTreeMap order; every param forwarded, values escaped (T13):
        // the `=` inside no value here, but `;`/`=` separators are ours.
        assert!(joined.contains("url=https://broker.example/"), "{joined}");
        assert!(
            joined.contains("fronts=front-a.example,front-b.example"),
            "{joined}"
        );
        assert!(joined.contains("ice=stun:stun.example:19302"), "{joined}");
        assert!(
            joined.contains("utls-imitate=hellorandomizedalpn"),
            "{joined}"
        );
        // Missing url= is an error, never an empty argument.
        let bridge = parse_bridge_line(
            "webtunnel [2001:db8::1]:443 A7E7616C91B2FD83005B986A816EE9365F1360F4",
        )
        .unwrap();
        assert!(pt_socks_args(&bridge).unwrap_err().contains("url="));
    }

    #[test]
    fn pt_target_guard_blocks_private_literals() {
        // T1: a PT must never be handed a private/reserved literal to dial.
        let fp = "A7E7616C91B2FD83005B986A816EE9365F1360F4";
        for line in [
            format!("obfs4 192.168.1.5:443 {fp} cert=AbC iat-mode=0"),
            format!("obfs4 127.0.0.1:443 {fp} cert=AbC iat-mode=0"),
            format!("snowflake 192.0.2.3:80 {fp} url=https://10.0.0.5/ fronts=front.example"),
            format!("snowflake 192.0.2.3:80 {fp} url=https://broker.example/ fronts=127.0.0.1"),
            format!(
                "webtunnel [2001:db8::1]:443 {fp} url=https://wt.example/ addr=169.254.1.1:443"
            ),
            format!("meek_lite 192.0.2.20:80 {fp} url=https://meek.example/ front=[fd00::1]"),
        ] {
            let bridge = parse_bridge_line(&line).unwrap();
            let err = guard_pt_targets(&bridge).unwrap_err();
            assert!(err.contains("SSRF guard"), "{line}: {err}");
        }
        for line in [
            format!("obfs4 5.6.7.8:443 {fp} cert=AbC iat-mode=0"),
            // Fronted placeholder endpoint is exempt; public fronts pass.
            format!("snowflake 192.0.2.3:80 {fp} url=https://broker.example/ fronts=front.example"),
            format!("webtunnel [2001:db8::1]:443 {fp} url=https://wt.example/ addr=8.8.8.8:443"),
        ] {
            let bridge = parse_bridge_line(&line).unwrap();
            assert!(guard_pt_targets(&bridge).is_ok(), "{line}");
        }
        // Host extraction shapes.
        assert_eq!(
            param_hosts("https://broker.example:8443/path"),
            vec!["broker.example"]
        );
        assert_eq!(
            param_hosts("front-a.example,front-b.example:443"),
            vec!["front-a.example", "front-b.example"]
        );
        assert_eq!(
            param_hosts("https://meek.example/|front-a.example+front-b.example"),
            vec!["meek.example", "front-a.example", "front-b.example"]
        );
        assert_eq!(param_hosts("stun:stun.example:19302"), vec!["stun.example"]);
        assert_eq!(param_hosts("[2001:db8::1]:443"), vec!["2001:db8::1"]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn kill_process_tree_reaps_grandchildren() {
        // D8: cleanup must kill the PT's helpers, not only the direct
        // child. A shell spawning a background sleep stands in for a PT
        // with a helper process, in its own process group as at spawn.
        crate::test_support::install_panic_hook();
        // Unique per run (pid alone collides across concurrent test
        // binaries / stale files from a crashed run).
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let pid_file = std::env::temp_dir().join(format!(
            "bridgehop-pt-tree-test-{}-{seq}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&pid_file);
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("sleep 30 & echo $! > \"$1\"; wait")
            .arg("sh")
            .arg(&pid_file)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        configure_process_tree(&mut cmd);
        let mut child = cmd.spawn().unwrap();
        // Wait (bounded) for the grandchild pid to be recorded.
        let mut grandchild: Option<i32> = None;
        // 10 s bound: process spawn + shell startup on a loaded Intel
        // mac runner can take far longer than the old 2 s poll.
        for _ in 0..500 {
            if let Ok(text) = std::fs::read_to_string(&pid_file) {
                if let Ok(pid) = text.trim().parse::<i32>() {
                    grandchild = Some(pid);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let grandchild = grandchild.expect("grandchild pid recorded");
        kill_process_tree(&mut child).await;
        let _ = std::fs::remove_file(&pid_file);
        // Grandchild must be gone (kill(pid, 0) -> ESRCH), bounded poll
        // for reaping by init.
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        let mut gone = false;
        // 10 s bound: reparenting/reaping by launchd under load is not
        // instant; the assertion (grandchild gone) is unchanged.
        for _ in 0..500 {
            // SAFETY: signal 0 only probes existence.
            if unsafe { kill(grandchild, 0) } != 0 {
                gone = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(gone, "grandchild {grandchild} survived process-tree kill");
    }

    /// Deterministic seeded property tests (SPEC §15). Zero new
    /// dependencies: a hand-rolled xorshift64* with a fixed seed.
    mod property {
        use super::*;

        struct Rng(u64);
        impl Rng {
            fn next_u64(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x >> 12;
                x ^= x << 25;
                x ^= x >> 27;
                self.0 = x;
                x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            }
            fn below(&mut self, n: usize) -> usize {
                (self.next_u64() % n as u64) as usize
            }
            fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
                &items[self.below(items.len())]
            }
        }

        const POOL: &[char] = &[
            'a', 'Z', '0', ' ', ':', '=', ';', '\\', '.', '[', ']', '#', '\t', 'é', '€', '😀', 'س',
            '\u{200f}', '\u{ff1a}',
        ];

        fn arbitrary(rng: &mut Rng, max_chars: usize) -> String {
            let len = rng.below(max_chars + 1);
            (0..len).map(|_| *rng.pick(POOL)).collect()
        }

        #[test]
        fn pt_ipc_lines_never_panic_and_classify_exactly() {
            let mut rng = Rng(0x9701_0001);
            for _ in 0..10_000 {
                let line = arbitrary(&mut rng, 120);
                let _ = parse_cmethod(&line, "obfs4");
                let _ = classify_pt_line(&line, "obfs4");
                if let Some(addr) = parse_cmethod(&line, "obfs4") {
                    assert!(addr.ip().is_loopback(), "non-loopback accepted: {line:?}");
                }
            }
            for _ in 0..5_000 {
                // Structured CMETHOD lines: accepted iff transport, type
                // and loopback address are all exactly right.
                let transport = *rng.pick(&["obfs4", "snowflake", "webtunnel", "OBFS4"]);
                let kind = *rng.pick(&["socks5", "socks5h", "socks4", "http"]);
                let port = rng.below(65536);
                let (addr, loopback) = match rng.below(4) {
                    0 => (format!("127.0.0.1:{port}"), true),
                    1 => (format!("[::1]:{port}"), true),
                    2 => (format!("192.168.1.{}:{port}", rng.below(256)), false),
                    _ => (format!("8.8.8.8:{port}"), false),
                };
                let line = format!("CMETHOD {transport} {kind} {addr}");
                let want_ok =
                    transport == "obfs4" && matches!(kind, "socks5" | "socks5h") && loopback;
                assert_eq!(parse_cmethod(&line, "obfs4").is_some(), want_ok, "{line}");
                assert_eq!(
                    matches!(classify_pt_line(&line, "obfs4"), PtLine::Cmethod(_)),
                    want_ok,
                    "{line}"
                );
                // Error / done / noise lines classify by prefix.
                let err = format!(
                    "{} {}",
                    rng.pick(&["CMETHOD-ERROR", "ENV-ERROR", "VERSION-ERROR"]),
                    arbitrary(&mut rng, 30)
                );
                assert_eq!(classify_pt_line(&err, "obfs4"), PtLine::Error, "{err:?}");
                assert_eq!(classify_pt_line("CMETHODS DONE", "obfs4"), PtLine::Done);
                assert_eq!(classify_pt_line("VERSION 1", "obfs4"), PtLine::Other);
                assert_eq!(classify_pt_line("", "obfs4"), PtLine::Other);
            }
        }

        fn unescape_pt_value(value: &str) -> String {
            let mut out = String::new();
            let mut chars = value.chars();
            while let Some(ch) = chars.next() {
                if ch == '\\' {
                    if let Some(next) = chars.next() {
                        out.push(next);
                    }
                } else {
                    out.push(ch);
                }
            }
            out
        }

        #[test]
        fn escape_pt_value_round_trips_and_neutralises_injection() {
            let mut rng = Rng(0x9701_0002);
            for _ in 0..5_000 {
                let value = arbitrary(&mut rng, 80);
                let escaped = escape_pt_value(&value);
                assert_eq!(unescape_pt_value(&escaped), value);
                assert!(escaped.chars().count() <= 2 * value.chars().count());
                // No unescaped ; or = can survive to inject an argument.
                let mut chars = escaped.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        let _ = chars.next();
                    } else {
                        assert!(!matches!(ch, ';' | '='), "{escaped:?}");
                    }
                }
            }
        }

        #[test]
        fn split_socks_args_always_fits_or_errors() {
            let mut rng = Rng(0x9701_0003);
            for _ in 0..10_000 {
                // Lengths concentrated around the 255/510 boundaries,
                // with multi-byte characters straddling them.
                let target = 200 + rng.below(400);
                let mut args = String::new();
                while args.len() < target {
                    args.push(*rng.pick(&['A', 'é', '€', '😀', ';', '=']));
                }
                match split_socks_args(&args) {
                    Ok((user, pass)) => {
                        assert!(user.len() <= 255, "user {} B", user.len());
                        assert!(pass.len() <= 255, "pass {} B", pass.len());
                        if args.len() <= 255 {
                            assert_eq!(user, args);
                            assert_eq!(pass, "\0");
                        } else {
                            assert_eq!(format!("{user}{pass}"), args);
                        }
                    }
                    Err(_) => {
                        // Error is only honest when delivery is impossible:
                        // too long, or no char boundary inside the window
                        // that keeps both fields <= 255.
                        let impossible = args.len() > 510
                            || (args.len() > 255
                                && !(args.len() - 255..=255).any(|i| args.is_char_boundary(i)));
                        assert!(impossible, "split failed for {} B args", args.len());
                    }
                }
            }
        }

        #[test]
        fn obfs4_socks_args_properties() {
            let mut rng = Rng(0x9701_0004);
            for _ in 0..2_000 {
                let cert: String = (0..rng.below(600))
                    .map(|_| *rng.pick(&['A', 'b', '1', '+', '/', '=', ';', '\\']))
                    .collect();
                let iat = rng.below(3);
                let line = format!(
                    "obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert={cert} iat-mode={iat}"
                );
                let bridge = parse_bridge_line(&line).unwrap();
                match obfs4_socks_args(&bridge) {
                    Ok((user, pass)) => {
                        assert!(!cert.is_empty());
                        assert!(user.len() <= 255 && pass.len() <= 255);
                        let joined = if pass == "\0" {
                            user.clone()
                        } else {
                            format!("{user}{pass}")
                        };
                        assert_eq!(
                            joined,
                            format!("cert={};iat-mode={iat}", escape_pt_value(&cert))
                        );
                    }
                    Err(_) => {
                        // Only a missing cert or undeliverable length fails.
                        let escaped_len = escape_pt_value(&cert).len();
                        assert!(
                            cert.is_empty() || escaped_len + "cert=;iat-mode=0".len() > 510,
                            "cert {} B escaped",
                            escaped_len
                        );
                    }
                }
            }
            // Invalid iat-mode is an error, never passed through.
            let bridge = parse_bridge_line(
                "obfs4 5.6.7.8:1234 A7E7616C91B2FD83005B986A816EE9365F1360F4 cert=AbC iat-mode=9",
            )
            .unwrap();
            assert!(obfs4_socks_args(&bridge).is_err());
        }
    }
}
