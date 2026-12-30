//! Isolated-tor runner (§7.2): one fresh tor per bridge, one Bridge line,
//! owner-only DataDirectory deleted on every exit path, TAKEOWNERSHIP so
//! tor (and its PT children) die with the controller, kill-on-drop as the
//! backstop. The user's own Tor/proxy/DNS/firewall are never touched:
//! `-f` and `--defaults-torrc` point at our own files.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio_util::sync::CancellationToken;

use super::control::{
    circ_event_first_hop, circuit_first_hops, circuit_paths, fingerprint_of, link_identity,
    parse_bootstrap, parse_circ_path, parse_control_port_file, parse_orconn, parse_socks_listener,
    ControlClient, LinkIdentity, EVENTS_CORE, EVENTS_FULL,
};
use super::data::run_data_stage;
use super::{
    build_torrc, ensure_space_free_pt_path, is_supported_for_verify, pt_transports, Evidence,
    FailureCode, StageRecord, StageStatus, Timeouts, VerifyOptions, VerifyRecord,
};
use crate::capability::Stage;
use crate::model::{Bridge, Transport};

/// RAII temp dir: unique, owner-only (0700 on Unix), deleted on drop —
/// success, error, cancel and panic paths alike.
pub struct TempDirGuard(pub PathBuf);

impl TempDirGuard {
    pub fn new(tag: &str) -> std::io::Result<Self> {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "bridgehop-verify-{tag}-{}-{seq}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(TempDirGuard(dir))
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Locate a binary: explicit path, BridgeHop pt dir, then PATH.
pub fn locate_binary(explicit: Option<&Path>, names: &[&str]) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.is_file().then(|| p.to_path_buf());
    }
    let exe = |base: &str| {
        if cfg!(windows) {
            format!("{base}.exe")
        } else {
            base.to_string()
        }
    };
    for name in names {
        let candidate = crate::paths::data_dir().join("pt").join(exe(name));
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for name in names {
                let candidate = dir.join(exe(name));
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

pub fn tor_binary(opts: &VerifyOptions) -> Option<PathBuf> {
    locate_binary(opts.tor_path.as_deref(), &["tor"])
}

pub fn pt_binary(opts: &VerifyOptions, transport: &Transport) -> Option<PathBuf> {
    let names: &[&str] = match transport {
        Transport::Snowflake => &["lyrebird", "snowflake-client"],
        Transport::Conjure => &["lyrebird", "conjure-client"],
        Transport::Dnstt => &["lyrebird", "dnstt-client"],
        _ => &["lyrebird", "obfs4proxy"],
    };
    locate_binary(opts.pt_path.as_deref(), names)
}

/// Verify one bridge end-to-end (S0, S3, S4; S2/S2L from ORCONN/CIRC
/// evidence). Never returns VERIFIED without S4 data.
pub async fn verify_bridge(
    bridge: &Bridge,
    opts: &VerifyOptions,
    cancel: &CancellationToken,
) -> VerifyRecord {
    let mut record = VerifyRecord::new(bridge, opts);
    let mut ev = Evidence::default();
    let timeouts = opts
        .timeouts
        .unwrap_or_else(|| Timeouts::for_transport(&bridge.transport));

    // S0: strict parse already done by parser; invalid/unsupported stop here.
    if let Some(reason) = &bridge.invalid_reason {
        ev.invalid_config = true;
        ev.record(StageRecord::new(
            Stage::Parse,
            StageStatus::Failed,
            0,
            Some(&FailureCode::InvalidConfig),
            reason.clone(),
        ));
        record.finish(&ev);
        return record;
    }
    if !is_supported_for_verify(&bridge.transport) {
        ev.unsupported = true;
        ev.record(StageRecord::new(
            Stage::Parse,
            StageStatus::Unsupported,
            0,
            Some(&FailureCode::Unsupported),
            format!(
                "no real client for {} in this build; preserved, not probed",
                bridge.transport.token()
            ),
        ));
        record.finish(&ev);
        return record;
    }
    if super::validate_bridge_line_for_torrc(&bridge.raw).is_err() {
        ev.invalid_config = true;
        ev.record(StageRecord::new(
            Stage::Parse,
            StageStatus::Failed,
            0,
            Some(&FailureCode::InvalidConfig),
            "bridge line contains control characters",
        ));
        record.finish(&ev);
        return record;
    }
    ev.record(StageRecord::new(
        Stage::Parse,
        StageStatus::Passed,
        0,
        None,
        "strict parse ok",
    ));

    if cancel.is_cancelled() {
        ev.cancelled = true;
        record.finish(&ev);
        return record;
    }

    let Some(tor) = tor_binary(opts) else {
        ev.record(StageRecord::new(
            Stage::Bootstrap,
            StageStatus::Blocked,
            0,
            Some(&FailureCode::PtMissing),
            "tor binary not found (install tor or pass --tor); S3/S4 not run",
        ));
        record.log("BLOCKED pt_missing: tor binary not found");
        record.finish(&ev);
        return record;
    };
    let pt_needed = pt_transports(&bridge.transport);
    let pt = match pt_needed {
        Some(_) => match pt_binary(opts, &bridge.transport) {
            Some(p) => Some(p),
            None => {
                ev.record(StageRecord::new(
                    Stage::Bootstrap,
                    StageStatus::Blocked,
                    0,
                    Some(&FailureCode::PtMissing),
                    format!(
                        "pluggable-transport client (lyrebird) not found for {}; S3/S4 not run",
                        bridge.transport.token()
                    ),
                ));
                record.log("BLOCKED pt_missing: lyrebird not found");
                record.finish(&ev);
                return record;
            }
        },
        None => None,
    };

    match run_isolated(
        bridge,
        opts,
        &timeouts,
        &tor,
        pt.as_deref(),
        cancel,
        &mut record,
        &mut ev,
    )
    .await
    {
        Ok(()) => {}
        Err(code) => {
            if code == FailureCode::Cancelled {
                ev.cancelled = true;
            }
            // An engine error is a failed attempt, never UNTESTED.
            if !ev.stages.iter().any(|r| r.stage != Stage::Parse.code()) {
                ev.record(StageRecord::new(
                    Stage::Bootstrap,
                    StageStatus::Failed,
                    0,
                    Some(&code),
                    "isolated tor engine error before bootstrap",
                ));
            }
            record.log(format!("engine error {}", code.code()));
        }
    }
    record.finish(&ev);
    record
}

#[allow(clippy::too_many_arguments)]
async fn run_isolated(
    bridge: &Bridge,
    opts: &VerifyOptions,
    timeouts: &Timeouts,
    tor: &Path,
    pt: Option<&Path>,
    cancel: &CancellationToken,
    record: &mut VerifyRecord,
    ev: &mut Evidence,
) -> Result<(), FailureCode> {
    let guard = TempDirGuard::new(&bridge.id).map_err(|_| FailureCode::InternalError)?;
    let dir = guard.0.clone();

    let pt_arg = match (pt_transports(&bridge.transport), pt) {
        (Some(transports), Some(path)) => {
            let space_free =
                ensure_space_free_pt_path(path, &dir).map_err(|_| FailureCode::PtStartFailed)?;
            Some((transports, space_free))
        }
        _ => None,
    };
    // Warm re-check (T9): copy cached directory data only, never state.
    if let Some(warm_src) = &opts.warm_from {
        match super::advanced::copy_warm_cache(warm_src, &dir) {
            Ok(copied) => {
                record.cold = copied.is_empty();
                record.log(format!(
                    "warm re-check: copied {} cached directory file(s); timings not comparable to cold",
                    copied.len()
                ));
            }
            Err(e) => {
                record.log(format!("warm cache copy failed ({e}); continuing cold"));
                record.cold = true;
            }
        }
    }
    let torrc = build_torrc(
        &dir,
        bridge,
        pt_arg.as_ref().map(|(t, p)| (*t, p.as_path())),
        std::process::id(),
    )?;
    let torrc_path = dir.join("torrc");
    let defaults_path = dir.join("defaults-torrc");
    std::fs::write(&torrc_path, &torrc).map_err(|_| FailureCode::InternalError)?;
    std::fs::write(&defaults_path, "").map_err(|_| FailureCode::InternalError)?;
    record.log("isolated torrc written (one bridge, loopback auto ports)");

    let mut child: Child = Command::new(tor)
        .arg("-f")
        .arg(&torrc_path)
        .arg("--defaults-torrc")
        .arg(&defaults_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| FailureCode::PtStartFailed)?;

    // Drain stdout/stderr with bounds so tor never blocks on a full pipe.
    let flight_tx = {
        let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(256);
        if let Some(out) = child.stdout.take() {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.try_send(line);
                }
            });
        }
        if let Some(err) = child.stderr.take() {
            let tx = tx.clone();
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let _ = tx.try_send(line);
                }
            });
        }
        tokio::spawn(async move {
            let mut collected = Vec::new();
            while let Some(line) = rx.recv().await {
                if collected.len() < 256 {
                    collected.push(line);
                }
            }
            collected
        })
    };

    let result = drive_tor(bridge, opts, timeouts, &dir, cancel, record, ev).await;

    // Cleanup on every path: graceful SHUTDOWN was attempted in drive_tor;
    // kill + wait here, TAKEOWNERSHIP covers PT children, guard deletes dir.
    let _ = child.start_kill();
    let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
    if let Ok(Ok(lines)) = tokio::time::timeout(Duration::from_secs(2), flight_tx).await {
        for line in lines.iter().take(64) {
            record.log(format!("tor: {line}"));
        }
    }
    result
}

async fn drive_tor(
    bridge: &Bridge,
    opts: &VerifyOptions,
    timeouts: &Timeouts,
    dir: &Path,
    cancel: &CancellationToken,
    record: &mut VerifyRecord,
    ev: &mut Evidence,
) -> Result<(), FailureCode> {
    let started = Instant::now();
    // Wait for ControlPortWriteToFile.
    let control_file = dir.join("control.port");
    let control_addr = loop {
        if cancel.is_cancelled() {
            return Err(FailureCode::Cancelled);
        }
        if started.elapsed() > Duration::from_secs(30) {
            ev.record(StageRecord::new(
                Stage::Bootstrap,
                StageStatus::TimedOut,
                started.elapsed().as_millis() as u64,
                Some(&FailureCode::PtStartFailed),
                "tor did not write control.port within 30s",
            ));
            return Err(FailureCode::PtStartFailed);
        }
        if let Ok(contents) = std::fs::read_to_string(&control_file) {
            if let Some(addr) = parse_control_port_file(&contents) {
                break addr;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };

    let io_timeout = Duration::from_secs(15);
    let mut control = ControlClient::connect(control_addr, io_timeout)
        .await
        .map_err(|_| FailureCode::InternalError)?;
    let (methods, cookie_file, version) = control
        .protocolinfo(io_timeout)
        .await
        .map_err(|_| FailureCode::InternalError)?;
    record.tor_version = version;
    if methods.iter().any(|m| m == "SAFECOOKIE") {
        let cookie_path = cookie_file
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join("control_auth_cookie"));
        control
            .safecookie_auth(&cookie_path, io_timeout)
            .await
            .map_err(|e| {
                record.log(format!("SAFECOOKIE failed: {e}"));
                FailureCode::InternalError
            })?;
        record.log("SAFECOOKIE auth ok");
    } else if methods.iter().any(|m| m == "COOKIE") {
        let cookie_path = cookie_file
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join("control_auth_cookie"));
        let cookie = std::fs::read(&cookie_path).map_err(|_| FailureCode::InternalError)?;
        let reply = control
            .command(
                &format!("AUTHENTICATE {}", super::control::hex(&cookie)),
                io_timeout,
            )
            .await
            .map_err(|_| FailureCode::InternalError)?;
        if !reply.ok() {
            return Err(FailureCode::InternalError);
        }
        record.log("COOKIE auth ok (SAFECOOKIE not offered)");
    } else {
        return Err(FailureCode::InternalError);
    }
    let _ = control.command("TAKEOWNERSHIP", io_timeout).await;
    // PT_LOG/PT_STATUS exist in current tor; older tor replies 552.
    let reply = control
        .command(&format!("SETEVENTS {EVENTS_FULL}"), io_timeout)
        .await
        .map_err(|_| FailureCode::InternalError)?;
    if !reply.ok() {
        let _ = control
            .command(&format!("SETEVENTS {EVENTS_CORE}"), io_timeout)
            .await;
        record.log("PT events unsupported by this tor; core events only");
    }

    // T7: SOCKS port from GETINFO, never assumed.
    let mut socks_addr = None;
    for _ in 0..50 {
        if let Ok(reply) = control.getinfo("net/listeners/socks", io_timeout).await {
            if let Some(line) = reply.lines.first() {
                let value = line
                    .split_once('=')
                    .map(|(_, v)| v)
                    .unwrap_or(line.as_str());
                socks_addr = parse_socks_listener(value);
                if socks_addr.is_some() {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    // Bootstrap loop: total + no-progress deadlines, cancel-aware.
    let bootstrap_started = Instant::now();
    let mut last_progress = 0u8;
    let mut last_progress_at = Instant::now();
    let mut last_tag = String::new();
    let mut orconn_connected = false;
    let mut orconn_reason: Option<String> = None;
    let mut pt_log_seen = false;
    // A1/S2L: first-hop fingerprints observed live (ORCONN CONNECTED
    // target + CIRC BUILT events), so identity evidence is not lost
    // when circuits close before the post-bootstrap snapshot, and a
    // bootstrap stall after the link is up still records S2L.
    let mut observed_first_hops: Vec<String> = Vec::new();
    // A26: full circuit paths observed live (CIRC BUILT events).
    let mut observed_paths: Vec<Vec<String>> = Vec::new();

    if let Ok(reply) = control.getinfo("status/bootstrap-phase", io_timeout).await {
        for line in &reply.lines {
            if let Some(info) = parse_bootstrap(line) {
                last_progress = info.progress;
                last_tag = info.tag;
            }
        }
    }
    record.bootstrap_percent = last_progress;

    while last_progress < 100 {
        if cancel.is_cancelled() {
            ev.cancelled = true;
            ev.record(StageRecord::new(
                Stage::Bootstrap,
                StageStatus::Cancelled,
                bootstrap_started.elapsed().as_millis() as u64,
                Some(&FailureCode::Cancelled),
                format!("cancelled at {last_progress}% ({last_tag})"),
            ));
            let _ = control.command("SIGNAL SHUTDOWN", io_timeout).await;
            return Ok(());
        }
        if bootstrap_started.elapsed() > timeouts.bootstrap_total
            || last_progress_at.elapsed() > timeouts.bootstrap_no_progress
        {
            let code = FailureCode::BootstrapStall {
                percent: last_progress,
                tag: if last_tag.is_empty() {
                    "unknown".into()
                } else {
                    last_tag.clone()
                },
            };
            // S2 evidence stands even when bootstrap later stalls: an
            // ORCONN CONNECTED through the PT is a real client handshake
            // (proven in the hermetic lab, docs/VERIFICATION.md).
            if orconn_connected && pt_transports(&bridge.transport).is_some() {
                ev.record(StageRecord::new(
                    Stage::Handshake,
                    StageStatus::Passed,
                    bootstrap_started.elapsed().as_millis() as u64,
                    None,
                    "ORCONN CONNECTED through PT before bootstrap stall",
                ));
            }
            // A1/S2L evidence stands too: a link to the fingerprinted
            // bridge was established even though bootstrap stalled.
            // Unproven (no fingerprint / nothing observed) records
            // nothing here — the stall is the failure, not identity.
            match link_identity(bridge.fingerprint.as_deref(), &observed_first_hops) {
                LinkIdentity::Match => ev.record(StageRecord::new(
                    Stage::Link,
                    StageStatus::Passed,
                    bootstrap_started.elapsed().as_millis() as u64,
                    None,
                    "ORCONN/CIRC first hop matches bridge fingerprint (before bootstrap stall)",
                )),
                LinkIdentity::Mismatch => ev.record(StageRecord::new(
                    Stage::Link,
                    StageStatus::Failed,
                    bootstrap_started.elapsed().as_millis() as u64,
                    Some(&FailureCode::FingerprintMismatch),
                    "observed first hop does not match bridge fingerprint",
                )),
                LinkIdentity::Unproven => {}
            }
            ev.record(StageRecord::new(
                Stage::Bootstrap,
                StageStatus::TimedOut,
                bootstrap_started.elapsed().as_millis() as u64,
                Some(&code),
                format!(
                    "bootstrap stalled at {last_progress}% tag={last_tag} orconn_reason={} pt_log={pt_log_seen}",
                    orconn_reason.as_deref().unwrap_or("-")
                ),
            ));
            let _ = control.command("SIGNAL SHUTDOWN", io_timeout).await;
            return Ok(());
        }
        match control.read_reply(Duration::from_secs(2)).await {
            Ok(reply) if reply.code == 650 => {
                for line in &reply.lines {
                    record.log(format!("event: {line}"));
                    if let Some(info) = parse_bootstrap(line) {
                        if info.progress > last_progress {
                            last_progress = info.progress;
                            last_progress_at = Instant::now();
                        }
                        if !info.tag.is_empty() {
                            last_tag = info.tag.clone();
                        }
                        record.bootstrap_percent = last_progress;
                    }
                    if let Some(o) = parse_orconn(line) {
                        if o.status == "CONNECTED" {
                            orconn_connected = true;
                            if let Some(fp) = fingerprint_of(&o.target) {
                                if !observed_first_hops.contains(&fp) {
                                    observed_first_hops.push(fp);
                                }
                            }
                        }
                        if o.reason.is_some() {
                            orconn_reason = o.reason;
                        }
                    }
                    if let Some(fp) = circ_event_first_hop(line) {
                        if !observed_first_hops.contains(&fp) {
                            observed_first_hops.push(fp);
                        }
                    }
                    if let Some(path) = parse_circ_path(line) {
                        if !observed_paths.contains(&path) {
                            observed_paths.push(path);
                        }
                    }
                    if line.starts_with("PT_LOG") || line.starts_with("PT_STATUS") {
                        pt_log_seen = true;
                    }
                }
            }
            Ok(_) => {}
            Err(_) => {
                // Read timeout is normal between events; poll bootstrap-phase
                // occasionally in case an event was missed.
                if let Ok(reply) = control.getinfo("status/bootstrap-phase", io_timeout).await {
                    for line in &reply.lines {
                        if let Some(info) = parse_bootstrap(line) {
                            if info.progress > last_progress {
                                last_progress = info.progress;
                                last_progress_at = Instant::now();
                            }
                            last_tag = info.tag;
                            record.bootstrap_percent = last_progress;
                        }
                    }
                }
            }
        }
    }

    let bootstrap_ms = bootstrap_started.elapsed().as_millis() as u64;
    record.bootstrap_ms = Some(bootstrap_ms);
    record.bootstrap_percent = 100;

    // S2: a PT handshake must have succeeded for ORCONN to connect through
    // it. Vanilla has no S2. SOCKS success alone never counts (T2) — this
    // is tor's own OR connection state, not a SOCKS reply.
    if pt_transports(&bridge.transport).is_some() {
        ev.record(StageRecord::new(
            Stage::Handshake,
            if orconn_connected {
                StageStatus::Passed
            } else {
                StageStatus::Inconclusive
            },
            bootstrap_ms,
            None,
            if orconn_connected {
                "ORCONN CONNECTED through PT (real client handshake)"
            } else {
                "bootstrap done but no ORCONN CONNECTED event captured"
            },
        ));
    }

    // S2L (A1): an observed first hop (live ORCONN/CIRC events plus
    // the circuit-status snapshot, all BUILT circuits) must match the
    // bridge fingerprint. No fingerprint in the line, or no first hop
    // observed, is Inconclusive — identity unproven, never a pass.
    if let Ok(reply) = control.getinfo("circuit-status", io_timeout).await {
        for fp in circuit_first_hops(&reply.lines) {
            if !observed_first_hops.contains(&fp) {
                observed_first_hops.push(fp);
            }
        }
        for path in circuit_paths(&reply.lines) {
            if !observed_paths.contains(&path) {
                observed_paths.push(path);
            }
        }
    }
    let identity = link_identity(bridge.fingerprint.as_deref(), &observed_first_hops);
    if identity == LinkIdentity::Mismatch {
        ev.record(StageRecord::new(
            Stage::Link,
            StageStatus::Failed,
            bootstrap_ms,
            Some(&FailureCode::FingerprintMismatch),
            "observed first hop does not match bridge fingerprint",
        ));
        ev.record(StageRecord::new(
            Stage::Bootstrap,
            StageStatus::Passed,
            bootstrap_ms,
            None,
            "bootstrap 100% (identity mismatch recorded at S2L)",
        ));
        let _ = control.command("SIGNAL SHUTDOWN", io_timeout).await;
        return Ok(());
    }
    ev.record(StageRecord::new(
        Stage::Link,
        if identity == LinkIdentity::Match {
            StageStatus::Passed
        } else {
            StageStatus::Inconclusive
        },
        bootstrap_ms,
        None,
        match identity {
            LinkIdentity::Match => "observed first hop matches bridge fingerprint",
            _ if bridge.fingerprint.is_none() => "no fingerprint in bridge line; identity unproven",
            _ => "no ORCONN/CIRC first hop observed; identity unproven",
        },
    ));
    ev.record(StageRecord::new(
        Stage::Bootstrap,
        StageStatus::Passed,
        bootstrap_ms,
        None,
        "isolated tor bootstrapped to 100% through this one bridge",
    ));

    // S4 data stage.
    let Some(socks) = socks_addr else {
        ev.record(StageRecord::new(
            Stage::Data,
            StageStatus::Blocked,
            0,
            Some(&FailureCode::InternalError),
            "GETINFO net/listeners/socks gave no loopback listener",
        ));
        let _ = control.command("SIGNAL SHUTDOWN", io_timeout).await;
        return Ok(());
    };
    let data_started = Instant::now();
    let data_result = run_data_stage(socks, opts, timeouts, cancel).await;
    // A26: snapshot circuit paths after the data rounds too — fresh
    // circuits per round mean fresh exits to record.
    if let Ok(reply) = control.getinfo("circuit-status", io_timeout).await {
        for path in circuit_paths(&reply.lines) {
            if !observed_paths.contains(&path) {
                observed_paths.push(path);
            }
        }
    }
    record.path_diversity = super::path_diversity_score(&observed_paths);
    record.circuit_paths = observed_paths.clone();
    // Attribute distinct observed exits to successful rounds in order
    // (best-effort labelling; the path list itself is the evidence).
    let exits: Vec<String> = {
        let mut seen: Vec<String> = Vec::new();
        for path in &observed_paths {
            if let Some(exit) = path.last() {
                if !seen.contains(exit) {
                    seen.push(exit.clone());
                }
            }
        }
        seen
    };
    let attribute_exits = |rounds: &mut [super::RoundRecord]| {
        let mut next = 0;
        for round in rounds.iter_mut() {
            if round.ok && round.exit_fingerprint.is_none() {
                if let Some(exit) = exits.get(next) {
                    round.exit_fingerprint = Some(exit.clone());
                    next += 1;
                }
            }
        }
    };
    match data_result {
        Ok(mut outcome) => {
            attribute_exits(&mut outcome.rounds);
            record.bytes = outcome.bytes;
            record.first_byte_ms = outcome.first_byte_ms;
            record.throughput_bps = outcome.throughput_bps;
            let stats = super::round_stats(&outcome.rounds);
            record.log(format!(
                "A25 rounds {}/{} ok, latency p50={:?} p95={:?}, path_diversity={:?}",
                stats.rounds_ok,
                stats.rounds_total,
                stats.latency_p50_ms,
                stats.latency_p95_ms,
                record.path_diversity
            ));
            record.apply_rounds(outcome.rounds);
            if let Some(profile) = &outcome.profile {
                record.log(format!(
                    "A4 profile {:?} at_bytes={:?}: {}",
                    profile.class, profile.at_bytes, profile.hypothesis
                ));
            }
            record.profile = outcome.profile;
            ev.record(StageRecord::new(
                Stage::Data,
                StageStatus::Passed,
                data_started.elapsed().as_millis() as u64,
                None,
                format!(
                    "{} bytes over circuit, IsTor={:?}, attempts={}",
                    outcome.bytes, outcome.is_tor, outcome.attempts
                ),
            ));
        }
        Err(mut err) => {
            attribute_exits(&mut err.rounds);
            record.apply_rounds(err.rounds.clone());
            let code = err.code;
            if let Some(profile) = &err.profile {
                record.log(format!(
                    "A4 profile {:?} at_bytes={:?}: {}",
                    profile.class, profile.at_bytes, profile.hypothesis
                ));
            }
            record.profile = err.profile;
            if code == FailureCode::Cancelled {
                ev.cancelled = true;
            }
            ev.record(StageRecord::new(
                Stage::Data,
                if code == FailureCode::Cancelled {
                    StageStatus::Cancelled
                } else {
                    StageStatus::Failed
                },
                data_started.elapsed().as_millis() as u64,
                Some(&code),
                "data stage failed after bootstrap (BOOTSTRAPPED, not verified)",
            ));
        }
    }
    let _ = control.command("SIGNAL SHUTDOWN", io_timeout).await;
    Ok(())
}

/// Doctor report: what this machine can actually run (A12).
#[derive(Debug, Clone, serde::Serialize)]
pub struct DoctorReport {
    pub bridgehop_version: String,
    pub tor_path: Option<String>,
    pub pt_path: Option<String>,
    pub can_verify: bool,
    pub notes: Vec<String>,
    /// Data directory (store + source cache live here).
    pub data_dir: String,
    pub store_present: bool,
    pub source_cache_present: bool,
    /// Transports with a real client path in this build (D25 summary).
    pub verify_transports: Vec<String>,
}

pub fn doctor(opts: &VerifyOptions) -> DoctorReport {
    let tor = tor_binary(opts);
    let pt = locate_binary(opts.pt_path.as_deref(), &["lyrebird", "obfs4proxy"]);
    let mut notes = Vec::new();
    if tor.is_none() {
        notes.push("tor not found: S3/S4 verification unavailable (pt_missing)".into());
    }
    if pt.is_none() {
        notes.push(
            "lyrebird not found: PT transports (obfs4/webtunnel/snowflake/...) unavailable; \
             vanilla bridges can still be verified"
                .into(),
        );
    }
    if opts.vpn_detected {
        notes.push("VPN/proxy flagged: results are not representative of the local ISP".into());
    }
    let data_dir = crate::paths::data_dir();
    DoctorReport {
        bridgehop_version: env!("CARGO_PKG_VERSION").to_string(),
        can_verify: tor.is_some(),
        tor_path: tor.map(|p| p.to_string_lossy().to_string()),
        pt_path: pt.map(|p| p.to_string_lossy().to_string()),
        notes,
        store_present: data_dir.join("bridgehop.db").is_file(),
        source_cache_present: crate::sources::cache::cache_path().is_file(),
        data_dir: data_dir.to_string_lossy().to_string(),
        verify_transports: [
            "vanilla",
            "obfs4",
            "webtunnel",
            "snowflake",
            "meek_lite",
            "meek",
            "meek_azure",
            "conjure",
            "dnstt",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect(),
    }
}
