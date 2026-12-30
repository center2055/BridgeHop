//! A9 connect mode tor lifecycle: launch and manage one isolated tor per
//! upstream bridge for the loopback SOCKS forwarder, with health checks,
//! failover ordering and exponential-backoff restarts.
//!
//! Safety: loopback only (§10), owner-only temp DataDirectory per tor,
//! SAFECOOKIE control auth, TAKEOWNERSHIP, kill-on-drop + RAII directory
//! deletion on every path. A managed tor's SOCKS greeting answering is a
//! liveness check of *our own* tor, never bridge evidence (T2) — connect
//! mode does not verify bridges; `verify` (S3/S4) does.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

use super::advanced::{failover_order, socks_health, ConnectUpstream};
use super::control::{
    parse_bootstrap, parse_control_port_file, parse_socks_listener, ControlClient,
};
use super::engine::{pt_binary, tor_binary, TempDirGuard};
use super::{build_torrc, ensure_space_free_pt_path, pt_transports, FailureCode, VerifyOptions};
use crate::model::Bridge;

/// Exponential restart backoff: 1s, 2s, 4s, … capped at 60s. Pure.
pub fn restart_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(6);
    Duration::from_secs((1u64 << shift).min(60))
}

/// One managed isolated tor process serving one bridge.
pub struct ManagedTor {
    pub label: String,
    pub bridge_id: String,
    pub socks_addr: SocketAddr,
    control_addr: SocketAddr,
    child: Child,
    // Held for RAII deletion; dropped after the child is killed.
    _guard: TempDirGuard,
    pub bootstrap_percent: u8,
}

impl ManagedTor {
    /// Spawn an isolated tor for `bridge` and wait until its control port
    /// answers, auth succeeds and the SOCKS listener is known. Bootstrap
    /// completion is *not* required to return — health checks report the
    /// bootstrap percent and the forwarder only prefers healthy upstreams.
    pub async fn spawn(
        bridge: &Bridge,
        opts: &VerifyOptions,
        control_timeout: Duration,
    ) -> Result<ManagedTor, FailureCode> {
        let tor = tor_binary(opts).ok_or(FailureCode::PtMissing)?;
        let pt = match pt_transports(&bridge.transport) {
            Some(_) => Some(pt_binary(opts, &bridge.transport).ok_or(FailureCode::PtMissing)?),
            None => None,
        };
        Self::spawn_with(bridge, &tor, pt.as_deref(), control_timeout).await
    }

    /// Spawn with explicit binaries (tests use a fake tor).
    pub async fn spawn_with(
        bridge: &Bridge,
        tor: &Path,
        pt: Option<&Path>,
        control_timeout: Duration,
    ) -> Result<ManagedTor, FailureCode> {
        let guard = TempDirGuard::new(&format!("connect-{}", bridge.id))
            .map_err(|_| FailureCode::InternalError)?;
        let dir = guard.0.clone();
        let pt_arg = match (pt_transports(&bridge.transport), pt) {
            (Some(transports), Some(path)) => {
                let space_free = ensure_space_free_pt_path(path, &dir)
                    .map_err(|_| FailureCode::PtStartFailed)?;
                Some((transports, space_free))
            }
            _ => None,
        };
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

        let mut child = Command::new(tor)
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
        // Drain both pipes with bounds so tor never blocks on a full pipe.
        if let Some(out) = child.stdout.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(out).lines();
                let mut kept = 0usize;
                while let Ok(Some(_line)) = lines.next_line().await {
                    kept += 1;
                    if kept > 4096 {
                        // Keep draining, stop counting: bounded memory.
                        kept = 4096;
                    }
                }
            });
        }
        if let Some(err) = child.stderr.take() {
            tokio::spawn(async move {
                let mut lines = BufReader::new(err).lines();
                while let Ok(Some(_line)) = lines.next_line().await {}
            });
        }

        let started = Instant::now();
        let control_file = dir.join("control.port");
        let control_addr = loop {
            if started.elapsed() > control_timeout {
                let _ = child.start_kill();
                let _ = tokio::time::timeout(Duration::from_secs(5), child.wait()).await;
                return Err(FailureCode::PtStartFailed);
            }
            if let Ok(contents) = std::fs::read_to_string(&control_file) {
                if let Some(addr) = parse_control_port_file(&contents) {
                    break addr;
                }
            }
            // A tor that exits early will never write the file.
            if let Ok(Some(_status)) = child.try_wait() {
                return Err(FailureCode::PtStartFailed);
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };

        let io_timeout = Duration::from_secs(15);
        let mut control = ControlClient::connect(control_addr, io_timeout)
            .await
            .map_err(|_| FailureCode::InternalError)?;
        let (methods, cookie_file, _version) = control
            .protocolinfo(io_timeout)
            .await
            .map_err(|_| FailureCode::InternalError)?;
        let cookie_path = cookie_file
            .map(PathBuf::from)
            .unwrap_or_else(|| dir.join("control_auth_cookie"));
        if methods.iter().any(|m| m == "SAFECOOKIE") {
            control
                .safecookie_auth(&cookie_path, io_timeout)
                .await
                .map_err(|_| FailureCode::InternalError)?;
        } else if methods.iter().any(|m| m == "COOKIE") {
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
        } else {
            return Err(FailureCode::InternalError);
        }
        let _ = control.command("TAKEOWNERSHIP", io_timeout).await;

        // T7: SOCKS listener from GETINFO, loopback only.
        let mut socks_addr = None;
        for _ in 0..50 {
            if let Ok(reply) = control.getinfo("net/listeners/socks", io_timeout).await {
                if let Some(line) = reply.lines.first() {
                    let value = line.split_once('=').map(|(_, v)| v).unwrap_or(line);
                    socks_addr = parse_socks_listener(value);
                    if socks_addr.is_some() {
                        break;
                    }
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let socks_addr = socks_addr.ok_or(FailureCode::InternalError)?;
        let bootstrap_percent = bootstrap_percent(&mut control).await.unwrap_or(0);

        Ok(ManagedTor {
            label: format!(
                "{} {}",
                bridge.transport.token(),
                &bridge.id[..bridge.id.len().min(8)]
            ),
            bridge_id: bridge.id.clone(),
            socks_addr,
            control_addr,
            child,
            _guard: guard,
            bootstrap_percent,
        })
    }

    pub fn upstream(&self) -> ConnectUpstream {
        ConnectUpstream {
            label: self.label.clone(),
            socks_addr: self.socks_addr,
        }
    }

    /// True while the tor process is still running.
    pub fn is_running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// Health: process alive + SOCKS greeting answers + bootstrap percent
    /// refreshed from the control port when reachable.
    pub async fn health(&mut self, timeout: Duration) -> bool {
        if !self.is_running() {
            return false;
        }
        if !socks_health(self.socks_addr, timeout).await {
            return false;
        }
        if let Ok(mut control) = ControlClient::connect(self.control_addr, timeout).await {
            if let Some(percent) = bootstrap_percent(&mut control).await {
                self.bootstrap_percent = percent;
            }
        }
        true
    }

    /// Graceful shutdown: SIGNAL SHUTDOWN, then kill + wait. The temp
    /// directory is deleted when the guard drops with `self`.
    pub async fn shutdown(mut self) {
        if let Ok(mut control) =
            ControlClient::connect(self.control_addr, Duration::from_secs(3)).await
        {
            let _ = control
                .command("SIGNAL SHUTDOWN", Duration::from_secs(3))
                .await;
        }
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(5), self.child.wait()).await;
    }
}

async fn bootstrap_percent(control: &mut ControlClient) -> Option<u8> {
    let reply = control
        .getinfo("status/bootstrap-phase", Duration::from_secs(5))
        .await
        .ok()?;
    reply
        .lines
        .first()
        .and_then(|line| parse_bootstrap(line))
        .map(|info| info.progress)
}

/// Per-upstream restart state for the connect manager.
#[derive(Debug, Clone, Default)]
pub struct UpstreamState {
    pub consecutive_failures: u32,
    pub next_retry_unix: u64,
}

impl UpstreamState {
    pub fn record_failure(&mut self, now_unix: u64) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.next_retry_unix =
            now_unix.saturating_add(restart_backoff(self.consecutive_failures).as_secs());
    }
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.next_retry_unix = 0;
    }
    pub fn retry_due(&self, now_unix: u64) -> bool {
        now_unix >= self.next_retry_unix
    }
}

/// Order managed upstreams for the forwarder: healthy first (failover),
/// then input order. Pure wrapper over the tested ordering.
pub fn managed_failover_order(healthy: &[bool]) -> Vec<usize> {
    let dummy: Vec<ConnectUpstream> = healthy
        .iter()
        .enumerate()
        .map(|(i, _)| ConnectUpstream {
            label: i.to_string(),
            socks_addr: "127.0.0.1:1".parse().expect("loopback literal"),
        })
        .collect();
    failover_order(&dummy, healthy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::parse_bridge_line;

    #[test]
    fn backoff_doubles_and_caps() {
        assert_eq!(restart_backoff(1), Duration::from_secs(1));
        assert_eq!(restart_backoff(2), Duration::from_secs(2));
        assert_eq!(restart_backoff(3), Duration::from_secs(4));
        assert_eq!(restart_backoff(7), Duration::from_secs(60));
        assert_eq!(restart_backoff(100), Duration::from_secs(60));
        let mut state = UpstreamState::default();
        state.record_failure(1_000);
        assert_eq!(state.next_retry_unix, 1_001);
        assert!(!state.retry_due(1_000));
        assert!(state.retry_due(1_001));
        state.record_failure(1_001);
        assert_eq!(state.next_retry_unix, 1_003);
        state.record_success();
        assert_eq!(state.consecutive_failures, 0);
        assert!(state.retry_due(0));
    }

    #[test]
    fn failover_prefers_healthy() {
        assert_eq!(managed_failover_order(&[false, true, false]), vec![1, 0, 2]);
        assert_eq!(managed_failover_order(&[true, true]), vec![0, 1]);
    }

    #[tokio::test]
    async fn spawn_missing_tor_fails_cleanly() {
        let bridge = parse_bridge_line("obfs4 1.2.3.4:443 cert=abc iat-mode=0").unwrap();
        let missing = std::env::temp_dir().join("bridgehop-no-such-tor-binary");
        let result =
            ManagedTor::spawn_with(&bridge, &missing, Some(&missing), Duration::from_secs(2)).await;
        assert!(matches!(result, Err(FailureCode::PtStartFailed)));
    }

    /// Fake tor that never writes control.port: spawn must time out,
    /// kill the child and clean up (RAII), not hang or leak.
    #[cfg(unix)]
    #[tokio::test]
    async fn spawn_fake_tor_timeout_kills_and_cleans_up() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "bh-faketor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("fake-tor");
        std::fs::write(&fake, "#!/bin/sh\nsleep 30\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let bridge = parse_bridge_line("1.2.3.4:443").unwrap();
        let started = Instant::now();
        let result = ManagedTor::spawn_with(&bridge, &fake, None, Duration::from_millis(600)).await;
        assert!(matches!(result, Err(FailureCode::PtStartFailed)));
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "timeout path must not hang"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
