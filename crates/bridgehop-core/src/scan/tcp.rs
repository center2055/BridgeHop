//! Tier T1: low-level TCP reachability probe.
//!
//! Spec D23/D24: every DNS answer is a candidate (IPv4/IPv6 interleaved,
//! staggered "happy eyeballs" style, winner recorded), and all stages of a
//! probe share one absolute deadline with per-stage caps — no stage gets a
//! fresh full timeout.

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::{lookup_host, TcpStream};
use tokio_util::sync::CancellationToken;

/// Stagger between starting successive address attempts (D23).
pub(crate) const STAGGER: Duration = Duration::from_millis(250);

/// Time left until `deadline` (zero when already passed).
pub(crate) fn remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

/// A successful TCP connect: elapsed time, the winning address (D23), and
/// the stream itself (the front probe runs TLS over it).
#[derive(Debug)]
pub(crate) struct TcpProbe {
    pub ms: u32,
    pub winner: SocketAddr,
    pub stream: TcpStream,
}

/// Open a TCP connection to `host:port`, trying every resolved address with
/// staggered starts, all inside the absolute `deadline` (D23/D24).
pub(crate) async fn probe_tcp(
    host: &str,
    port: u16,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<TcpProbe, String> {
    let addrs = resolve_all(host, port, deadline, cancel).await?;
    connect_staggered(addrs, deadline, STAGGER, cancel).await
}

/// Connect to the first address that answers, starting attempts `stagger`
/// apart so a dead IPv6 route does not block a working IPv4 one (or the
/// reverse). The winner is recorded; losers are aborted.
pub(crate) async fn connect_staggered(
    addrs: Vec<SocketAddr>,
    deadline: Instant,
    stagger: Duration,
    cancel: &CancellationToken,
) -> Result<TcpProbe, String> {
    if addrs.is_empty() {
        return Err("DNS: no address".to_string());
    }
    let start = Instant::now();
    let mut set = tokio::task::JoinSet::new();
    for (i, addr) in addrs.into_iter().enumerate() {
        let delay = stagger * u32::try_from(i).unwrap_or(u32::MAX);
        set.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let left = remaining(deadline);
            if left.is_zero() {
                return Err("timed out".to_string());
            }
            match tokio::time::timeout(left, TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => Ok((addr, stream)),
                Ok(Err(err)) => Err(describe_io_error(&err)),
                Err(_) => Err("timed out".to_string()),
            }
        });
    }
    let mut last_err = "timed out".to_string();
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                set.abort_all();
                return Err("cancelled".to_string());
            }
            joined = set.join_next() => match joined {
                Some(Ok(Ok((winner, stream)))) => {
                    set.abort_all();
                    return Ok(TcpProbe {
                        ms: start.elapsed().as_millis() as u32,
                        winner,
                        stream,
                    });
                }
                Some(Ok(Err(err))) => {
                    // A fast refusal from one address must not kill slower
                    // attempts still in flight; only the last error counts.
                    last_err = err;
                    if set.is_empty() {
                        return Err(last_err);
                    }
                }
                Some(Err(_)) => {
                    if set.is_empty() {
                        return Err(last_err);
                    }
                }
                None => return Err(last_err),
            }
        }
    }
}

/// Resolve `host:port` to every candidate address, IPv4/IPv6 interleaved so
/// neither family monopolises the staggered attempts. DNS gets a per-stage
/// cap (half the remaining budget, at most 5 s) inside the absolute
/// deadline (D24); IP literals skip DNS entirely.
pub(crate) async fn resolve_all(
    host: &str,
    port: u16,
    deadline: Instant,
    cancel: &CancellationToken,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let left = remaining(deadline);
    if left.is_zero() {
        return Err("timed out".to_string());
    }
    let dns_cap = (left / 2)
        .clamp(Duration::from_millis(100), Duration::from_secs(5))
        .min(left);
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("cancelled".to_string()),
        result = tokio::time::timeout(dns_cap, lookup_host((host, port))) => match result {
            Ok(Ok(addrs)) => {
                let addrs: Vec<SocketAddr> = addrs.collect();
                if addrs.is_empty() {
                    Err("DNS: no address".to_string())
                } else {
                    Ok(interleave_families(addrs))
                }
            }
            Ok(Err(_)) => Err("DNS failed".to_string()),
            Err(_) => Err("DNS timed out".to_string()),
        }
    }
}

/// Interleave IPv6 and IPv4 answers (preserving order within each family,
/// deduplicated), starting with whichever family the resolver put first.
fn interleave_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6: Vec<SocketAddr> = Vec::new();
    let mut v4: Vec<SocketAddr> = Vec::new();
    for addr in addrs {
        let bucket = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
        if !bucket.contains(&addr) {
            bucket.push(addr);
        }
    }
    // IPv4 first (most bridge endpoints are IPv4), IPv6 interleaved as the
    // staggered backup; either family can win.
    let (first, second) = (v4, v6);
    let mut out = Vec::with_capacity(first.len() + second.len());
    let mut a = first.into_iter();
    let mut b = second.into_iter();
    loop {
        match (a.next(), b.next()) {
            (Some(x), Some(y)) => {
                out.push(x);
                out.push(y);
            }
            (Some(x), None) => out.push(x),
            (None, Some(y)) => out.push(y),
            (None, None) => break,
        }
    }
    out
}

/// Map an I/O error to a short, user-facing detail string (mirrors `DescribeSocketError`).
pub(crate) fn describe_io_error(err: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match err.kind() {
        ErrorKind::ConnectionRefused => "refused".to_string(),
        ErrorKind::TimedOut => "timed out".to_string(),
        ErrorKind::HostUnreachable => "host unreachable".to_string(),
        ErrorKind::NetworkUnreachable => "network unreachable".to_string(),
        _ => err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn interleave_alternates_families_and_dedupes() {
        let a: SocketAddr = "1.2.3.4:443".parse().unwrap();
        let b: SocketAddr = "5.6.7.8:443".parse().unwrap();
        let c: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let d: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        assert_eq!(interleave_families(vec![a, b, c, d, a]), vec![a, c, b, d]);
        assert_eq!(interleave_families(vec![c, d]), vec![c, d]);
    }

    #[tokio::test]
    async fn staggered_connect_uses_second_address_and_records_winner() {
        // D23: first answer refuses, second works — winner is recorded.
        // Bind live before dropping dead: ephemeral-port reuse (common on
        // Windows) must not make the "dead" and "live" addresses identical.
        let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead.local_addr().unwrap();
        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        assert_ne!(dead_addr, live_addr);
        drop(dead);
        // A parallel test/process may be handed the freed ephemeral port
        // (Windows recycles them fast); only proceed once the dead address
        // really refuses, retrying setup a bounded number of times.
        let mut dead_addr = dead_addr;
        for _ in 0..20 {
            match tokio::net::TcpStream::connect(dead_addr).await {
                Err(_) => break,
                Ok(_) => {
                    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    dead_addr = l.local_addr().unwrap();
                    assert_ne!(dead_addr, live_addr);
                    drop(l);
                }
            }
        }
        let cancel = CancellationToken::new();
        let probe = connect_staggered(
            vec![dead_addr, live_addr],
            Instant::now() + Duration::from_secs(5),
            Duration::from_millis(10),
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(probe.winner, live_addr);
    }

    #[tokio::test]
    async fn absolute_deadline_bounds_the_whole_probe() {
        // D24: an unroutable target must fail at the deadline, not after a
        // fresh timeout per stage.
        let cancel = CancellationToken::new();
        // Warm up (DNS cache, allocator, timer) so the 500 ms bound below
        // measures the deadline logic, not cold-start on a loaded runner.
        let _ = probe_tcp("10.255.255.1", 9, Instant::now(), &cancel).await;
        let started = Instant::now();
        // Deadline already passed: no stage may start a fresh timeout.
        let err = probe_tcp("10.255.255.1", 9, Instant::now(), &cancel)
            .await
            .unwrap_err();
        assert_eq!(err, "timed out");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }
}
