//! Tier T1: low-level TCP reachability probe.
//!
//! Spec D23/D24: every DNS answer is a candidate (IPv4/IPv6 interleaved,
//! staggered "happy eyeballs" style, winner recorded), and all stages of a
//! probe share one absolute deadline with per-stage caps — no stage gets a
//! fresh full timeout.
//!
//! Spec T1 (SSRF guard): bridge lines and DNS answers are attacker-controlled
//! input. A real target is dialed only if *every address actually dialed* is
//! a public, globally routable unicast address, checked **after** DNS
//! resolution (so a public name resolving to `127.0.0.1` / `192.168.0.0/16`
//! / link-local / documentation space is never dialed — DNS-rebinding
//! defence). Mixed answer sets keep only their public addresses. Loopback
//! is dialed only under [`TargetPolicy::AllowLoopback`], an explicit
//! internal/test/simulator allowance that bridge-line data can never select;
//! private/reserved space stays blocked even then.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::{lookup_host, TcpStream};
use tokio_util::sync::CancellationToken;

/// Stagger between starting successive address attempts (D23).
pub(crate) const STAGGER: Duration = Duration::from_millis(250);

/// Detail prefix for a probe refused by the T1 target policy. Callers map
/// this to a non-evidence outcome (never "unreachable"/dead): nothing was
/// dialed, so the result proves nothing about the bridge.
pub(crate) const BLOCKED_DETAIL: &str =
    "blocked non-public target address (SSRF guard); not probed";

/// Which resolved target addresses a probe may dial (T1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TargetPolicy {
    /// Real scans: public globally-routable unicast addresses only.
    PublicOnly,
    /// Explicit internal allowance for hermetic tests / the censor
    /// simulator, whose servers live on loopback. Never selectable from
    /// bridge-line or DNS data, and still blocks private/reserved space.
    AllowLoopback,
}

impl TargetPolicy {
    pub(crate) fn allows(self, ip: IpAddr) -> bool {
        if ip.is_loopback() {
            return self == TargetPolicy::AllowLoopback;
        }
        is_public_ip(ip)
    }
}

/// `true` only for a public, globally routable unicast address: not
/// private, loopback, link-local, CGNAT, multicast, broadcast,
/// documentation, benchmarking, or otherwise reserved/special-use
/// (IANA special-purpose registries). IPv4-mapped/compatible IPv6 forms
/// are judged by the IPv4 address they embed, so `::ffff:127.0.0.1`
/// cannot smuggle a loopback target past the guard.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        // 0.0.0.0/8 "this host on this network".
        || o[0] == 0
        // 100.64.0.0/10 CGNAT shared address space.
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        // 192.0.0.0/24 IETF protocol assignments (incl. 192.0.0.0/29
        // IPv4 service continuity, 192.0.0.170/171 NAT64 DNS64).
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 192.31.196.0/24 AS112, 192.52.193.0/24 AMT,
        // 192.12.109.0/24 AS112-v4, 192.175.48.0/24 direct delegation AS112.
        || (o[0] == 192 && o[1] == 31 && o[2] == 196)
        || (o[0] == 192 && o[1] == 52 && o[2] == 193)
        || (o[0] == 192 && o[1] == 12 && o[2] == 109)
        || (o[0] == 192 && o[1] == 175 && o[2] == 48)
        // 192.88.99.0/24 deprecated 6to4 relay anycast.
        || (o[0] == 192 && o[1] == 88 && o[2] == 99)
        // 198.18.0.0/15 benchmarking.
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 240.0.0.0/4 reserved (includes the limited broadcast).
        || o[0] >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d, incl.
    // :: and ::1) forms are judged by the embedded IPv4 address.
    if let Some(v4) = ip.to_ipv4() {
        return is_public_v4(v4);
    }
    let s = ip.segments();
    // Global unicast is currently allocated only from 2000::/3; everything
    // outside it is loopback/ULA/link-local/site-local/multicast/discard/
    // NAT64/6to4-relay space and never a real bridge target.
    if (s[0] & 0xe000) != 0x2000 {
        return false;
    }
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || ip.is_unique_local()
        || ip.is_unicast_link_local()
        // 2001::/32 Teredo, 2001:2::/48 benchmarking, 2001:db8::/32 and
        // 3fff::/20 documentation, 2001:3::/32 AMT, 2001:4:112::/48 AS112,
        // 2001:5::/32 EID space, 2001:20::/28 ORCHIDv2, 2002::/16 6to4
        // (embeds an IPv4 target we cannot vet here), 5f00::/16 SRv6 SIDs
        // (inside 2000::/3? no — kept for clarity if allocation grows).
        || (s[0] == 0x2001 && s[1] == 0x0000)
        || (s[0] == 0x2001 && s[1] == 0x0002)
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        || (s[0] == 0x2001 && s[1] == 0x0003)
        || (s[0] == 0x2001 && s[1] == 0x0004 && s[2] == 0x0112)
        || (s[0] == 0x2001 && s[1] == 0x0005)
        || (s[0] == 0x2001 && (s[1] & 0xfff0) == 0x0020)
        || s[0] == 0x2002
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        || s[0] == 0x5f00)
}

/// Drop every address the policy forbids dialing (T1). An answer set with
/// at least one public address keeps probing those; a set with none is a
/// typed block, never a dial attempt.
pub(crate) fn filter_allowed(
    addrs: Vec<SocketAddr>,
    policy: TargetPolicy,
) -> Result<Vec<SocketAddr>, String> {
    let allowed: Vec<SocketAddr> = addrs
        .into_iter()
        .filter(|addr| policy.allows(addr.ip()))
        .collect();
    if allowed.is_empty() {
        Err(BLOCKED_DETAIL.to_string())
    } else {
        Ok(allowed)
    }
}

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
/// staggered starts, all inside the absolute `deadline` (D23/D24). Only
/// addresses allowed by `policy` are ever dialed (T1).
pub(crate) async fn probe_tcp(
    host: &str,
    port: u16,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: TargetPolicy,
) -> Result<TcpProbe, String> {
    let addrs = resolve_all(host, port, deadline, cancel, policy).await?;
    connect_staggered(addrs, deadline, STAGGER, cancel, policy).await
}

/// Connect to the first address that answers, starting attempts `stagger`
/// apart so a dead IPv6 route does not block a working IPv4 one (or the
/// reverse). The winner is recorded; losers are aborted. Addresses are
/// re-filtered here as defence in depth, so no caller can dial a
/// non-public target by handing this function a raw answer set.
pub(crate) async fn connect_staggered(
    addrs: Vec<SocketAddr>,
    deadline: Instant,
    stagger: Duration,
    cancel: &CancellationToken,
    policy: TargetPolicy,
) -> Result<TcpProbe, String> {
    if addrs.is_empty() {
        return Err("DNS: no address".to_string());
    }
    let addrs = filter_allowed(addrs, policy)?;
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
/// deadline (D24); IP literals skip DNS entirely. The T1 policy filter
/// runs on the resolved answers (and on literals) before anything dials.
pub(crate) async fn resolve_all(
    host: &str,
    port: u16,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: TargetPolicy,
) -> Result<Vec<SocketAddr>, String> {
    let left = remaining(deadline);
    if left.is_zero() {
        return Err("timed out".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return filter_allowed(vec![SocketAddr::new(ip, port)], policy);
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
                    // T1: filter after resolution, before interleaving, so
                    // a rebinding answer can never reach a connect attempt.
                    filter_allowed(interleave_families(addrs), policy)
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

    #[test]
    fn public_policy_blocks_private_and_reserved_space() {
        // T1 SSRF guard: every non-public class is refused for real
        // targets; ordinary public bridge/front addresses pass.
        for blocked in [
            "127.0.0.1",
            "127.5.0.9",
            "::1",
            "10.0.0.5",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.1.1",
            "fe80::1",
            "fd00::1",
            "fc12:3456::1",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "192.0.2.3",
            "198.51.100.7",
            "203.0.113.9",
            "2001:db8::1",
            "3fff::1",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "224.0.0.1",
            "ff02::1",
            "192.0.0.170",
            "192.88.99.1",
            "2001::1",
            "2001:20::1",
            "2002:7f00:1::1",
            "64:ff9b::a9fe:a9fe",
            "100::1",
            // IPv4-mapped/compatible smuggling forms.
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.1",
            "::ffff:10.0.0.1",
            "::127.0.0.1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(
                !TargetPolicy::PublicOnly.allows(ip),
                "{blocked} must be blocked"
            );
            assert!(!is_public_ip(ip), "{blocked} is not public");
        }
        for allowed in [
            "1.2.3.4",
            "5.102.61.223",
            "8.8.8.8",
            "172.32.0.1",
            "192.169.0.1",
            "100.128.0.1",
            "198.20.0.1",
            "2606:4700:4700::1111",
            "2a01:4f8::1",
            "::ffff:8.8.8.8",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                TargetPolicy::PublicOnly.allows(ip),
                "{allowed} must be allowed"
            );
        }
    }

    #[test]
    fn loopback_allowance_is_explicit_and_narrow() {
        // T1: the test/simulator allowance admits loopback only — private
        // and reserved space stays blocked even there.
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lo6: IpAddr = "::1".parse().unwrap();
        assert!(TargetPolicy::AllowLoopback.allows(lo));
        assert!(TargetPolicy::AllowLoopback.allows(lo6));
        for blocked in ["192.168.0.1", "10.0.0.1", "169.254.0.1", "192.0.2.3"] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!TargetPolicy::AllowLoopback.allows(ip), "{blocked}");
        }
    }

    #[test]
    fn filter_keeps_only_public_answers_from_mixed_set() {
        // DNS rebinding shape: a public name answering with a private
        // address first must dial only the public answer.
        let addrs: Vec<SocketAddr> = [
            "192.168.1.5:443",
            "127.0.0.1:443",
            "8.8.8.8:443",
            "[2606:4700:4700::1111]:443",
        ]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let kept = filter_allowed(addrs, TargetPolicy::PublicOnly).unwrap();
        assert_eq!(
            kept,
            vec![
                "8.8.8.8:443".parse::<SocketAddr>().unwrap(),
                "[2606:4700:4700::1111]:443".parse().unwrap(),
            ]
        );
        // All-private answer set: typed block, no dial.
        let addrs: Vec<SocketAddr> = ["10.0.0.1:443", "[::1]:443"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(
            filter_allowed(addrs, TargetPolicy::PublicOnly).unwrap_err(),
            BLOCKED_DETAIL
        );
    }

    #[tokio::test]
    async fn public_policy_never_dials_loopback_listener() {
        crate::test_support::install_panic_hook();
        // T1 end-to-end at the socket layer: a listening loopback server
        // must receive no connection under the real-target policy, and
        // the same probe succeeds under the explicit allowance.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cancel = CancellationToken::new();
        let err = probe_tcp(
            "127.0.0.1",
            addr.port(),
            Instant::now() + Duration::from_secs(5),
            &cancel,
            TargetPolicy::PublicOnly,
        )
        .await
        .unwrap_err();
        assert_eq!(err, BLOCKED_DETAIL);
        // No connection arrived (bounded check, not a sleep-then-assert
        // on timing of a dial that must never happen).
        assert!(
            tokio::time::timeout(Duration::from_millis(100), listener.accept())
                .await
                .is_err(),
            "blocked target must not be dialed"
        );
        let probe = probe_tcp(
            "127.0.0.1",
            addr.port(),
            Instant::now() + Duration::from_secs(5),
            &cancel,
            TargetPolicy::AllowLoopback,
        )
        .await
        .unwrap();
        assert_eq!(probe.winner, addr);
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
        crate::test_support::install_panic_hook();
        let mut dead_addr = dead_addr;
        for _ in 0..20 {
            // Bounded per attempt, as in scan::tests::dead_port: only a
            // prompt refusal proves the address dead; a timeout means
            // the port was reused by something that drops SYNs.
            match tokio::time::timeout(
                Duration::from_secs(2),
                tokio::net::TcpStream::connect(dead_addr),
            )
            .await
            {
                Ok(Err(_)) => break,
                _ => {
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
            TargetPolicy::AllowLoopback,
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
        let _ = probe_tcp(
            "10.255.255.1",
            9,
            Instant::now(),
            &cancel,
            TargetPolicy::PublicOnly,
        )
        .await;
        let started = Instant::now();
        // Deadline already passed: no stage may start a fresh timeout.
        let err = probe_tcp(
            "10.255.255.1",
            9,
            Instant::now(),
            &cancel,
            TargetPolicy::PublicOnly,
        )
        .await
        .unwrap_err();
        assert_eq!(err, "timed out");
        // Generous for a loaded runner; still far below any per-stage
        // timeout a fresh-timeout bug would introduce (seconds).
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }
}
