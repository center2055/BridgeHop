//! Detection of documentation / placeholder IP addresses that never route.
//!
//! Fronted and webtunnel bridge lines carry a filler IP:port (RFC 5737 for IPv4,
//! RFC 3849 `2001:db8::/32` for IPv6); their real endpoint is a URL / broker host.
//! Such addresses must never be dialed or scored (spec trap T1), and an address
//! filter must never reject the line because of them.
//!
//! Detection is by parsed address range, not string prefix, so lookalike hosts
//! cannot slip through or be falsely matched.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns `true` if `host` is a documentation/placeholder/reserved address
/// that can never be a real bridge endpoint. Loopback is deliberately *not*
/// a placeholder: a local bridge (hermetic lab / self-hosted) is testable.
pub fn is_placeholder_host(host: &str) -> bool {
    match host.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => is_placeholder_v4(ip),
        Ok(IpAddr::V6(ip)) => is_placeholder_v6(ip),
        Err(_) => false,
    }
}

fn is_placeholder_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_unspecified()
        || ip.is_broadcast()
        // RFC 5737 documentation ranges.
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        // RFC 2544 benchmarking 198.18.0.0/15.
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // Reserved 240.0.0.0/4 (includes 255.255.255.255).
        || o[0] >= 240
}

fn is_placeholder_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    ip.is_unspecified()
        // RFC 3849 documentation 2001:db8::/32.
        || (s[0] == 0x2001 && s[1] == 0x0db8)
        // RFC 9637 documentation 3fff::/20.
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0)
        // Link-local fe80::/10 never routes to a bridge.
        || (s[0] & 0xffc0) == 0xfe80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_documentation_ranges() {
        assert!(is_placeholder_host("192.0.2.20"));
        assert!(is_placeholder_host("198.51.100.5"));
        assert!(is_placeholder_host("203.0.113.9"));
        assert!(is_placeholder_host("0.0.0.0"));
        assert!(is_placeholder_host("2001:db8:1d30:ff54:bba:de27:3861:ff8c"));
        assert!(is_placeholder_host("2001:0DB8::1"));
        assert!(is_placeholder_host("::"));
    }

    #[test]
    fn detects_reserved_and_benchmarking_ranges() {
        assert!(is_placeholder_host("198.18.0.1"));
        assert!(is_placeholder_host("198.19.255.255"));
        assert!(is_placeholder_host("240.0.0.1"));
        assert!(is_placeholder_host("255.255.255.255"));
        assert!(is_placeholder_host("3fff::1"));
        assert!(is_placeholder_host("fe80::1"));
    }

    #[test]
    fn allows_real_addresses() {
        assert!(!is_placeholder_host("5.102.61.223"));
        assert!(!is_placeholder_host("2606:4700:4700::1111"));
        assert!(!is_placeholder_host("192.0.3.1"));
        assert!(!is_placeholder_host("198.20.0.1"));
        assert!(!is_placeholder_host(""));
        assert!(!is_placeholder_host("   "));
        assert!(!is_placeholder_host("example.com"));
        assert!(!is_placeholder_host("127.0.0.1"));
        assert!(!is_placeholder_host("::1"));
    }
}
