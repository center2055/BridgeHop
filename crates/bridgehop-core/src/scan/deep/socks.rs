//! Minimal SOCKS5 client (RFC 1928 + RFC 1929 username/password auth).
//!
//! Used by deep verification to connect through a pluggable transport's local SOCKS proxy to the
//! bridge's real endpoint. Pluggable transports receive per-bridge arguments (e.g. obfs4 `cert`
//! and `iat-mode`) via the SOCKS username/password fields, per the Tor PT spec.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

/// Perform a SOCKS5 CONNECT to `target_host:target_port` through `proxy`, optionally authenticating.
/// Returns the elapsed milliseconds on a successful CONNECT reply.
pub(crate) async fn socks5_connect(
    proxy: SocketAddr,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
    timeout: Duration,
    cancel: &CancellationToken,
) -> Result<u32, String> {
    let start = Instant::now();
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err("cancelled".to_string()),
        result = tokio::time::timeout(timeout, handshake(proxy, target_host, target_port, auth)) => {
            match result {
                Ok(Ok(())) => Ok(start.elapsed().as_millis() as u32),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("timed out".to_string()),
            }
        }
    }
}

async fn handshake(
    proxy: SocketAddr,
    target_host: &str,
    target_port: u16,
    auth: Option<(&str, &str)>,
) -> Result<(), String> {
    let mut stream = TcpStream::connect(proxy)
        .await
        .map_err(|e| format!("connect proxy: {e}"))?;

    // Method negotiation. When PT arguments must be delivered (auth present),
    // offer *only* username/password: accepting no-auth would silently drop
    // the arguments and could fake a handshake (spec T13/D8).
    stream
        .write_all(&greeting(auth.is_some()))
        .await
        .map_err(io)?;
    let mut selection = [0u8; 2];
    stream.read_exact(&mut selection).await.map_err(io)?;
    if parse_method_selection(selection, auth.is_some())? {
        let (user, pass) = auth.ok_or("proxy requested auth but none was provided")?;
        stream
            .write_all(&build_auth_request(user, pass)?)
            .await
            .map_err(io)?;
        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await.map_err(io)?;
        parse_auth_reply(resp)?;
    }

    // CONNECT request.
    stream
        .write_all(&build_connect_request(target_host, target_port)?)
        .await
        .map_err(io)?;

    // Reply.
    let mut head = [0u8; 4];
    stream.read_exact(&mut head).await.map_err(io)?;
    let bound = parse_connect_reply_head(head)?;
    // Drain the bound address so the stream is left clean.
    let bound_len = match bound {
        BoundAddress::Domain => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.map_err(io)?;
            bound.remaining_len(Some(len[0]))
        }
        _ => bound.remaining_len(None),
    };
    let mut rest = vec![0u8; bound_len];
    stream.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

// Pure SOCKS5 message builders/parsers, split out of the async handshake
// so property tests (SPEC §15, below) can fuzz them without a socket.
// Behaviour and error strings are exactly the handshake's.

/// Greeting offering exactly one method: username/password when PT
/// arguments must be delivered, no-auth otherwise (T13/D8).
fn greeting(auth_required: bool) -> [u8; 3] {
    [0x05, 0x01, if auth_required { 0x02 } else { 0x00 }]
}

/// Parse the method-selection reply. `Ok(true)` means the proxy demands
/// username/password auth; `Ok(false)` means no-auth was selected (only
/// acceptable when no PT arguments have to be delivered).
fn parse_method_selection(selection: [u8; 2], auth_required: bool) -> Result<bool, String> {
    if selection[0] != 0x05 {
        return Err("not a SOCKS5 proxy".to_string());
    }
    match selection[1] {
        0x00 if auth_required => {
            Err("SOCKS proxy chose no-auth but PT arguments are required".to_string())
        }
        0x00 => Ok(false),
        0x02 => Ok(true),
        0xFF => Err("no acceptable SOCKS auth method".to_string()),
        other => Err(format!("unexpected SOCKS method {other:#x}")),
    }
}

/// RFC 1929 username/password subnegotiation request.
fn build_auth_request(user: &str, pass: &str) -> Result<Vec<u8>, String> {
    let mut msg = Vec::with_capacity(3 + user.len() + pass.len());
    msg.push(0x01);
    msg.push(clamp_len(user.len())?);
    msg.extend_from_slice(user.as_bytes());
    msg.push(clamp_len(pass.len())?);
    msg.extend_from_slice(pass.as_bytes());
    Ok(msg)
}

fn parse_auth_reply(resp: [u8; 2]) -> Result<(), String> {
    if resp[0] != 0x01 || resp[1] != 0x00 {
        return Err("SOCKS authentication rejected".to_string());
    }
    Ok(())
}

/// SOCKS5 CONNECT request for an IPv4, IPv6 or domain target.
fn build_connect_request(target_host: &str, target_port: u16) -> Result<Vec<u8>, String> {
    let mut req = vec![0x05, 0x01, 0x00];
    if let Ok(v4) = target_host.parse::<Ipv4Addr>() {
        req.push(0x01);
        req.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = target_host.parse::<Ipv6Addr>() {
        req.push(0x04);
        req.extend_from_slice(&v6.octets());
    } else {
        let host = target_host.as_bytes();
        req.push(0x03);
        req.push(clamp_len(host.len())?);
        req.extend_from_slice(host);
    }
    req.extend_from_slice(&target_port.to_be_bytes());
    Ok(req)
}

/// Address type of a CONNECT reply's bound address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoundAddress {
    Ipv4,
    Ipv6,
    Domain,
}

impl BoundAddress {
    /// Bytes still to drain after the 4-byte reply head (address + port).
    /// A domain bound address is length-prefixed; `domain_len` is that
    /// length byte, already read by the caller.
    fn remaining_len(self, domain_len: Option<u8>) -> usize {
        match self {
            BoundAddress::Ipv4 => 4 + 2,
            BoundAddress::Ipv6 => 16 + 2,
            BoundAddress::Domain => domain_len.unwrap_or(0) as usize + 2,
        }
    }
}

/// Parse the 4-byte CONNECT reply head (VER, REP, RSV, ATYP).
fn parse_connect_reply_head(head: [u8; 4]) -> Result<BoundAddress, String> {
    if head[0] != 0x05 {
        return Err("bad SOCKS reply".to_string());
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS CONNECT failed (reply {:#x})", head[1]));
    }
    match head[3] {
        0x01 => Ok(BoundAddress::Ipv4),
        0x04 => Ok(BoundAddress::Ipv6),
        0x03 => Ok(BoundAddress::Domain),
        other => Err(format!("bad SOCKS address type {other:#x}")),
    }
}

fn io(e: std::io::Error) -> String {
    e.to_string()
}

fn clamp_len(len: usize) -> Result<u8, String> {
    u8::try_from(len).map_err(|_| "SOCKS field exceeds 255 bytes".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// A tiny SOCKS5 server that accepts the negotiation and replies success to CONNECT.
    async fn mock_server(want_auth: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // greeting
            let mut g = [0u8; 2];
            s.read_exact(&mut g).await.unwrap();
            let mut methods = vec![0u8; g[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            if want_auth {
                s.write_all(&[0x05, 0x02]).await.unwrap();
                // read auth: VER, ULEN, user, PLEN, pass
                let mut h = [0u8; 2];
                s.read_exact(&mut h).await.unwrap();
                let mut user = vec![0u8; h[1] as usize];
                s.read_exact(&mut user).await.unwrap();
                let mut pl = [0u8; 1];
                s.read_exact(&mut pl).await.unwrap();
                let mut pass = vec![0u8; pl[0] as usize];
                s.read_exact(&mut pass).await.unwrap();
                s.write_all(&[0x01, 0x00]).await.unwrap();
            } else {
                s.write_all(&[0x05, 0x00]).await.unwrap();
            }
            // connect request: VER, CMD, RSV, ATYP, ...
            // A client that rejects our method selection (T13 test) hangs
            // up here; EOF is a clean exit for the mock, not a panic.
            let mut head = [0u8; 4];
            if s.read_exact(&mut head).await.is_err() {
                return;
            }
            let addr_len = match head[3] {
                0x01 => 4,
                0x04 => 16,
                0x03 => {
                    let mut l = [0u8; 1];
                    s.read_exact(&mut l).await.unwrap();
                    l[0] as usize
                }
                _ => 0,
            };
            let mut rest = vec![0u8; addr_len + 2];
            s.read_exact(&mut rest).await.unwrap();
            // success reply, bound 0.0.0.0:0
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn connect_no_auth() {
        let proxy = mock_server(false).await;
        let cancel = CancellationToken::new();
        let ms = socks5_connect(
            proxy,
            "1.2.3.4",
            443,
            None,
            Duration::from_secs(5), /* Windows CI runners are slow on loopback */
            &cancel,
        )
        .await
        .unwrap();
        let _ = ms;
    }

    #[tokio::test]
    async fn no_auth_selection_is_rejected_when_args_required() {
        // T13/D8 regression: PT args ride in username/password; a proxy that
        // picks no-auth would drop them, so the handshake must fail.
        let proxy = mock_server(false).await;
        let cancel = CancellationToken::new();
        let err = socks5_connect(
            proxy,
            "1.2.3.4",
            443,
            Some(("cert=abc;iat-mode=0", "x")),
            Duration::from_secs(5), /* Windows CI runners are slow on loopback */
            &cancel,
        )
        .await
        .unwrap_err();
        assert!(err.contains("no-auth"), "{err}");
    }

    #[tokio::test]
    async fn connect_with_auth_and_domain() {
        let proxy = mock_server(true).await;
        let cancel = CancellationToken::new();
        socks5_connect(
            proxy,
            "bridge.example.net",
            443,
            Some(("cert=abc;iat-mode=0", "x")),
            Duration::from_secs(5), /* Windows CI runners are slow on loopback */
            &cancel,
        )
        .await
        .unwrap();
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
            fn byte(&mut self) -> u8 {
                self.next_u64() as u8
            }
            fn below(&mut self, n: usize) -> usize {
                (self.next_u64() % n as u64) as usize
            }
        }

        #[test]
        fn reply_parsers_never_panic_and_accept_only_valid_heads() {
            let mut rng = Rng(0x50C5_0001);
            for _ in 0..20_000 {
                let head = [rng.byte(), rng.byte(), rng.byte(), rng.byte()];
                match parse_connect_reply_head(head) {
                    Ok(bound) => {
                        assert_eq!(head[0], 0x05);
                        assert_eq!(head[1], 0x00, "only REP=0 succeeds");
                        let want = match head[3] {
                            0x01 => BoundAddress::Ipv4,
                            0x03 => BoundAddress::Domain,
                            0x04 => BoundAddress::Ipv6,
                            other => panic!("accepted bad ATYP {other:#x}"),
                        };
                        assert_eq!(bound, want);
                        assert!(bound.remaining_len(Some(rng.byte())) <= 255 + 2);
                    }
                    Err(_) => {
                        assert!(
                            head[0] != 0x05 || head[1] != 0x00 || !matches!(head[3], 1 | 3 | 4),
                            "rejected a valid head {head:?}"
                        );
                    }
                }
                let selection = [rng.byte(), rng.byte()];
                for auth_required in [false, true] {
                    match parse_method_selection(selection, auth_required) {
                        Ok(need_auth) => {
                            assert_eq!(selection[0], 0x05);
                            assert_eq!(need_auth, selection[1] == 0x02);
                            assert!(!(auth_required && selection[1] == 0x00), "T13");
                        }
                        Err(_) => assert!(
                            selection[0] != 0x05
                                || !matches!(selection[1], 0x00 | 0x02)
                                || (auth_required && selection[1] == 0x00)
                        ),
                    }
                }
                let resp = [rng.byte(), rng.byte()];
                assert_eq!(parse_auth_reply(resp).is_ok(), resp == [0x01, 0x00]);
            }
        }

        #[test]
        fn method_selection_matrix_is_exact() {
            for method in 0..=255u8 {
                for auth_required in [false, true] {
                    let got = parse_method_selection([0x05, method], auth_required);
                    let want = match (method, auth_required) {
                        (0x00, false) => Ok(false),
                        (0x02, _) => Ok(true),
                        _ => Err(()),
                    };
                    assert_eq!(got.map_err(|_| ()), want, "method {method:#x}");
                }
                assert!(parse_method_selection([0x04, method], false).is_err());
            }
            assert_eq!(greeting(true), [0x05, 0x01, 0x02]);
            assert_eq!(greeting(false), [0x05, 0x01, 0x00]);
        }

        #[test]
        fn request_builders_round_trip_and_bound_fields() {
            let mut rng = Rng(0x50C5_0002);
            for _ in 0..5_000 {
                // Auth request: fields recoverable byte-for-byte.
                let user_len = rng.below(300);
                let pass_len = rng.below(300);
                let user = "u".repeat(user_len);
                let pass = "p".repeat(pass_len);
                match build_auth_request(&user, &pass) {
                    Ok(msg) => {
                        assert!(user_len <= 255 && pass_len <= 255);
                        assert_eq!(msg[0], 0x01);
                        assert_eq!(msg[1] as usize, user_len);
                        assert_eq!(&msg[2..2 + user_len], user.as_bytes());
                        assert_eq!(msg[2 + user_len] as usize, pass_len);
                        assert_eq!(&msg[3 + user_len..], pass.as_bytes());
                    }
                    Err(_) => assert!(user_len > 255 || pass_len > 255),
                }
                // CONNECT request for each address family.
                let port = rng.next_u64() as u16;
                let (host, atyp, addr_len) = match rng.below(3) {
                    0 => (
                        format!(
                            "{}.{}.{}.{}",
                            rng.byte(),
                            rng.byte(),
                            rng.byte(),
                            rng.byte()
                        ),
                        0x01u8,
                        4usize,
                    ),
                    1 => (format!("2001:db8::{:x}", rng.below(0xffff)), 0x04, 16),
                    _ => (format!("host{}.example.net", rng.below(100_000)), 0x03, 0),
                };
                let req = build_connect_request(&host, port).unwrap();
                assert_eq!(&req[..3], &[0x05, 0x01, 0x00]);
                assert_eq!(req[3], atyp, "{host}");
                let body_len = if atyp == 0x03 {
                    assert_eq!(req[4] as usize, host.len());
                    assert_eq!(&req[5..5 + host.len()], host.as_bytes());
                    1 + host.len()
                } else {
                    addr_len
                };
                assert_eq!(req.len(), 4 + body_len + 2);
                assert_eq!(&req[req.len() - 2..], &port.to_be_bytes());
            }
            // Byte-length (not char-count) limits, incl. multi-byte text.
            assert!(build_auth_request(&"é".repeat(127), "x").is_ok()); // 254 B
            assert!(build_auth_request(&"é".repeat(128), "x").is_err()); // 256 B
            assert!(build_connect_request(&"a".repeat(255), 443).is_ok());
            assert!(build_connect_request(&"a".repeat(256), 443).is_err());
            assert_eq!(clamp_len(255), Ok(255));
            assert!(clamp_len(256).is_err());
            assert!(clamp_len(usize::MAX).is_err());
        }
    }
}
