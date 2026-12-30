//! Censor simulator + false-positive trap suite (SPEC §15, A2).
//! Everything here is **SIMULATED**: loopback servers behaving like a
//! censor or a trap. Each trap must end **below VERIFIED** with the exact
//! typed failure code. These tests never touch the real network.

use std::net::IpAddr;

use super::FailureCode;

/// Classify a DNS answer set for a public hostname: private/reserved
/// answers for a public name indicate poisoning (§9.3).
pub fn classify_dns(answers: &[IpAddr]) -> Option<FailureCode> {
    if answers.is_empty() {
        return Some(FailureCode::DnsFailure);
    }
    if answers.iter().all(is_private_or_reserved) {
        return Some(FailureCode::DnsPoisoned);
    }
    None
}

pub fn is_private_or_reserved(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets()[0] == 100 && (64..=127).contains(&v4.octets()[1])
        }
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unspecified() || v6.is_unique_local(),
    }
}

/// Map a TCP connect error kind to a typed failure code.
pub fn classify_tcp_error(kind: std::io::ErrorKind) -> FailureCode {
    use std::io::ErrorKind::*;
    match kind {
        ConnectionRefused => FailureCode::TcpRefused,
        TimedOut => FailureCode::TcpTimeout,
        ConnectionReset | ConnectionAborted | BrokenPipe => FailureCode::TcpReset,
        AddrNotAvailable | NetworkUnreachable | HostUnreachable => FailureCode::NoRoute,
        _ => FailureCode::UnknownAfterStage(1),
    }
}

/// A WebTunnel upgrade answer that is not 101 is a rejection, however
/// pretty the HTTPS page is (trap: ordinary site as webtunnel url).
pub fn classify_upgrade_status(status: u16) -> Option<FailureCode> {
    if status == 101 {
        None
    } else {
        Some(FailureCode::HttpUpgradeRejected)
    }
}

#[cfg(test)]
mod tests {
    use super::super::control::{hex, hmac_sha256, ControlClient};
    use super::super::data::{fetch_via_tor, run_data_stage};
    use super::super::{
        Evidence, StageRecord, StageStatus, Timeouts, VerifyOptions, VerifyVerdict,
    };
    use super::*;
    use crate::capability::Stage;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_util::sync::CancellationToken;

    fn short_timeouts() -> Timeouts {
        // Generous for loaded Windows runners (timer granularity ~15.6 ms,
        // AV scanning): the stall trap sleeps 5 s, so a 1 s stall budget
        // still classifies it, and throttled chunks (20 ms apart) cannot
        // be mistaken for a stall by scheduling delay alone.
        Timeouts {
            handshake: Duration::from_secs(5),
            bootstrap_total: Duration::from_secs(10),
            bootstrap_no_progress: Duration::from_secs(5),
            first_byte: Duration::from_secs(5),
            data_stall: Duration::from_secs(1),
        }
    }

    /// Fake SOCKS5 server (tor stand-in) that grants CONNECT with
    /// hostname-in-SOCKS, then hands the stream to `handler`.
    async fn fake_socks<F, Fut>(handler: F) -> SocketAddr
    where
        F: Fn(tokio::net::TcpStream, String) -> Fut + Clone + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            // Serve sequential connections (check + payload + retry); the
            // scenario handler runs on every connection.
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                // Nagle + Windows delayed-ACK (~200 ms) would burst the
                // throttling scenario's small chunks against the stall
                // deadline; the scenario measures stall logic, not TCP.
                let _ = s.set_nodelay(true);
                // greeting: VER NMETHODS METHODS
                let mut g = [0u8; 2];
                if s.read_exact(&mut g).await.is_err() {
                    return;
                }
                let mut methods = vec![0u8; g[1] as usize];
                let _ = s.read_exact(&mut methods).await;
                let _ = s.write_all(&[0x05, 0x02]).await;
                // auth
                let mut h = [0u8; 2];
                if s.read_exact(&mut h).await.is_err() {
                    return;
                }
                let mut user = vec![0u8; h[1] as usize];
                let _ = s.read_exact(&mut user).await;
                let mut pl = [0u8; 1];
                let _ = s.read_exact(&mut pl).await;
                let mut pass = vec![0u8; pl[0] as usize];
                let _ = s.read_exact(&mut pass).await;
                let _ = s.write_all(&[0x01, 0x00]).await;
                // CONNECT domain
                let mut head = [0u8; 4];
                if s.read_exact(&mut head).await.is_err() {
                    return;
                }
                assert_eq!(head[3], 0x03, "hostname must travel inside SOCKS (T8)");
                let mut len = [0u8; 1];
                let _ = s.read_exact(&mut len).await;
                let mut host = vec![0u8; len[0] as usize];
                let _ = s.read_exact(&mut host).await;
                let mut port = [0u8; 2];
                let _ = s.read_exact(&mut port).await;
                let _ = s
                    .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await;
                let host = String::from_utf8_lossy(&host).to_string();
                let h = handler.clone();
                tokio::spawn(h(s, host));
            }
        });
        addr
    }

    async fn read_request(s: &mut tokio::net::TcpStream) {
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf).await;
    }

    // ---- Censor simulator: exact failure codes (SIMULATED) ----

    #[test]
    fn sim_dns_poisoning_and_failure() {
        assert_eq!(
            classify_dns(&["10.10.34.35".parse().unwrap()]),
            Some(FailureCode::DnsPoisoned)
        );
        assert_eq!(classify_dns(&[]), Some(FailureCode::DnsFailure));
        assert_eq!(classify_dns(&["93.184.216.34".parse().unwrap()]), None);
    }

    #[tokio::test]
    async fn sim_tcp_refused() {
        // Bounded setup retry: a parallel test/process may be handed the
        // freed ephemeral port (Windows recycles fast), making connect
        // succeed; only a refused connect proves the classification.
        let mut refused = None;
        for _ in 0..20 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            if let Err(err) = tokio::net::TcpStream::connect(addr).await {
                refused = Some(err);
                break;
            }
        }
        let err = refused.expect("a closed loopback port must refuse");
        assert_eq!(classify_tcp_error(err.kind()), FailureCode::TcpRefused);
    }

    #[test]
    fn sim_tcp_timeout_and_no_route_classification() {
        assert_eq!(
            classify_tcp_error(std::io::ErrorKind::TimedOut),
            FailureCode::TcpTimeout
        );
        assert_eq!(
            classify_tcp_error(std::io::ErrorKind::NetworkUnreachable),
            FailureCode::NoRoute
        );
    }

    #[tokio::test]
    async fn sim_reset_after_client_hello_and_sni_block() {
        // Server reads the ClientHello, sees a blocked SNI, resets.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            drop(s); // abrupt close with unread data => RST
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Fake ClientHello carrying the blocked SNI in cleartext.
        stream
            .write_all(b"\x16\x03\x01\x00\x80blocked.example")
            .await
            .unwrap();
        let mut buf = [0u8; 64];
        let outcome = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buf)).await;
        // Either reset error or EOF: never a TLS ServerHello.
        match outcome {
            Ok(Ok(0)) | Ok(Err(_)) => {}
            other => panic!("expected reset/EOF, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn sim_stall_after_n_bytes_and_16kb_cut() {
        // Trap: path cut after exactly 16 KiB => data_stall(16384).
        let socks = fake_socks(|mut s, _host| async move {
            read_request(&mut s).await;
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 262144\r\n\r\n";
            let _ = s.write_all(head).await;
            let _ = s.write_all(&vec![b'x'; 16384]).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        let cancel = CancellationToken::new();
        let err = fetch_via_tor(
            socks,
            "http://payload.example/file",
            256 * 1024,
            &short_timeouts(),
            &cancel,
        )
        .await
        .unwrap_err();
        assert_eq!(err, FailureCode::DataStall { bytes: 16384 });
    }

    #[tokio::test]
    async fn sim_throttling_still_completes_below_stall() {
        let socks = fake_socks(|mut s, _host| async move {
            read_request(&mut s).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n")
                .await;
            for _ in 0..16 {
                let _ = s.write_all(&vec![b'y'; 256]).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let cancel = CancellationToken::new();
        let out = fetch_via_tor(
            socks,
            "http://payload.example/file",
            256 * 1024,
            &short_timeouts(),
            &cancel,
        )
        .await
        .unwrap();
        assert_eq!(out.bytes, 4096);
        assert_eq!(out.status, 200);
    }

    // ---- Trap suite: every trap ends below VERIFIED (SIMULATED) ----

    fn verdict_of(records: Vec<StageRecord>) -> VerifyVerdict {
        let mut ev = Evidence::default();
        for r in records {
            ev.record(r);
        }
        ev.verdict()
    }

    #[test]
    fn trap_open_port_not_a_bridge() {
        // TCP open (S1) but bootstrap never progresses.
        let v = verdict_of(vec![
            StageRecord::new(Stage::Parse, StageStatus::Passed, 0, None, ""),
            StageRecord::new(
                Stage::Reachability,
                StageStatus::Passed,
                5,
                None,
                "tcp open",
            ),
            StageRecord::new(
                Stage::Bootstrap,
                StageStatus::TimedOut,
                1000,
                Some(&FailureCode::BootstrapStall {
                    percent: 10,
                    tag: "conn".into(),
                }),
                "",
            ),
        ]);
        assert_eq!(v, VerifyVerdict::Reachable);
        assert!(!v.is_verified());
    }

    #[test]
    fn trap_https_site_as_webtunnel_and_meek_error_page() {
        assert_eq!(
            classify_upgrade_status(200),
            Some(FailureCode::HttpUpgradeRejected)
        );
        assert_eq!(classify_upgrade_status(101), None);
        // Meek front error page: TLS ok, HTTP 403 inside => below verified.
        let v = verdict_of(vec![
            StageRecord::new(Stage::Parse, StageStatus::Passed, 0, None, ""),
            StageRecord::new(Stage::Reachability, StageStatus::Passed, 5, None, "tls ok"),
            StageRecord::new(
                Stage::Bootstrap,
                StageStatus::Failed,
                100,
                Some(&FailureCode::HttpUpgradeRejected),
                "front returned error page",
            ),
        ]);
        assert!(!v.is_verified());
    }

    #[test]
    fn trap_wrong_cert_and_wrong_fingerprint() {
        for code in [
            FailureCode::TlsCertMismatch,
            FailureCode::FingerprintMismatch,
        ] {
            let v = verdict_of(vec![
                StageRecord::new(Stage::Parse, StageStatus::Passed, 0, None, ""),
                StageRecord::new(Stage::Bootstrap, StageStatus::Passed, 100, None, ""),
                StageRecord::new(Stage::Link, StageStatus::Failed, 100, Some(&code), ""),
            ]);
            assert_eq!(v, VerifyVerdict::Bootstrapped);
            assert!(!v.is_verified());
        }
    }

    #[tokio::test]
    async fn trap_snowflake_socks_success_broker_dead() {
        // T2: SOCKS CONNECT succeeds (fake PT grants it) but no data ever
        // flows because the broker is dead. Must not verify.
        let socks = fake_socks(|mut s, _host| async move {
            read_request(&mut s).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        })
        .await;
        let opts = VerifyOptions {
            check_url: "http://check.example/api/ip".into(),
            payload_url: "http://payload.example/file".into(),
            fallback_url: "http://payload.example/file".into(),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let err = run_data_stage(socks, &opts, &short_timeouts(), &cancel)
            .await
            .unwrap_err();
        assert!(matches!(err.code, FailureCode::DataStall { .. }));
    }

    #[tokio::test]
    async fn sim_multi_round_s4_records_each_round() {
        // A25 SIMULATED: 3 rounds over fresh SOCKS credentials; each
        // round does check (IsTor) + payload + plain-HTTP probe.
        let socks = fake_socks(|mut s, host| async move {
            read_request(&mut s).await;
            let body: &[u8] = if host.contains("check") {
                br#"{"IsTor":true,"IP":"185.220.101.1"}"#
            } else if host.contains("plain") {
                b"http-ok"
            } else {
                b"payload-bytes-0123456789"
            };
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body).await;
        })
        .await;
        let opts = VerifyOptions {
            check_url: "http://check.example/api/ip".into(),
            payload_url: "http://payload.example/file".into(),
            fallback_url: "http://payload.example/file".into(),
            http_check_url: "http://plain.example/http-probe".into(),
            payload_bytes: 1024,
            rounds: 3,
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let out = run_data_stage(socks, &opts, &short_timeouts(), &cancel)
            .await
            .unwrap();
        assert_eq!(out.rounds.len(), 3);
        assert!(out.rounds.iter().all(|r| r.ok && r.dns_through_tor));
        assert!(out.rounds.iter().all(|r| r.is_tor == Some(true)));
        assert!(out.rounds.iter().all(|r| r.http_status == Some(200)));
        assert!(out.rounds.iter().all(|r| r.profile_class.is_some()));
        let stats = super::super::round_stats(&out.rounds);
        assert_eq!(stats.rounds_ok, 3);
        assert!(stats.latency_p50_ms.is_some() && stats.throughput_p95_bps.is_some());
        // Path diversity: distinct exits/middles over total.
        let g = "A".repeat(40);
        let paths = vec![
            vec![g.clone(), "B".repeat(40), "C".repeat(40)],
            vec![g.clone(), "D".repeat(40), "E".repeat(40)],
            vec![g, "B".repeat(40), "C".repeat(40)],
        ];
        let score = super::super::path_diversity_score(&paths).unwrap();
        assert!(score > 0.6 && score < 0.7, "{score}");
        assert_eq!(super::super::path_diversity_score(&[]), None);
    }

    #[tokio::test]
    async fn trap_captive_portal_is_tor_false() {
        // Captive portal answers everything; check endpoint says IsTor=false
        // (or returns a login page) => S4 must fail, never verify.
        let socks = fake_socks(|mut s, _host| async move {
            read_request(&mut s).await;
            let body = br#"{"IsTor":false,"IP":"10.0.0.1"}"#;
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
            let _ = s.write_all(head.as_bytes()).await;
            let _ = s.write_all(body).await;
        })
        .await;
        let opts = VerifyOptions {
            check_url: "http://check.example/api/ip".into(),
            payload_url: "http://payload.example/file".into(),
            fallback_url: "http://payload.example/file".into(),
            ..Default::default()
        };
        let cancel = CancellationToken::new();
        let err = run_data_stage(socks, &opts, &short_timeouts(), &cancel)
            .await
            .unwrap_err();
        assert_eq!(err.code, FailureCode::CircuitFailed);
    }

    #[test]
    fn trap_imported_tested_list_and_network_off_and_vpn() {
        // Imported "tested" list: parse only, no local evidence => UNTESTED.
        let v = verdict_of(vec![StageRecord::new(
            Stage::Parse,
            StageStatus::Passed,
            0,
            None,
            "from imported tested list (other machine)",
        )]);
        assert_eq!(v, VerifyVerdict::Untested);
        // Network off: local_network_down, nothing marked dead.
        let v = verdict_of(vec![
            StageRecord::new(Stage::Parse, StageStatus::Passed, 0, None, ""),
            StageRecord::new(
                Stage::Bootstrap,
                StageStatus::Blocked,
                0,
                Some(&FailureCode::LocalNetworkDown),
                "",
            ),
        ]);
        assert!(!v.is_verified());
        // VPN flag: record is not representative (§7.5).
        let bridge =
            crate::parse::parse_bridge_line("obfs4 1.2.3.4:443 cert=abc iat-mode=0").unwrap();
        let opts = VerifyOptions {
            vpn_detected: true,
            ..Default::default()
        };
        let record = super::super::VerifyRecord::new(&bridge, &opts);
        assert!(!record.representative);
    }

    // ---- Fake control port: SAFECOOKIE + auth rejection (SIMULATED) ----

    async fn fake_control(cookie: [u8; 32], good_server_hash: bool) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            let mut buf = vec![0u8; 4096];
            let mut pending = String::new();
            loop {
                let n = s.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                pending.push_str(&String::from_utf8_lossy(&buf[..n]));
                while let Some(pos) = pending.find('\n') {
                    let line = pending[..pos].trim().to_string();
                    pending.drain(..=pos);
                    if line.starts_with("PROTOCOLINFO") {
                        let _ = s
                            .write_all(
                                b"250-PROTOCOLINFO 1\r\n250-AUTH METHODS=SAFECOOKIE COOKIEFILE=\"/tmp/cookie\"\r\n250-VERSION Tor=\"0.4.8.0\"\r\n250 OK\r\n",
                            )
                            .await;
                    } else if line.starts_with("AUTHCHALLENGE") {
                        let client_nonce_hex = line.split_whitespace().nth(2).unwrap_or("");
                        let client_nonce = super::super::control::unhex(client_nonce_hex).unwrap();
                        let server_nonce = [7u8; 32];
                        // Spec construction: HMAC(key=label, cookie|client|server).
                        let mut msg = Vec::new();
                        msg.extend_from_slice(&cookie);
                        msg.extend_from_slice(&client_nonce);
                        msg.extend_from_slice(&server_nonce);
                        let hash = if good_server_hash {
                            hmac_sha256(
                                b"Tor safe cookie authentication server-to-controller hash",
                                &msg,
                            )
                        } else {
                            [0u8; 32]
                        };
                        let _ = s
                            .write_all(
                                format!(
                                    "250 AUTHCHALLENGE SERVERHASH={} SERVERNONCE={}\r\n",
                                    hex(&hash),
                                    hex(&server_nonce)
                                )
                                .as_bytes(),
                            )
                            .await;
                    } else if line.starts_with("AUTHENTICATE") {
                        let _ = s.write_all(b"250 OK\r\n").await;
                    } else if line.starts_with("SETEVENTS") && line.contains("PT_LOG") {
                        // Simulate older tor without PT events.
                        let _ = s.write_all(b"552 Unrecognized event \"PT_LOG\"\r\n").await;
                    } else {
                        let _ = s.write_all(b"250 OK\r\n").await;
                    }
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn fake_control_safecookie_ok_and_impostor_rejected() {
        let cookie = [42u8; 32];
        let dir = std::env::temp_dir().join(format!(
            "bh-cookie-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie_path = dir.join("control_auth_cookie");
        std::fs::write(&cookie_path, cookie).unwrap();

        let addr = fake_control(cookie, true).await;
        let mut client = ControlClient::connect(addr, Duration::from_secs(5))
            .await
            .unwrap();
        let (methods, _file, version) = client.protocolinfo(Duration::from_secs(5)).await.unwrap();
        assert!(methods.iter().any(|m| m == "SAFECOOKIE"));
        assert_eq!(version.as_deref(), Some("0.4.8.0"));
        client
            .safecookie_auth(&cookie_path, Duration::from_secs(5))
            .await
            .unwrap();
        // PT events unsupported on this fake => 552, core fallback succeeds.
        let reply = client
            .command(
                &format!("SETEVENTS {}", super::super::control::EVENTS_FULL),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(reply.code, 552);
        let reply = client
            .command(
                &format!("SETEVENTS {}", super::super::control::EVENTS_CORE),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert!(reply.ok());

        // Impostor control port (bad server hash) must be rejected before
        // the client hash is revealed.
        let addr = fake_control(cookie, false).await;
        let mut client = ControlClient::connect(addr, Duration::from_secs(5))
            .await
            .unwrap();
        let err = client
            .safecookie_auth(&cookie_path, Duration::from_secs(5))
            .await
            .unwrap_err();
        assert!(err.contains("mismatch"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Fake PT: CMETHOD, early exit, stderr flood (SIMULATED) ----

    #[cfg(unix)]
    #[tokio::test]
    async fn fake_pt_early_exit_and_stderr_flood_do_not_hang() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "bh-fakept-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();

        // Early exit with CMETHOD-ERROR.
        let script = dir.join("fake-pt-exit.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'CMETHOD-ERROR obfs4 no such transport'\necho 'CMETHODS DONE'\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::process::Command::new(&script).output(),
        )
        .await
        .expect("fake PT must not hang")
        .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("CMETHOD-ERROR"));

        // Stderr flood: 200k lines must drain without deadlock when piped
        // and read concurrently (engine drains both pipes with bounds).
        let script = dir.join("fake-pt-flood.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\ni=0; while [ $i -lt 50000 ]; do echo \"log line $i\" >&2; i=$((i+1)); done\necho 'CMETHOD obfs4 socks5 127.0.0.1:41000'\necho 'CMETHODS DONE'\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::process::Command::new(&script).output(),
        )
        .await
        .expect("stderr flood must not deadlock")
        .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("CMETHOD obfs4"));
        assert!(out.stderr.len() > 500_000);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows equivalent of the unix fake-PT test: cmd.exe stands in for
    /// the PT process; early exit and a stderr flood must not hang the
    /// piped-output drain.
    #[cfg(windows)]
    #[tokio::test]
    async fn fake_pt_early_exit_and_stderr_flood_do_not_hang() {
        let out = tokio::time::timeout(
            Duration::from_secs(20),
            tokio::process::Command::new("cmd")
                .args([
                    "/C",
                    "echo CMETHOD-ERROR obfs4 no such transport & echo CMETHODS DONE & exit 1",
                ])
                .output(),
        )
        .await
        .expect("fake PT must not hang")
        .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("CMETHOD-ERROR"));

        let out = tokio::time::timeout(
            Duration::from_secs(60),
            tokio::process::Command::new("cmd")
                .args([
                    "/C",
                    "for /L %i in (1,1,50000) do @echo log line %i 1>&2 & echo CMETHOD obfs4 socks5 127.0.0.1:41000 & echo CMETHODS DONE",
                ])
                .output(),
        )
        .await
        .expect("stderr flood must not deadlock")
        .unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("CMETHOD obfs4"));
        assert!(out.stderr.len() > 500_000);
    }
}
