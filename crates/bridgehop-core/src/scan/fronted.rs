//! Tier T2: front-host probe for fronted / broker transports.
//!
//! Probes each real front target (D5: connect host + SNI from `fronts=`/
//! `addr=`/`servername=`, never the `url=` HTTP host) with TCP + TLS. This is
//! a cheap S1 probe, not the real client (T3: lyrebird may use uTLS, SNI
//! lists and pinning), so a failure here orders candidates — it never proves
//! the bridge dead, and the detail string says so.

use std::sync::Arc;
use std::time::{Duration, Instant};

use once_cell::sync::Lazy;
use tokio::net::TcpStream;
#[allow(deprecated)] // deliberate ring provider, see TLS_CONFIG note
use tokio_rustls::rustls::crypto::ring::default_provider;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

use super::tcp::{probe_tcp, remaining, TargetPolicy};

/// Shared client TLS config trusting the webpki root set, built with the ring crypto provider.
// Deliberate: ring provider (no aws-lc-rs C build, smaller binary). Upstream
// deprecates it only for lacking post-quantum groups, which an S1 front
// probe does not need; revisit if PQ fronting becomes relevant.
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

/// Probe a front/broker target: dial `host:port`, then TLS with `sni` as the
/// Server Name Indication (D5 — for domain fronting the SNI is the front,
/// while the HTTP Host inside would be the url= host; the cheap probe never
/// sends that HTTP request). All stages share the absolute `deadline`
/// (D24); DNS answers are tried staggered (D23) and filtered by the T1
/// target `policy` after resolution, so a front name resolving to a
/// private/loopback address is never dialed for a real scan. On a
/// successful TCP connect returns `(tcp_ms, tls_ok, winner)`; otherwise a
/// short error.
pub(crate) async fn probe_front(
    host: &str,
    port: u16,
    sni: &str,
    deadline: Instant,
    cancel: &CancellationToken,
    policy: TargetPolicy,
) -> Result<(u32, bool, std::net::SocketAddr), String> {
    let probe = probe_tcp(host, port, deadline, cancel, policy).await?;
    let tls_ok = try_tls_handshake(probe.stream, sni, remaining(deadline), cancel).await;
    Ok((probe.ms, tls_ok, probe.winner))
}

/// Best-effort TLS handshake to `host` over an established stream. Never panics; returns whether
/// the handshake completed.
async fn try_tls_handshake(
    stream: TcpStream,
    host: &str,
    timeout: Duration,
    cancel: &CancellationToken,
) -> bool {
    let Ok(server_name) = ServerName::try_from(host.to_string()) else {
        return false;
    };
    let connector = TlsConnector::from(Arc::clone(&TLS_CONFIG));
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        result = tokio::time::timeout(timeout, connector.connect(server_name, stream)) => {
            matches!(result, Ok(Ok(_)))
        }
    }
}
