# Verification engine (SPEC §7) — what is proven, and how

## Stages and verdicts

| Stage | Proves | Verdict if highest pass |
|---|---|---|
| S0 | Strict parse/validation | UNTESTED (or INVALID_CONFIG / UNSUPPORTED) |
| S1 | DNS/TCP/TLS to real targets | REACHABLE (not verified) |
| S2 | Real transport handshake (ORCONN CONNECTED through the PT) | HANDSHAKE_OK |
| S2L | Circuit first hop matches bridge fingerprint | LINK_VERIFIED |
| S3 | Isolated tor bootstraps to 100% through this one bridge | BOOTSTRAPPED (not verified) |
| S4 | Real data over a circuit (IsTor + payload bytes) | VERIFIED |
| S5 | S4 again ≥10 min later, later session | STABLE (not implemented yet) |

The verdict is computed from stage evidence (`verify::Evidence::verdict`);
VERIFIED without a passed S4 is unrepresentable. SOCKS success is never a
handshake (T2); a cheap S1 probe never eliminates a candidate (T3).

## Isolated tor (S3)

One fresh tor per bridge: unique owner-only DataDirectory (deleted on
every exit), `SocksPort/ControlPort 127.0.0.1:auto`,
`ControlPortWriteToFile`, `CookieAuthentication` + SAFECOOKIE (server hash
verified before the client hash is sent), `UseBridges`, exactly one
`Bridge` line (control characters rejected — no torrc injection),
`ClientTransportPlugin … exec <space-free path>` (never quoted, T4; a PT
path with spaces/Persian characters is copied into the work dir),
`SafeLogging`, `AvoidDiskWrites`, `__OwningControllerProcess` +
`TAKEOWNERSHIP`, own `-f`/`--defaults-torrc` files. Events
STATUS_CLIENT/ORCONN/CIRC/BW/WARN/PT_LOG/PT_STATUS are subscribed with a
552 fallback to the core set (checked against the Tor control
specification, §3.4/§4.1.28/§4.1.29; tor 0.4.9.18 in the test environment
rejected PT_LOG, fallback worked). Bootstrap events are parsed **by key**
(T6); the SOCKS port is read from `GETINFO net/listeners/socks` (T7).
Timeouts follow §7.4 (bootstrap total/no-progress 120/45 s, or 240/90 s
for snowflake/meek/dnstt/conjure).

## Data stage (S4)

Unique SOCKS credentials per attempt (circuit isolation), hostname inside
SOCKS (socks5h, T8 — no local DNS, system proxies ignored),
check.torproject.org `IsTor` confirmation, then a configurable payload
(default 256 KiB) with one retry on a new circuit against the fallback
target. TTFB, throughput, bytes and stall offset (`data_stall(N)`) are
recorded. Circuit first hop is checked against the bridge fingerprint
(S2L) before data flows.

## CLI

```
bridgehop doctor [--tor PATH] [--pt PATH] [--format json]
bridgehop verify [--file F | --source T] [--tor PATH] [--pt PATH]
                 [--payload-kb 256] [--max-candidates 12] [--workers 2]
                 [--stop-after 3] [--jitter-ms 250] [--full-scan]
                 [--network-label L] [--vpn] [--format json|table]
```

Exit codes: `verify` 0 = ≥1 VERIFIED, 1 = none verified, 2 = error.
`doctor` 0 = tor present, 1 = tor missing, 2 = error. JSON on stdout,
diagnostics on stderr. Safety caps (§10) apply by default; exceeding
them needs `--full-scan` consent.

## Evidence labels (2026-12-30)

- **SIMULATED**: censor simulator (DNS poisoning, TCP refused/timeout,
  reset after ClientHello/SNI block, stall after N bytes, throttling),
  trap suite (open port ≠ bridge, HTTPS site as webtunnel, meek error
  page, wrong cert/fingerprint, snowflake SOCKS-ok/broker-dead, 16 KiB
  cut → `data_stall(16384)`, captive portal `IsTor=false`, imported
  tested list, network off, VPN flag), fake control port (SAFECOOKIE +
  impostor rejection), fake PT (CMETHOD-ERROR early exit, stderr flood).
  All loopback, exact failure codes asserted.
- **REAL-PT-TESTED (partial)**: Tor Expert Bundle 16.0.4
  (tor 0.4.9.18 + lyrebird), tarball sha256 verified against
  `sha256sums-signed-build.txt` (sums-file signature itself NOT verified).
  Real runs: obfs4 default bridge → PT launched, OR connection failed
  (`general SOCKS server failure`), classified
  `bootstrap_stall(2,conn_done_pt)`; snowflake default bridge → bootstrap
  10% `conn_done`, broker TLS failed, classified
  `bootstrap_stall(10,conn_done)`. This environment's egress is an HTTP
  proxy (`broker failure tls: first record does not look like a TLS
  handshake`), so no bridge can complete here.
- **UNVERIFIED**: a live-network S4 pass (G7) — needs a network with
  direct egress; on the owner's phone/Iran network it is
  HARDWARE-PENDING. Nothing in this repository claims a bridge VERIFIED
  until such a run is recorded with its flight record.

## P4/P5 additions

- **S5 STABLE**: a fresh S4 pass is promoted only when an earlier
  VERIFIED/STABLE pass exists ≥10 minutes before, from a different
  session, on the same network label (`verify::advanced::promote_to_stable`,
  store-backed in CLI and app). Warm re-checks copy only allowlisted
  cached consensus/descriptor files into the fresh DataDirectory —
  never `state`, keys or cookies (T9); cold/warm timings are labelled
  and never compared.
- **Flight recorder (A3)**: `verify --flight-out DIR` writes redacted
  `bridgehop-flight/1` JSON; `flight-replay FILE` recomputes the verdict
  from stage evidence and rejects tampered claims.
- **Controls (A5)**: editable foreign/domestic control hosts in
  `doctor --check-controls` and `verify --check-controls`; a dead local
  network aborts the run and marks nothing dead.
- **Hermetic lab (G4, REAL-PT, loopback)**: a real unpublished obfs4
  bridge (tor 0.4.9.18 + lyrebird server transport on 127.0.0.1,
  `PublishServerDescriptor 0`) was verified with this engine on
  2026-12-30. Correct cert: `ORCONN CONNECTED` to the bridge
  fingerprint, handshake_done, onehop_create, consensus requested and
  loading (30%), then `bootstrap_stall(30,loading_status)` because the
  bridge itself cannot fetch a consensus through this environment's
  proxy-only egress — verdict **HANDSHAKE_OK (S2)**, honestly not
  VERIFIED. Wrong cert: `FAILED bootstrap_stall(2,conn_done_pt)`, no
  ORCONN. Flight replay of the lab record: consistent. A full S4 in
  the lab needs directory data the environment cannot supply, so G4
  remains PARTIAL and G7 UNVERIFIED.
