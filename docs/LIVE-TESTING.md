# Live testing

What has actually been run against real Tor binaries and real networks,
what blocked it, and how to run a live S4 verification safely. The rule
(SPEC R3/G7): a bridge is VERIFIED only after a real S4 data pass with
its flight record; until then the honest label is UNVERIFIED. **No
LIVE-NETWORK-VERIFIED result exists yet.**

## Evidence so far (2026-12-30)

### SIMULATED (loopback only)

Censor simulator (DNS poisoning, TCP refused/timeout, reset after
ClientHello/SNI block, stall after N bytes, throttling), false-positive
trap suite (open port ≠ bridge, HTTPS site as webtunnel, meek error
page, wrong cert/fingerprint, snowflake SOCKS-ok/broker-dead, 16 KiB cut
→ `data_stall(16384)`, captive portal `IsTor=false`, imported tested
list, network off, VPN flag), fake control port (SAFECOOKIE + impostor
rejection), fake PT (CMETHOD-ERROR early exit, stderr flood). Exact
failure codes asserted. This proves classification logic, not that any
real bridge works. Detail: `docs/VERIFICATION.md`.

### REAL-PT-TESTED (partial) — real tor + lyrebird, no live S4

Tor Expert Bundle 16.0.4 (tor 0.4.9.18 + lyrebird); tarball sha256
verified against `sha256sums-signed-build.txt` (the sums file's own
signature was NOT verified). Real runs through the P3 engine:

- **obfs4** (default bridge): PT launched, OR connection failed
  (`general SOCKS server failure`), classified
  `bootstrap_stall(2,conn_done_pt)`.
- **snowflake** (default bridge): bootstrap reached 10% (`conn_done`),
  broker TLS failed, classified `bootstrap_stall(10,conn_done)`.
- Found and fixed by this run: a SAFECOOKIE HMAC construction bug.
  Also confirmed live: tor 0.4.9.18 rejects the `PT_LOG` event
  subscription (552), and the engine's fallback to the core event set
  works.

### The proxy-egress blocker (G7 UNVERIFIED)

The dev environment's only egress is an HTTP proxy. Bridge transports
need direct egress: the snowflake broker failure was literally
`broker failure tls: first record does not look like a TLS handshake`
(the proxy answering instead of the broker), and obfs4 could not
complete its OR connection. No bridge can complete S3/S4 from this
environment, so a live-network S4 pass is **UNVERIFIED here** — this is
an environment limit, not evidence about the bridges. On the owner's
phone / Iran network the same run is **HARDWARE-PENDING** (G8).

Also NOT RUN: hermetic lab with real lyrebird + a real unpublished tor
bridge on loopback (G4 remainder), Android APK, phone/Termux, Play
Protect, live TLS front probes against real fronts (D4 code path tested,
live TLS NOT RUN).

## How to run live S4 safely

Prerequisites: a network with **direct egress** (no HTTP-proxy-only
environment), real `tor` and `lyrebird` binaries (Tor Expert Bundle;
verify the tarball sha256 *and* the sums-file signature before trusting
it), and bridge lines you are entitled to test. Check the machine first:

```sh
bridgehop doctor [--tor PATH] [--pt PATH] [--format json]
# exit 0 = tor present, 1 = tor missing, 2 = error
```

Then verify, keeping the default safety caps (SPEC §10/T11):

```sh
bridgehop verify --file bridges.txt [--tor PATH] [--pt PATH] \
                 [--payload-kb 256] [--network-label home-isp] \
                 [--format json|table]
# defaults: --max-candidates 12 --workers 2 --stop-after 3 --jitter-ms 250
# exit 0 = >=1 VERIFIED, 1 = none verified, 2 = error
```

Safety and validity rules:

- **Consent for scale.** `--full-scan` (or raising `--max-candidates`
  beyond the cap) makes probing far more visible to the ISP observer.
  Only do it deliberately, on a network where that visibility is
  acceptable, and never auto-test a full archive. The caps exist so a
  default run is small, jittered, and stops once 3 bridges are VERIFIED.
- **Representative path.** Do not run through a VPN/proxy and call it an
  ISP result; if you must, pass `--vpn` so the record is tagged not
  representative and excluded from ranking conclusions. CI/datacentre
  results say nothing about Iran.
- **Clock and network first.** A skewed clock breaks Tor link
  handshakes (`clock_skew`); check time sync and basic connectivity
  before blaming bridges. `local_network_down` means fix the local
  network, not the list.
- **Data budget.** Each S4 attempt moves the payload (default 256 KiB)
  plus bootstrap traffic, with one retry on a new circuit against the
  fallback target. On metered mobile data, lower `--payload-kb` and keep
  `--max-candidates` small; the Termux flow shows the worst-case budget
  up front.
- **Private bridges stay private.** Flight records and JSON output are
  redacted by default; explicit exports are not. Share redacted records
  for debugging, never raw private lines.
- **Record the evidence.** A claim of VERIFIED needs the flight record:
  verdict, highest stage, failure code if any, bootstrap %, timings,
  throughput/bytes, network label, VPN flag, tor/lyrebird versions,
  timestamp. Paste that (redacted) into the issue/PR; a bare "it worked"
  is not evidence.

On the phone, the equivalent is the Termux autopilot (HARDWARE-PENDING,
exact steps in `docs/TERMUX.md`):

```sh
bash bridgehop-termux.sh --test-bridges [FILE]   # 12 candidates, 1 at a time,
                                                 # stop after 3 VERIFIED
bash bridgehop-termux.sh --recheck               # S4 again >=10 min later => STABLE
```

Nothing is uploaded by either flow; `working-bridges.txt` contains only
VERIFIED/STABLE lines and `report.json` contains hashes only.

## Interpreting failures

Typed codes (full list in `verify::FailureCode`): `pt_missing` /
`pt_start_failed` are local installation problems, not bridge verdicts;
`bootstrap_stall(percent,tag)` tells you how far tor got and the last
bootstrap tag; `data_stall(N)` means the circuit carried N bytes then
stalled (a classic volume-cut signature); `fingerprint_mismatch` means
the first hop was not the bridge you asked for — treat that bridge line
as hostile or wrong, never as verified. See `docs/TROUBLESHOOTING.md`.
