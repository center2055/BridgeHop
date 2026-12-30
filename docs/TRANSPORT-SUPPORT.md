# Transport support — capability matrix (D25)

Generated from the single Rust registry in `crates/bridgehop-core/src/capability.rs`
via `bridgehop capabilities --format markdown`. Do not hand-edit the tables;
change the registry and regenerate. The same registry backs the CLI
`capabilities` command (table/JSON/Markdown).

Stages (SPEC §7.1): S0 parse, S1 reachability, S2 transport handshake,
S2L Tor link, S3 bootstrap, S4 data, S5 stable. **S1 REACHABLE is not
verification.** Since P3 the isolated-Tor engine (`bridgehop verify`) can
earn VERIFIED, but only with an actual S4 pass: S2L/S3/S4 are `partial`
because they need real `tor` (and `lyrebird` for PT transports) binaries
at runtime, and a live-network S4 pass has **not** been recorded yet
(UNVERIFIED — see docs/VERIFICATION.md). S5 is not implemented. Platform
notes: S2 obfs4 deep verify needs the `deep-verify` feature and a real
lyrebird/obfs4proxy binary; on Android/Termux use
`bridgehop-termux.sh --test-bridges` (HARDWARE-PENDING). Unknown
transports are parsed, preserved and exported, never probed.

| Transport | S0 parse | S1 reachable | S2 handshake | S2L link | S3 bootstrap | S4 data | S5 stable | Highest verdict this build can earn |
|---|---|---|---|---|---|---|---|---|
| webtunnel | yes | yes | no | partial | partial | partial | no | VERIFIED |
| obfs4 | yes | yes | partial | partial | partial | partial | no | VERIFIED |
| snowflake | yes | yes | no | partial | partial | partial | no | VERIFIED |
| dnstt | yes | yes | no | partial | partial | partial | no | VERIFIED |
| vanilla | yes | yes | no | partial | partial | partial | no | VERIFIED |
| meek_lite | yes | yes | no | partial | partial | partial | no | VERIFIED |
| meek | yes | yes | no | partial | partial | partial | no | VERIFIED |
| meek-azure | yes | yes | no | partial | partial | partial | no | VERIFIED |
| conjure | yes | yes | no | partial | partial | partial | no | VERIFIED |
| obfs3 | yes | partial | obsolete | no | no | no | no | REACHABLE (not verified) |
| obfs2 | yes | partial | obsolete | no | no | no | no | REACHABLE (not verified) |
| scramblesuit | yes | partial | obsolete | no | no | no | no | REACHABLE (not verified) |
| unknown | yes | no | no | no | no | no | no | UNTESTED |

| Transport | S1 probe | What counts as proof | Notes |
|---|---|---|---|
| webtunnel | TLS to front targets (addr=/servername= split from url host) | HTTP upgrade 101 is only a hint; then S2–S4 through isolated tor | An HTTPS page proves nothing; cheap probe may order, never eliminate (T3) |
| obfs4 | TCP to bridge endpoint (staggered DNS) | S2 handshake, then S2L–S4 | S2 via real lyrebird/obfs4proxy, deep-verify feature, desktop only |
| snowflake | TLS to broker fronts (fronts= connect+SNI, url host = HTTP Host) | Broker answered, proxy matched, data channel open, then S2L–S4 | SOCKS success is not a handshake (T2); dummy address never dialed (T1) |
| dnstt | TLS to doh=/dot= endpoint, port honoured | Real tunnel with domain + public key, then S2L–S4 | A reachable resolver proves nothing |
| vanilla | TCP to bridge endpoint (staggered DNS) | S2L, S3, S4 | An open port is not a bridge |
| meek_lite | TLS to every front (targets= groups expanded) | S2L, S3, S4 | Multiple url/front pairs; dummy address never dialed (T1) |
| meek | TLS to every front | S2L, S3, S4 | Front error page must end below VERIFIED (trap suite, P3) |
| meek-azure | TLS to every front (meek_azure alias normalised) | S2L, S3, S4 | Alias of meek with Azure fronting |
| conjure | TLS to registration/front targets | Registration + relay, then S2L–S4 with official client | Registration alone proves nothing |
| obfs3 | TCP to bridge endpoint | Parse, preserve, export only | Obsolete; S1 TCP says nothing about the transport |
| obfs2 | TCP to bridge endpoint | Parse, preserve, export only | Obsolete; S1 TCP says nothing about the transport |
| scramblesuit | TCP to bridge endpoint | Parse, preserve, export only | Obsolete; S1 TCP says nothing about the transport |
| unknown | never probed (preserved verbatim, verdict Unsupported) | Parse, preserve, export; test only with a real client | Unknown transports are never probed as vanilla (D7) |
