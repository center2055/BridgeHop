# Source URL check (§9.2)

Live check of every source URL BridgeHop ships, run 2026-12-30T19:03Z from
the build machine with `curl --max-time 10` (GET, body discarded, status +
bytes recorded). This is a point-in-time reachability record from one
network, **not** a guarantee and not a bridge verification: a 200 here says
the file exists, nothing about whether the bridges in it work. URLs that
failed are labelled, not silently replaced.

## Collector mirrors (`crates/bridgehop-core/src/sources/mod.rs` `MIRROR_BASES`)

Files checked per mirror: `obfs4_tested.txt`, `webtunnel_tested.txt`,
`vanilla_tested.txt`, `obfs4.txt`, `obfs4_72h.txt`, `obfs4_ipv6_tested.txt`.

| Mirror base | Result |
|---|---|
| `https://raw.githubusercontent.com/center2055/OnionHop-Bridges-Collector/main/bridge/` | All 200. Sizes: obfs4_tested 27963 B, webtunnel_tested 27129 B, vanilla_tested 9100 B, obfs4 125199 B, obfs4_72h 1376 B, obfs4_ipv6_tested **0 B (empty)** |
| `https://center2055.github.io/OnionHop-Bridges-Collector/bridge/` | All 200, byte-identical sizes to raw, including obfs4_ipv6_tested **0 B (empty)** |
| `https://cdn.jsdelivr.net/gh/center2055/OnionHop-Bridges-Collector@main/bridge/` | All 200. webtunnel_tested 27422 B and vanilla_tested 8860 B differ from origin sizes — CDN cache is **stale** relative to origin. obfs4_ipv6_tested **0 B (empty)** |
| `https://cdn.statically.io/gh/center2055/OnionHop-Bridges-Collector@main/bridge/` | **Unreliable at check time**: obfs4_tested, webtunnel_tested and obfs4 timed out at 10 s (obfs4_tested again at 15 s on retry); vanilla_tested 200/8860 B in 3.7 s (stale size, as jsDelivr), obfs4_72h 200/1223 B (origin 1376 B, stale), obfs4_ipv6_tested 200/0 B. Labelled slow/stale; kept as a route because the parallel fetch never lets one dead source fail the run, but it should not be relied on alone |

Remaining collector files checked on the raw mirror only, all 200:
`webtunnel.txt` 54314 B, `webtunnel_72h.txt` 1273 B, `webtunnel_ipv6.txt`
46863 B, `webtunnel_ipv6_tested.txt` 23429 B, `vanilla.txt` 31907 B,
`vanilla_72h.txt` 305 B, `vanilla_ipv6.txt` 4937 B,
`vanilla_ipv6_tested.txt` 1743 B, `obfs4_ipv6.txt` 68594 B,
`obfs4_ipv6_72h.txt` 1867 B.

**Empty-file label:** `obfs4_ipv6_tested.txt` exists (200) but is 0 bytes on
every mirror. The fetch layer treats a response with no valid bridge lines
as `EMPTY`, never as success, so an IPv6-tested obfs4 fetch falls through
to cache/other routes and is reported as a labelled empty failure rather
than an empty success.

## Built-in transport endpoints (`sources/builtin.rs`)

These are transport endpoints, not list URLs; a bare GET is not their real
protocol, so results are recorded as-is without over-claiming.

| Endpoint | Result |
|---|---|
| Snowflake broker `https://1098762253.rsc.cdn77.org/` | 200, 615 B |
| meek front `https://meek.azureedge.net/` | **Empty reply from server** (curl 52, twice). Expected for a domain-fronting endpoint hit without the right Host/front, but labelled here: bare-GET reachability is NOT established |
| Conjure registration `https://registration.refraction.network/api` | 200, 0 B |
| dnstt DoH `https://dns.google/dns-query` | 400 without a DNS query parameter — endpoint exists and rejects malformed requests as expected |
| Snowflake STUN servers (`stun.l.google.com:19302`, `stun.antisip.com:3478`, `stun.bluesip.net:3478`, `stun.dus.net:3478`, `stun.epygi.com:3478`) | Not checked: UDP, cannot be verified with curl. Unverified, not claimed |
| dnstt domains (`t.ruhnama.net`, `t2.bypasscensorship.org`, `t.arkadag.org`) | Not checked: they are tunnel domains, not HTTP resources. Unverified, not claimed |

## Other shipped source/control URLs

| URL | Result |
|---|---|
| Moat / Circumvention Settings `https://bridges.torproject.org/moat/circumvention/settings` | 200, 31 B (bare GET; the real API use is in `verify/lab.rs`) |
| Foreign control default `https://check.torproject.org/api/ip` | 200, 35 B |

No URL was invented or substituted during this check. Collector sources
named in SPEC §9.2 but not shipped as fetch routes in the code
(bridges.torproject.org bridge distribution beyond Moat,
ysa-py/Tor-Bridges-Collector, Delta-Kronecker/Tor-Bridges-Collector,
igareck Russia list) remain **not implemented** as sources; they are not
listed above because there is no shipped URL to check.
