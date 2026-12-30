# Decisions

Collision order: user safety → measurement honesty → existing behaviour/data →
features → speed (SPEC §0).

1. **SPEC transcription.** `docs/SPEC.md` preserves every requirement ID and
   normative statement from the owner's document in structured form; the
   Persian instruction suffix is not part of the spec. Contradictions with
   this checkout (no apps/android, no EVIDENCE.md, no Termux script, version
   1.2.14) are recorded in TRACEABILITY/AUDIT — shipped source wins.
2. **Verdict honesty over compatibility.** `is_working()` now requires the
   deep check to have passed when one ran. This changes export/count/store
   behaviour for deep-failed bridges — that is the D3 fix, not a regression.
   No `Verified` verdict variant exists until an S4 engine can produce it.
3. **Cancelled/Unsupported are outcomes, not failures.** Every input gets a
   final result; cancelled/unsupported/unparsed are excluded from statistics
   and from the Library. Library lists only bridges with ≥1 real success,
   while failure probes are stored for honest rates (D1+D13).
4. **Identity change (D21).** `stable_id` now preserves parameter-value case.
   Existing DB rows keep their old IDs (never dropped); a bridge re-scanned
   after upgrade may appear under the new ID alongside its historical row.
   A merging migration is future work; data loss was judged worse.
5. **Loopback is not a placeholder.** Documentation/reserved ranges are never
   dialed, but 127.0.0.1/::1 bridges (hermetic lab, self-hosted) stay
   testable. Private-target SSRF policy belongs to the S3/S4 engine (T1).
6. **TLS failure is not Fronted (D4), and not proof of death (T3).** It is
   recorded as an S1 failure with a TLS detail; only a real PT/Tor test can
   condemn the bridge itself.
7. **Update-check target left unchanged.** It points at upstream
   center2055/BridgeHop. Retargeting to the fork changes what users are
   offered; owner decision needed (AUDIT F7).
8. **No push/merge/publish in this milestone.** Local branch commits only;
   PR creation was explicitly requested by the owner and is executed by the
   parent agent via the GitHub connector. Signing/secrets untouched.
9. **A8 Arti second opinion: NOT-PRESENT, evaluated 2026-12-30.**
   Official docs (docs.rs arti-client 0.49.0, checked 2026-12-30):
   `TorClient::create_bootstrapped`, bridges via `config::BridgesConfig`,
   features `bridge-client` + `pt-client` (PT binaries still external);
   APIs explicitly not yet stable, bridge/pt feature APIs outside semver
   guarantees. Measured cost in a scratch crate: `cargo add arti-client
   --features bridge-client,pt-client` locks **506 packages** for the
   arti tree alone, and `cargo deny check` with this repo's deny.toml
   **fails** (advisories + licenses) on that tree. Binary size is
   BridgeHop's #1 constraint (workspace release profile) and the CLI/
   mobile shells share core, so embedding Arti now would bloat every
   shell and break gate G2 for an optional second opinion. Decision:
   keep A8 NOT-PRESENT; revisit when arti-client reaches 1.x or deny
   passes without new exceptions. No Arti API is invented or stubbed.
10. **A7 country hints are ordering-only and consent-gated.** Endpoint
    and shapes verified 2026-12-30 against Tor Browser's Moat module
    (request `{transports, country}` to `circumvention/settings`) and
    rdsys moat types (`CircumventionSettings{settings, country}`,
    `BridgeSettings{type, source, bridge_strings}`, errors
    `{errors:[{code, detail}]}`, 406 = country undetermined). Direct
    HTTPS may itself be blocked where hints matter most; a fetch failure
    is a hint failure, never bridge evidence. Local S4 results always
    outrank hints.
11. **A1 link probe: S2L via isolated tor, tor-proto NOT adopted
    (evaluated 2026-12-30).** Existing evidence: the verify engine's
    isolated tor does the real Tor link handshake through the PT;
    S2L checks the observed first hop against the bridge-line
    fingerprint. This change strengthens that evidence (all BUILT
    circuits from `circuit-status`, plus live `ORCONN CONNECTED`
    target and `CIRC BUILT` events captured during bootstrap, so
    identity is recorded even when bootstrap later stalls or circuits
    close before the snapshot; no fingerprint in the line stays
    Inconclusive/unproven, never a pass). Arti `tor-proto` (0.49.0,
    checked 2026-12-30) could in principle do a standalone channel
    handshake: its channel docs describe creating a TLS stream,
    `ClientInitiatorHandshake::connect` (syntactic checks only), then
    `UnverifiedChannel::check` (cryptographic identity checks against
    the expected peer) and `VerifiedChannel::finish`
    (https://arti.torproject.org/coverage/all/crates/tor-proto/src/channel.rs.html).
    It is explicitly low-level ("you shouldn't try to manage channels
    on your own; use tor-chanmgr"), the crate docs say most people
    should use `arti-client` instead and that it has no timeout
    support, and for PT bridges we would still need a PT stream
    (tor-ptmgr/chanmgr or our own PT SOCKS + TLS plumbing) plus an
    expected identity — which fingerprint-less lines do not carry.
    That is the same unstable-API / binary-size / `cargo deny` cost
    family already measured and rejected for A8 (#9); a tor-proto-only
    dependency tree was not separately measured, so no size claim is
    made here. Decision: keep A1 as S2L-through-isolated-tor
    (PARTIAL: no standalone pre-bootstrap probe, no identity
    discovery for fingerprint-less lines); revisit with A8 when
    arti-client reaches 1.x or deny passes without new exceptions.
12. **A10 warm standby lives in core, CLI wiring is coordinator-owned.**
    `verify::standby` admits only prior VERIFIED/STABLE bridges,
    orders them per network label (same-label, unlabelled,
    other-label; STABLE before VERIFIED; recent first), dedupes by
    id and non-fronted addr:port (T5), and keeps up to 4 (default 2)
    managed tors warm with health checks, promotion of the first
    ready standby on active death, sequential refill and per-bridge
    restart backoff. Warming is a real, provider-visible network
    action through scarce bridges, so the CLI must not enable it
    silently: wiring needs an explicit opt-in flag, a printed
    warning, store-backed candidate selection (verified lines for
    the network label, quarantined ids excluded), and periodic
    `maintain()` + forwarder-snapshot refresh in connect mode.
    Wiring landed in CLI `connect --standby [--network-label L]
    [--warm N]`: explicit opt-in, printed provider-visibility
    warning, store-backed candidates ordered per network label,
    15 s `maintain()` + forwarder-snapshot refresh. Quarantined-id
    exclusion is not yet applied in standby selection (verified
    lines carry no quarantine state); real-tor standby run is
    UNVERIFIED (no bundle in this environment), pool logic is
    unit-tested with fakes (SIMULATED).
