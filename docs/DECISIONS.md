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
