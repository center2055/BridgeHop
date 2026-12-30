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
