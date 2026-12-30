# Database and migrations

BridgeHop persists scan history and the bridge library in a single
SQLite database, `<data-dir>/bridgehop.db`, via bundled rusqlite
(statically linked, no system SQLite dependency). Implementation:
`crates/bridgehop-core/src/store/mod.rs` (`Store::open` / `open_at` /
`open_in_memory`; the in-memory form is used by tests).

## Current schema: `user_version = 3` (verified in code, 2026-12-30)

Three tables, created with `CREATE TABLE IF NOT EXISTS`:

| Table | Contents |
|---|---|
| `bridge` | One row per bridge identity: `id` (case-preserving `stable_id`, PK), `raw` line, `transport`, `host`, `port`, `fingerprint`, `front_host`, `params_json`, `country`, `asn`, `as_org`, `first_seen`, `last_seen`, `source`, `label` |
| `scan_run` | One row per recorded run: `id` (autoincrement PK), `started_unix`, `finished_unix`, `source`, `transport_filter`, `deep`, `total`, and tallies `reachable`, `slow`, `fronted`, `unreachable`, `unparsed`, `cancelled`, `unsupported` |
| `scan_result` | One row per statistically-eligible probe: `run_id` → `scan_run(id)` `ON DELETE CASCADE`, `bridge_id` → `bridge(id)`, `reachability`, `ping_ms`, `detail` (redacted at creation, T14), `deep_ok`, `deep_ms`, `probed_host`, `probed_port`, `ts_unix`; indexes `ix_result_bridge (bridge_id, ts_unix)`, `ix_result_run (run_id)` |

Semantics that matter:

- **Every eligible probe is stored, success and failure** (D1) — otherwise
  reliability is always 100%. Cancelled/unsupported/unparsed results are
  tallied in `scan_run` but excluded from `scan_result` statistics
  (D13); the Library query lists only bridges with ≥1 real success
  (`HAVING successes > 0`), where success = S1 pass and (no deep check
  or deep check passed) (D3).
- Reliability is computed on the fly with a `GROUP BY` query (no
  maintained aggregate table) and ranked by Wilson lower bound
  (z = 1.96; 1/1 ≈ 0.207, 98/100 ≈ 0.930), then average latency. The
  `uptime` field name is kept for wire compatibility; it is an observed
  success rate, not uptime.
- `record_run` runs in a single transaction; bridge rows are upserted
  (`ON CONFLICT(id) DO UPDATE`, geo fields `COALESCE`d so a later run
  without geo data does not erase earlier geo data).
- Raw bridge lines are stored in plaintext in `bridge.raw` — see the
  device-seizure section of `docs/THREAT-MODEL.md`. There is no at-rest
  encryption today.

## Connection pragmas (every open)

```sql
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;
```

WAL lets the CLI and app share the database with fewer lock conflicts;
`busy_timeout` (5 s) absorbs brief contention instead of failing;
foreign keys are actually enforced (they were not before D11).

## Migration policy: additive-only

- Migrations **only ever add** columns/tables/indexes. User data is
  never dropped, renamed away, or rewritten destructively. `clear()` and
  `delete_bridge()` are explicit user actions, not migrations.
- Current migration (v1 → v2, D11): inspect `PRAGMA table_info(scan_run)`
  and `ALTER TABLE scan_run ADD COLUMN cancelled|unsupported INTEGER NOT
  NULL DEFAULT 0` for whichever is missing, then set
  `PRAGMA user_version = 2`. A pre-D11 database (no `user_version`, no
  WAL/FK) opens, gains the columns with default 0, and keeps all rows.
- Identity change (D21): `stable_id` became case-preserving, so a bridge
  re-scanned after upgrade may appear under a new ID alongside its
  historical row. Existing rows are kept, never merged or dropped; a
  merging migration is future work (data loss was judged worse —
  `docs/DECISIONS.md` #4).

**Known gaps (PARTIAL, D11):** there is no backup-before-migrate step and
no general transactional migration framework — the v1→v2 step is a
column check plus `ALTER TABLE`s, safe because it is additive, but a
future non-trivial migration must add backup + transaction + a
migration-from-original-schema test (SPEC §15) before it ships. Downgrade
is not supported: an older binary opening a v2 database will ignore the
extra columns (additive schema), but that path is UNVERIFIED.

## v3 — verify records + per-network memory (P4, present)

Additive migration from v2, `user_version = 3`:

- `verify_record` table: bridge id/raw/transport, verdict, highest
  stage, typed failure, cold/warm, network label, VPN/representative
  flags, bootstrap %, bytes, throughput, run/session ids, timestamp,
  and the redacted `VerifyRecord` JSON (flight timeline included).
- `network_label` columns on `scan_run` and `scan_result`.
- Before migrating a file-backed pre-v3 database, the store copies it
  to `bridgehop.db.bak-v<old>` (once). No table is ever dropped;
  a migration test builds a v2 file with user data and asserts the
  backup exists and the data survives.
- Quarantine, S5 promotion, Thompson candidate ordering and
  VERIFIED-only export are computed from `verify_record` per network
  label; cancelled/unsupported/invalid records are excluded from all
  statistics. Panic wipe deletes all rows and VACUUMs.
