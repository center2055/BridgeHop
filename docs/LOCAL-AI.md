# Local on-device AI (A21–A29) — what it is and is not

BridgeHop's "AI" is **on-device machine learning in pure Rust**. It is
not a cloud model, not an LLM, and not telemetry:

- **No data leaves the device.** Training uses only your own stored
  verify history (S4 success/failure labels). There is no upload, no
  account, no analytics.
- **It never issues a verdict.** A prediction is an ordering prior:
  which bridges to test first. Only S4 real data over a circuit makes
  a bridge VERIFIED, exactly as before.
- **It is explainable.** Every prediction lists its top contributing
  features in plain words (UI strings in all 8 locales).
- **It is wipeable and disableable.** Verify page AI card or
  `bridgehop ai set-enabled --enabled false` (disabling wipes the
  model). Panic wipe deletes model + settings too.
- **Default on, local-only**, and labelled as such in the UI. The
  model file contains weights and aggregate metrics only — no bridge
  lines, no hostnames, no raw IPs, no network labels (labels are
  hashed before use as context keys).

## Model

Regularised logistic regression (gradient descent, fixed seed,
deterministic) over 31 features: transport, port class, front class,
cert/iat/fingerprint/url/domain presence, source trust, bridge age,
past attempts/success/bootstrap rates, past latency/throughput,
network match, time-of-day, prefix diversity. Train/validation split
(every 5th sample held out), Platt calibration on the held-out split,
metrics reported honestly (accuracy, AUC, log-loss, Brier, calibration
error) with confidence intervals on predictions.

**Cold start:** with fewer than 24 usable samples (or a single class)
the model is the labelled `spec_prior` — hand-set weights following
the spec's starting order (WebTunnel, obfs4, Snowflake, dnstt; vanilla
last) with honestly wide intervals. The UI/CLI always shows which
basis is in use: `spec_prior`, `online`, or `trained`.

Labels: VERIFIED/STABLE = positive; Failed/Bootstrapped/Link/
Handshake/Reachable = negative. Cancelled, invalid, unsupported and
non-representative (VPN) records are excluded. History features are
computed only from records strictly before each sample (no label
leakage).

## Dynamic behaviour (A29) — fully automatic

- **Online learning after every verify result.** Each finished result
  applies one incremental SGD update and persists immediately, in
  both CLI and app, with no manual retrain. Step size decays with
  update count; weights are clamped.
- **Dynamic context weights.** Residual biases per transport, per
  (hashed) network, per network+transport, and per 6-hour time
  bucket learn faster than global weights, with count shrinkage — so
  "webtunnel stopped working on this network tonight" shows up within
  a handful of results, without forgetting other networks.
- **Live candidate ordering.** With `verify --ai` (CLI) or the AI
  toggle (app), candidates run in batches of at most 2; after each
  batch the model learns and the remaining pool is re-ranked before
  the next batch is chosen.
- **Dynamic budgets inside safety caps.** Timeout budgets stretch on
  slow-but-working networks and tighten on fast ones, always within
  per-transport spec ceilings and above sane floors. Concurrency
  drops to 1 during a failure streak and never exceeds 2 (or your
  lower cap).
- **Drift detection + refresh with rollback.** Recent log-loss is
  compared with historical; on drift (or first reaching enough
  samples) a batch-retrained candidate is adopted only if it does not
  score worse on the most recent samples — otherwise the current
  model is kept (rolled back) and the action is logged.
- **Exploration/exploitation balance.** The active-learning score
  mixes predicted success, uncertainty and diversity; the exploration
  weight rises when the model is young or recently wrong and falls
  when it is proven. Bounded to [0.10, 0.60].

Hard limits never move: at most 12 bridges tested per run by default,
at most 2 concurrent, stop after 3 VERIFIED, quarantined bridges are
never selected by the AI, and the full archive is never auto-tested.

## Most-real testing (A25–A27)

- **Multi-round S4** (default 3 rounds, max 5; >3 needs
  `--profile-consent`): each round uses fresh SOCKS credentials (fresh
  circuit), an IsTor check, an HTTPS payload, and a plain-HTTP probe.
  Hostnames travel inside SOCKS, so a check answer is
  DNS-through-Tor evidence. Per-round latency/throughput/stall-profile
  class are recorded; p50/p95/jitter are derived. VERIFIED needs at
  least one full round of real data; **STABLE is tightened** for
  multi-round records (≥2 successful rounds and ≥2/3 rate, on top of
  the ≥10-minute later-session rule).
- **Circuit path recording:** guard/middle/exit fingerprints from CIRC
  events and circuit-status snapshots, first-hop identity (S2L), exit
  attribution per round (best effort), and a path-diversity score.
- **Comparative report** (`bridgehop compare`): bridges ranked only
  within the same verification level — a BOOTSTRAPPED bridge never
  outranks a VERIFIED one — with AI prediction vs observed outcome.

## CLI

```
bridgehop ai status
bridgehop ai train
bridgehop ai predict --file bridges.txt
bridgehop ai explain --file bridges.txt
bridgehop ai set-enabled --enabled false
bridgehop verify --ai --rounds 3 --file bridges.txt
bridgehop compare --file verify-records.json
```

All AI commands print JSON on stdout; diagnostics go to stderr.

## Limits (honest)

- The model can only learn from bridges you actually tested on your
  networks; with little history it is mostly the spec prior, and it
  says so.
- Predictions are probabilities with intervals, not guarantees; a
  bridge predicted 0.9 can still fail, and vice versa.
- Live multi-round S4 and live AI ordering against public bridges are
  **UNVERIFIED** in the build environment (proxy-only egress);
  simulator/fake-control and synthetic-data tests are SIMULATED
  evidence. Phone/Termux/Iran field behaviour is HARDWARE-PENDING.
