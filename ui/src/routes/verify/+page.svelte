<script lang="ts">
  import { onMount } from 'svelte';
  import {
    startVerify,
    cancelScan,
    doctor,
    verifiedLines,
    aiStatus,
    aiTrain,
    aiSetEnabled,
    aiWipe,
    aiExplain,
    onVerifyProgress,
    inTauri,
    isMobile,
    type VerifyRecord,
    type DoctorReport,
    type VerifiedLine,
    type AiStatus,
    type AiPrediction
  } from '$lib/ipc';
  import { t } from '$lib/i18n.svelte';

  let lines = $state('');
  let networkLabel = $state('');
  let vpn = $state(false);
  let fullScan = $state(false);
  let running = $state(false);
  let error = $state<string | null>(null);
  let records = $state<VerifyRecord[]>([]);
  let report = $state<DoctorReport | null>(null);
  let verified = $state<VerifiedLine[]>([]);
  let copied = $state(false);
  let ai = $state<AiStatus | null>(null);
  let rounds = $state(3);
  let aiDynamic = $state(true);
  let predictions = $state<AiPrediction[]>([]);

  const STAGES = ['S0', 'S1', 'S2', 'S2L', 'S3', 'S4', 'S5'];

  onMount(async () => {
    if (!inTauri()) return;
    try {
      report = await doctor();
      verified = await verifiedLines('');
      ai = await aiStatus().catch(() => null);
    } catch (e) {
      error = String(e);
    }
  });

  function stageState(r: VerifyRecord, stage: string): string {
    const rec = r.stages.find((s) => s.stage === stage);
    if (!rec) return 'not-run';
    return rec.status;
  }

  function verdictClass(r: VerifyRecord): string {
    if (r.verdict === 'VERIFIED' || r.verdict === 'STABLE') return 'badge-ok';
    if (r.verdict === 'BOOTSTRAPPED' || r.verdict === 'LINK_VERIFIED') return 'badge-fronted';
    if (r.verdict === 'CANCELLED' || r.verdict === 'UNTESTED') return 'badge-skip';
    if (r.verdict === 'REACHABLE' || r.verdict === 'HANDSHAKE_OK') return 'badge-slow';
    return 'badge-down';
  }

  /** Plain-words explanation + next step per failure code (SPEC §13). */
  function explain(r: VerifyRecord): string {
    if (r.verdict === 'VERIFIED') return t('verify.explain.verified');
    if (r.verdict === 'STABLE') return t('verify.explain.stable');
    if (r.verdict === 'BOOTSTRAPPED') return t('verify.explain.bootstrapped');
    const f = r.failure ?? '';
    if (f.startsWith('data_stall')) return t('verify.explain.dataStall', { code: f });
    if (f.startsWith('bootstrap_stall')) return t('verify.explain.bootstrapStall', { code: f });
    if (f === 'pt_missing') return t('verify.explain.ptMissing');
    if (f === 'fingerprint_mismatch') return t('verify.explain.fingerprint');
    if (f === 'cancelled') return t('verify.explain.cancelled');
    if (f === 'local_network_down') return t('verify.explain.networkDown');
    return t('verify.explain.generic', { code: f || r.verdict });
  }

  async function explainPredictions() {
    const input = lines
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    if (input.length === 0) {
      error = t('verify.msg.addOne');
      return;
    }
    error = null;
    predictions = await aiExplain(input, networkLabel).catch((e) => {
      error = String(e);
      return [];
    });
  }

  async function run() {
    const input = lines
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean);
    if (input.length === 0) {
      error = t('verify.msg.addOne');
      return;
    }
    error = null;
    records = [];
    running = true;
    const unlisten = await onVerifyProgress((record) => {
      records = [...records.filter((r) => r.bridge_id !== record.bridge_id), record];
    }).catch(() => null);
    try {
      records = await startVerify({
        lines: input,
        fullScan,
        networkLabel,
        vpn,
        rounds,
        ai: aiDynamic
      });
      verified = await verifiedLines(networkLabel);
      ai = await aiStatus().catch(() => ai);
    } catch (e) {
      error = String(e);
    } finally {
      running = false;
      unlisten?.();
    }
  }

  async function stop() {
    await cancelScan().catch(() => {});
  }

  async function copyVerified() {
    const header = verified
      .map(
        (v) =>
          `# ${v.verdict} ${new Date(v.tested_unix * 1000).toISOString()} network=${v.network_label || '-'}\n${v.raw}`
      )
      .join('\n');
    try {
      await navigator.clipboard.writeText(header);
      copied = true;
      setTimeout(() => (copied = false), 1500);
    } catch (e) {
      error = String(e);
    }
  }
</script>

<header class="page-head">
  <div>
    <h1>{t('verify.title')}</h1>
    <p>{t('verify.subtitle')}</p>
  </div>
</header>

{#if isMobile()}
  <section class="card panel"><p>{t('verify.mobileNote')}</p></section>
{:else}
  {#if report}
    <section class="card panel doctor" aria-label={t('verify.doctor')}>
      <span class="chip">tor: {report.tor_path ?? t('verify.notFound')}</span>
      <span class="chip">lyrebird: {report.pt_path ?? t('verify.notFound')}</span>
      <span class="chip">
        {report.can_verify ? t('verify.canVerify') : t('verify.cannotVerify')}
      </span>
      {#each report.notes as note}
        <p class="note">{note}</p>
      {/each}
    </section>
  {/if}

  <section class="card panel" aria-label={t('verify.intelTitle')}>
    <h2>{t('verify.intelTitle')}</h2>
    <p class="note">{t('verify.intelNote')}</p>
  </section>

  <section class="card panel" aria-label={t('verify.aiTitle')}>
    <h2>{t('verify.aiTitle')}</h2>
    <p class="note">{t('verify.aiNote')}</p>
    {#if ai}
      <div class="result-head">
        <span class="chip">
          {t('verify.aiBasis')}:
          {ai.basis === 'trained'
            ? t('verify.aiTrained')
            : ai.basis === 'online'
              ? t('verify.aiOnlineBasis')
              : t('verify.aiPrior')}
        </span>
        <span class="chip">{ai.sample_count} {t('verify.aiSamples')}</span>
        <span class="chip">{ai.online_updates} {t('verify.aiOnline')}</span>
        {#if ai.accuracy !== null}
          <span class="chip">{t('verify.aiAccuracy')} {(ai.accuracy * 100).toFixed(0)}%</span>
        {/if}
        {#if ai.auc !== null}
          <span class="chip">{t('verify.aiAuc')} {ai.auc.toFixed(2)}</span>
        {/if}
        <span class="chip">{t('verify.aiExploration')} {ai.exploration.toFixed(2)}</span>
      </div>
      <div class="row" style="margin-top:12px">
        <label class="check">
          <input
            type="checkbox"
            checked={ai.enabled}
            onchange={async (e) => {
              ai = await aiSetEnabled((e.target as HTMLInputElement).checked).catch(() => ai);
            }}
          />
          <span>{t('verify.aiEnabled')}</span>
        </label>
        <button
          class="btn"
          disabled={!ai.enabled}
          onclick={async () => {
            ai = await aiTrain().catch(() => ai);
          }}>{t('verify.aiTrain')}</button
        >
        <button
          class="btn"
          onclick={async () => {
            ai = await aiWipe().catch(() => ai);
          }}>{t('verify.aiWipe')}</button
        >
        <button class="btn" disabled={!ai.enabled} onclick={explainPredictions}>
          {t('verify.aiExplain')}
        </button>
      </div>
      {#if predictions.length > 0}
        <ul class="verified-list" aria-live="polite">
          {#each predictions as pred (pred.bridge_id)}
            <li>
              <span class="chip">{pred.transport}</span>
              <span class="mono muted">{pred.bridge_id.slice(0, 8)}…</span>
              <span>
                {t('verify.aiPrediction', {
                  pct: Math.round(pred.probability * 100),
                  low: Math.round(pred.interval_low * 100),
                  high: Math.round(pred.interval_high * 100)
                })}
              </span>
              {#if pred.top_features.length > 0}
                <span class="muted">
                  {t('verify.aiWhy')}
                  {pred.top_features
                    .map(
                      (f) =>
                        `${t(`verify.feature.${f.feature}`)} (${f.contribution >= 0 ? '+' : ''}${f.contribution.toFixed(2)})`
                    )
                    .join(' · ')}
                </span>
              {/if}
            </li>
          {/each}
        </ul>
      {/if}
    {/if}
  </section>

  <section class="card panel">
    <label class="field">
      <span>{t('verify.bridgeLines')}</span>
      <textarea
        class="textarea"
        rows="6"
        bind:value={lines}
        placeholder={t('verify.placeholder')}
        dir="ltr"
      ></textarea>
    </label>
    <div class="row">
      <label class="field grow">
        <span>{t('verify.networkLabel')}</span>
        <input class="input" bind:value={networkLabel} placeholder={t('verify.networkHint')} />
      </label>
      <label class="check">
        <input type="checkbox" bind:checked={vpn} />
        <span>{t('verify.vpn')}</span>
      </label>
    </div>
    <div class="row">
      <label class="field">
        <span>{t('verify.aiRounds')}</span>
        <input class="input" type="number" min="1" max="5" bind:value={rounds} />
      </label>
      <label class="check">
        <input type="checkbox" bind:checked={aiDynamic} />
        <span>{t('verify.aiDynamic')}</span>
      </label>
    </div>
    <p class="note">{t('verify.aiRoundsNote')}</p>
    <label class="check warn">
      <input type="checkbox" bind:checked={fullScan} />
      <span>{t('verify.fullScan')}</span>
    </label>
    <p class="note">{t('verify.safetyNote')}</p>
    <div class="row">
      <button class="btn btn-primary" onclick={run} disabled={running}>
        {running ? t('verify.running') : t('verify.runBtn')}
      </button>
      {#if running}
        <button class="btn btn-danger" onclick={stop}>{t('scan.stopBtn')}</button>
      {/if}
    </div>
    {#if error}<p class="error" role="alert">{error}</p>{/if}
  </section>

  {#if records.length > 0}
    <section class="results" aria-live="polite">
      {#each records as r (r.bridge_id + r.run_id)}
        <article class="card panel result">
          <div class="result-head">
            <span class="chip">{r.transport}</span>
            <span class="mono muted">{r.bridge_id.slice(0, 8)}…</span>
            <span class="badge {verdictClass(r)}">{r.verdict}</span>
            {#if r.verdict === 'BOOTSTRAPPED'}
              <span class="muted">({t('verify.notVerified')})</span>
            {/if}
            <span class="muted">
              {t('verify.bootstrap')} {r.bootstrap_percent}% · {r.bytes} B
              {#if r.cold}· {t('verify.cold')}{:else}· {t('verify.warm')}{/if}
            </span>
          </div>
          <ol class="timeline" dir="ltr">
            {#each STAGES as stage}
              <li class="stage {stageState(r, stage)}">
                <span class="stage-code">{stage}</span>
                <span class="stage-name">{t(`verify.stage.${stage}`)}</span>
              </li>
            {/each}
          </ol>
          {#if r.rounds && r.rounds.length > 0}
            <p class="muted">
              {t('verify.roundsSummary', {
                ok: r.rounds.filter((x) => x.ok).length,
                total: r.rounds.length,
                p50: r.latency_p50_ms ?? '-',
                p95: r.latency_p95_ms ?? '-'
              })}
              {#if r.path_diversity !== null && r.path_diversity !== undefined}
                · {t('verify.pathDiversity', { score: r.path_diversity.toFixed(2) })}
              {/if}
            </p>
          {/if}
          <p class="explain">{explain(r)}</p>
          {#if r.failure}<p class="mono muted">{r.failure}</p>{/if}
        </article>
      {/each}
    </section>
  {/if}

  {#if verified.length > 0}
    <section class="card panel">
      <div class="result-head">
        <h2>{t('verify.verifiedTitle')}</h2>
        <button class="btn" onclick={copyVerified}>
          {copied ? t('verify.copied') : t('verify.copyVerified')}
        </button>
      </div>
      <p class="note">{t('verify.verifiedNote')}</p>
      <ul class="verified-list">
        {#each verified as v}
          <li>
            <span class="badge badge-ok">{v.verdict}</span>
            <span class="chip">{v.transport}</span>
            <span class="muted">
              {new Date(v.tested_unix * 1000).toLocaleString()}
              {#if v.network_label}· {v.network_label}{/if}
            </span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}
{/if}

<style>
  .page-head h1 {
    font-size: 26px;
  }
  .page-head p {
    margin: 4px 0 20px;
    color: var(--text-muted);
  }
  .panel {
    padding: 18px;
    margin-bottom: 16px;
  }
  .field {
    display: block;
    margin-bottom: 12px;
  }
  .field span {
    display: block;
    margin-bottom: 6px;
    font-weight: 600;
    font-size: 13px;
  }
  .row {
    display: flex;
    gap: 16px;
    align-items: end;
    flex-wrap: wrap;
  }
  .grow {
    flex: 1;
    min-width: 200px;
  }
  .check {
    display: flex;
    gap: 8px;
    align-items: center;
    margin-bottom: 12px;
    cursor: pointer;
  }
  .check.warn {
    color: var(--slow);
  }
  .note {
    color: var(--text-muted);
    font-size: 13px;
  }
  .error {
    color: var(--down);
  }
  .doctor {
    display: flex;
    gap: 8px;
    flex-wrap: wrap;
    align-items: center;
  }
  .result-head {
    display: flex;
    gap: 10px;
    align-items: center;
    flex-wrap: wrap;
  }
  .muted {
    color: var(--text-muted);
    font-size: 13px;
  }
  .timeline {
    display: flex;
    gap: 6px;
    list-style: none;
    padding: 0;
    margin: 14px 0 8px;
    flex-wrap: wrap;
  }
  .stage {
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 2px;
    padding: 6px 10px;
    border-radius: var(--radius-sm);
    border: 1px solid var(--border);
    background: var(--surface-2);
    color: var(--text-muted);
    font-size: 11.5px;
    min-width: 64px;
  }
  .stage.passed {
    color: var(--ok);
    background: var(--ok-soft);
    border-color: transparent;
  }
  .stage.failed,
  .stage.timed_out,
  .stage.blocked {
    color: var(--down);
    background: var(--down-soft);
    border-color: transparent;
  }
  .stage.inconclusive,
  .stage.unsupported {
    color: var(--slow);
    background: var(--slow-soft);
    border-color: transparent;
  }
  .stage-code {
    font-weight: 700;
  }
  .explain {
    margin: 6px 0 0;
  }
  .verified-list {
    list-style: none;
    padding: 0;
    margin: 10px 0 0;
    display: grid;
    gap: 8px;
  }
  .verified-list li {
    display: flex;
    gap: 10px;
    align-items: center;
    flex-wrap: wrap;
  }
</style>
