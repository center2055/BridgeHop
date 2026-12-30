<script lang="ts">
  import { onMount, onDestroy } from 'svelte';
  import Icon from '$lib/Icon.svelte';
  import {
    startScan,
    cancelScan,
    onScanProgress,
    onScanStarted,
    onScanDone,
    scanState,
    fetchBridges,
    exportBridges,
    saveTextFile,
    importBridgesFile,
    deepStatus,
    qrSvg,
    slipnetUri,
    openExternal,
    openPtDir,
    inTauri,
    isMobile,
    isWorking,
    SOURCE_TRANSPORTS,
    CATEGORIES,
    type ScanResult,
    type Reachability,
    type Category,
    type ExportFormat
  } from '$lib/ipc';
  import { t } from '$lib/i18n.svelte';
  import { summariseNormalisation } from '$lib/normalise';
  import { shareText } from '@buildyourwebapp/tauri-plugin-sharesheet';

  // Persist the scan across navigation: leaving for Library and coming back would otherwise
  // remount this page and wipe the results. We stash the input/results/source in sessionStorage.
  const SCAN_KEY = 'bridgehop-scan';
  function loadSaved(): {
    linesText?: string;
    results?: ScanResult[];
    loadedSource?: string | null;
    runId?: number;
  } | null {
    if (typeof sessionStorage === 'undefined') return null;
    try {
      return JSON.parse(sessionStorage.getItem(SCAN_KEY) ?? 'null');
    } catch {
      return null;
    }
  }
  const saved = loadSaved();

  let linesText = $state(saved?.linesText ?? '');
  // T11 safety caps: 2 concurrent by default; full scan needs consent below.
  let workers = $state(2);
  let timeoutMs = $state(3000);
  let deepVerify = $state(false);
  let fullScan = $state(false);
  let scanning = $state(false);
  let results = $state<ScanResult[]>(saved?.results ?? []);
  let error = $state<string | null>(null);
  // D9: the run this page is reconciled with. Progress events from any
  // other run are dropped; mount-restore adopts the backend snapshot.
  let currentRunId = $state(saved?.runId ?? 0);

  // Source loading
  let sourceTransport = $state('all');
  let sourceCategory = $state<Category>('tested');
  let sourceIpv6 = $state(false);
  let loadingSource = $state(false);
  let sourceInfo = $state<string | null>(null);
  // D15: what normalisation will change in the pasted text (shown, never
  // silently applied to the textarea — the backend normalises on scan).
  const pasteDiff = $derived(summariseNormalisation(linesText));
  let loadedSource = $state<string | null>(saved?.loadedSource ?? null);

  // Deep-verify install prompt
  let deepModalOpen = $state(false);
  let deepPtDir = $state('');

  // D17 virtualisation: only the visible window of rows is rendered,
  // however large the scan. Fixed row height + spacer rows keep the
  // scrollbar honest; overscan hides pop-in while scrolling.
  const ROW_H = 42;
  const VIEWPORT_H = 480;
  const OVERSCAN = 8;
  let scrollTop = $state(0);
  const windowStart = $derived(
    Math.max(0, Math.floor(scrollTop / ROW_H) - OVERSCAN)
  );
  const windowEnd = $derived(
    Math.min(results.length, Math.ceil((scrollTop + VIEWPORT_H) / ROW_H) + OVERSCAN)
  );
  const visibleResults = $derived(results.slice(windowStart, windowEnd));

  const summary = $derived.by(() => {
    const s = { total: results.length, working: 0, reachable: 0, slow: 0, fronted: 0, unreachable: 0, unparsed: 0 };
    for (const r of results) {
      // D3: working is the typed verdict; a failed deep check never counts.
      if (isWorking(r)) s.working++;
      switch (r.reachability) {
        case 'reachable': s.reachable++; break;
        case 'slow': s.slow++; break;
        case 'fronted': s.fronted++; break;
        case 'unreachable': s.unreachable++; break;
        default: s.unparsed++;
      }
    }
    return s;
  });

  // D17: batch progress events. Appending per event re-rendered the table
  // and rewrote sessionStorage for every bridge (1000 bridges = 1000
  // renders); buffering and flushing every 100 ms caps that at ~10/s
  // regardless of scan size.
  let pendingResults: ScanResult[] = [];
  let flushTimer: ReturnType<typeof setTimeout> | null = null;
  function queueResult(event: { run_id: number; result: ScanResult }) {
    // D9: drop late events from a previous scan.
    if (currentRunId !== 0 && event.run_id !== currentRunId) return;
    if (currentRunId === 0) currentRunId = event.run_id;
    pendingResults.push(event.result);
    if (flushTimer === null) {
      flushTimer = setTimeout(() => {
        flushTimer = null;
        if (pendingResults.length > 0) {
          results = [...results, ...pendingResults];
          pendingResults = [];
        }
      }, 100);
    }
  }

  const unlisteners: (() => void)[] = [];
  onMount(async () => {
    if (!inTauri()) return;
    try {
      unlisteners.push(await onScanProgress(queueResult));
      unlisteners.push(
        await onScanStarted((event) => {
          currentRunId = event.run_id;
          scanning = true;
        })
      );
      unlisteners.push(
        await onScanDone((event) => {
          if (event.run_id === currentRunId) scanning = false;
        })
      );
      // D9 mount-restore: reconcile with the backend snapshot. If a
      // scan is still running (user navigated away and back), adopt its
      // run id, results-so-far and the Stop button state; if it finished
      // while away, adopt its final results. Session storage is only a
      // fallback when the backend has no snapshot.
      const snapshot = await scanState();
      if (snapshot.run_id !== 0) {
        currentRunId = snapshot.run_id;
        scanning = snapshot.running;
        if (snapshot.results.length > 0 || snapshot.running) {
          results = snapshot.results;
        }
      }
    } catch (e) {
      error = String(e);
    }
  });

  onDestroy(() => {
    for (const unlisten of unlisteners) unlisten();
  });

  // Save the scan whenever it changes, so returning to this page restores it.
  $effect(() => {
    if (typeof sessionStorage === 'undefined') return;
    try {
      sessionStorage.setItem(
        SCAN_KEY,
        JSON.stringify({ linesText, results, loadedSource, runId: currentRunId })
      );
    } catch {
      /* ignore storage quota / serialization errors */
    }
  });

  async function runScan() {
    if (scanning) return;
    const lines = linesText
      .split('\n')
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith('#'));
    if (lines.length === 0) {
      error = t('scan.msg.addOne');
      return;
    }
    if (!inTauri()) {
      error = t('scan.msg.desktopScan');
      return;
    }
    error = null;
    results = [];
    scanning = true;
    try {
      await startScan({ lines, workers, timeoutMs, deep: deepVerify, fullScan, source: loadedSource ?? 'manual' });
    } catch (e) {
      error = String(e);
    } finally {
      scanning = false;
    }
  }

  async function stopScan() {
    try {
      await cancelScan();
    } catch (e) {
      error = String(e);
    }
  }

  async function loadFromSource() {
    if (loadingSource) return;
    if (!inTauri()) {
      error = t('scan.msg.desktopSources');
      return;
    }
    loadingSource = true;
    error = null;
    sourceInfo = null;
    try {
      const result = await fetchBridges({
        transport: sourceTransport,
        category: sourceCategory,
        ipv6: sourceIpv6
      });
      linesText = result.lines.join('\n');
      loadedSource = result.source;
      // D16: cached lists always show their age; stale ones say so.
      let cached = '';
      if (result.from_cache) {
        const hours = Math.round((result.cache_age_secs ?? 0) / 3600);
        cached = t('scan.msg.cacheAge', { hours }) + (result.stale ? t('scan.msg.cachedSuffix') : '');
      }
      sourceInfo = t('scan.msg.loaded', { count: result.lines.length, source: result.source, cached });
    } catch (e) {
      error = String(e);
    } finally {
      loadingSource = false;
    }
  }

  function workingRaws(): string[] {
    return results.filter(isWorking).map((r) => r.raw);
  }

  async function exportFile(format: ExportFormat) {
    const working = workingRaws();
    if (working.length === 0) {
      error = t('scan.msg.noneToExport');
      return;
    }
    if (!inTauri()) {
      error = t('scan.msg.desktopSave');
      return;
    }
    try {
      const text = await exportBridges(working, format);
      const name = format === 'json' ? 'bridges.json' : format === 'torrc' ? 'bridges.torrc' : 'bridges.txt';
      const saved = await saveTextFile(name, text);
      if (saved) {
        sourceInfo = t('scan.msg.saved', { count: working.length, path: saved });
      }
    } catch (e) {
      error = String(e);
    }
  }

  async function importFile() {
    if (!inTauri()) {
      error = t('scan.msg.desktopImport');
      return;
    }
    try {
      const report = await importBridgesFile();
      if (report === null) return; // user cancelled
      if (report.lines.length === 0) {
        error = t('scan.msg.importEmpty');
        return;
      }
      linesText = report.lines.join('\n');
      loadedSource = null;
      results = [];
      error = null;
      // D15: show exactly what normalisation changed during import.
      sourceInfo = report.json
        ? t('scan.msg.importDiffJson', { count: report.lines.length })
        : t('scan.msg.importDiff', {
            count: report.lines.length,
            changed: report.changed,
            duplicates: report.duplicates_removed,
            skipped: report.skipped
          }) +
          (report.changed > 0
            ? ' ' +
              t('scan.msg.importDiffDetail', {
                digits: report.digits_converted,
                invisible: report.invisible_removed,
                punctuation: report.punctuation_fixed,
                prefix: report.bridge_prefix_removed,
                whitespace: report.whitespace_fixed
              })
            : '');
    } catch (e) {
      error = String(e);
    }
  }

  // Clear the pasted/loaded bridge lines so a fresh set can be entered.
  function clearLines() {
    linesText = '';
    loadedSource = null;
    sourceInfo = null;
    error = null;
  }

  async function copyRaw(raw: string) {
    try {
      await navigator.clipboard.writeText(raw);
      sourceInfo = t('scan.msg.copiedLine');
    } catch (e) {
      error = String(e);
    }
  }

  // D19: QR export, wired into Scan (and Library) via the existing backend.
  let qrSvgText = $state<string | null>(null);
  async function showQr(raw: string) {
    if (!inTauri()) {
      error = t('scan.msg.desktopQr');
      return;
    }
    try {
      qrSvgText = await qrSvg(raw);
    } catch (e) {
      error = String(e);
    }
  }

  async function copySlipnet(raw: string) {
    try {
      const uri = await slipnetUri(raw);
      await navigator.clipboard.writeText(uri);
      sourceInfo = t('scan.msg.copiedLine');
    } catch (e) {
      error = String(e);
    }
  }

  // Bulk-copy every working (valid) bridge line to the clipboard.
  let copiedAll = $state(false);
  async function copyWorking() {
    const working = workingRaws();
    if (working.length === 0) return;
    try {
      await navigator.clipboard.writeText(working.join('\n'));
      copiedAll = true;
      setTimeout(() => (copiedAll = false), 1500);
    } catch (e) {
      error = String(e);
    }
  }

  // Mobile "save to phone": hand the working bridges to the OS share sheet (via the sharesheet
  // plugin), so the user can save them to Files or send them to another app. Falls back to a
  // clipboard copy if the share sheet is unavailable (e.g. desktop) or the share fails.
  async function shareWorking() {
    const working = workingRaws();
    if (working.length === 0) return;
    const text = working.join('\n');
    try {
      await shareText(text, { title: 'BridgeHop bridges', mimeType: 'text/plain' });
      return;
    } catch {
      // Share sheet not available or dismissed — fall back to copying to the clipboard.
    }
    await copyWorking();
  }

  async function toggleDeep(wanted: boolean) {
    if (!wanted) {
      deepVerify = false;
      return;
    }
    if (!inTauri()) {
      deepVerify = false;
      error = t('scan.msg.desktopDeep');
      return;
    }
    try {
      const status = await deepStatus();
      deepPtDir = status.pt_dir;
      if (status.available) {
        deepVerify = true;
      } else {
        // No obfs4 client found: prompt to install it or stay off.
        deepVerify = false;
        deepModalOpen = true;
      }
    } catch (e) {
      deepVerify = false;
      error = String(e);
    }
  }

  async function installObfs4() {
    try {
      await openPtDir();
    } catch (e) {
      error = String(e);
    }
  }

  async function getTorBrowser() {
    try {
      await openExternal('https://www.torproject.org/download/');
    } catch (e) {
      error = String(e);
    }
  }

  function badgeClass(r: Reachability): string {
    switch (r) {
      case 'reachable': return 'badge badge-ok';
      case 'slow': return 'badge badge-slow';
      case 'fronted': return 'badge badge-fronted';
      case 'unreachable': return 'badge badge-down';
      default: return 'badge badge-skip';
    }
  }

</script>

<header class="page-head">
  <div>
    <h1>{t('scan.title')}</h1>
    <p>{t('scan.subtitle')}</p>
    <p class="capability-note">{t('scan.capabilityNote')}</p>
  </div>
</header>

<section class="card controls">
  <div class="source-row">
    <div class="field">
      <label for="src-transport">{t('scan.source')}</label>
      <select id="src-transport" class="input" bind:value={sourceTransport}>
        {#each SOURCE_TRANSPORTS as t (t)}
          <option value={t}>{t}</option>
        {/each}
      </select>
    </div>
    <div class="field">
      <label for="src-category">{t('scan.category')}</label>
      <select id="src-category" class="input" bind:value={sourceCategory}>
        {#each CATEGORIES as c (c.value)}
          <option value={c.value}>{t('scan.cat.' + c.value)}</option>
        {/each}
      </select>
    </div>
    <label class="checkbox" title={t('scan.ipv6Hint')}>
      <input type="checkbox" bind:checked={sourceIpv6} /> {t('scan.ipv6')}
    </label>
    <button class="btn" onclick={loadFromSource} disabled={loadingSource}>
      <Icon name="library" size={15} />
      {loadingSource ? t('common.loading') : t('scan.loadBridges')}
    </button>
    {#if !isMobile()}
      <button class="btn" onclick={importFile}>
        <Icon name="external" size={15} /> {t('scan.importFile')}
      </button>
    {/if}
    {#if sourceInfo}
      <span class="source-info">{sourceInfo}</span>
    {/if}
  </div>

  <div class="controls-grid">
    <div class="field bridges-field">
      <div class="bridges-head">
        <label for="bridges">{t('scan.bridgeLines')}</label>
        {#if linesText.length > 0}
          <button class="clear-lines" onclick={clearLines}>{t('scan.clearLines')}</button>
        {/if}
      </div>
      <textarea
        id="bridges"
        class="textarea"
        rows="9"
        spellcheck="false"
        placeholder={t('scan.bridgePlaceholder')}
        bind:value={linesText}
        oninput={() => (loadedSource = null)}></textarea>
      {#if pasteDiff.changed > 0 || pasteDiff.skipped > 0}
        <p class="paste-diff">
          {t('scan.msg.pasteDiff', {
            changed: pasteDiff.changed,
            total: pasteDiff.total,
            digits: pasteDiff.digitsConverted,
            invisible: pasteDiff.invisibleRemoved,
            punctuation: pasteDiff.punctuationFixed,
            prefix: pasteDiff.bridgePrefixRemoved,
            whitespace: pasteDiff.whitespaceFixed,
            skipped: pasteDiff.skipped
          })}
        </p>
      {/if}
    </div>

    <div class="settings">
      <div class="field">
        <label for="workers">{t('scan.concurrency')}</label>
        <input id="workers" class="input" type="number" min="1" max="64" bind:value={workers} />
      </div>
      <div class="field">
        <label for="timeout">{t('scan.timeout')}</label>
        <input id="timeout" class="input" type="number" min="500" max="60000" step="500" bind:value={timeoutMs} />
      </div>
      {#if !isMobile()}
        <label class="checkbox deep-toggle" title={t('scan.deepVerifyHint')}>
          <input type="checkbox" checked={deepVerify} onchange={(e) => toggleDeep(e.currentTarget.checked)} /> {t('scan.deepVerify')}
        </label>
      {/if}
      <label class="checkbox" title={t('scan.fullScanHint')}>
        <input type="checkbox" bind:checked={fullScan} /> {t('scan.fullScan')}
      </label>
      {#if !fullScan}
        <p class="safety-hint">{t('scan.fullScanHint')}</p>
      {/if}
      <div class="actions">
        {#if scanning}
          <button class="btn btn-danger" onclick={stopScan}>
            <Icon name="stop" size={15} /> {t('scan.stopBtn')}
          </button>
        {:else}
          <button class="btn btn-primary" onclick={runScan}>
            <Icon name="play" size={15} /> {t('scan.scanBtn')}
          </button>
        {/if}
      </div>
    </div>
  </div>

  {#if error}
    <p class="error">{error}</p>
  {/if}
</section>

{#if results.length > 0}
  <section class="stats">
    <div class="stat"><span class="stat-value">{summary.total}</span><span class="stat-label">{t('scan.sum.scanned')}</span></div>
    <div class="stat ok"><span class="stat-value">{summary.working}</span><span class="stat-label">{t('scan.sum.working')}</span></div>
    <div class="stat"><span class="stat-value">{summary.reachable}</span><span class="stat-label">{t('scan.sum.reachable')}</span></div>
    <div class="stat"><span class="stat-value">{summary.fronted}</span><span class="stat-label">{t('scan.sum.fronted')}</span></div>
    <div class="stat down"><span class="stat-value">{summary.unreachable}</span><span class="stat-label">{t('scan.sum.unreachable')}</span></div>
  </section>

  <div class="results-toolbar">
    <button class="btn small" onclick={copyWorking} disabled={summary.working === 0}>
      {copiedAll ? t('scan.copiedAll') : t('scan.copyWorking', { count: summary.working })}
    </button>
    {#if isMobile()}
      <button class="btn small" onclick={shareWorking} disabled={summary.working === 0}>
        {t('scan.shareWorking')}
      </button>
    {/if}
    {#if !isMobile()}
      <span class="toolbar-label">{t('scan.exportWorking')}</span>
      <button class="btn small" onclick={() => exportFile('plain')}>{t('scan.exportPlain')}</button>
      <button class="btn small" onclick={() => exportFile('torrc')}>{t('scan.exportTorrc')}</button>
      <button class="btn small" onclick={() => exportFile('json')}>{t('scan.exportJson')}</button>
    {/if}
  </div>

  <section class="card table-card">
    <div
      class="results-scroll"
      style="max-height: {VIEWPORT_H}px"
      onscroll={(e) => (scrollTop = e.currentTarget.scrollTop)}>
    <table>
      <thead>
        <tr>
          <th class="col-ping">{t('scan.col.ping')}</th>
          <th class="hide-sm">{t('scan.col.transport')}</th>
          <th>{t('scan.col.endpoint')}</th>
          <th class="hide-sm">{t('scan.col.detail')}</th>
          <th class="col-actions">{t('scan.col.actions')}</th>
        </tr>
      </thead>
      <tbody>
        {#if windowStart > 0}
          <tr class="spacer" aria-hidden="true">
            <td colspan="5" style="height: {windowStart * ROW_H}px"></td>
          </tr>
        {/if}
        {#each visibleResults as r, i (windowStart + i)}
          <tr>
            <td class="col-ping">
              <span class={badgeClass(r.reachability)} title={r.detail}>
                {r.ping_ms != null ? r.ping_ms : '—'}
              </span>
            </td>
            <td class="hide-sm"><span class="chip">{r.transport}</span></td>
            <td class="mono endpoint">{r.probed_host}:{r.probed_port}</td>
            <td class="detail hide-sm">
              {r.detail}
              {#if r.deep}
                <span class="deep-badge" class:ok={r.deep.ok} title={r.deep.detail}>
                  {r.deep.ok ? 'deep ✓' : 'deep ✗'}
                </span>
              {/if}
            </td>
            <td class="col-actions">
              <div class="row-actions">
                <button class="copy-btn" title={t('scan.rowCopyTitle')} onclick={() => copyRaw(r.raw)}>
                  {t('scan.rowCopy')}
                </button>
                <button class="copy-btn" title="Copy as SlipNet config" onclick={() => copySlipnet(r.raw)}>
                  SlipNet
                </button>
                <button class="copy-btn" title={t('scan.rowQrTitle')} onclick={() => showQr(r.raw)}>
                  QR
                </button>
              </div>
            </td>
          </tr>
        {/each}
        {#if windowEnd < results.length}
          <tr class="spacer" aria-hidden="true">
            <td colspan="5" style="height: {(results.length - windowEnd) * ROW_H}px"></td>
          </tr>
        {/if}
      </tbody>
    </table>
    </div>
  </section>
{:else}
  <section class="empty">
    <Icon name="scan" size={26} />
    <p>{t('scan.emptyHint')}</p>
  </section>
{/if}

{#if qrSvgText}
  <div class="qr-overlay">
    <div class="deep-modal qr-modal">
      <h2>{t('scan.rowQrTitle')}</h2>
      <!-- SVG generated by our own Rust backend from the bridge line. -->
      <div class="qr-svg">{@html qrSvgText}</div>
      <div class="deep-actions">
        <button class="btn btn-primary" onclick={() => (qrSvgText = null)}>{t('common.close')}</button>
      </div>
    </div>
  </div>
{/if}

{#if deepModalOpen}
  <div class="qr-overlay">
    <div class="deep-modal">
      <h2>{t('scan.deep.title')}</h2>
      <p>{t('scan.deep.body')}</p>
      <p class="muted">{t('scan.deep.lookHere')}</p>
      <p class="mono deep-path">{deepPtDir}</p>
      <div class="deep-actions">
        <button class="btn btn-primary" onclick={installObfs4}>{t('scan.deep.openFolder')}</button>
        <button class="btn" onclick={getTorBrowser}>{t('scan.deep.getTor')}</button>
        <button class="btn" onclick={() => (deepModalOpen = false)}>{t('scan.deep.notNow')}</button>
      </div>
    </div>
  </div>
{/if}

<svelte:window
  onkeydown={(e) => {
    if (e.key === 'Escape') {
      deepModalOpen = false;
      qrSvgText = null;
    }
  }} />

<style>
  .page-head {
    margin-bottom: 20px;
  }
  .page-head h1 {
    font-size: 26px;
  }
  .page-head p {
    margin: 4px 0 0;
    color: var(--text-muted);
  }

  .controls {
    padding: 18px;
  }
  .source-row {
    display: flex;
    align-items: flex-end;
    gap: 12px;
    flex-wrap: wrap;
    padding-bottom: 16px;
    margin-bottom: 16px;
    border-bottom: 1px solid var(--border);
  }
  .source-row .field {
    min-width: 150px;
  }
  .source-row select.input {
    height: 38px;
  }
  .checkbox {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    height: 38px;
    font-size: 13px;
    color: var(--text-muted);
    font-weight: 600;
    cursor: pointer;
  }
  .source-info {
    font-size: 12.5px;
    color: var(--text-subtle);
    margin-left: auto;
    align-self: center;
  }
  .paste-diff {
    font-size: 12px;
    color: var(--text-subtle);
    margin: 6px 0 0;
    line-height: 1.5;
  }
  .safety-hint {
    font-size: 12px;
    color: var(--text-subtle);
    margin: 4px 0 0;
    line-height: 1.5;
  }
  .controls-grid {
    display: grid;
    grid-template-columns: 1fr 220px;
    gap: 18px;
  }
  .field {
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .field label {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-muted);
  }
  .bridges-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
  }
  .clear-lines {
    border: none;
    background: none;
    color: var(--text-subtle);
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
    padding: 0;
  }
  .clear-lines:hover {
    color: var(--down);
  }
  .settings {
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .actions {
    margin-top: auto;
  }
  .actions .btn {
    width: 100%;
    justify-content: center;
    height: 42px;
  }
  .error {
    margin: 14px 0 0;
    color: var(--down);
    font-size: 13px;
    font-weight: 600;
  }

  .stats {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 12px;
    margin: 18px 0;
  }
  .stat {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
  }
  .stat-value {
    font-size: 22px;
    font-weight: 700;
  }
  .stat-label {
    font-size: 11.5px;
    color: var(--text-subtle);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  .stat.ok .stat-value {
    color: var(--ok);
  }
  .stat.down .stat-value {
    color: var(--down);
  }

  .table-card {
    overflow: hidden;
  }
  .results-scroll {
    overflow-y: auto;
  }
  .results-scroll thead th {
    position: sticky;
    top: 0;
    z-index: 1;
  }
  .results-scroll tbody tr {
    height: 42px;
  }
  .results-scroll tr.spacer td {
    padding: 0;
    border-bottom: none;
  }
  table {
    width: 100%;
    border-collapse: collapse;
  }
  thead th {
    text-align: left;
    font-size: 11.5px;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: var(--text-subtle);
    padding: 12px 16px;
    border-bottom: 1px solid var(--border);
    background: var(--surface-2);
  }
  tbody td {
    padding: 10px 16px;
    border-bottom: 1px solid var(--border);
    font-size: 13px;
    vertical-align: middle;
  }
  tbody tr:last-child td {
    border-bottom: none;
  }
  tbody tr:hover {
    background: var(--surface-2);
  }
  .col-ping {
    width: 84px;
  }
  .endpoint {
    color: var(--text-muted);
  }
  .detail {
    color: var(--text-subtle);
  }
  .muted {
    color: var(--text-subtle);
  }
  .deep-badge {
    margin-left: 6px;
    padding: 1px 6px;
    border-radius: 5px;
    font-size: 10.5px;
    font-weight: 700;
    background: var(--down-soft);
    color: var(--down);
    white-space: nowrap;
  }
  .deep-badge.ok {
    background: var(--ok-soft);
    color: var(--ok);
  }

  .results-toolbar {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: 10px;
    margin: 18px 0 12px;
  }
  .toolbar-label {
    font-size: 12px;
    font-weight: 600;
    color: var(--text-muted);
    margin-right: 2px;
  }
  .btn.small {
    height: 32px;
    padding: 0 12px;
    font-size: 12.5px;
  }
  .col-actions {
    width: 184px;
    text-align: right;
  }
  .row-actions {
    display: flex;
    gap: 6px;
    justify-content: flex-end;
  }
  .copy-btn {
    flex: 1;
    border: 1px solid var(--border-strong);
    background: var(--surface-2);
    color: var(--text-muted);
    border-radius: 7px;
    padding: 7px 10px;
    font-size: 12.5px;
    font-weight: 700;
    cursor: pointer;
    white-space: nowrap;
  }
  .copy-btn:hover {
    background: var(--surface-hover);
    color: var(--text);
  }

  .qr-overlay {
    position: fixed;
    inset: 0;
    background: rgba(0, 0, 0, 0.5);
    display: grid;
    place-items: center;
    z-index: 50;
  }
  .qr-svg {
    display: grid;
    place-items: center;
    background: #fff;
    border-radius: var(--radius);
    padding: 12px;
    margin: 12px 0;
  }
  .qr-svg :global(svg) {
    width: 240px;
    height: 240px;
  }
  .deep-modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    box-shadow: var(--shadow);
    padding: 22px;
    max-width: 440px;
    display: flex;
    flex-direction: column;
    gap: 10px;
  }
  .deep-modal h2 {
    font-size: 16px;
  }
  .deep-modal p {
    margin: 0;
    font-size: 13.5px;
    line-height: 1.55;
  }
  .deep-path {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: var(--radius-sm);
    padding: 9px 11px;
    font-size: 12px;
    word-break: break-all;
  }
  .deep-actions {
    display: flex;
    gap: 8px;
    margin-top: 6px;
    flex-wrap: wrap;
  }

  .empty {
    margin-top: 60px;
    display: flex;
    flex-direction: column;
    align-items: center;
    gap: 12px;
    color: var(--text-subtle);
  }
  .empty p {
    margin: 0;
  }

  @media (max-width: 720px) {
    .page-head h1 {
      font-size: 22px;
    }
    .controls-grid {
      grid-template-columns: 1fr;
    }
    .stats {
      grid-template-columns: repeat(2, 1fr);
    }
    .hide-sm {
      display: none;
    }
    /* Fixed layout pins the table to 100% width: the action column can't be pushed off-screen,
       and the address truncates instead. */
    table {
      table-layout: fixed;
    }
    thead th,
    tbody td {
      padding: 8px 5px;
    }
    .col-ping {
      width: 58px;
    }
    .col-actions {
      width: 104px;
    }
    .endpoint {
      max-width: none;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    /* Stack Copy / SlipNet within the fixed action column so both fit. */
    .row-actions {
      flex-direction: column;
      align-items: stretch;
      gap: 5px;
    }
    .copy-btn {
      padding: 7px 6px;
    }
  }
</style>
