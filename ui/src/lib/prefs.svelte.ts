// A12 privacy/data preferences: discreet mode, a monthly data budget for
// background traffic, and opt-in background re-checks. Everything defaults
// OFF and is persisted in localStorage (same mechanism as theme/locale).
//
// Honesty constraints:
// - Background re-check is an in-app interval timer ONLY: it runs while the
//   app is open, there is no OS/native scheduler, and the UI says so.
// - The data budget counts an ESTIMATE for background re-check probes
//   (EST_BYTES_PER_PROBE per bridge probed). Manual scans/verifies are the
//   user's explicit action and are not counted or blocked by the budget.

import { inTauri, reliability, scanState, startScan } from './ipc';

const STORAGE_KEY = 'bridgehop-prefs';
const USAGE_KEY = 'bridgehop-prefs-usage';

/** Conservative per-probe estimate for budget accounting (TCP probe + TLS
 *  ClientHello/response where applicable). Labelled as an estimate in UI. */
export const EST_BYTES_PER_PROBE = 16 * 1024;

export const CAPS = {
  /** Data budget ceiling (MB/month); 0 = off. */
  budgetMbMax: 500,
  /** Background re-check interval bounds (minutes). */
  intervalMin: 15,
  intervalMax: 24 * 60,
  /** Bridges per background re-check (never above the T11 safety cap). */
  maxBridgesMax: 12
} as const;

export interface Prefs {
  discreet: boolean;
  /** Monthly background-data budget in MB; 0 = off (default). */
  dataBudgetMb: number;
  backgroundRecheck: boolean;
  recheckIntervalMin: number;
  recheckMaxBridges: number;
  lastRecheckUnix: number;
  lastRecheckStatus: '' | 'ok' | 'skipped-budget' | 'skipped-running' | 'empty' | 'error';
}

const DEFAULTS: Prefs = {
  discreet: false,
  dataBudgetMb: 0,
  backgroundRecheck: false,
  recheckIntervalMin: 60,
  recheckMaxBridges: 3,
  lastRecheckUnix: 0,
  lastRecheckStatus: ''
};

let prefs = $state<Prefs>({ ...DEFAULTS });
let usageBytes = $state(0);
let recheckRunning = false;

export function getPrefs(): Prefs {
  return prefs;
}

export function getUsageBytes(): number {
  return usageBytes;
}

function clamp(value: number, min: number, max: number, fallback: number): number {
  return Number.isFinite(value) ? Math.min(max, Math.max(min, Math.round(value))) : fallback;
}

function sanitise(raw: Partial<Prefs>): Prefs {
  return {
    discreet: raw.discreet === true,
    dataBudgetMb: clamp(raw.dataBudgetMb ?? 0, 0, CAPS.budgetMbMax, 0),
    backgroundRecheck: raw.backgroundRecheck === true,
    recheckIntervalMin: clamp(
      raw.recheckIntervalMin ?? DEFAULTS.recheckIntervalMin,
      CAPS.intervalMin,
      CAPS.intervalMax,
      DEFAULTS.recheckIntervalMin
    ),
    recheckMaxBridges: clamp(
      raw.recheckMaxBridges ?? DEFAULTS.recheckMaxBridges,
      1,
      CAPS.maxBridgesMax,
      DEFAULTS.recheckMaxBridges
    ),
    lastRecheckUnix: typeof raw.lastRecheckUnix === 'number' ? raw.lastRecheckUnix : 0,
    lastRecheckStatus: raw.lastRecheckStatus ?? ''
  };
}

function persist() {
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(prefs));
  }
}

function applyDiscreet() {
  if (typeof document !== 'undefined') {
    document.documentElement.setAttribute('data-discreet', prefs.discreet ? 'true' : 'false');
  }
}

function monthKey(now = new Date()): string {
  return `${now.getFullYear()}-${String(now.getMonth() + 1).padStart(2, '0')}`;
}

function loadUsage() {
  usageBytes = 0;
  if (typeof localStorage === 'undefined') return;
  try {
    const saved = JSON.parse(localStorage.getItem(USAGE_KEY) ?? 'null') as {
      month?: string;
      bytes?: number;
    } | null;
    if (saved?.month === monthKey() && typeof saved.bytes === 'number') {
      usageBytes = saved.bytes;
    }
  } catch {
    /* corrupted usage resets to zero rather than blocking the user */
  }
}

function addUsage(bytes: number) {
  loadUsage(); // roll over at month boundary
  usageBytes += bytes;
  if (typeof localStorage !== 'undefined') {
    localStorage.setItem(USAGE_KEY, JSON.stringify({ month: monthKey(), bytes: usageBytes }));
  }
}

export function initPrefs() {
  if (typeof localStorage !== 'undefined') {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) ?? 'null') as Partial<Prefs> | null;
      if (saved) prefs = sanitise(saved);
    } catch {
      prefs = { ...DEFAULTS };
    }
  }
  loadUsage();
  applyDiscreet();
}

export function setPrefs(patch: Partial<Prefs>) {
  const wasRecheck = prefs.backgroundRecheck;
  prefs = sanitise({ ...prefs, ...patch });
  // Enabling re-check schedules the first run one interval out — turning a
  // toggle on must not immediately probe the network.
  if (!wasRecheck && prefs.backgroundRecheck) {
    prefs = { ...prefs, lastRecheckUnix: Math.floor(Date.now() / 1000) };
  }
  persist();
  applyDiscreet();
}

function recordStatus(status: Prefs['lastRecheckStatus']) {
  prefs = { ...prefs, lastRecheckUnix: Math.floor(Date.now() / 1000), lastRecheckStatus: status };
  persist();
}

/**
 * Run one background re-check if opted in and due. Called on a 60s timer
 * from the layout while the app is open (no native scheduler exists).
 * Re-checks the best Library bridges, 1 at a time, within the caps and
 * the monthly budget estimate; skips while a manual scan is running.
 */
export async function runBackgroundRecheckIfDue(): Promise<void> {
  if (!prefs.backgroundRecheck || recheckRunning || !inTauri()) return;
  const now = Math.floor(Date.now() / 1000);
  if (now - prefs.lastRecheckUnix < prefs.recheckIntervalMin * 60) return;
  recheckRunning = true;
  try {
    const snapshot = await scanState();
    if (snapshot.running) {
      recordStatus('skipped-running');
      return;
    }
    const lines = (await reliability(prefs.recheckMaxBridges)).map((r) => r.raw);
    if (lines.length === 0) {
      recordStatus('empty');
      return;
    }
    const estBytes = lines.length * EST_BYTES_PER_PROBE;
    loadUsage();
    if (prefs.dataBudgetMb > 0 && usageBytes + estBytes > prefs.dataBudgetMb * 1024 * 1024) {
      recordStatus('skipped-budget');
      return;
    }
    await startScan({
      lines,
      workers: 1,
      timeoutMs: 3000,
      deep: false,
      fullScan: false,
      source: 'background-recheck'
    });
    addUsage(estBytes);
    recordStatus('ok');
  } catch {
    recordStatus('error');
  } finally {
    recheckRunning = false;
  }
}
