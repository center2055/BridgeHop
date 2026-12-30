// Typed bridge between the SvelteKit front end and the Rust (Tauri) core.

import { invoke } from '@tauri-apps/api/core';
import { listen, type UnlistenFn } from '@tauri-apps/api/event';

export type Reachability =
  | 'reachable'
  | 'slow'
  | 'unreachable'
  | 'unparsed'
  | 'fronted'
  | 'cancelled'
  | 'unsupported';

export interface DeepResult {
  ok: boolean;
  method: string;
  socks_ms: number | null;
  detail: string;
}

/** Mirrors `bridgehop_core::model::ScanResult`. */
export interface ScanResult {
  bridge_id: string;
  raw: string;
  transport: string;
  probed_host: string;
  probed_port: number;
  ping_ms: number | null;
  reachability: Reachability;
  detail: string;
  deep: DeepResult | null;
}

/**
 * Typed verdict (mirrors core `ScanResult::is_working`): S1 passed and, if a
 * deep PT handshake ran, it passed too. A failed deep check is never working.
 */
export function isWorking(r: ScanResult): boolean {
  const s1 = r.reachability === 'reachable' || r.reachability === 'slow' || r.reachability === 'fronted';
  return s1 && (r.deep === null || r.deep.ok);
}

export interface ScanRequest {
  lines: string[];
  workers: number;
  timeoutMs: number;
  deep?: boolean;
  /** Explicit consent to lift the T11 safety caps and scan the whole list. */
  fullScan?: boolean;
  source?: string;
}

export interface RunSummary {
  id: number;
  started_unix: number;
  finished_unix: number;
  source: string;
  transport_filter: string;
  deep: boolean;
  total: number;
  reachable: number;
  slow: number;
  fronted: number;
  unreachable: number;
  unparsed: number;
  cancelled: number;
  unsupported: number;
}

export interface Reliability {
  bridge_id: string;
  raw: string;
  transport: string;
  country: string | null;
  asn: number | null;
  uptime: number;
  wilson_lower: number;
  successes: number;
  probes: number;
  avg_ms: number | null;
  last_unix: number;
}

export type Category = 'tested' | 'fresh72h' | 'full_archive';

export interface Selection {
  transport: string;
  category: Category;
  ipv6: boolean;
}

export interface FetchResult {
  lines: string[];
  source: string;
  stale?: boolean;
  from_cache?: boolean;
  fetched_unix?: number | null;
  cache_age_secs?: number | null;
}

export const SOURCE_TRANSPORTS = [
  'all',
  'obfs4',
  'webtunnel',
  'vanilla',
  'snowflake',
  'meek-azure',
  'conjure',
  'dnstt'
] as const;

export const CATEGORIES: { value: Category; label: string }[] = [
  { value: 'tested', label: 'Tested & Active' },
  { value: 'fresh72h', label: 'Fresh (72h)' },
  { value: 'full_archive', label: 'Full Archive' }
];

/** Fetch bridge lines from a source (collector mirror or built-in defaults). */
export async function fetchBridges(selection: Selection): Promise<FetchResult> {
  return invoke<FetchResult>('fetch_bridges', { selection });
}

/** True when running inside the Tauri runtime (vs. a plain browser dev preview). */
export function inTauri(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

/**
 * True on the mobile (Android) build, where native file dialogs and deep verify aren't available.
 * Used to hide desktop-only controls so they don't surface errors when tapped.
 */
export function isMobile(): boolean {
  return typeof navigator !== 'undefined' && /android/i.test(navigator.userAgent);
}

/** Start a scan; resolves with the full result set when finished. */
export async function startScan(request: ScanRequest): Promise<ScanResult[]> {
  return invoke<ScanResult[]>('start_scan', {
    request: {
      lines: request.lines,
      workers: request.workers,
      timeout_ms: request.timeoutMs,
      deep: request.deep ?? false,
      full_scan: request.fullScan ?? false,
      source: request.source ?? null
    }
  });
}

/** List recent scan runs (newest first). */
export async function listRuns(limit = 50): Promise<RunSummary[]> {
  return invoke<RunSummary[]>('list_runs', { limit });
}

/** Per-bridge reliability leaderboard across all recorded scans. */
export async function reliability(limit = 200): Promise<Reliability[]> {
  return invoke<Reliability[]>('reliability', { limit });
}

/** Remove a single bridge (and its recorded results) from the Library. */
export async function deleteBridge(id: string): Promise<void> {
  await invoke('delete_bridge', { id });
}

/** Delete all recorded scan history, clearing the Library. */
export async function clearHistory(): Promise<void> {
  await invoke('clear_history');
}

export type ExportFormat = 'plain' | 'torrc' | 'json';

/** Render bridge lines in the given export format. */
export async function exportBridges(lines: string[], format: ExportFormat): Promise<string> {
  return invoke<string>('export_bridges', { lines, format });
}

/** Save text to a user-chosen file via a native save dialog. Resolves to the saved path, or null if cancelled. */
export async function saveTextFile(name: string, contents: string): Promise<string | null> {
  return invoke<string | null>('save_text_file', { name, contents });
}

/** D15 normalisation-diff summary returned with a file import. */
export interface ImportReport {
  lines: string[];
  total: number;
  changed: number;
  duplicates_removed: number;
  skipped: number;
  digits_converted: number;
  invisible_removed: number;
  punctuation_fixed: number;
  bridge_prefix_removed: number;
  whitespace_fixed: number;
  json: boolean;
}

/** Open a file picker and parse bridge lines from the chosen file.
 *  Returns the lines plus what normalisation changed, or null if cancelled. */
export async function importBridgesFile(): Promise<ImportReport | null> {
  return invoke<ImportReport | null>('import_bridges_file');
}

/** Render a bridge line as an SVG QR code. */
export async function qrSvg(text: string): Promise<string> {
  return invoke<string>('qr_svg', { text });
}

/** Encode a bridge line as a SlipNet `slipnet://` config URI (for import into SlipNet). */
export async function slipnetUri(line: string): Promise<string> {
  return invoke<string>('slipnet_uri', { line });
}

export interface DeepStatus {
  available: boolean;
  pt_dir: string;
}

/** Whether an obfs4 client is installed (for deep verify), and where BridgeHop looks for it. */
export async function deepStatus(): Promise<DeepStatus> {
  return invoke<DeepStatus>('deep_status');
}

/** Open a URL or file path with the OS default handler. */
export async function openExternal(target: string): Promise<void> {
  await invoke('open_external', { target });
}

/** Create and reveal the pluggable-transport directory in the file manager. */
export async function openPtDir(): Promise<void> {
  await invoke('open_pt_dir');
}

/** Request cancellation of the in-flight scan. */
export async function cancelScan(): Promise<void> {
  await invoke('cancel_scan');
}

/** scan-progress payload: run id + result (D9 reconciliation). */
export interface ScanProgressEvent {
  run_id: number;
  result: ScanResult;
}

/** scan-started / scan-done payload. */
export interface ScanRunEvent {
  run_id: number;
  count: number;
}

/** Latest scan snapshot for mount-restore (D9). */
export interface ScanSnapshot {
  run_id: number;
  running: boolean;
  results: ScanResult[];
}

/** Subscribe to per-bridge results streamed during a scan. */
export function onScanProgress(
  callback: (event: ScanProgressEvent) => void
): Promise<UnlistenFn> {
  return listen<ScanProgressEvent>('scan-progress', (event) => callback(event.payload));
}

/** Subscribe to scan start (payload carries the new run id). */
export function onScanStarted(callback: (event: ScanRunEvent) => void): Promise<UnlistenFn> {
  return listen<ScanRunEvent>('scan-started', (event) => callback(event.payload));
}

/** Subscribe to scan completion. */
export function onScanDone(callback: (event: ScanRunEvent) => void): Promise<UnlistenFn> {
  return listen<ScanRunEvent>('scan-done', (event) => callback(event.payload));
}

/** Fetch the latest scan snapshot to reconcile state on mount (D9). */
export async function scanState(): Promise<ScanSnapshot> {
  return invoke<ScanSnapshot>('scan_state');
}

/** Mirrors core `verify::VerifyRecord` (SPEC §7.4). */
export interface StageRecord {
  stage: string;
  status: string;
  duration_ms: number;
  failure?: string | null;
  diagnostic: string;
}

export interface VerifyRecord {
  bridge_id: string;
  transport: string;
  run_id: string;
  verdict: string;
  highest_stage: string | null;
  failure: string | null;
  stages: StageRecord[];
  cold: boolean;
  bootstrap_percent: number;
  bootstrap_ms: number | null;
  first_byte_ms: number | null;
  throughput_bps: number | null;
  bytes: number;
  network_label: string;
  vpn_detected: boolean;
  representative: boolean;
  timestamp_unix: number;
  session_id: string;
  rounds?: {
    round: number;
    ok: boolean;
    is_tor: boolean | null;
    bytes: number;
    first_byte_ms: number | null;
    duration_ms: number;
    throughput_bps: number | null;
    exit_fingerprint: string | null;
    dns_through_tor: boolean;
    https_status: number | null;
    http_status: number | null;
    failure: string | null;
    profile_class: string | null;
  }[];
  latency_p50_ms?: number | null;
  latency_p95_ms?: number | null;
  throughput_p50_bps?: number | null;
  throughput_p95_bps?: number | null;
  jitter_ms?: number | null;
  circuit_paths?: string[][];
  path_diversity?: number | null;
  profile?: {
    class: string;
    at_bytes: number | null;
    bytes: number;
    expected_bytes: number;
    duration_ms: number;
    throughput_bps: number | null;
    hypothesis: string;
  } | null;
  flight: string[];
}

export interface DoctorReport {
  bridgehop_version: string;
  tor_path: string | null;
  pt_path: string | null;
  can_verify: boolean;
  notes: string[];
  data_dir: string;
  store_present: boolean;
  source_cache_present: boolean;
  verify_transports: string[];
}

export interface VerifiedLine {
  raw: string;
  transport: string;
  verdict: string;
  network_label: string;
  tested_unix: number;
}

/** Start real verification (S3+S4) with safety caps; streams verify-progress. */
export async function startVerify(request: {
  lines: string[];
  fullScan?: boolean;
  networkLabel?: string;
  vpn?: boolean;
  rounds?: number;
  ai?: boolean;
}): Promise<VerifyRecord[]> {
  return invoke<VerifyRecord[]>('start_verify', {
    request: {
      lines: request.lines,
      full_scan: request.fullScan ?? false,
      network_label: request.networkLabel ?? '',
      vpn: request.vpn ?? false,
      rounds: request.rounds ?? 3,
      ai: request.ai ?? true
    }
  });
}

/** Local on-device AI status (A21/A29). Nothing leaves the device. */
export interface AiStatus {
  enabled: boolean;
  basis: string;
  sample_count: number;
  online_updates: number;
  accuracy: number | null;
  auc: number | null;
  calibration_error: number | null;
  trained_unix: number | null;
  exploration: number;
  drift_needs_retrain: boolean;
}

export async function aiStatus(): Promise<AiStatus> {
  return invoke<AiStatus>('ai_status');
}

export async function aiTrain(): Promise<AiStatus> {
  return invoke<AiStatus>('ai_train');
}

export async function aiSetEnabled(enabled: boolean): Promise<AiStatus> {
  return invoke<AiStatus>('ai_set_enabled', { enabled });
}

export async function aiWipe(): Promise<AiStatus> {
  return invoke<AiStatus>('ai_wipe');
}

export interface AiPrediction {
  bridge_id: string;
  transport: string;
  probability: number;
  interval_low: number;
  interval_high: number;
  uncertainty: number;
  basis: string;
  top_features: { feature: string; value: number; contribution: number }[];
}

export async function aiExplain(
  lines: string[],
  networkLabel: string
): Promise<AiPrediction[]> {
  return invoke<AiPrediction[]>('ai_explain', { lines, networkLabel });
}

export async function doctor(): Promise<DoctorReport> {
  return invoke<DoctorReport>('doctor');
}

/** VERIFIED/STABLE lines only, with test time and network label. */
export async function verifiedLines(networkLabel = ''): Promise<VerifiedLine[]> {
  return invoke<VerifiedLine[]>('verified_lines', { networkLabel });
}

export function onVerifyProgress(
  callback: (record: VerifyRecord) => void
): Promise<UnlistenFn> {
  return listen<VerifyRecord>('verify-progress', (event) => callback(event.payload));
}
