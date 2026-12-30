// D15: mirror of the core parser's line normalisation (parse::normalize_line)
// used ONLY to tell the user what will change before they scan — the backend
// remains the authority and re-normalises every line itself. If the core
// rules change, update this summary to match; it must never rewrite text.

export interface NormalisationSummary {
  total: number;
  changed: number;
  digitsConverted: number;
  invisibleRemoved: number;
  punctuationFixed: number;
  bridgePrefixRemoved: number;
  whitespaceFixed: number;
  skipped: number;
}

const INVISIBLE = /[\uFEFF\u200B-\u200F\u202A-\u202E\u2066-\u2069\u00AD`]/;
const DIGITS = /[\u06F0-\u06F9\u0660-\u0669]/;
const FULLWIDTH = /[\uFF1A\uFF1D]/;

function normaliseLine(line: string): string | null {
  let out = '';
  for (const ch of line) {
    const code = ch.codePointAt(0) ?? 0;
    if (INVISIBLE.test(ch)) continue;
    if (code >= 0x06f0 && code <= 0x06f9) out += String(code - 0x06f0);
    else if (code >= 0x0660 && code <= 0x0669) out += String(code - 0x0660);
    else if (ch === '\uFF1A') out += ':';
    else if (ch === '\uFF1D') out += '=';
    else if (ch === '\t' || ch === '\u00A0') out += ' ';
    else out += ch;
  }
  let stripped = out.trim();
  if (!stripped || stripped.startsWith('#')) return null;
  while (/^bridge /i.test(stripped)) stripped = stripped.slice(7).trimStart();
  if (!stripped || stripped.startsWith('#')) return null;
  return stripped;
}

/** Count what normalisation would change in pasted text (D15 diff summary). */
export function summariseNormalisation(text: string): NormalisationSummary {
  const s: NormalisationSummary = {
    total: 0,
    changed: 0,
    digitsConverted: 0,
    invisibleRemoved: 0,
    punctuationFixed: 0,
    bridgePrefixRemoved: 0,
    whitespaceFixed: 0,
    skipped: 0
  };
  for (const raw of text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n')) {
    if (!raw.trim()) continue; // trailing newline etc. is not "skipped content"
    const normalised = normaliseLine(raw);
    if (normalised === null) {
      s.skipped++;
      continue;
    }
    s.total++;
    if (normalised !== raw) s.changed++;
    if (DIGITS.test(raw)) s.digitsConverted++;
    if (INVISIBLE.test(raw)) s.invisibleRemoved++;
    if (FULLWIDTH.test(raw)) s.punctuationFixed++;
    if (/^\s*bridge /i.test(raw)) s.bridgePrefixRemoved++;
    if (raw.trim() !== raw || /[\t\u00A0]/.test(raw) || raw.includes('  ')) s.whitespaceFixed++;
  }
  return s;
}
