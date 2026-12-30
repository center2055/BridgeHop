#!/usr/bin/env node
// Locale parity gate (spec D18): every locale must have exactly the nested
// keys of en.json, with identical {placeholder} sets per key.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'src', 'lib', 'locales');

function flatten(obj, prefix = '', out = {}) {
  for (const [key, value] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === 'object') flatten(value, full, out);
    else out[full] = String(value);
  }
  return out;
}

const placeholders = (s) => (s.match(/\{[^}]+\}/g) || []).sort().join(',');

const en = flatten(JSON.parse(fs.readFileSync(path.join(dir, 'en.json'), 'utf8')));
let failed = false;
for (const file of fs.readdirSync(dir).filter((f) => f.endsWith('.json')).sort()) {
  const loc = flatten(JSON.parse(fs.readFileSync(path.join(dir, file), 'utf8')));
  const missing = Object.keys(en).filter((k) => !(k in loc));
  const extra = Object.keys(loc).filter((k) => !(k in en));
  const mismatched = Object.keys(en).filter(
    (k) => k in loc && placeholders(en[k]) !== placeholders(loc[k])
  );
  if (missing.length || extra.length || mismatched.length) {
    failed = true;
    console.error(`${file}: missing=[${missing}] extra=[${extra}] placeholder-mismatch=[${mismatched}]`);
  } else {
    console.log(`${file}: ${Object.keys(loc).length} keys, parity OK`);
  }
}
process.exit(failed ? 1 : 0);
