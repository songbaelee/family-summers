// Encrypts the planner so the public repo never holds a readable copy.
// Usage: SITE_PASSWORD='...' node tools/lock.mjs path/to/planner.html index.html
// Keep planner.html outside this repo.
import { readFileSync, writeFileSync } from 'node:fs';
import { webcrypto as wc } from 'node:crypto';

const [src, out] = process.argv.slice(2);
const password = (process.env.SITE_PASSWORD || '').trim().toLowerCase();
if (!src || !out || !password) {
  console.error("Usage: SITE_PASSWORD='...' node tools/lock.mjs planner.html index.html");
  process.exit(1);
}

const ITERATIONS = 600000;
const salt = wc.getRandomValues(new Uint8Array(16));
const iv = wc.getRandomValues(new Uint8Array(12));
const base = await wc.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']);
const key = await wc.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS },
  base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const data = await wc.subtle.encrypt({ name: 'AES-GCM', iv }, key, readFileSync(src));
const b64 = (x) => Buffer.from(x).toString('base64');
const payload = JSON.stringify({ n: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(data) });

const template = readFileSync(new URL('./lock-page.html', import.meta.url), 'utf8');
writeFileSync(out, template.replace('__PAYLOAD__', () => payload));
console.log(`Wrote ${out}`);
