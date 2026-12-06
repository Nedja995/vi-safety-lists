/**
 * @fileoverview Build `dist/lists.json`: fetch every source, merge own additions,
 * sign with `LISTS_SIGNING_KEY` (private JWK JSON). Any failure exits non-zero, so
 * the workflow publishes nothing and the last deployed list stays live.
 */

import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';
import { buildCategory, buildPayload, parseSource, signPayload, verifyPayload } from './lib.mjs';

const OUTPUT_DIR = 'dist';
const OUTPUT_FILE = `${OUTPUT_DIR}/lists.json`;
const FETCH_TIMEOUT_MS = 120_000;

async function fetchSource({ name, url, format }) {
  const response = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
  if (!response.ok) throw new Error(`${name}: HTTP ${response.status}`);
  return parseSource(await response.text(), format);
}

async function main() {
  const keyText = process.env.LISTS_SIGNING_KEY;
  if (!keyText) throw new Error('LISTS_SIGNING_KEY is not set');
  const privateJwk = JSON.parse(keyText);

  const config = JSON.parse(await readFile('sources.json', 'utf8'));
  const excluded = new Set(parseSource(await readFile('exclude.txt', 'utf8'), 'text-lines'));

  const categories = {};
  for (const [categoryId, category] of Object.entries(config.categories)) {
    let entries = parseSource(await readFile(category.additions, 'utf8'), 'text-lines');
    // concat, not push(...): a spread of ~240k entries overflows the call stack
    for (const source of category.sources) entries = entries.concat(await fetchSource(source));
    const domains = buildCategory(entries, excluded);
    if (domains.length === 0) throw new Error(`${categoryId}: no domains`);
    if (domains.length > category.maxDomains) {
      throw new Error(`${categoryId}: ${domains.length} domains > maxDomains ${category.maxDomains}`);
    }
    categories[categoryId] = domains;
    console.log(`${categoryId}: ${domains.length} domains`);
  }

  const payload = buildPayload(categories, new Date());
  const signature = await signPayload(payload, privateJwk, webcrypto.subtle);
  const { d: _private, ...publicJwk } = privateJwk;
  if (!(await verifyPayload(payload, signature, { ...publicJwk, key_ops: ['verify'] }, webcrypto.subtle))) {
    throw new Error('signature self-check failed');
  }

  await mkdir(OUTPUT_DIR, { recursive: true });
  await writeFile(OUTPUT_FILE, JSON.stringify({ payload, signature }));
  console.log(`${OUTPUT_FILE}: ${payload.length} bytes payload`);
}

main().catch((error) => {
  console.error(error.message);
  process.exit(1);
});
