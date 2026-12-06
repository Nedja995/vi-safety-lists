/**
 * @fileoverview Pure helpers for building and signing `lists.json` (extension AD-14).
 * No file or network access — `build.mjs` does the I/O.
 */

/** One DNS label: 1–63 chars, letters / digits / hyphen, no hyphen at either end. */
const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DOMAIN_LENGTH = 253;
/** URL standard "ends in a number": a last label of digits or `0x<hex>` makes the host IPv4. */
const NUMERIC_LABEL_PATTERN = /^(?:\d+|0x[0-9a-f]*)$/;
const SIGN_ALGORITHM = { name: 'ECDSA', hash: 'SHA-256' };
const KEY_ALGORITHM = { name: 'ECDSA', namedCurve: 'P-256' };

/**
 * Normalise a list entry to a lowercase domain name.
 * @param {string} entry
 * @returns {string} the domain, or '' for IP addresses (also `a.0x1f`, which the URL
 *   standard parses as IPv4 — Firefox rejects the whole rule update), wildcards and invalid entries
 */
export function normaliseDomain(entry) {
  const domain = String(entry).trim().toLowerCase().replace(/\.$/, '');
  if (domain === '' || domain.length > MAX_DOMAIN_LENGTH) return '';
  const labels = domain.split('.');
  if (labels.length < 2 || !labels.every((label) => LABEL_PATTERN.test(label))) return '';
  if (NUMERIC_LABEL_PATTERN.test(labels.at(-1))) return ''; // IPv4, incl. hex (`0x31`)
  return domain;
}

/**
 * Parse a source body into raw entries.
 * @param {string} text
 * @param {'json-array' | 'text-lines'} format
 * @returns {string[]}
 */
export function parseSource(text, format) {
  if (format === 'json-array') {
    const entries = JSON.parse(text);
    if (!Array.isArray(entries)) throw new Error('json-array source is not an array');
    return entries.map(String);
  }
  if (format === 'text-lines') {
    return text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line !== '' && !line.startsWith('#'));
  }
  throw new Error(`unknown source format: ${format}`);
}

/**
 * Normalise, drop invalid and excluded entries, dedupe and sort.
 * @param {string[]} entries
 * @param {Set<string>} excluded - exact domains never published
 * @returns {string[]}
 */
export function buildCategory(entries, excluded) {
  const domains = new Set();
  for (const entry of entries) {
    const domain = normaliseDomain(entry);
    if (domain !== '' && !excluded.has(domain)) domains.add(domain);
  }
  return [...domains].sort();
}

/**
 * List version: UTC `YYYYMMDDHHmm` as an integer — grows with every build.
 * @param {Date} date
 * @returns {number}
 */
export function versionFromDate(date) {
  return Number(date.toISOString().slice(0, 16).replace(/\D/g, ''));
}

/**
 * Payload text — the exact string that is signed.
 * @param {Record<string, string[]>} categories
 * @param {Date} date
 * @returns {string}
 */
export function buildPayload(categories, date) {
  return JSON.stringify({
    version: versionFromDate(date),
    generatedAt: date.toISOString(),
    categories,
  });
}

/**
 * Sign the payload with an ECDSA P-256 private JWK (signature: IEEE P1363, base64).
 * @param {string} payload
 * @param {JsonWebKey} privateJwk
 * @param {SubtleCrypto} subtle
 * @returns {Promise<string>}
 */
export async function signPayload(payload, privateJwk, subtle) {
  const key = await subtle.importKey('jwk', privateJwk, KEY_ALGORITHM, false, ['sign']);
  const signature = await subtle.sign(SIGN_ALGORITHM, key, new TextEncoder().encode(payload));
  return Buffer.from(signature).toString('base64');
}

/**
 * Verify a payload signature — the same check the extension runs.
 * @param {string} payload
 * @param {string} signature - base64
 * @param {JsonWebKey} publicJwk
 * @param {SubtleCrypto} subtle
 * @returns {Promise<boolean>}
 */
export async function verifyPayload(payload, signature, publicJwk, subtle) {
  const key = await subtle.importKey('jwk', publicJwk, KEY_ALGORITHM, false, ['verify']);
  return subtle.verify(
    SIGN_ALGORITHM,
    key,
    Buffer.from(signature, 'base64'),
    new TextEncoder().encode(payload)
  );
}
