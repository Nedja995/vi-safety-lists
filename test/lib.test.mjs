import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import {
  buildCategory,
  buildPayload,
  normaliseDomain,
  parseSource,
  signPayload,
  verifyPayload,
  versionFromDate,
} from '../scripts/lib.mjs';

const { subtle } = webcrypto;

async function generateKeyPair() {
  const { privateKey, publicKey } = await subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  return {
    privateJwk: await subtle.exportKey('jwk', privateKey),
    publicJwk: await subtle.exportKey('jwk', publicKey),
  };
}

test('normaliseDomain keeps valid domains, lowercased, without trailing dot', () => {
  assert.equal(normaliseDomain(' Evil.Example.COM. '), 'evil.example.com');
  assert.equal(normaliseDomain('a-b.pages.dev'), 'a-b.pages.dev');
  assert.equal(normaliseDomain('xn--80ak6aa92e.com'), 'xn--80ak6aa92e.com');
  assert.equal(normaliseDomain('a.0xyz'), 'a.0xyz'); // not hex — a domain
});

test('normaliseDomain drops IPs, wildcards, single labels and invalid labels', () => {
  for (const entry of ['192.168.0.1', '178.17.58.0x31', 'a.0x', 'a.0xFF', '[::1]', '*.example.com', 'localhost', '-bad.com', 'bad-.com', 'a..com', 'ex ample.com', '', `${'a'.repeat(64)}.com`]) {
    assert.equal(normaliseDomain(entry), '', entry);
  }
});

test('parseSource reads json arrays and text lines without comments', () => {
  assert.deepEqual(parseSource('["a.com","b.com"]', 'json-array'), ['a.com', 'b.com']);
  assert.deepEqual(parseSource('# note\r\na.com\n\n  b.com  \n', 'text-lines'), ['a.com', 'b.com']);
  assert.throws(() => parseSource('{"a":1}', 'json-array'), /not an array/);
  assert.throws(() => parseSource('', 'csv'), /unknown source format/);
});

test('buildCategory normalises, removes exact exclusions only, dedupes and sorts', () => {
  const excluded = new Set(['pages.dev', 'github.com']);
  const result = buildCategory(['b.com', 'B.com', 'pages.dev', 'x.pages.dev', 'github.com', '1.2.3.4', 'a.com'], excluded);
  assert.deepEqual(result, ['a.com', 'b.com', 'x.pages.dev']);
});

test('versionFromDate is UTC YYYYMMDDHHmm', () => {
  assert.equal(versionFromDate(new Date('2026-12-06T03:07:59Z')), 202612060307);
});

test('buildPayload holds version, generatedAt and categories', () => {
  const date = new Date('2026-12-06T03:00:00Z');
  assert.deepEqual(JSON.parse(buildPayload({ phishing: ['a.com'] }, date)), {
    version: 202612060300,
    generatedAt: '2026-12-06T03:00:00.000Z',
    categories: { phishing: ['a.com'] },
  });
});

test('signPayload produces a signature that verifies only for the exact payload and key', async () => {
  const { privateJwk, publicJwk } = await generateKeyPair();
  const other = await generateKeyPair();
  const payload = buildPayload({ phishing: ['a.com'] }, new Date('2026-12-06T03:00:00Z'));
  const signature = await signPayload(payload, privateJwk, subtle);
  assert.equal(Buffer.from(signature, 'base64').length, 64); // IEEE P1363 r||s
  assert.equal(await verifyPayload(payload, signature, publicJwk, subtle), true);
  assert.equal(await verifyPayload(payload.replace('a.com', 'b.com'), signature, publicJwk, subtle), false);
  assert.equal(await verifyPayload(payload, signature, other.publicJwk, subtle), false);
});
