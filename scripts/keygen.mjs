/**
 * @fileoverview Generate the ECDSA P-256 signing key pair. Prints both JWKs; writes nothing.
 * Private JWK → GitHub Actions secret `LISTS_SIGNING_KEY`. Public JWK → extension
 * `src/shared/constants.js`. Never commit the private key.
 */

import { webcrypto } from 'node:crypto';

const { privateKey, publicKey } = await webcrypto.subtle.generateKey(
  { name: 'ECDSA', namedCurve: 'P-256' },
  true,
  ['sign', 'verify']
);
const privateJwk = await webcrypto.subtle.exportKey('jwk', privateKey);
const publicJwk = await webcrypto.subtle.exportKey('jwk', publicKey);

console.log('PRIVATE (secret LISTS_SIGNING_KEY — never commit):');
console.log(JSON.stringify(privateJwk));
console.log('\nPUBLIC (extension src/shared/constants.js):');
console.log(JSON.stringify(publicJwk));
