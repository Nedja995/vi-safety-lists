# vi-safety-lists

Signed domain lists for the [VI Safety](https://github.com/Nedja995/vi-safety-extension) browser extension (extension ADR **AD-14**). A scheduled GitHub Actions job builds `lists.json` and publishes it on GitHub Pages:

`https://nedja995.github.io/vi-safety-lists/lists.json`

## Format

```json
{ "payload": "<JSON text>", "signature": "<base64 ECDSA P-256 / SHA-256, IEEE P1363>" }
```

`payload` = `{ "version": 202612060300, "generatedAt": "<ISO 8601>", "categories": { "phishing": ["example.com", …], "malware": […] } }` — domains only. The signature covers the exact `payload` string; the extension verifies it with the public key and accepts only a higher `version`.

## Layout

| Path | Purpose |
| :--- | :--- |
| `sources.json` | categories → sources (`json-array` / `text-lines`), `maxDomains` cap |
| `additions/<category>.txt` | own additions, one domain per line |
| `exclude.txt` | shared hosts never published as a whole domain (exact match) |
| `scripts/lib.mjs` | normalise, merge, sign — pure, tested |
| `scripts/build.mjs` | fetch sources → `dist/lists.json` |
| `scripts/keygen.mjs` | generate the signing key pair |
| `.github/workflows/publish.yml` | every 6 h, on push to `main`, manual → GitHub Pages |

## Setup (once)

1. `npm run keygen` — prints a private and a public JWK. Never commit the private key.
2. GitHub → Settings → Secrets and variables → Actions → New secret `LISTS_SIGNING_KEY` = the private JWK (one line).
3. Put the public JWK in the extension (`src/shared/constants.js`).
4. GitHub → Settings → Pages → Source: **GitHub Actions**.
5. Push to `main` — the workflow builds and deploys.

Key rotation: generate a new pair, ship an extension version with the new public key, then replace the secret.

## Local build (cmd.exe)

```bat
npm test && set LISTS_SIGNING_KEY=<private JWK> && npm run build
```

## Adding a source

Add it to `sources.json` only if its licence allows commercial use and redistribution (no GPL / CC BY-SA, no non-commercial terms), and add its notice to `THIRD_PARTY_NOTICES.md`.

## Licence

Data: all rights reserved, ViTec — see `LICENSE`. Third-party sources: `THIRD_PARTY_NOTICES.md`.
