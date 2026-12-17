# CyberShield Lab

Client-side Web Crypto & Application Security workbench built with React, Vite, Tailwind CSS, and native `crypto.subtle`. Every cryptographic operation, token signature, and header audit runs locally in your browser.

## Live App
- **Live Site**: https://kirtan061.github.io/cybershield-security-lab/

## Modules
1. **JWT Workbench**: Decode header/claims, inspect human-readable UTC `iat`/`nbf`/`exp` timestamps, detect `alg:none` & expiration risks, verify HS256 signatures, and **mint/sign new HS256 JWTs** in-browser.
2. **Password & Passphrase Lab**: Effective entropy bits calculator, NIST/OWASP 5-rule policy compliance matrix, unbiased CSPRNG random password generator, and Diceware passphrase generator.
3. **Crypto & AES-256-GCM Vault**: Live `SHA-256`, `SHA-384`, `SHA-512`, `HMAC-SHA256`, checksum verification comparator, and PBKDF2 (`120,000` iterations) + `AES-256-GCM` encrypt/decrypt vault (`cs1.` envelopes).
4. **HTTP Security Headers & Nginx Export**: Grade response headers (`A+` to `F`), export Markdown audit reports, and generate copy-ready Nginx `add_header` remediation snippets.
5. **URL Threat Inspector & Encoder**: Flag `javascript:` XSS schemes, HTTP plaintext, `@` credential phishing tricks, punycode `xn--`, strip tracking query params (`utm_*`, `fbclid`, `gclid`), and encode/decode Base64, Base64URL, URL, HTML entities, and Hex.

## Run & Test
```bash
npm install
npm test
npm run dev
```
