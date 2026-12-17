# CyberShield Lab

Client-side security engineering workbench built with React, Vite, Tailwind CSS, and the native Web Crypto API (`crypto.subtle`). All token decoding, entropy math, and cryptographic digests run locally in your browser with zero external telemetry.

## Live App
- **Live Site**: https://kirtan061.github.io/cybershield-security-lab/

## Modules
- **JWT Inspector**: Decode header/payload, flag `alg:none` or missing/expired `exp`, and verify HS256 signatures via Web Crypto HMAC.
- **Password Entropy Auditor**: Charset pool & effective entropy bits calculator, offline GPU crack-time estimate, pattern checks, and unbiased CSPRNG generator (`crypto.getRandomValues`).
- **SHA & HMAC Workbench**: Live `SHA-256`, `SHA-384`, `SHA-512`, and `HMAC-SHA256` computation.
- **HTTP Security Headers Audit**: Grade response headers (`A+` to `F`) against CSP, HSTS, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.

## Run & Test
```bash
npm install
npm test
npm run dev
```
