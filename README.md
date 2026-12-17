# CyberShield SOC — AppSec, DNS Posture & Web Crypto Workbench

A browser-native Security Operations & AppSec engineering workbench built with React, Vite, Tailwind CSS, native `crypto.subtle`, and live DNS-over-HTTPS (`dns.google`).

## Live App
- **Live Site**: https://kirtan061.github.io/cybershield-security-lab/

## 6 Security Modules (`Ctrl+K` Quick Switch)
0. **Live Domain Scanner**: Real-time DNS-over-HTTPS check for `SPF`, `DMARC`, `CAA`, `MX`, IPv4/IPv6, and `DNSSEC` with an instant `0–100` scorecard (`A+` to `F`), DNS fix snippets, and shareable report export.
1. **JWT Token Audit**: Decode claims, inspect UTC `iat`/`exp` timestamps, detect `alg:none` bypass risks, verify HS256 signatures, and sign/mint new HS256 tokens.
2. **Password Crack Lab**: Effective entropy bits, `10B/s` GPU crack-time estimate, NIST/OWASP policy matrix, unbiased CSPRNG passwords, and Diceware passphrases.
3. **AES-256 & Hash Vault**: Real-time `SHA-256`, `SHA-384`, `SHA-512`, `HMAC-SHA256`, checksum comparator, and `PBKDF2 (120k) + AES-256-GCM` secret encryption (`cs1.` envelopes).
4. **HTTP Defense Audit**: Grade HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `Permissions-Policy`, etc.), export Markdown reports, and copy Nginx `add_header` fixes.
5. **Phishing & XSS Lab**: Detect `@` userinfo phishing redirects, raw IP hosts, punycode `xn--`, `javascript:` XSS schemes, strip tracking params, and escape/encode payloads.

## Run & Test
```bash
npm install
npm test
npm run dev
```
