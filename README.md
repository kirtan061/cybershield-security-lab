# CyberShield — Threat & AppSec Command Workbench

A browser-native Threat Intelligence, Attack Surface Recon & AppSec workbench powered by live OSINT APIs (`dns.google`, `rdap.org`, `ipwho.is`, `api.osv.dev`, `api.pwnedpasswords.com`) and native Web Crypto (`crypto.subtle`) — zero backend required.

## Live App
- **Live Site**: https://kirtan061.github.io/cybershield-security-lab/

## 7 Security Modules (`Ctrl+K` Quick Switch)
0. **Attack Surface Recon**: Real-time multi-source audit combining Google DoH (`SPF`, `DMARC`, `DKIM`, `MTA-STS`, `TLS-RPT`, `CAA`, `MX`, `DNSSEC`), ICANN RDAP (registrar, expiry, transfer locks), and Edge ASN/GeoIP — with an interactive SVG Infrastructure Topology Map, 5-Axis Posture Radar, and `.md`/`.json` report export.
1. **Dependency CVE Scan**: Paste `package.json` or `requirements.txt` manifests to scan live against Google **OSV.dev** for CVEs/GHSAs, severity ratings, and copy-ready patched upgrade commands.
2. **JWT Token Audit**: Decode claims, inspect UTC `iat`/`exp` timestamps, detect `alg:none` bypass risks, verify HS256 signatures, and sign/mint new HS256 tokens.
3. **Password & Breach Lab**: Entropy & `10B/s` GPU crack-time auditor, NIST/OWASP matrix, CSPRNG passwords/passphrases, and anonymous **HIBP k-Anonymity** breach checks (only first 5 chars of local SHA-1 sent).
4. **AES Vault & Pipeline**: Real-time `SHA-256/384/512` & `HMAC-SHA256`, `PBKDF2 (120k) + AES-256-GCM` secret encryption, and a CyberChef-style multi-step Transform Pipeline.
5. **HTTP Defense Audit**: Grade HTTP security headers (`CSP`, `HSTS`, `X-Frame-Options`, `Permissions-Policy`), export Markdown audits, and copy Nginx remediation snippets.
6. **Phishing & XSS Lab**: Detect `@` userinfo phishing redirects, raw IP hosts, punycode `xn--`, `javascript:` XSS schemes, strip tracking parameters, and escape/encode payloads.

## Run & Test
```bash
npm install
npm test
npm run dev
```
