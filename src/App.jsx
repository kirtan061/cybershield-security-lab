import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  KeyRound,
  Hash,
  FileWarning,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Copy,
  Check,
  ExternalLink,
} from 'lucide-react';
import {
  analyzePasswordEntropy,
  auditSecurityHeaders,
  computeDigest,
  computeHmacSha256,
  decodeJwt,
  generateSecurePassword,
  verifyJwtHs256,
} from './utils/security';

const JWT_PRESETS = [
  {
    id: 'valid',
    label: 'Valid Admin Token',
    secret: 'dev-local-secret',
    token:
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEwNCIsImVtYWlsIjoia2lydGFuQHBhc3Nkcml2ZS5jby51ayIsInJvbGUiOiJhZG1pbiIsImV4cCI6MjAwMDAwMDAwMH0.wORgKRGcQMkqQUZmKY1Y_IpswXNJ1vRE59_9lxEvDgk',
  },
  {
    id: 'algnone',
    label: 'alg:none Attack Sample',
    secret: '',
    token:
      'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwiYWRtaW4iOnRydWV9.',
  },
  {
    id: 'expired',
    label: 'Expired Session Token',
    secret: '',
    token:
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwdXBpbF8yMiIsImV4cCI6MTYwMDAwMDAwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  },
];

const HEADER_PRESETS = {
  hardened: `Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()`,
  minimal: `Server: nginx/1.24.0
Content-Type: application/json
X-Powered-By: Express`,
};

export function App() {
  const [tab, setTab] = useState('jwt');
  const [jwtInput, setJwtInput] = useState(JWT_PRESETS[0].token);
  const [jwtSecret, setJwtSecret] = useState('dev-local-secret');
  const [sigResult, setSigResult] = useState(null);

  const [password, setPassword] = useState('B@ckend_Django#2026!');
  const [genLength, setGenLength] = useState(18);
  const [genSymbols, setGenSymbols] = useState(true);

  const [hashInput, setHashInput] = useState('passdrive-core-payload');
  const [hmacSecret, setHmacSecret] = useState('webhook-signing-key');
  const [digests, setDigests] = useState({ sha256: '', sha384: '', sha512: '', hmac: '' });

  const [rawHeaders, setRawHeaders] = useState(HEADER_PRESETS.minimal);
  const [copiedKey, setCopiedKey] = useState('');

  const decodedJwt = useMemo(() => decodeJwt(jwtInput), [jwtInput]);
  const passwordAudit = useMemo(() => analyzePasswordEntropy(password), [password]);
  const headersAudit = useMemo(() => auditSecurityHeaders(rawHeaders), [rawHeaders]);

  useEffect(() => {
    let active = true;
    async function verify() {
      if (!jwtSecret.trim()) {
        if (active) setSigResult(null);
        return;
      }
      const res = await verifyJwtHs256(jwtInput, jwtSecret);
      if (active) setSigResult(res);
    }
    verify();
    return () => {
      active = false;
    };
  }, [jwtInput, jwtSecret]);

  useEffect(() => {
    let active = true;
    async function runHashes() {
      const [sha256, sha384, sha512, hmac] = await Promise.all([
        computeDigest('SHA-256', hashInput),
        computeDigest('SHA-384', hashInput),
        computeDigest('SHA-512', hashInput),
        computeHmacSha256(hmacSecret, hashInput),
      ]);
      if (active) setDigests({ sha256, sha384, sha512, hmac });
    }
    runHashes();
    return () => {
      active = false;
    };
  }, [hashInput, hmacSecret]);

  const handleCopy = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1500);
    } catch {
      setCopiedKey('');
    }
  };

  return (
    <div className="min-h-screen bg-[#F3F4F6] text-[#111827] font-sans">
      {/* Clean Swiss Slate Header */}
      <header className="border-b border-[#E5E7EB] bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-md bg-[#0F172A] text-xs font-bold text-white font-mono">
              CS
            </span>
            <div>
              <h1 className="text-sm font-bold tracking-tight text-[#0F172A]">
                CyberShield Lab
              </h1>
              <p className="text-xs text-[#6B7280]">
                Client-side Web Crypto, JWT &amp; Header Security Workbench
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full bg-[#ECFDF5] border border-[#A7F3D0] px-2.5 py-1 text-[11px] font-semibold text-[#065F46]">
              <ShieldCheck className="h-3.5 w-3.5" />
              100% Local Web Crypto
            </span>
            <a
              href="https://github.com/kirtan061/cybershield-security-lab"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 rounded-md border border-[#D1D5DB] bg-white px-3 py-1.5 text-xs font-semibold text-[#374151] hover:bg-[#F9FAFB]"
            >
              Source
              <ExternalLink className="h-3 w-3" />
            </a>
          </div>
        </div>

        {/* Tool Switcher Bar */}
        <nav aria-label="Security tools" className="mx-auto flex max-w-6xl overflow-x-auto border-t border-[#E5E7EB] px-4 sm:px-6 gap-1">
          {[
            { id: 'jwt', label: 'JWT Inspector', icon: KeyRound },
            { id: 'entropy', label: 'Password Entropy', icon: ShieldCheck },
            { id: 'hash', label: 'SHA & HMAC', icon: Hash },
            { id: 'headers', label: 'HTTP Headers Audit', icon: FileWarning },
          ].map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`inline-flex items-center gap-2 border-b-2 px-3.5 py-2.5 text-xs font-semibold whitespace-nowrap transition-colors ${
                  active
                    ? 'border-[#0F172A] text-[#0F172A]'
                    : 'border-transparent text-[#6B7280] hover:text-[#111827]'
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-7 sm:px-6">
        {/* TAB 1: JWT Inspector */}
        {tab === 'jwt' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap gap-2">
                {JWT_PRESETS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => {
                      setJwtInput(p.token);
                      setJwtSecret(p.secret);
                    }}
                    className="rounded-md border border-[#D1D5DB] bg-white px-3 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F9FAFB]"
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <input
                type="text"
                value={jwtSecret}
                onChange={(e) => setJwtSecret(e.target.value)}
                placeholder="HS256 secret (optional)"
                aria-label="HS256 verification secret"
                className="rounded-md border border-[#D1D5DB] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
              />
            </div>

            <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
              <div className="lg:col-span-5 rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-3">
                <label htmlFor="jwt-box" className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280]">
                  Encoded JWT
                </label>
                <textarea
                  id="jwt-box"
                  rows={9}
                  value={jwtInput}
                  onChange={(e) => setJwtInput(e.target.value)}
                  spellCheck={false}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#0F172A] p-3 font-mono text-xs leading-relaxed text-[#E2E8F0] focus:outline-none"
                />
                {sigResult && (
                  <div
                    className={`rounded-md border px-3 py-2 text-xs font-medium ${
                      sigResult.verified
                        ? 'bg-[#ECFDF5] border-[#A7F3D0] text-[#065F46]'
                        : 'bg-[#FEF2F2] border-[#FECACA] text-[#991B1B]'
                    }`}
                  >
                    {sigResult.reason}
                  </div>
                )}
              </div>

              <div className="lg:col-span-7 space-y-4">
                {!decodedJwt.valid ? (
                  <div className="rounded-lg border border-[#FECACA] bg-[#FEF2F2] p-4 text-xs font-medium text-[#991B1B]">
                    {decodedJwt.error}
                  </div>
                ) : (
                  <>
                    {decodedJwt.warnings.length > 0 && (
                      <div className="space-y-2">
                        {decodedJwt.warnings.map((w, idx) => (
                          <div
                            key={idx}
                            className="flex items-center gap-2 rounded-lg border border-[#FDE68A] bg-[#FFFBEB] px-3.5 py-2.5 text-xs font-medium text-[#92400E]"
                          >
                            <AlertTriangle className="h-4 w-4 shrink-0" />
                            <span>{w.text}</span>
                          </div>
                        ))}
                      </div>
                    )}

                    <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                      <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                        <p className="text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                          Header
                        </p>
                        <pre className="rounded bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827] overflow-x-auto">
                          {JSON.stringify(decodedJwt.header, null, 2)}
                        </pre>
                      </div>
                      <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                        <p className="text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                          Payload Claims
                        </p>
                        <pre className="rounded bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827] overflow-x-auto">
                          {JSON.stringify(decodedJwt.payload, null, 2)}
                        </pre>
                      </div>
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        )}

        {/* TAB 2: Password Entropy */}
        {tab === 'entropy' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-7 rounded-lg border border-[#E5E7EB] bg-white p-6 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-[#111827]">Password Strength &amp; Entropy Audit</h2>
                <button
                  type="button"
                  onClick={() => setPassword(generateSecurePassword(genLength, genSymbols))}
                  className="inline-flex items-center gap-1.5 rounded-md bg-[#0F172A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1E293B]"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Generate CSPRNG
                </button>
              </div>

              <input
                type="text"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-label="Password to audit"
                className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3.5 py-2.5 font-mono text-sm text-[#111827] focus:border-[#0F172A] focus:outline-none"
              />

              <div className="flex flex-wrap items-center gap-4 text-xs text-[#4B5563]">
                <label className="inline-flex items-center gap-2">
                  Length: <strong>{genLength}</strong>
                  <input
                    type="range"
                    min="8"
                    max="32"
                    value={genLength}
                    onChange={(e) => setGenLength(Number(e.target.value))}
                  />
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={genSymbols}
                    onChange={(e) => setGenSymbols(e.target.checked)}
                  />
                  Include symbols
                </label>
              </div>

              <div className="grid grid-cols-3 gap-3 pt-2">
                <div className="rounded-md border border-[#E5E7EB] p-3">
                  <p className="text-[11px] font-medium text-[#6B7280]">Effective Entropy</p>
                  <p className="mt-1 text-xl font-bold font-mono text-[#111827]">{passwordAudit.bits} bits</p>
                </div>
                <div className="rounded-md border border-[#E5E7EB] p-3">
                  <p className="text-[11px] font-medium text-[#6B7280]">Strength Tier</p>
                  <p className="mt-1 text-xl font-bold text-[#0D9488]">{passwordAudit.label}</p>
                </div>
                <div className="rounded-md border border-[#E5E7EB] p-3">
                  <p className="text-[11px] font-medium text-[#6B7280]">Offline GPU Crack</p>
                  <p className="mt-1 text-base font-bold text-[#111827]">{passwordAudit.crackTime}</p>
                </div>
              </div>
            </div>

            <div className="lg:col-span-5 rounded-lg border border-[#E5E7EB] bg-white p-6">
              <h3 className="text-sm font-bold text-[#111827] mb-3">Heuristic Findings</h3>
              {passwordAudit.issues.length === 0 ? (
                <div className="flex items-center gap-2 rounded-md border border-[#A7F3D0] bg-[#ECFDF5] p-3.5 text-xs font-medium text-[#065F46]">
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                  Strong resistance against dictionary and brute-force attacks.
                </div>
              ) : (
                <ul className="space-y-2">
                  {passwordAudit.issues.map((issue) => (
                    <li
                      key={issue}
                      className="flex items-start gap-2 rounded-md border border-[#FDE68A] bg-[#FFFBEB] p-3 text-xs text-[#92400E]"
                    >
                      <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5" />
                      <span>{issue}</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: Hash & HMAC */}
        {tab === 'hash' && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                <label className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                  Input Payload
                </label>
                <textarea
                  rows={4}
                  value={hashInput}
                  onChange={(e) => setHashInput(e.target.value)}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
                />
              </div>
              <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                <label className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                  HMAC-SHA256 Signing Secret
                </label>
                <input
                  type="text"
                  value={hmacSecret}
                  onChange={(e) => setHmacSecret(e.target.value)}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
                />
              </div>
            </div>

            <div className="rounded-lg border border-[#E5E7EB] bg-white divide-y divide-[#E5E7EB]">
              {[
                { key: 'sha256', label: 'SHA-256', value: digests.sha256 },
                { key: 'sha384', label: 'SHA-384', value: digests.sha384 },
                { key: 'sha512', label: 'SHA-512', value: digests.sha512 },
                { key: 'hmac', label: 'HMAC-SHA256', value: digests.hmac },
              ].map((row) => (
                <div key={row.key} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-4">
                  <span className="w-28 shrink-0 font-mono text-xs font-bold text-[#374151]">
                    {row.label}
                  </span>
                  <code className="flex-1 font-mono text-xs text-[#111827] break-all">
                    {row.value}
                  </code>
                  <button
                    type="button"
                    onClick={() => handleCopy(row.key, row.value)}
                    className="inline-flex items-center gap-1 self-start rounded border border-[#D1D5DB] px-2.5 py-1 text-xs font-medium text-[#374151] hover:bg-[#F9FAFB]"
                  >
                    {copiedKey === row.key ? <Check className="h-3 w-3 text-[#059669]" /> : <Copy className="h-3 w-3" />}
                    Copy
                  </button>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* TAB 4: HTTP Headers Audit */}
        {tab === 'headers' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-5 rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="text-xs font-semibold uppercase tracking-wider text-[#6B7280]">
                  Response Headers
                </h2>
                <div className="flex gap-1.5">
                  <button
                    type="button"
                    onClick={() => setRawHeaders(HEADER_PRESETS.minimal)}
                    className="rounded border border-[#D1D5DB] px-2 py-1 text-[11px] font-medium hover:bg-[#F9FAFB]"
                  >
                    Default Server
                  </button>
                  <button
                    type="button"
                    onClick={() => setRawHeaders(HEADER_PRESETS.hardened)}
                    className="rounded border border-[#D1D5DB] px-2 py-1 text-[11px] font-medium hover:bg-[#F9FAFB]"
                  >
                    Hardened Nginx
                  </button>
                </div>
              </div>
              <textarea
                rows={10}
                value={rawHeaders}
                onChange={(e) => setRawHeaders(e.target.value)}
                spellCheck={false}
                className="w-full rounded-md border border-[#D1D5DB] bg-[#0F172A] p-3 font-mono text-xs leading-relaxed text-[#E2E8F0] focus:outline-none"
              />
            </div>

            <div className="lg:col-span-7 rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4">
              <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-4">
                <div>
                  <p className="text-xs font-medium text-[#6B7280]">Security Posture Grade</p>
                  <p className="text-3xl font-bold text-[#0F172A]">
                    Grade {headersAudit.grade}{' '}
                    <span className="text-sm font-mono text-[#6B7280]">({headersAudit.score}/100)</span>
                  </p>
                </div>
              </div>

              <div className="space-y-2.5">
                {headersAudit.checks.map((item) => (
                  <div
                    key={item.header}
                    className="rounded-md border border-[#E5E7EB] p-3 flex flex-col gap-1"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-[#111827]">
                        {item.header}
                      </span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          item.present
                            ? 'bg-[#ECFDF5] text-[#065F46]'
                            : 'bg-[#FEF2F2] text-[#991B1B]'
                        }`}
                      >
                        {item.present ? 'PRESENT' : 'MISSING'}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-[#6B7280] break-all">
                      {item.present ? item.value : `Add: ${item.recommendation}`}
                    </p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
