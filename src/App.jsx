import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldCheck,
  KeyRound,
  Hash,
  FileWarning,
  Link2,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Copy,
  Check,
  ExternalLink,
  Lock,
  Unlock,
  Download,
  PenLine,
} from 'lucide-react';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  analyzePasswordEntropy,
  auditSecurityHeaders,
  computeDigest,
  computeHmacSha256,
  decodeJwt,
  generatePassphrase,
  generateSecurePassword,
  inspectUrlSecurity,
  signJwtHs256,
  transformEncoding,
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
  const [copiedKey, setCopiedKey] = useState('');

  // Tab 1: JWT
  const [jwtMode, setJwtMode] = useState('inspect'); // 'inspect' | 'mint'
  const [jwtInput, setJwtInput] = useState(JWT_PRESETS[0].token);
  const [jwtSecret, setJwtSecret] = useState('dev-local-secret');
  const [sigResult, setSigResult] = useState(null);
  const [mintPayload, setMintPayload] = useState(
    JSON.stringify(
      {
        sub: 'user_104',
        role: 'instructor',
        scope: ['bookings:read', 'progress:write'],
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
      },
      null,
      2,
    ),
  );
  const [mintSecret, setMintSecret] = useState('dev-local-secret');
  const [mintError, setMintError] = useState('');

  // Tab 2: Entropy & Passphrase
  const [password, setPassword] = useState('B@ckend_Django#2026!');
  const [genLength, setGenLength] = useState(18);
  const [genSymbols, setGenSymbols] = useState(true);
  const [wordCount, setWordCount] = useState(5);

  // Tab 3: Crypto & AES-GCM
  const [hashInput, setHashInput] = useState('passdrive-core-payload');
  const [hmacSecret, setHmacSecret] = useState('webhook-signing-key');
  const [expectedHash, setExpectedHash] = useState('');
  const [digests, setDigests] = useState({ sha256: '', sha384: '', sha512: '', hmac: '' });
  const [aesMode, setAesMode] = useState('encrypt');
  const [aesText, setAesText] = useState('JWT_SIGNING_KEY=prod_secret_9821');
  const [aesPass, setAesPass] = useState('VaultMaster#2026');
  const [aesOutput, setAesOutput] = useState('');
  const [aesError, setAesError] = useState('');

  // Tab 4: Headers Audit
  const [rawHeaders, setRawHeaders] = useState(HEADER_PRESETS.minimal);

  // Tab 5: URL & Encoder
  const [urlInput, setUrlInput] = useState(
    'https://passdrive.co.uk/book?postcode=SW1A1AA&utm_source=linkedin&fbclid=demo123',
  );
  const [encMode, setEncMode] = useState('b64_enc');
  const [encInput, setEncInput] = useState('{"role":"admin","verified":true}');

  const decodedJwt = useMemo(() => decodeJwt(jwtInput), [jwtInput]);
  const passwordAudit = useMemo(() => analyzePasswordEntropy(password), [password]);
  const headersAudit = useMemo(() => auditSecurityHeaders(rawHeaders), [rawHeaders]);
  const urlAudit = useMemo(() => inspectUrlSecurity(urlInput), [urlInput]);

  const encodedOutput = useMemo(() => {
    try {
      return { ok: true, value: transformEncoding(encMode, encInput) };
    } catch (err) {
      return { ok: false, value: `Conversion error: ${err.message}` };
    }
  }, [encMode, encInput]);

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

  const handleMintJwt = async (e) => {
    e.preventDefault();
    setMintError('');
    try {
      const parsed = JSON.parse(mintPayload);
      const token = await signJwtHs256({ alg: 'HS256', typ: 'JWT' }, parsed, mintSecret);
      setJwtInput(token);
      setJwtSecret(mintSecret);
      setJwtMode('inspect');
    } catch (err) {
      setMintError(err.message);
    }
  };

  const handleRunAes = async (e) => {
    e.preventDefault();
    setAesError('');
    try {
      if (aesMode === 'encrypt') {
        const out = await aesGcmEncrypt(aesText, aesPass);
        setAesOutput(out);
      } else {
        const out = await aesGcmDecrypt(aesText, aesPass);
        setAesOutput(out);
      }
    } catch (err) {
      setAesOutput('');
      setAesError(err.message || 'Decryption failed (wrong passphrase or corrupted envelope).');
    }
  };

  const handleDownloadHeaderReport = () => {
    const lines = [
      `# CyberShield HTTP Security Headers Report`,
      `Grade: ${headersAudit.grade} (${headersAudit.score}/100)`,
      '',
      '## Checks',
      ...headersAudit.checks.map(
        (c) => `- [${c.present ? 'x' : ' '}] **${c.header}**: ${c.present ? c.value : `Missing -> \`${c.recommendation}\``}`,
      ),
    ];
    if (headersAudit.missingNginxSnippet) {
      lines.push('', '## Nginx Remediation', '```nginx', headersAudit.missingNginxSnippet, '```');
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybershield-headers-audit.md';
    a.click();
    URL.revokeObjectURL(url);
  };

  const checksumMatches =
    expectedHash.trim() &&
    expectedHash.trim().toLowerCase() === digests.sha256.toLowerCase();

  return (
    <div className="min-h-screen bg-[#F3F4F6] text-[#111827] font-sans">
      <header className="border-b border-[#E5E7EB] bg-white sticky top-0 z-30">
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
                Web Crypto, JWT Signing, AES-256-GCM &amp; AppSec Workbench
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden sm:inline-flex items-center gap-1.5 rounded-full bg-[#ECFDF5] border border-[#A7F3D0] px-2.5 py-1 text-[11px] font-semibold text-[#065F46]">
              <ShieldCheck className="h-3.5 w-3.5" />
              Zero Telemetry • Browser Crypto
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

        <nav aria-label="Security tools" className="mx-auto flex max-w-6xl overflow-x-auto border-t border-[#E5E7EB] px-4 sm:px-6 gap-1">
          {[
            { id: 'jwt', label: 'JWT Workbench', icon: KeyRound },
            { id: 'entropy', label: 'Password & Passphrase', icon: ShieldCheck },
            { id: 'hash', label: 'Crypto & AES Vault', icon: Hash },
            { id: 'headers', label: 'HTTP Headers & Nginx', icon: FileWarning },
            { id: 'url', label: 'URL & Encoder', icon: Link2 },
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
        {/* TAB 1: JWT Workbench */}
        {tab === 'jwt' && (
          <div className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-md border border-[#D1D5DB] bg-white p-0.5 text-xs">
                <button
                  type="button"
                  onClick={() => setJwtMode('inspect')}
                  className={`rounded px-3 py-1.5 font-semibold ${
                    jwtMode === 'inspect' ? 'bg-[#0F172A] text-white' : 'text-[#4B5563]'
                  }`}
                >
                  Inspect &amp; Verify
                </button>
                <button
                  type="button"
                  onClick={() => setJwtMode('mint')}
                  className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-semibold ${
                    jwtMode === 'mint' ? 'bg-[#0F172A] text-white' : 'text-[#4B5563]'
                  }`}
                >
                  <PenLine className="h-3.5 w-3.5" />
                  Sign / Mint HS256
                </button>
              </div>

              {jwtMode === 'inspect' && (
                <div className="flex flex-wrap items-center gap-2">
                  {JWT_PRESETS.map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => {
                        setJwtInput(p.token);
                        setJwtSecret(p.secret);
                      }}
                      className="rounded-md border border-[#D1D5DB] bg-white px-2.5 py-1.5 text-xs font-medium text-[#374151] hover:bg-[#F9FAFB]"
                    >
                      {p.label}
                    </button>
                  ))}
                  <input
                    type="text"
                    value={jwtSecret}
                    onChange={(e) => setJwtSecret(e.target.value)}
                    placeholder="HS256 secret"
                    aria-label="HS256 verification secret"
                    className="rounded-md border border-[#D1D5DB] bg-white px-3 py-1.5 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
                  />
                </div>
              )}
            </div>

            {jwtMode === 'mint' ? (
              <form onSubmit={handleMintJwt} className="rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4 max-w-3xl">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-bold text-[#111827]">Sign New HS256 JWT</h2>
                  <button
                    type="button"
                    onClick={() => {
                      const now = Math.floor(Date.now() / 1000);
                      setMintPayload(
                        JSON.stringify({ sub: 'user_104', role: 'admin', iat: now, exp: now + 900 }, null, 2),
                      );
                    }}
                    className="rounded border border-[#D1D5DB] px-2.5 py-1 text-xs font-medium hover:bg-[#F9FAFB]"
                  >
                    Set +15m exp
                  </button>
                </div>
                <textarea
                  rows={8}
                  value={mintPayload}
                  onChange={(e) => setMintPayload(e.target.value)}
                  spellCheck={false}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#0F172A] p-3 font-mono text-xs text-[#E2E8F0] focus:outline-none"
                />
                <div className="flex flex-wrap gap-3 items-center">
                  <input
                    type="text"
                    value={mintSecret}
                    onChange={(e) => setMintSecret(e.target.value)}
                    placeholder="Signing secret"
                    className="flex-1 rounded-md border border-[#D1D5DB] px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
                  />
                  <button
                    type="submit"
                    className="rounded-md bg-[#0F172A] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1E293B]"
                  >
                    Sign &amp; Inspect Token
                  </button>
                </div>
                {mintError && <p className="text-xs font-medium text-[#DC2626]">{mintError}</p>}
              </form>
            ) : (
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                <div className="lg:col-span-5 rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <label htmlFor="jwt-box" className="text-xs font-semibold uppercase tracking-wider text-[#6B7280]">
                      Encoded JWT
                    </label>
                    <button
                      type="button"
                      onClick={() => handleCopy('jwt', jwtInput)}
                      className="inline-flex items-center gap-1 text-xs font-medium text-[#374151] hover:text-[#111827]"
                    >
                      {copiedKey === 'jwt' ? <Check className="h-3 w-3 text-[#059669]" /> : <Copy className="h-3 w-3" />}
                      Copy
                    </button>
                  </div>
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

                      {decodedJwt.timestamps.length > 0 && (
                        <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                          <p className="text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                            Claim Timestamps (UTC)
                          </p>
                          <div className="space-y-1.5 text-xs font-mono">
                            {decodedJwt.timestamps.map((ts) => (
                              <div key={ts.claim} className="flex flex-wrap items-center justify-between gap-2">
                                <span className="font-bold text-[#0F172A]">{ts.claim}</span>
                                <span className="text-[#4B5563]">{ts.iso}</span>
                                <span className="text-[#0D9488]">{ts.status}</span>
                              </div>
                            ))}
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              </div>
            )}
          </div>
        )}

        {/* TAB 2: Password & Passphrase */}
        {tab === 'entropy' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-7 rounded-lg border border-[#E5E7EB] bg-white p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-sm font-bold text-[#111827]">Entropy &amp; CSPRNG Generator</h2>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setPassword(generatePassphrase(wordCount, '-', true))}
                    className="inline-flex items-center gap-1.5 rounded-md border border-[#D1D5DB] bg-white px-3 py-1.5 text-xs font-semibold text-[#111827] hover:bg-[#F9FAFB]"
                  >
                    Diceware ({wordCount}w)
                  </button>
                  <button
                    type="button"
                    onClick={() => setPassword(generateSecurePassword(genLength, genSymbols))}
                    className="inline-flex items-center gap-1.5 rounded-md bg-[#0F172A] px-3 py-1.5 text-xs font-semibold text-white hover:bg-[#1E293B]"
                  >
                    <RefreshCw className="h-3.5 w-3.5" />
                    Random ({genLength})
                  </button>
                </div>
              </div>

              <div className="flex gap-2">
                <input
                  type="text"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-label="Password to audit"
                  className="flex-1 rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3.5 py-2.5 font-mono text-sm text-[#111827] focus:border-[#0F172A] focus:outline-none"
                />
                <button
                  type="button"
                  onClick={() => handleCopy('pwd', password)}
                  className="inline-flex items-center gap-1 rounded-md border border-[#D1D5DB] px-3 py-2 text-xs font-semibold hover:bg-[#F9FAFB]"
                >
                  {copiedKey === 'pwd' ? <Check className="h-3.5 w-3.5 text-[#059669]" /> : <Copy className="h-3.5 w-3.5" />}
                  Copy
                </button>
              </div>

              <div className="flex flex-wrap items-center gap-5 text-xs text-[#4B5563]">
                <label className="inline-flex items-center gap-2">
                  Random Length: <strong>{genLength}</strong>
                  <input
                    type="range"
                    min="8"
                    max="32"
                    value={genLength}
                    onChange={(e) => setGenLength(Number(e.target.value))}
                  />
                </label>
                <label className="inline-flex items-center gap-2">
                  Passphrase Words: <strong>{wordCount}</strong>
                  <input
                    type="range"
                    min="4"
                    max="8"
                    value={wordCount}
                    onChange={(e) => setWordCount(Number(e.target.value))}
                  />
                </label>
                <label className="inline-flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={genSymbols}
                    onChange={(e) => setGenSymbols(e.target.checked)}
                  />
                  Symbols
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

            <div className="lg:col-span-5 rounded-lg border border-[#E5E7EB] bg-white p-6 space-y-4">
              <h3 className="text-sm font-bold text-[#111827]">NIST / OWASP Policy Matrix</h3>
              <div className="space-y-2 text-xs">
                {[
                  ['Minimum 12 characters', passwordAudit.checks.minLength],
                  ['Upper & lowercase letters', passwordAudit.checks.mixedCase],
                  ['Numeric digits', passwordAudit.checks.hasDigit],
                  ['Special symbols', passwordAudit.checks.hasSymbol],
                  ['No predictable keyboard sequence', passwordAudit.checks.noWeakSeq],
                ].map(([label, ok]) => (
                  <div key={label} className="flex items-center justify-between rounded border border-[#E5E7EB] px-3 py-2">
                    <span className="text-[#374151]">{label}</span>
                    <span className={`font-semibold ${ok ? 'text-[#059669]' : 'text-[#DC2626]'}`}>
                      {ok ? 'PASS' : 'FAIL'}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}

        {/* TAB 3: Crypto & AES-GCM Vault */}
        {tab === 'hash' && (
          <div className="space-y-6">
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div className="rounded-lg border border-[#E5E7EB] bg-white p-4">
                <label className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-2">
                  Input Payload
                </label>
                <textarea
                  rows={3}
                  value={hashInput}
                  onChange={(e) => setHashInput(e.target.value)}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
                />
              </div>
              <div className="rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-3">
                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-1">
                    HMAC-SHA256 Secret
                  </label>
                  <input
                    type="text"
                    value={hmacSecret}
                    onChange={(e) => setHmacSecret(e.target.value)}
                    className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3 py-1.5 font-mono text-xs text-[#111827]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-semibold uppercase tracking-wider text-[#6B7280] mb-1">
                    Verify Expected SHA-256 Checksum
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      type="text"
                      value={expectedHash}
                      onChange={(e) => setExpectedHash(e.target.value)}
                      placeholder="Paste expected SHA-256 hex..."
                      className="flex-1 rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3 py-1.5 font-mono text-xs text-[#111827]"
                    />
                    {expectedHash.trim() && (
                      <span
                        className={`rounded px-2 py-1 text-[11px] font-bold ${
                          checksumMatches ? 'bg-[#ECFDF5] text-[#065F46]' : 'bg-[#FEF2F2] text-[#991B1B]'
                        }`}
                      >
                        {checksumMatches ? 'MATCH' : 'MISMATCH'}
                      </span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-[#E5E7EB] bg-white divide-y divide-[#E5E7EB]">
              {[
                { key: 'sha256', label: 'SHA-256', value: digests.sha256 },
                { key: 'sha384', label: 'SHA-384', value: digests.sha384 },
                { key: 'sha512', label: 'SHA-512', value: digests.sha512 },
                { key: 'hmac', label: 'HMAC-SHA256', value: digests.hmac },
              ].map((row) => (
                <div key={row.key} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3.5">
                  <span className="w-28 shrink-0 font-mono text-xs font-bold text-[#374151]">{row.label}</span>
                  <code className="flex-1 font-mono text-xs text-[#111827] break-all">{row.value}</code>
                  <button
                    type="button"
                    onClick={() => handleCopy(row.key, row.value)}
                    className="inline-flex items-center gap-1 self-start rounded border border-[#D1D5DB] px-2.5 py-1 text-xs font-medium hover:bg-[#F9FAFB]"
                  >
                    {copiedKey === row.key ? <Check className="h-3 w-3 text-[#059669]" /> : <Copy className="h-3 w-3" />}
                    Copy
                  </button>
                </div>
              ))}
            </div>

            {/* AES-256-GCM Authenticated Encryption */}
            <form onSubmit={handleRunAes} className="rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="text-sm font-bold text-[#111827]">AES-256-GCM Encrypted Vault (PBKDF2 120k)</h2>
                  <p className="text-xs text-[#6B7280]">
                    Encrypt sensitive env vars or secrets client-side into portable <code className="font-mono">cs1.</code> envelopes.
                  </p>
                </div>
                <div className="inline-flex rounded-md border border-[#D1D5DB] bg-[#F9FAFB] p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => {
                      setAesMode('encrypt');
                      setAesError('');
                    }}
                    className={`inline-flex items-center gap-1 rounded px-3 py-1 font-semibold ${
                      aesMode === 'encrypt' ? 'bg-white shadow-sm text-[#0F172A]' : 'text-[#6B7280]'
                    }`}
                  >
                    <Lock className="h-3 w-3" /> Encrypt
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAesMode('decrypt');
                      if (aesOutput.startsWith('cs1.')) setAesText(aesOutput);
                      setAesError('');
                    }}
                    className={`inline-flex items-center gap-1 rounded px-3 py-1 font-semibold ${
                      aesMode === 'decrypt' ? 'bg-white shadow-sm text-[#0F172A]' : 'text-[#6B7280]'
                    }`}
                  >
                    <Unlock className="h-3 w-3" /> Decrypt
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                <textarea
                  rows={3}
                  value={aesText}
                  onChange={(e) => setAesText(e.target.value)}
                  placeholder={aesMode === 'encrypt' ? 'Plaintext secret...' : 'Paste cs1.... envelope'}
                  className="lg:col-span-7 rounded-md border border-[#D1D5DB] bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827]"
                />
                <div className="lg:col-span-5 flex flex-col gap-2.5">
                  <input
                    type="password"
                    value={aesPass}
                    onChange={(e) => setAesPass(e.target.value)}
                    placeholder="Vault passphrase"
                    className="rounded-md border border-[#D1D5DB] px-3 py-2 font-mono text-xs text-[#111827]"
                  />
                  <button
                    type="submit"
                    className="rounded-md bg-[#0F172A] px-4 py-2 text-xs font-semibold text-white hover:bg-[#1E293B]"
                  >
                    {aesMode === 'encrypt' ? 'Encrypt with AES-256-GCM' : 'Decrypt Envelope'}
                  </button>
                </div>
              </div>

              {aesError && <p className="text-xs font-medium text-[#DC2626]">{aesError}</p>}
              {aesOutput && (
                <div className="rounded-md border border-[#A7F3D0] bg-[#ECFDF5] p-3 flex items-center justify-between gap-3">
                  <code className="font-mono text-xs text-[#065F46] break-all">{aesOutput}</code>
                  <button
                    type="button"
                    onClick={() => handleCopy('aes', aesOutput)}
                    className="shrink-0 rounded border border-[#A7F3D0] bg-white px-2.5 py-1 text-xs font-semibold text-[#065F46]"
                  >
                    {copiedKey === 'aes' ? 'Copied' : 'Copy'}
                  </button>
                </div>
              )}
            </form>
          </div>
        )}

        {/* TAB 4: HTTP Security Headers & Nginx Export */}
        {tab === 'headers' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-5 space-y-4">
              <div className="rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-3">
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
                  rows={9}
                  value={rawHeaders}
                  onChange={(e) => setRawHeaders(e.target.value)}
                  spellCheck={false}
                  className="w-full rounded-md border border-[#D1D5DB] bg-[#0F172A] p-3 font-mono text-xs leading-relaxed text-[#E2E8F0] focus:outline-none"
                />
              </div>

              {headersAudit.missingNginxSnippet && (
                <div className="rounded-lg border border-[#E5E7EB] bg-white p-4 space-y-2">
                  <div className="flex items-center justify-between">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#6B7280]">
                      Nginx Remediation Snippet
                    </h3>
                    <button
                      type="button"
                      onClick={() => handleCopy('nginx', headersAudit.missingNginxSnippet)}
                      className="inline-flex items-center gap-1 text-xs font-semibold text-[#0F172A]"
                    >
                      {copiedKey === 'nginx' ? <Check className="h-3 w-3 text-[#059669]" /> : <Copy className="h-3 w-3" />}
                      Copy Nginx
                    </button>
                  </div>
                  <pre className="rounded bg-[#0F172A] p-3 font-mono text-[11px] text-[#E2E8F0] overflow-x-auto">
                    {headersAudit.missingNginxSnippet}
                  </pre>
                </div>
              )}
            </div>

            <div className="lg:col-span-7 rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4 h-fit">
              <div className="flex items-center justify-between border-b border-[#E5E7EB] pb-4">
                <div>
                  <p className="text-xs font-medium text-[#6B7280]">Security Posture Grade</p>
                  <p className="text-3xl font-bold text-[#0F172A]">
                    Grade {headersAudit.grade}{' '}
                    <span className="text-sm font-mono text-[#6B7280]">({headersAudit.score}/100)</span>
                  </p>
                </div>
                <button
                  type="button"
                  onClick={handleDownloadHeaderReport}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#D1D5DB] px-3 py-1.5 text-xs font-semibold text-[#374151] hover:bg-[#F9FAFB]"
                >
                  <Download className="h-3.5 w-3.5" />
                  Export .md
                </button>
              </div>

              <div className="space-y-2.5">
                {headersAudit.checks.map((item) => (
                  <div key={item.header} className="rounded-md border border-[#E5E7EB] p-3 flex flex-col gap-1">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-xs font-semibold text-[#111827]">{item.header}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
                          item.present ? 'bg-[#ECFDF5] text-[#065F46]' : 'bg-[#FEF2F2] text-[#991B1B]'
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

        {/* TAB 5: URL Security Inspector & Safe Encoder */}
        {tab === 'url' && (
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
            <div className="lg:col-span-6 rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4">
              <h2 className="text-sm font-bold text-[#111827]">URL Threat &amp; Tracker Sanitizer</h2>
              <input
                type="text"
                value={urlInput}
                onChange={(e) => setUrlInput(e.target.value)}
                aria-label="URL to inspect"
                className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] px-3 py-2 font-mono text-xs text-[#111827] focus:border-[#0F172A] focus:outline-none"
              />
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => setUrlInput('http://admin@192.168.1.50/login?utm_source=ad&fbclid=991')}
                  className="rounded border border-[#D1D5DB] px-2.5 py-1 text-[11px] font-medium hover:bg-[#F9FAFB]"
                >
                  Phishing / HTTP Sample
                </button>
                <button
                  type="button"
                  onClick={() => setUrlInput('javascript:alert(document.cookie)')}
                  className="rounded border border-[#D1D5DB] px-2.5 py-1 text-[11px] font-medium hover:bg-[#F9FAFB]"
                >
                  XSS Scheme Sample
                </button>
              </div>

              {!urlAudit.valid ? (
                <div className="rounded-md border border-[#FECACA] bg-[#FEF2F2] p-3 text-xs font-medium text-[#991B1B]">
                  {urlAudit.error}
                </div>
              ) : (
                <div className="space-y-3 text-xs">
                  {urlAudit.risks.length === 0 ? (
                    <div className="flex items-center gap-2 rounded-md border border-[#A7F3D0] bg-[#ECFDF5] p-3 font-medium text-[#065F46]">
                      <CheckCircle2 className="h-4 w-4" />
                      HTTPS verified; no host spoofing or scheme anomalies detected.
                    </div>
                  ) : (
                    urlAudit.risks.map((r, i) => (
                      <div key={i} className="flex items-center gap-2 rounded-md border border-[#FDE68A] bg-[#FFFBEB] p-3 font-medium text-[#92400E]">
                        <AlertTriangle className="h-4 w-4 shrink-0" />
                        <span>{r.text}</span>
                      </div>
                    ))
                  )}

                  <div className="rounded-md border border-[#E5E7EB] bg-[#F9FAFB] p-3 space-y-1 font-mono">
                    <div><span className="text-[#6B7280]">Host:</span> {urlAudit.host} ({urlAudit.protocol})</div>
                    <div><span className="text-[#6B7280]">Trackers stripped:</span> {urlAudit.strippedCount}</div>
                    <div className="pt-1 flex items-center justify-between gap-2">
                      <span className="truncate text-[#059669]">{urlAudit.sanitizedUrl}</span>
                      <button
                        type="button"
                        onClick={() => handleCopy('cleanurl', urlAudit.sanitizedUrl)}
                        className="shrink-0 rounded border border-[#D1D5DB] bg-white px-2 py-0.5 text-[11px] font-sans font-semibold"
                      >
                        {copiedKey === 'cleanurl' ? 'Copied' : 'Copy Clean'}
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="lg:col-span-6 rounded-lg border border-[#E5E7EB] bg-white p-5 space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-bold text-[#111827]">Multi-Format Encoder / Escaper</h2>
                <select
                  aria-label="Encoding mode"
                  value={encMode}
                  onChange={(e) => setEncMode(e.target.value)}
                  className="rounded-md border border-[#D1D5DB] px-2.5 py-1 text-xs font-semibold text-[#111827]"
                >
                  <option value="b64_enc">Base64 Encode</option>
                  <option value="b64_dec">Base64 Decode</option>
                  <option value="b64url_enc">Base64URL Encode</option>
                  <option value="b64url_dec">Base64URL Decode</option>
                  <option value="url_enc">URL Percent Encode</option>
                  <option value="url_dec">URL Decode</option>
                  <option value="html_esc">HTML Entity Escape (XSS)</option>
                  <option value="hex_enc">Hex Encode</option>
                </select>
              </div>
              <textarea
                rows={4}
                value={encInput}
                onChange={(e) => setEncInput(e.target.value)}
                className="w-full rounded-md border border-[#D1D5DB] bg-[#F9FAFB] p-3 font-mono text-xs text-[#111827]"
              />
              <div className="rounded-md border border-[#E5E7EB] bg-[#0F172A] p-3 space-y-2">
                <div className="flex items-center justify-between">
                  <span className="text-[11px] font-mono text-[#94A3B8]">OUTPUT</span>
                  <button
                    type="button"
                    onClick={() => handleCopy('enc', encodedOutput.value)}
                    className="text-[11px] font-semibold text-[#E2E8F0] hover:text-white"
                  >
                    {copiedKey === 'enc' ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="font-mono text-xs text-[#34D399] whitespace-pre-wrap break-all">
                  {encodedOutput.value}
                </pre>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  );
}

export default App;
