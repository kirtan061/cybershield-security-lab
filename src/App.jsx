import React, { useEffect, useMemo, useState } from 'react';
import {
  Shield,
  KeyRound,
  Lock,
  Unlock,
  Hash,
  ServerCrash,
  Link2,
  Globe,
  Search,
  CheckCircle2,
  AlertTriangle,
  RefreshCw,
  Copy,
  Check,
  ExternalLink,
  Download,
  PenLine,
  Terminal,
  Info,
  Command,
  Share2,
  PackageSearch,
  ShieldAlert,
  Plus,
  Trash2,
  FileJson,
  Activity,
} from 'lucide-react';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  analyzePasswordEntropy,
  auditSecurityHeaders,
  buildDomainMarkdownReport,
  checkPasswordBreach,
  computeDigest,
  computeHmacSha256,
  decodeJwt,
  generatePassphrase,
  generateSecurePassword,
  inspectUrlSecurity,
  runTransformPipeline,
  scanLiveDomain,
  signJwtHs256,
  transformEncoding,
  verifyJwtHs256,
} from './utils/security';
import { RadarChart } from './components/RadarChart';
import { TopologyGraph } from './components/TopologyGraph';
import { CveScannerTab } from './components/CveScannerTab';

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
    label: 'Simulate alg:none Attack',
    secret: '',
    token:
      'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwiYWRtaW4iOnRydWV9.',
  },
  {
    id: 'expired',
    label: 'Simulate Expired Token',
    secret: '',
    token:
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJwdXBpbF8yMiIsImV4cCI6MTYwMDAwMDAwMH0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk',
  },
];

const HEADER_PRESETS = {
  minimal: `Server: nginx/1.24.0
Content-Type: application/json
X-Powered-By: Express`,
  hardened: `Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Security-Policy: default-src 'self'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()`,
};

const QUICK_DOMAINS = ['github.com', 'cloudflare.com', 'google.com', 'paruluniversity.ac.in'];

const PIPELINE_OPS = [
  { op: 'b64_enc', label: 'Base64 Encode' },
  { op: 'b64_dec', label: 'Base64 Decode' },
  { op: 'b64url_dec', label: 'Base64URL Decode' },
  { op: 'url_enc', label: 'URL Encode' },
  { op: 'url_dec', label: 'URL Decode' },
  { op: 'hex_enc', label: 'Hex Encode' },
  { op: 'hex_dec', label: 'Hex Decode' },
  { op: 'html_esc', label: 'HTML Escape' },
  { op: 'json_pretty', label: 'Prettify JSON' },
  { op: 'sha256', label: 'SHA-256 Hash' },
  { op: 'upper', label: 'Uppercase' },
  { op: 'lower', label: 'Lowercase' },
];

const MODULES = [
  {
    id: 'domain',
    code: '00',
    label: 'Attack Surface Recon',
    shortDesc: 'DNS, RDAP, GeoIP & Topology',
    icon: Globe,
    purpose:
      'Live multi-source reconnaissance across Google DoH (SPF, DMARC, DKIM, MTA-STS, CAA, DNSSEC), ICANN RDAP (registrar & lock status), and Edge ASN/GeoIP — mapped into an interactive infrastructure topology & 5-axis posture radar.',
  },
  {
    id: 'cve',
    code: '01',
    label: 'Dependency CVE Scan',
    shortDesc: 'Live npm/PyPI OSV audit',
    icon: PackageSearch,
    purpose:
      'Scan package.json or requirements.txt manifests live against Google Open Source Vulnerabilities (OSV.dev) to uncover real CVEs, severity levels, and copy-ready patched versions.',
  },
  {
    id: 'jwt',
    code: '02',
    label: 'JWT Token Audit',
    shortDesc: 'Inspect, verify & mint tokens',
    icon: KeyRound,
    purpose:
      'Debug backend authentication tokens (like Django SimpleJWT), catch "alg:none" signature bypass bugs, verify HS256 secrets, or mint signed test tokens.',
  },
  {
    id: 'entropy',
    code: '03',
    label: 'Password & Breach Lab',
    shortDesc: 'Entropy, GPU & HIBP lookup',
    icon: Shield,
    purpose:
      'Measure offline GPU crack resistance, generate CSPRNG passwords & Diceware passphrases, and verify real credential breach exposure anonymously via HIBP k-Anonymity (5-char SHA-1 prefix).',
  },
  {
    id: 'hash',
    code: '04',
    label: 'AES Vault & Pipeline',
    shortDesc: 'AES-256, SHA & Transform chain',
    icon: Hash,
    purpose:
      'Encrypt secrets locally with AES-256-GCM (PBKDF2 120k), verify SHA/HMAC digests, and chain CyberChef-style multi-step encoding/decoding recipes with step-by-step trace output.',
  },
  {
    id: 'headers',
    code: '05',
    label: 'HTTP Defense Audit',
    shortDesc: 'Scan headers & export Nginx fix',
    icon: ServerCrash,
    purpose:
      'Paste HTTP response headers to grade defense against XSS, Clickjacking, and HTTPS downgrade attacks — and export copy-ready Nginx fixes.',
  },
  {
    id: 'url',
    code: '06',
    label: 'Phishing & XSS Lab',
    shortDesc: 'Inspect URLs & safe-encode',
    icon: Link2,
    purpose:
      'Detect hidden phishing redirects (@ userinfo, raw IP hosts, punycode lookalikes, javascript: XSS payloads), strip tracking parameters, and escape strings safely.',
  },
];

function ScoreRing({ score, grade }) {
  const radius = 38;
  const circ = 2 * Math.PI * radius;
  const offset = circ - (score / 100) * circ;
  const stroke = score >= 80 ? '#10B981' : score >= 55 ? '#F59E0B' : '#EF4444';

  return (
    <div className="relative flex h-24 w-24 shrink-0 items-center justify-center">
      <svg className="h-24 w-24 -rotate-90" viewBox="0 0 96 96" aria-hidden="true">
        <circle cx="48" cy="48" r={radius} stroke="#1E2633" strokeWidth="8" fill="none" />
        <circle
          cx="48"
          cy="48"
          r={radius}
          stroke={stroke}
          strokeWidth="8"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          fill="none"
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center leading-none">
        <span className="text-xl font-extrabold font-mono text-white">{grade}</span>
        <span className="mt-0.5 text-[10px] font-mono text-[#8B949E]">{score}/100</span>
      </div>
    </div>
  );
}

export function App() {
  const [tab, setTab] = useState('domain');
  const [copiedKey, setCopiedKey] = useState('');
  const [cmdOpen, setCmdOpen] = useState(false);
  const [cmdQuery, setCmdQuery] = useState('');

  // Tab 0: Attack Surface Recon
  const [domainInput, setDomainInput] = useState('github.com');
  const [domainLoading, setDomainLoading] = useState(false);
  const [domainReport, setDomainReport] = useState(null);
  const [domainError, setDomainError] = useState('');

  // Tab 1: CVE Supply Chain
  const [cveSummary, setCveSummary] = useState(null);

  // Tab 2: JWT
  const [jwtMode, setJwtMode] = useState('inspect');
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

  // Tab 3: Password & HIBP Breach Check
  const [password, setPassword] = useState('B@ckend_Django#2026!');
  const [genLength, setGenLength] = useState(18);
  const [genSymbols, setGenSymbols] = useState(true);
  const [wordCount, setWordCount] = useState(5);
  const [breachLoading, setBreachLoading] = useState(false);
  const [breachResult, setBreachResult] = useState(null);
  const [breachError, setBreachError] = useState('');

  // Tab 4: Crypto, AES & Multi-Step Pipeline
  const [hashInput, setHashInput] = useState('passdrive-core-payload');
  const [hmacSecret, setHmacSecret] = useState('webhook-signing-key');
  const [expectedHash, setExpectedHash] = useState('');
  const [digests, setDigests] = useState({ sha256: '', sha384: '', sha512: '', hmac: '' });
  const [aesMode, setAesMode] = useState('encrypt');
  const [aesText, setAesText] = useState('JWT_SIGNING_KEY=prod_secret_9821');
  const [aesPass, setAesPass] = useState('VaultMaster#2026');
  const [aesOutput, setAesOutput] = useState('');
  const [aesError, setAesError] = useState('');
  const [pipeInput, setPipeInput] = useState('eyJzdWIiOiJ1c2VyXzEwNCIsInJvbGUiOiJhZG1pbiJ9');
  const [pipeSteps, setPipeSteps] = useState([
    { id: 's1', op: 'b64url_dec' },
    { id: 's2', op: 'json_pretty' },
  ]);
  const [pipeState, setPipeState] = useState({ ok: true, finalOutput: '', error: '', trace: [] });

  // Tab 4: Headers
  const [rawHeaders, setRawHeaders] = useState(HEADER_PRESETS.minimal);

  // Tab 5: URL & Encoder
  const [urlInput, setUrlInput] = useState(
    'https://passdrive.co.uk/book?postcode=SW1A1AA&utm_source=linkedin&fbclid=demo123',
  );
  const [encMode, setEncMode] = useState('html_esc');
  const [encInput, setEncInput] = useState('<script>fetch("/steal?c="+document.cookie)</script>');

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

  const runDomainScan = async (targetDomain) => {
    const val = (targetDomain ?? domainInput).trim();
    if (!val) return;
    setDomainInput(val);
    setDomainLoading(true);
    setDomainError('');
    try {
      const report = await scanLiveDomain(val);
      setDomainReport(report);
    } catch (err) {
      setDomainError(err.message || 'DNS scan failed.');
    } finally {
      setDomainLoading(false);
    }
  };

  useEffect(() => {
    runDomainScan('github.com');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCmdOpen((p) => !p);
      } else if (e.key === 'Escape') {
        setCmdOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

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

  useEffect(() => {
    setBreachResult(null);
    setBreachError('');
  }, [password]);

  useEffect(() => {
    let active = true;
    async function computePipe() {
      const res = await runTransformPipeline(pipeInput, pipeSteps);
      if (active) setPipeState(res);
    }
    computePipe();
    return () => {
      active = false;
    };
  }, [pipeInput, pipeSteps]);

  const handleCheckBreach = async () => {
    setBreachLoading(true);
    setBreachError('');
    try {
      const res = await checkPasswordBreach(password);
      setBreachResult(res);
    } catch (err) {
      setBreachError(err.message || 'Breach check failed.');
    } finally {
      setBreachLoading(false);
    }
  };

  const handleDownloadDomainReport = (fmt) => {
    if (!domainReport) return;
    const content = fmt === 'json' ? JSON.stringify(domainReport, null, 2) : buildDomainMarkdownReport(domainReport);
    const mime = fmt === 'json' ? 'application/json;charset=utf-8;' : 'text/markdown;charset=utf-8;';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cybershield-${domainReport.domain}.${fmt}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleCopy = async (key, text) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(''), 1600);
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
        setAesOutput(await aesGcmEncrypt(aesText, aesPass));
      } else {
        setAesOutput(await aesGcmDecrypt(aesText, aesPass));
      }
    } catch (err) {
      setAesOutput('');
      setAesError(err.message || 'Decryption failed.');
    }
  };

  const handleDownloadHeaderReport = () => {
    const lines = [
      '# CyberShield HTTP Defense Audit',
      `Grade: ${headersAudit.grade} (${headersAudit.score}/100)`,
      '',
      ...headersAudit.checks.map(
        (c) => `- [${c.present ? 'x' : ' '}] **${c.header}**: ${c.present ? c.value : `Missing -> ${c.recommendation}`}`,
      ),
    ];
    if (headersAudit.missingNginxSnippet) {
      lines.push('', '## Nginx Fix', '```nginx', headersAudit.missingNginxSnippet, '```');
    }
    const blob = new Blob([lines.join('\n')], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'cybershield-headers-audit.md';
    a.click();
    URL.revokeObjectURL(url);
  };

  const shareDomainScorecard = () => {
    if (!domainReport) return;
    const summary = [
      `CyberShield SOC Audit — ${domainReport.domain}`,
      `Security Score: ${domainReport.score}/100 (Grade ${domainReport.grade})`,
      ...domainReport.checks.map((c) => `${c.passed ? '[PASS]' : '[FAIL]'} ${c.label}`),
      'Scanned free at https://kirtan061.github.io/cybershield-security-lab/',
    ].join('\n');
    handleCopy('shareDomain', summary);
  };

  const currentModule = MODULES.find((m) => m.id === tab) || MODULES[0];
  const checksumMatches =
    expectedHash.trim() && expectedHash.trim().toLowerCase() === digests.sha256.toLowerCase();

  const filteredModules = MODULES.filter(
    (m) =>
      m.label.toLowerCase().includes(cmdQuery.toLowerCase()) ||
      m.shortDesc.toLowerCase().includes(cmdQuery.toLowerCase()),
  );

  return (
    <div className="min-h-screen bg-[#0A0E14] text-[#E6EDF3] font-sans flex flex-col">
      {/* Command Palette Modal */}
      {cmdOpen && (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-black/70 backdrop-blur-sm pt-20 px-4"
          onClick={() => setCmdOpen(false)}
        >
          <div
            className="w-full max-w-lg rounded-lg border border-[#263142] bg-[#0F141C] shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2.5 border-b border-[#1E2633] px-4 py-3">
              <Search className="h-4 w-4 text-[#8B949E]" />
              <input
                type="text"
                autoFocus
                value={cmdQuery}
                onChange={(e) => setCmdQuery(e.target.value)}
                placeholder="Jump to security tool..."
                className="flex-1 bg-transparent text-sm text-white placeholder:text-[#64748B] focus:outline-none"
              />
              <span className="font-mono text-[10px] text-[#64748B]">ESC</span>
            </div>
            <div className="p-2 max-h-80 overflow-y-auto space-y-1">
              {filteredModules.map((m) => {
                const Icon = m.icon;
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setTab(m.id);
                      setCmdOpen(false);
                      setCmdQuery('');
                    }}
                    className="w-full flex items-center gap-3 rounded px-3 py-2 text-left hover:bg-[#161E29]"
                  >
                    <span className="font-mono text-xs text-[#34D399]">{m.code}</span>
                    <Icon className="h-4 w-4 text-[#94A3B8]" />
                    <div className="flex-1">
                      <p className="text-xs font-semibold text-white">{m.label}</p>
                      <p className="text-[11px] text-[#64748B]">{m.shortDesc}</p>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* Tactical SOC Top Bar */}
      <header className="border-b border-[#1E2633] bg-[#0B0F17]/95 backdrop-blur sticky top-0 z-30 soc-grid-bg">
        <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-3 px-4 py-3 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-8 w-8 items-center justify-center rounded border border-[#10B981]/50 bg-[#10B981]/10 text-[#34D399]">
              <Terminal className="h-4 w-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-wide text-white uppercase">
                  CyberShield
                </span>
                <span className="rounded border border-[#10B981]/30 bg-[#10B981]/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#34D399]">
                  THREAT &amp; APPSEC COMMAND
                </span>
              </div>
              <p className="hidden sm:block text-[11px] text-[#8B949E]">
                Live OSINT Attack Surface, OSV CVE Supply Chain, HIBP k-Anonymity &amp; Web Crypto Console
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <span className="hidden lg:inline-flex items-center gap-1.5 rounded border border-[#1E2633] bg-[#090D12] px-2.5 py-1 font-mono text-[10px] text-[#34D399]">
              <Activity className="h-3 w-3 animate-pulse" />
              ZERO-BACKEND OSINT + CRYPTO
            </span>
            <button
              type="button"
              onClick={() => setCmdOpen(true)}
              className="inline-flex items-center gap-2 rounded border border-[#263142] bg-[#0A0E14] px-3 py-1.5 text-xs text-[#94A3B8] hover:border-[#10B981]/50 hover:text-white"
            >
              <Command className="h-3.5 w-3.5 text-[#34D399]" />
              <span className="hidden sm:inline">Quick Switch</span>
              <kbd className="rounded bg-[#1E2633] px-1.5 py-0.5 font-mono text-[10px] text-[#CBD5E1]">
                Ctrl+K
              </kbd>
            </button>

            <a
              href="https://github.com/kirtan061/cybershield-security-lab"
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1.5 rounded border border-[#2D3748] bg-[#161D27] px-3 py-1.5 text-xs font-semibold text-[#E6EDF3] hover:border-[#10B981]/60 transition-colors"
            >
              GitHub
              <ExternalLink className="h-3 w-3 text-[#8B949E]" />
            </a>
          </div>
        </div>
      </header>

      {/* Main Split Console */}
      <div className="mx-auto w-full max-w-[1440px] flex-1 grid grid-cols-1 md:grid-cols-12">
        {/* Left SOC Module Rail */}
        <aside className="md:col-span-4 lg:col-span-3 md:sticky md:top-[61px] md:self-start md:max-h-[calc(100vh-61px)] md:overflow-y-auto border-b md:border-b-0 md:border-r border-[#1E2633] bg-[#0D1219] p-3.5 space-y-4">
          <div className="px-2">
            <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-[#64748B]">
              Security Modules ({MODULES.length})
            </p>
          </div>

          <nav aria-label="Security console modules" className="grid grid-cols-2 md:grid-cols-1 gap-1.5">
            {MODULES.map((mod) => {
              const Icon = mod.icon;
              const active = mod.id === tab;
              return (
                <button
                  key={mod.id}
                  type="button"
                  onClick={() => setTab(mod.id)}
                  className={`flex items-start gap-2.5 rounded-md border px-3 py-2.5 text-left transition-colors ${
                    active
                      ? 'border-[#10B981]/60 bg-[#10B981]/10 text-white'
                      : 'border-transparent text-[#8B949E] hover:bg-[#141B24] hover:text-[#E6EDF3]'
                  }`}
                >
                  <span
                    className={`mt-0.5 font-mono text-[10px] font-bold ${
                      active ? 'text-[#34D399]' : 'text-[#475569]'
                    }`}
                  >
                    {mod.code}
                  </span>
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-1.5 text-xs font-semibold">
                      <Icon className={`h-3.5 w-3.5 shrink-0 ${active ? 'text-[#34D399]' : ''}`} />
                      <span className="truncate">{mod.label}</span>
                    </div>
                    <p className="mt-0.5 text-[11px] text-[#64748B] truncate">{mod.shortDesc}</p>
                  </div>
                </button>
              );
            })}
          </nav>

          {/* Live Telemetry Summary Box */}
          <div className="hidden md:block rounded-md border border-[#1E2633] bg-[#0A0E14] p-3.5 space-y-2.5">
            <p className="font-mono text-[10px] font-semibold uppercase tracking-widest text-[#64748B]">
              Active Audit Telemetry
            </p>
            <div className="space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between">
                <span className="text-[#8B949E]">Domain Grade:</span>
                <span className={domainReport?.score >= 80 ? 'text-[#34D399]' : 'text-[#F59E0B]'}>
                  {domainReport ? `${domainReport.grade} (${domainReport.score}/100)` : 'Scanning...'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8B949E]">Supply Chain CVEs:</span>
                <span className={cveSummary ? (cveSummary.totalVulns > 0 ? 'text-[#F87171]' : 'text-[#34D399]') : 'text-[#64748B]'}>
                  {cveSummary ? `${cveSummary.totalVulns} (${cveSummary.vulnerableDeps} pkgs)` : 'Open 01 tab'}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8B949E]">JWT Warnings:</span>
                <span className={decodedJwt.warnings.length ? 'text-[#F59E0B]' : 'text-[#34D399]'}>
                  {decodedJwt.warnings.length}
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8B949E]">Password Bits:</span>
                <span className="text-[#E6EDF3]">{passwordAudit.bits} bits</span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8B949E]">Headers Grade:</span>
                <span className={headersAudit.score >= 82 ? 'text-[#34D399]' : 'text-[#F87171]'}>
                  {headersAudit.grade} ({headersAudit.score}/100)
                </span>
              </div>
              <div className="flex justify-between">
                <span className="text-[#8B949E]">URL Risks:</span>
                <span className={(urlAudit.risks?.length || 0) > 0 ? 'text-[#F87171]' : 'text-[#34D399]'}>
                  {urlAudit.risks?.length || 0}
                </span>
              </div>
            </div>
          </div>
        </aside>

        {/* Right Active Workbench */}
        <main className="md:col-span-8 lg:col-span-9 p-4 sm:p-6 space-y-5">
          {/* Purpose Banner */}
          <div className="rounded-md border border-[#1E2633] bg-[#10161E] px-4 py-3 flex items-start gap-3">
            <Info className="h-4 w-4 text-[#34D399] shrink-0 mt-0.5" />
            <div className="text-xs leading-relaxed">
              <span className="font-semibold text-white">{currentModule.label}: </span>
              <span className="text-[#94A3B8]">{currentModule.purpose}</span>
            </div>
          </div>

          {/* TAB 0: LIVE DOMAIN SECURITY SCANNER */}
          {tab === 'domain' && (
            <div className="space-y-5">
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  runDomainScan(domainInput);
                }}
                className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-3"
              >
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <div className="relative flex-1 flex items-center">
                    <Globe className="absolute left-3 h-4 w-4 text-[#34D399]" />
                    <input
                      type="text"
                      value={domainInput}
                      onChange={(e) => setDomainInput(e.target.value)}
                      placeholder="Enter any domain (e.g. github.com, cloudflare.com)"
                      aria-label="Domain to scan"
                      className="w-full rounded border border-[#263142] bg-[#090D12] pl-9 pr-3 py-2.5 font-mono text-xs sm:text-sm text-white placeholder:text-[#64748B] focus:border-[#10B981] focus:outline-none"
                    />
                  </div>
                  <button
                    type="submit"
                    disabled={domainLoading}
                    className="inline-flex items-center justify-center gap-2 rounded bg-[#10B981] px-5 py-2.5 text-xs font-bold text-[#052E16] hover:bg-[#34D399] disabled:opacity-60 transition-colors"
                  >
                    <Search className="h-4 w-4" />
                    {domainLoading ? 'Scanning DNS...' : 'Scan Domain'}
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  <span className="text-[#64748B] font-mono">Try live:</span>
                  {QUICK_DOMAINS.map((d) => (
                    <button
                      key={d}
                      type="button"
                      onClick={() => runDomainScan(d)}
                      className="rounded border border-[#263142] bg-[#090D12] px-2.5 py-1 font-mono text-[#CBD5E1] hover:border-[#10B981]/60 hover:text-white"
                    >
                      {d}
                    </button>
                  ))}
                </div>
              </form>

              {domainError && (
                <div className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 p-3.5 text-xs font-medium text-[#F87171]">
                  {domainError}
                </div>
              )}

              {domainReport && (
                <div className="space-y-4">
                  {/* Scorecard Summary Header */}
                  <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-5 flex flex-wrap items-center justify-between gap-4">
                    <div className="flex items-center gap-5">
                      <ScoreRing score={domainReport.score} grade={domainReport.grade} />
                      <div className="space-y-1.5">
                        <div className="flex flex-wrap items-center gap-2">
                          <p className="font-mono text-[11px] uppercase tracking-wider text-[#34D399]">
                            Attack Surface Telemetry
                          </p>
                          {domainReport.geo && (
                            <span className="rounded border border-[#263142] bg-[#090D12] px-2 py-0.5 font-mono text-[10px] text-[#79C0FF]">
                              {domainReport.geo.asn} {domainReport.geo.org} • {domainReport.geo.country}
                            </span>
                          )}
                        </div>
                        <h2 className="text-xl font-bold text-white font-mono">
                          {domainReport.domain}
                        </h2>
                        <p className="text-xs text-[#8B949E] font-mono">
                          IPv4: {domainReport.aRecords.slice(0, 2).join(', ') || 'None'} • IPv6:{' '}
                          {domainReport.aaaaRecords.length > 0 ? 'Enabled' : 'None'}
                          {domainReport.rdap?.registrar ? ` • Registrar: ${domainReport.rdap.registrar}` : ''}
                        </p>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleDownloadDomainReport('md')}
                        className="inline-flex items-center gap-1.5 rounded border border-[#263142] bg-[#161E29] px-3 py-2 text-xs font-semibold text-[#E2E8F0] hover:border-[#10B981]/50"
                      >
                        <Download className="h-3.5 w-3.5" />
                        .MD
                      </button>
                      <button
                        type="button"
                        onClick={() => handleDownloadDomainReport('json')}
                        className="inline-flex items-center gap-1.5 rounded border border-[#263142] bg-[#161E29] px-3 py-2 text-xs font-semibold text-[#E2E8F0] hover:border-[#10B981]/50"
                      >
                        <FileJson className="h-3.5 w-3.5" />
                        .JSON
                      </button>
                      <button
                        type="button"
                        onClick={shareDomainScorecard}
                        className="inline-flex items-center gap-1.5 rounded border border-[#10B981]/40 bg-[#10B981]/10 px-3.5 py-2 text-xs font-semibold text-[#34D399] hover:bg-[#10B981]/20"
                      >
                        {copiedKey === 'shareDomain' ? (
                          <Check className="h-3.5 w-3.5 text-[#34D399]" />
                        ) : (
                          <Share2 className="h-3.5 w-3.5 text-[#34D399]" />
                        )}
                        {copiedKey === 'shareDomain' ? 'Scorecard Copied' : 'Share Scorecard'}
                      </button>
                    </div>
                  </div>

                  {/* Interactive Infrastructure Topology + 5-Axis Posture Radar */}
                  <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                    <div className="lg:col-span-8">
                      <TopologyGraph report={domainReport} />
                    </div>
                    <div className="lg:col-span-4">
                      <RadarChart axes={domainReport.radar} />
                    </div>
                  </div>

                  {/* Extended Protocol & Registrar Signals Strip */}
                  {domainReport.extendedSignals && (
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                      {domainReport.extendedSignals.map((sig) => (
                        <div key={sig.label} className="rounded-md border border-[#1E2633] bg-[#0D1219] p-3">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-[10px] font-bold uppercase tracking-wider text-[#8B949E]">
                              {sig.label}
                            </span>
                            <span
                              className={`font-mono text-[10px] font-bold ${
                                sig.present ? 'text-[#34D399]' : 'text-[#64748B]'
                              }`}
                            >
                              {sig.present ? 'ACTIVE' : 'NONE'}
                            </span>
                          </div>
                          <p className="mt-1 truncate font-mono text-[11px] text-[#E2E8F0]" title={sig.value}>
                            {sig.value}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Individual Checks */}
                  <div className="space-y-2.5">
                    {domainReport.checks.map((c) => (
                      <div
                        key={c.id}
                        className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-2"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            {c.passed ? (
                              <CheckCircle2 className="h-4 w-4 text-[#34D399]" />
                            ) : (
                              <AlertTriangle className="h-4 w-4 text-[#F59E0B]" />
                            )}
                            <span className="text-xs font-bold text-white">{c.label}</span>
                          </div>
                          <span
                            className={`rounded px-2 py-0.5 font-mono text-[10px] font-bold ${
                              c.passed
                                ? 'bg-[#10B981]/15 text-[#34D399]'
                                : 'bg-[#F59E0B]/15 text-[#FCD34D]'
                            }`}
                          >
                            {c.points}/{c.maxPoints} PTS
                          </span>
                        </div>
                        <p className="font-mono text-[11px] text-[#94A3B8] break-all bg-[#090D12] rounded border border-[#1E2633] px-3 py-2">
                          {c.detail}
                        </p>
                        {!c.passed && (
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <p className="font-mono text-[11px] text-[#79C0FF]">
                              Recommended Fix: {c.fix}
                            </p>
                            <button
                              type="button"
                              onClick={() => handleCopy(`fix-${c.id}`, c.fix)}
                              className="inline-flex items-center gap-1 rounded border border-[#263142] bg-[#161E29] px-2 py-0.5 font-mono text-[10px] text-[#CBD5E1] hover:text-white"
                            >
                              {copiedKey === `fix-${c.id}` ? <Check className="h-3 w-3 text-[#34D399]" /> : <Copy className="h-3 w-3" />}
                              Copy Fix
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          {/* TAB 1: DEPENDENCY CVE SCANNER */}
          {tab === 'cve' && <CveScannerTab onScanResult={setCveSummary} />}

          {/* TAB 1: JWT */}
          {tab === 'jwt' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex rounded border border-[#1E2633] bg-[#0F141C] p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setJwtMode('inspect')}
                    className={`rounded px-3 py-1.5 font-semibold ${
                      jwtMode === 'inspect' ? 'bg-[#10B981] text-[#052E16]' : 'text-[#94A3B8]'
                    }`}
                  >
                    Inspect &amp; Verify
                  </button>
                  <button
                    type="button"
                    onClick={() => setJwtMode('mint')}
                    className={`inline-flex items-center gap-1.5 rounded px-3 py-1.5 font-semibold ${
                      jwtMode === 'mint' ? 'bg-[#10B981] text-[#052E16]' : 'text-[#94A3B8]'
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
                        className="rounded border border-[#263142] bg-[#131A24] px-2.5 py-1.5 text-xs font-medium text-[#CBD5E1] hover:border-[#10B981]/50"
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
                      className="rounded border border-[#263142] bg-[#0B0F17] px-3 py-1.5 font-mono text-xs text-[#34D399] focus:border-[#10B981] focus:outline-none"
                    />
                  </div>
                )}
              </div>

              {jwtMode === 'mint' ? (
                <form onSubmit={handleMintJwt} className="rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4 max-w-3xl">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-bold text-white">Sign New HS256 JWT</h2>
                    <button
                      type="button"
                      onClick={() => {
                        const now = Math.floor(Date.now() / 1000);
                        setMintPayload(
                          JSON.stringify({ sub: 'user_104', role: 'admin', iat: now, exp: now + 900 }, null, 2),
                        );
                      }}
                      className="rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 text-xs font-medium text-[#CBD5E1]"
                    >
                      Set +15m exp
                    </button>
                  </div>
                  <textarea
                    rows={8}
                    value={mintPayload}
                    onChange={(e) => setMintPayload(e.target.value)}
                    spellCheck={false}
                    className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs text-[#E2E8F0] focus:border-[#10B981] focus:outline-none"
                  />
                  <div className="flex flex-wrap gap-3">
                    <input
                      type="text"
                      value={mintSecret}
                      onChange={(e) => setMintSecret(e.target.value)}
                      placeholder="Signing secret"
                      className="flex-1 rounded border border-[#263142] bg-[#090D12] px-3 py-2 font-mono text-xs text-[#34D399]"
                    />
                    <button
                      type="submit"
                      className="rounded bg-[#10B981] px-4 py-2 text-xs font-bold text-[#052E16] hover:bg-[#34D399]"
                    >
                      Sign &amp; Inspect Token
                    </button>
                  </div>
                  {mintError && <p className="text-xs font-medium text-[#F87171]">{mintError}</p>}
                </form>
              ) : (
                <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
                  <div className="lg:col-span-5 rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-3">
                    <div className="flex items-center justify-between">
                      <label htmlFor="jwt-box" className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E]">
                        Encoded JWT
                      </label>
                      <button
                        type="button"
                        onClick={() => handleCopy('jwt', jwtInput)}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[#94A3B8] hover:text-white"
                      >
                        {copiedKey === 'jwt' ? <Check className="h-3 w-3 text-[#34D399]" /> : <Copy className="h-3 w-3" />}
                        Copy
                      </button>
                    </div>
                    <textarea
                      id="jwt-box"
                      rows={9}
                      value={jwtInput}
                      onChange={(e) => setJwtInput(e.target.value)}
                      spellCheck={false}
                      className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs leading-relaxed text-[#79C0FF] focus:border-[#10B981] focus:outline-none"
                    />
                    {sigResult && (
                      <div
                        className={`rounded border px-3 py-2 text-xs font-semibold ${
                          sigResult.verified
                            ? 'bg-[#10B981]/10 border-[#10B981]/40 text-[#34D399]'
                            : 'bg-[#EF4444]/10 border-[#EF4444]/40 text-[#F87171]'
                        }`}
                      >
                        {sigResult.reason}
                      </div>
                    )}
                  </div>

                  <div className="lg:col-span-7 space-y-4">
                    {!decodedJwt.valid ? (
                      <div className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 p-4 text-xs font-medium text-[#F87171]">
                        {decodedJwt.error}
                      </div>
                    ) : (
                      <>
                        {decodedJwt.warnings.length > 0 && (
                          <div className="space-y-2">
                            {decodedJwt.warnings.map((w, idx) => (
                              <div
                                key={idx}
                                className="flex items-center gap-2 rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3.5 py-2.5 text-xs font-medium text-[#FCD34D]"
                              >
                                <AlertTriangle className="h-4 w-4 shrink-0" />
                                <span>{w.text}</span>
                              </div>
                            ))}
                          </div>
                        )}

                        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                          <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
                            <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-2">
                              Header
                            </p>
                            <pre className="rounded border border-[#1E2633] bg-[#090D12] p-3 font-mono text-xs text-[#E2E8F0] whitespace-pre-wrap break-all">
                              {JSON.stringify(decodedJwt.header, null, 2)}
                            </pre>
                          </div>
                          <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
                            <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-2">
                              Payload Claims
                            </p>
                            <pre className="rounded border border-[#1E2633] bg-[#090D12] p-3 font-mono text-xs text-[#34D399] whitespace-pre-wrap break-all">
                              {JSON.stringify(decodedJwt.payload, null, 2)}
                            </pre>
                          </div>
                        </div>

                        {decodedJwt.timestamps.length > 0 && (
                          <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
                            <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-2">
                              Claim Timestamps (UTC)
                            </p>
                            <div className="space-y-1.5 text-xs font-mono">
                              {decodedJwt.timestamps.map((ts) => (
                                <div key={ts.claim} className="flex flex-wrap items-center justify-between gap-2">
                                  <span className="font-bold text-white">{ts.claim}</span>
                                  <span className="text-[#94A3B8]">{ts.iso}</span>
                                  <span className="text-[#34D399]">{ts.status}</span>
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

          {/* TAB 2: Password Crack Lab */}
          {tab === 'entropy' && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-7 rounded-md border border-[#1E2633] bg-[#10161E] p-6 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-sm font-bold text-white">GPU Crack-Time &amp; CSPRNG Generator</h2>
                  <div className="flex gap-2">
                    <button
                      type="button"
                      onClick={() => setPassword(generatePassphrase(wordCount, '-', true))}
                      className="rounded border border-[#263142] bg-[#161E29] px-3 py-1.5 text-xs font-semibold text-[#E2E8F0] hover:border-[#10B981]/50"
                    >
                      Diceware ({wordCount}w)
                    </button>
                    <button
                      type="button"
                      onClick={() => setPassword(generateSecurePassword(genLength, genSymbols))}
                      className="inline-flex items-center gap-1.5 rounded bg-[#10B981] px-3 py-1.5 text-xs font-bold text-[#052E16] hover:bg-[#34D399]"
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
                    className="flex-1 rounded border border-[#263142] bg-[#090D12] px-3.5 py-2.5 font-mono text-sm text-[#34D399] focus:border-[#10B981] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => handleCopy('pwd', password)}
                    className="inline-flex items-center gap-1 rounded border border-[#263142] bg-[#161E29] px-3 py-2 text-xs font-semibold text-[#E2E8F0]"
                  >
                    {copiedKey === 'pwd' ? <Check className="h-3.5 w-3.5 text-[#34D399]" /> : <Copy className="h-3.5 w-3.5" />}
                    Copy
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-5 text-xs text-[#94A3B8]">
                  <label className="inline-flex items-center gap-2">
                    Length: <strong className="text-white">{genLength}</strong>
                    <input
                      type="range"
                      min="8"
                      max="32"
                      value={genLength}
                      onChange={(e) => setGenLength(Number(e.target.value))}
                    />
                  </label>
                  <label className="inline-flex items-center gap-2">
                    Words: <strong className="text-white">{wordCount}</strong>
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
                  <div className="rounded border border-[#1E2633] bg-[#090D12] p-3">
                    <p className="font-mono text-[10px] uppercase text-[#64748B]">Entropy</p>
                    <p className="mt-1 text-xl font-bold font-mono text-white">{passwordAudit.bits} bits</p>
                  </div>
                  <div className="rounded border border-[#1E2633] bg-[#090D12] p-3">
                    <p className="font-mono text-[10px] uppercase text-[#64748B]">Tier</p>
                    <p className="mt-1 text-xl font-bold text-[#34D399]">{passwordAudit.label}</p>
                  </div>
                  <div className="rounded border border-[#1E2633] bg-[#090D12] p-3">
                    <p className="font-mono text-[10px] uppercase text-[#64748B]">10B/s GPU Crack</p>
                    <p className="mt-1 text-base font-bold text-white">{passwordAudit.crackTime}</p>
                  </div>
                </div>

                {/* Live HIBP k-Anonymity Breach Lookup */}
                <div className="rounded border border-[#1E2633] bg-[#090D12] p-4 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="font-mono text-xs font-bold text-white">HIBP k-Anonymity Breach Audit</p>
                      <p className="text-[11px] text-[#64748B]">
                        Sends only the first 5 chars of your local SHA-1 hash — plaintext never leaves the browser.
                      </p>
                    </div>
                    <button
                      type="button"
                      disabled={breachLoading}
                      onClick={handleCheckBreach}
                      className="inline-flex items-center gap-1.5 rounded border border-[#10B981]/50 bg-[#10B981]/10 px-3 py-1.5 text-xs font-bold text-[#34D399] hover:bg-[#10B981]/20 disabled:opacity-60"
                    >
                      <ShieldAlert className="h-3.5 w-3.5" />
                      {breachLoading ? 'Checking HIBP...' : 'Check Real Breaches'}
                    </button>
                  </div>
                  {breachError && <p className="text-xs text-[#F87171]">{breachError}</p>}
                  {breachResult && (
                    <div
                      className={`rounded border px-3 py-2 text-xs font-mono ${
                        breachResult.breachCount > 0
                          ? 'border-[#EF4444]/40 bg-[#EF4444]/10 text-[#F87171]'
                          : 'border-[#10B981]/40 bg-[#10B981]/10 text-[#34D399]'
                      }`}
                    >
                      {breachResult.breachCount > 0
                        ? `EXPOSED: Found ${breachResult.breachCount.toLocaleString()} times in public credential breaches (SHA-1 prefix ${breachResult.prefix}***).`
                        : `CLEAN: 0 occurrences in HIBP Pwned Passwords database (SHA-1 prefix ${breachResult.prefix}***).`}
                    </div>
                  )}
                </div>
              </div>

              <div className="lg:col-span-5 rounded-md border border-[#1E2633] bg-[#10161E] p-6 space-y-3">
                <h3 className="text-sm font-bold text-white">NIST / OWASP Compliance</h3>
                <div className="space-y-2 text-xs">
                  {[
                    ['Minimum 12 characters', passwordAudit.checks.minLength],
                    ['Upper & lowercase letters', passwordAudit.checks.mixedCase],
                    ['Numeric digits', passwordAudit.checks.hasDigit],
                    ['Special symbols', passwordAudit.checks.hasSymbol],
                    ['No predictable keyboard sequence', passwordAudit.checks.noWeakSeq],
                  ].map(([label, ok]) => (
                    <div key={label} className="flex items-center justify-between rounded border border-[#1E2633] bg-[#090D12] px-3 py-2">
                      <span className="text-[#CBD5E1]">{label}</span>
                      <span className={`font-mono font-bold ${ok ? 'text-[#34D399]' : 'text-[#F87171]'}`}>
                        {ok ? 'PASS' : 'FAIL'}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: AES-256 & Hash Vault */}
          {tab === 'hash' && (
            <div className="space-y-5">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4">
                  <label className="block font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-2">
                    Input Payload
                  </label>
                  <textarea
                    rows={3}
                    value={hashInput}
                    onChange={(e) => setHashInput(e.target.value)}
                    className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs text-white focus:border-[#10B981] focus:outline-none"
                  />
                </div>
                <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-3">
                  <div>
                    <label className="block font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-1">
                      HMAC-SHA256 Secret
                    </label>
                    <input
                      type="text"
                      value={hmacSecret}
                      onChange={(e) => setHmacSecret(e.target.value)}
                      className="w-full rounded border border-[#263142] bg-[#090D12] px-3 py-1.5 font-mono text-xs text-[#34D399]"
                    />
                  </div>
                  <div>
                    <label className="block font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E] mb-1">
                      Verify Expected SHA-256 Checksum
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={expectedHash}
                        onChange={(e) => setExpectedHash(e.target.value)}
                        placeholder="Paste expected SHA-256 hex..."
                        className="flex-1 rounded border border-[#263142] bg-[#090D12] px-3 py-1.5 font-mono text-xs text-white"
                      />
                      {expectedHash.trim() && (
                        <span
                          className={`rounded px-2 py-1 font-mono text-[11px] font-bold ${
                            checksumMatches ? 'bg-[#10B981]/20 text-[#34D399]' : 'bg-[#EF4444]/20 text-[#F87171]'
                          }`}
                        >
                          {checksumMatches ? 'MATCH' : 'MISMATCH'}
                        </span>
                      )}
                    </div>
                  </div>
                </div>
              </div>

              <div className="rounded-md border border-[#1E2633] bg-[#10161E] divide-y divide-[#1E2633]">
                {[
                  { key: 'sha256', label: 'SHA-256', value: digests.sha256 },
                  { key: 'sha384', label: 'SHA-384', value: digests.sha384 },
                  { key: 'sha512', label: 'SHA-512', value: digests.sha512 },
                  { key: 'hmac', label: 'HMAC-SHA256', value: digests.hmac },
                ].map((row) => (
                  <div key={row.key} className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 p-3.5">
                    <span className="w-28 shrink-0 font-mono text-xs font-bold text-[#94A3B8]">{row.label}</span>
                    <code className="flex-1 font-mono text-xs text-[#34D399] break-all">{row.value}</code>
                    <button
                      type="button"
                      onClick={() => handleCopy(row.key, row.value)}
                      className="inline-flex items-center gap-1 self-start rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 text-xs font-medium text-[#CBD5E1]"
                    >
                      {copiedKey === row.key ? <Check className="h-3 w-3 text-[#34D399]" /> : <Copy className="h-3 w-3" />}
                      Copy
                    </button>
                  </div>
                ))}
              </div>

              <form onSubmit={handleRunAes} className="rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-bold text-white">AES-256-GCM Secret Vault (PBKDF2 120k)</h2>
                    <p className="text-xs text-[#8B949E]">
                      Lock secrets locally into authenticated <code className="font-mono text-[#34D399]">cs1.</code> ciphertexts.
                    </p>
                  </div>
                  <div className="inline-flex rounded border border-[#263142] bg-[#090D12] p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => {
                        setAesMode('encrypt');
                        setAesError('');
                      }}
                      className={`inline-flex items-center gap-1 rounded px-3 py-1 font-semibold ${
                        aesMode === 'encrypt' ? 'bg-[#10B981] text-[#052E16]' : 'text-[#94A3B8]'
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
                        aesMode === 'decrypt' ? 'bg-[#10B981] text-[#052E16]' : 'text-[#94A3B8]'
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
                    className="lg:col-span-7 rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs text-white"
                  />
                  <div className="lg:col-span-5 flex flex-col gap-2.5">
                    <input
                      type="password"
                      value={aesPass}
                      onChange={(e) => setAesPass(e.target.value)}
                      placeholder="Vault passphrase"
                      className="rounded border border-[#263142] bg-[#090D12] px-3 py-2 font-mono text-xs text-[#34D399]"
                    />
                    <button
                      type="submit"
                      className="rounded bg-[#10B981] px-4 py-2 text-xs font-bold text-[#052E16] hover:bg-[#34D399]"
                    >
                      {aesMode === 'encrypt' ? 'Encrypt with AES-256-GCM' : 'Decrypt Envelope'}
                    </button>
                  </div>
                </div>

                {aesError && <p className="text-xs font-medium text-[#F87171]">{aesError}</p>}
                {aesOutput && (
                  <div className="rounded border border-[#10B981]/40 bg-[#10B981]/10 p-3 flex items-center justify-between gap-3">
                    <code className="font-mono text-xs text-[#34D399] break-all">{aesOutput}</code>
                    <button
                      type="button"
                      onClick={() => handleCopy('aes', aesOutput)}
                      className="shrink-0 rounded border border-[#10B981]/40 bg-[#090D12] px-2.5 py-1 text-xs font-semibold text-[#34D399]"
                    >
                      {copiedKey === 'aes' ? 'Copied' : 'Copy'}
                    </button>
                  </div>
                )}
              </form>

              {/* CyberChef-Style Multi-Step Transform Pipeline */}
              <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="text-sm font-bold text-white">Multi-Step Transform Pipeline</h2>
                    <p className="text-xs text-[#8B949E]">
                      Chain Base64, Base64URL, URL, Hex, HTML Escape, JSON Prettify, or SHA-256 operations in sequence.
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setPipeSteps((prev) => [...prev, { id: `s-${Date.now()}`, op: 'b64_enc' }])
                    }
                    className="inline-flex items-center gap-1 rounded border border-[#263142] bg-[#161E29] px-3 py-1.5 text-xs font-semibold text-[#34D399] hover:border-[#10B981]/60"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Add Step
                  </button>
                </div>

                <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
                  <div className="lg:col-span-5 space-y-2.5">
                    <label className="block font-mono text-[10px] uppercase tracking-wider text-[#8B949E]">
                      Raw Input
                    </label>
                    <textarea
                      rows={4}
                      value={pipeInput}
                      onChange={(e) => setPipeInput(e.target.value)}
                      spellCheck={false}
                      className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs text-white"
                    />
                    <div className="space-y-1.5">
                      {pipeSteps.map((step, idx) => (
                        <div key={step.id} className="flex items-center gap-2">
                          <span className="w-6 font-mono text-[11px] font-bold text-[#64748B]">
                            #{idx + 1}
                          </span>
                          <select
                            aria-label={`Pipeline step ${idx + 1}`}
                            value={step.op}
                            onChange={(e) =>
                              setPipeSteps((prev) =>
                                prev.map((s) => (s.id === step.id ? { ...s, op: e.target.value } : s)),
                              )
                            }
                            className="flex-1 rounded border border-[#263142] bg-[#090D12] px-2.5 py-1.5 font-mono text-xs text-[#34D399]"
                          >
                            {PIPELINE_OPS.map((o) => (
                              <option key={o.op} value={o.op}>
                                {o.label}
                              </option>
                            ))}
                          </select>
                          <button
                            type="button"
                            aria-label="Remove pipeline step"
                            onClick={() =>
                              setPipeSteps((prev) => prev.filter((s) => s.id !== step.id))
                            }
                            className="rounded border border-[#263142] bg-[#090D12] p-1.5 text-[#94A3B8] hover:text-[#F87171]"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="lg:col-span-7 space-y-2.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[10px] uppercase tracking-wider text-[#8B949E]">
                        Pipeline Output ({pipeSteps.length} steps)
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('pipeOut', pipeState.finalOutput)}
                        className="inline-flex items-center gap-1 text-xs font-semibold text-[#34D399]"
                      >
                        {copiedKey === 'pipeOut' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                        Copy Output
                      </button>
                    </div>
                    {!pipeState.ok && (
                      <div className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 p-2.5 font-mono text-xs text-[#F87171]">
                        Step error: {pipeState.error}
                      </div>
                    )}
                    <pre className="min-h-[175px] rounded border border-[#1E2633] bg-[#090D12] p-3 font-mono text-xs text-[#34D399] whitespace-pre-wrap break-all">
                      {pipeState.finalOutput}
                    </pre>
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* TAB 4: HTTP Defense Audit */}
          {tab === 'headers' && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-5 space-y-4">
                <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E]">
                      Response Headers
                    </h2>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={() => setRawHeaders(HEADER_PRESETS.minimal)}
                        className="rounded border border-[#263142] bg-[#161E29] px-2 py-1 text-[11px] font-medium text-[#CBD5E1]"
                      >
                        Default Server
                      </button>
                      <button
                        type="button"
                        onClick={() => setRawHeaders(HEADER_PRESETS.hardened)}
                        className="rounded border border-[#263142] bg-[#161E29] px-2 py-1 text-[11px] font-medium text-[#CBD5E1]"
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
                    className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs leading-relaxed text-[#E2E8F0] focus:border-[#10B981] focus:outline-none"
                  />
                </div>

                {headersAudit.missingNginxSnippet && (
                  <div className="rounded-md border border-[#1E2633] bg-[#10161E] p-4 space-y-2">
                    <div className="flex items-center justify-between">
                      <h3 className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#8B949E]">
                        Nginx Remediation Snippet
                      </h3>
                      <button
                        type="button"
                        onClick={() => handleCopy('nginx', headersAudit.missingNginxSnippet)}
                        className="inline-flex items-center gap-1 text-xs font-semibold text-[#34D399]"
                      >
                        {copiedKey === 'nginx' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                        Copy Nginx
                      </button>
                    </div>
                    <pre className="rounded border border-[#1E2633] bg-[#090D12] p-3 font-mono text-[11px] text-[#79C0FF] overflow-x-auto">
                      {headersAudit.missingNginxSnippet}
                    </pre>
                  </div>
                )}
              </div>

              <div className="lg:col-span-7 rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4 h-fit">
                <div className="flex items-center justify-between border-b border-[#1E2633] pb-4">
                  <div>
                    <p className="font-mono text-[11px] uppercase text-[#8B949E]">Security Posture Grade</p>
                    <p className="text-3xl font-bold text-white">
                      Grade{' '}
                      <span className={headersAudit.score >= 82 ? 'text-[#34D399]' : 'text-[#F87171]'}>
                        {headersAudit.grade}
                      </span>{' '}
                      <span className="text-sm font-mono text-[#8B949E]">({headersAudit.score}/100)</span>
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={handleDownloadHeaderReport}
                    className="inline-flex items-center gap-1.5 rounded border border-[#263142] bg-[#161E29] px-3 py-1.5 text-xs font-semibold text-[#E2E8F0] hover:border-[#10B981]/50"
                  >
                    <Download className="h-3.5 w-3.5" />
                    Export .md
                  </button>
                </div>

                <div className="space-y-2.5">
                  {headersAudit.checks.map((item) => (
                    <div key={item.header} className="rounded border border-[#1E2633] bg-[#090D12] p-3 flex flex-col gap-1">
                      <div className="flex items-center justify-between">
                        <span className="font-mono text-xs font-semibold text-white">{item.header}</span>
                        <span
                          className={`rounded px-2 py-0.5 font-mono text-[10px] font-bold ${
                            item.present ? 'bg-[#10B981]/15 text-[#34D399]' : 'bg-[#EF4444]/15 text-[#F87171]'
                          }`}
                        >
                          {item.present ? 'PRESENT' : 'MISSING'}
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-[#8B949E] break-all">
                        {item.present ? item.value : `Add: ${item.recommendation}`}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 5: Phishing & XSS Lab */}
          {tab === 'url' && (
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6 rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4">
                <h2 className="text-sm font-bold text-white">Phishing &amp; Tracker URL Analyzer</h2>
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  aria-label="URL to inspect"
                  className="w-full rounded border border-[#263142] bg-[#090D12] px-3 py-2 font-mono text-xs text-white focus:border-[#10B981] focus:outline-none"
                />
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => setUrlInput('http://admin@192.168.1.50/login?utm_source=ad&fbclid=991')}
                    className="rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 text-[11px] font-medium text-[#CBD5E1]"
                  >
                    Simulate Phishing URL
                  </button>
                  <button
                    type="button"
                    onClick={() => setUrlInput('javascript:alert(document.cookie)')}
                    className="rounded border border-[#263142] bg-[#161E29] px-2.5 py-1 text-[11px] font-medium text-[#CBD5E1]"
                  >
                    Simulate XSS Payload
                  </button>
                </div>

                {!urlAudit.valid ? (
                  <div className="rounded border border-[#EF4444]/40 bg-[#EF4444]/10 p-3 text-xs font-medium text-[#F87171]">
                    {urlAudit.error}
                  </div>
                ) : (
                  <div className="space-y-3 text-xs">
                    {urlAudit.risks.length === 0 ? (
                      <div className="flex items-center gap-2 rounded border border-[#10B981]/40 bg-[#10B981]/10 p-3 font-medium text-[#34D399]">
                        <CheckCircle2 className="h-4 w-4" />
                        HTTPS verified; no host spoofing or scheme anomalies detected.
                      </div>
                    ) : (
                      urlAudit.risks.map((r, i) => (
                        <div key={i} className="flex items-center gap-2 rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 p-3 font-medium text-[#FCD34D]">
                          <AlertTriangle className="h-4 w-4 shrink-0" />
                          <span>{r.text}</span>
                        </div>
                      ))
                    )}

                    <div className="rounded border border-[#1E2633] bg-[#090D12] p-3 space-y-1 font-mono">
                      <div><span className="text-[#64748B]">Host:</span> {urlAudit.host} ({urlAudit.protocol})</div>
                      <div><span className="text-[#64748B]">Trackers stripped:</span> {urlAudit.strippedCount}</div>
                      <div className="pt-1 flex items-center justify-between gap-2">
                        <span className="truncate text-[#34D399]">{urlAudit.sanitizedUrl}</span>
                        <button
                          type="button"
                          onClick={() => handleCopy('cleanurl', urlAudit.sanitizedUrl)}
                          className="shrink-0 rounded border border-[#263142] bg-[#161E29] px-2 py-0.5 text-[11px] font-sans font-semibold text-white"
                        >
                          {copiedKey === 'cleanurl' ? 'Copied' : 'Copy Clean'}
                        </button>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              <div className="lg:col-span-6 rounded-md border border-[#1E2633] bg-[#10161E] p-5 space-y-4">
                <div className="flex items-center justify-between">
                  <h2 className="text-sm font-bold text-white">XSS Escaper &amp; Multi-Encoder</h2>
                  <select
                    aria-label="Encoding mode"
                    value={encMode}
                    onChange={(e) => setEncMode(e.target.value)}
                    className="rounded border border-[#263142] bg-[#090D12] px-2.5 py-1 text-xs font-semibold text-[#34D399]"
                  >
                    <option value="html_esc">HTML Entity Escape (XSS)</option>
                    <option value="b64_enc">Base64 Encode</option>
                    <option value="b64_dec">Base64 Decode</option>
                    <option value="b64url_enc">Base64URL Encode</option>
                    <option value="b64url_dec">Base64URL Decode</option>
                    <option value="url_enc">URL Percent Encode</option>
                    <option value="url_dec">URL Decode</option>
                    <option value="hex_enc">Hex Encode</option>
                  </select>
                </div>
                <textarea
                  rows={4}
                  value={encInput}
                  onChange={(e) => setEncInput(e.target.value)}
                  className="w-full rounded border border-[#263142] bg-[#090D12] p-3 font-mono text-xs text-white"
                />
                <div className="rounded border border-[#1E2633] bg-[#090D12] p-3 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-mono text-[11px] text-[#64748B]">SANITIZED OUTPUT</span>
                    <button
                      type="button"
                      onClick={() => handleCopy('enc', encodedOutput.value)}
                      className="text-[11px] font-semibold text-[#CBD5E1] hover:text-white"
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
    </div>
  );
}

export default App;
