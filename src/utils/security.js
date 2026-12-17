const WEAK_SEQUENCES = ['1234', '2345', '3456', 'abcd', 'qwer', 'asdf', 'password', 'admin', 'passdrive'];

const DICEWARE_WORDS = [
  'amber', 'anchor', 'atlas', 'aurora', 'badge', 'beacon', 'binary', 'breeze',
  'bridge', 'canyon', 'carbon', 'cedar', 'cipher', 'cobalt', 'compass', 'copper',
  'coral', 'cosmos', 'crater', 'crypto', 'delta', 'desert', 'ember', 'enigma',
  'falcon', 'fiber', 'fjord', 'forest', 'forge', 'fossil', 'frost', 'galaxy',
  'glacier', 'granite', 'harbor', 'horizon', 'index', 'indigo', 'kernel', 'lantern',
  'lattice', 'ledger', 'marble', 'matrix', 'meadow', 'mercury', 'meteor', 'mirror',
  'monolith', 'nebula', 'nexus', 'nimbus', 'north', 'obsidian', 'ocean', 'onyx',
  'orbit', 'oxide', 'packet', 'paradox', 'pebble', 'phantom', 'photon', 'pioneer',
  'planet', 'plasma', 'prism', 'pulse', 'python', 'quantum', 'quartz', 'radar',
  'radius', 'raven', 'reactor', 'ridge', 'ripple', 'rocket', 'router', 'saffron',
  'sector', 'sentinel', 'shadow', 'shield', 'signal', 'silver', 'socket', 'solar',
  'spark', 'spectrum', 'sphere', 'spiral', 'static', 'stellar', 'summit', 'syntax',
  'tangent', 'timber', 'token', 'torrent', 'transit', 'trident', 'tundra', 'vector',
  'velvet', 'vertex', 'vessel', 'vortex', 'walnut', 'warden', 'willow', 'zenith',
];

export function base64UrlToBytes(input) {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(input.length / 4) * 4, '=');
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  }
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes) {
  let base64;
  if (typeof Buffer !== 'undefined') {
    base64 = Buffer.from(bytes).toString('base64');
  } else {
    let bin = '';
    bytes.forEach((b) => {
      bin += String.fromCharCode(b);
    });
    base64 = btoa(bin);
  }
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  bytes.forEach((b) => {
    bin += String.fromCharCode(b);
  });
  return btoa(bin);
}

function base64ToBytes(b64) {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

export function decodeJwt(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const trimmed = (token || '').trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'JWT must have 3 dot-separated segments (header.payload.signature).', warnings: [], timestamps: [] };
  }

  try {
    const decoder = new TextDecoder();
    const header = JSON.parse(decoder.decode(base64UrlToBytes(parts[0])));
    const payload = JSON.parse(decoder.decode(base64UrlToBytes(parts[1])));
    const warnings = [];
    const timestamps = [];

    if (!header.alg || String(header.alg).toLowerCase() === 'none') {
      warnings.push({ severity: 'high', text: 'Insecure algorithm "none": signature bypass risk.' });
    }
    if (!parts[2]) {
      warnings.push({ severity: 'high', text: 'Empty signature segment.' });
    }
    if (typeof payload.exp !== 'number') {
      warnings.push({ severity: 'medium', text: 'Missing "exp" (expiration) claim; token never expires.' });
    } else if (payload.exp < nowSeconds) {
      warnings.push({ severity: 'medium', text: 'Token is expired according to its "exp" claim.' });
    }

    ['iat', 'nbf', 'exp'].forEach((claim) => {
      if (typeof payload[claim] === 'number') {
        const iso = new Date(payload[claim] * 1000).toISOString();
        let status = 'recorded';
        if (claim === 'exp') {
          const diff = payload[claim] - nowSeconds;
          status = diff >= 0 ? `valid (${Math.round(diff / 60)}m remaining)` : `expired (${Math.round(Math.abs(diff) / 60)}m ago)`;
        }
        timestamps.push({ claim, unix: payload[claim], iso, status });
      }
    });

    return {
      valid: true,
      header,
      payload,
      signature: parts[2],
      signingInput: `${parts[0]}.${parts[1]}`,
      warnings,
      timestamps,
    };
  } catch (err) {
    return { valid: false, error: `Malformed JWT encoding: ${err.message}`, warnings: [], timestamps: [] };
  }
}

export async function signJwtHs256(headerObj, payloadObj, secret) {
  const encoder = new TextEncoder();
  const hPart = bytesToBase64Url(encoder.encode(JSON.stringify(headerObj)));
  const pPart = bytesToBase64Url(encoder.encode(JSON.stringify(payloadObj)));
  const signingInput = `${hPart}.${pPart}`;
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret || ''),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(signingInput));
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sig))}`;
}

export async function verifyJwtHs256(token, secret) {
  const decoded = decodeJwt(token);
  if (!decoded.valid) return { verified: false, reason: decoded.error };
  if (decoded.header.alg !== 'HS256') {
    return { verified: false, reason: `Expected HS256, found ${decoded.header.alg || 'none'}` };
  }
  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuffer = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(decoded.signingInput));
  const expectedSig = bytesToBase64Url(new Uint8Array(sigBuffer));
  return {
    verified: expectedSig === decoded.signature,
    expectedSig,
    reason: expectedSig === decoded.signature ? 'Signature matches HS256 secret.' : 'Signature mismatch.',
  };
}

export function analyzePasswordEntropy(password) {
  const value = password || '';
  if (!value) {
    return {
      bits: 0,
      rawBits: 0,
      poolSize: 0,
      label: 'Empty',
      crackTime: 'Instant',
      issues: ['Enter a password to audit.'],
      checks: { minLength: false, mixedCase: false, hasDigit: false, hasSymbol: false, noWeakSeq: false },
    };
  }

  const hasLower = /[a-z]/.test(value);
  const hasUpper = /[A-Z]/.test(value);
  const hasDigit = /\d/.test(value);
  const hasSymbol = /[^a-zA-Z0-9]/.test(value);

  let poolSize = 0;
  if (hasLower) poolSize += 26;
  if (hasUpper) poolSize += 26;
  if (hasDigit) poolSize += 10;
  if (hasSymbol) poolSize += 32;

  const bits = Math.round(value.length * Math.log2(Math.max(1, poolSize)));
  const issues = [];

  if (value.length < 12) issues.push('Use at least 12 characters to resist offline GPU cracking.');
  if (/(.)\1{2,}/.test(value)) issues.push('Avoid 3+ repeated consecutive characters.');
  const lower = value.toLowerCase();
  const hasWeakSeq = WEAK_SEQUENCES.some((seq) => lower.includes(seq));
  if (hasWeakSeq) {
    issues.push('Contains predictable keyboard or dictionary sequence.');
  }

  const effectiveBits = Math.max(0, bits - issues.length * 10);
  const guessesPerSec = 1e10;
  const seconds = Math.pow(2, effectiveBits) / guessesPerSec;

  let crackTime = 'Under 1 second';
  if (seconds >= 3.15e10) crackTime = 'Centuries+';
  else if (seconds >= 3.15e7) crackTime = `${Math.round(seconds / 3.15e7)} years`;
  else if (seconds >= 86400) crackTime = `${Math.round(seconds / 86400)} days`;
  else if (seconds >= 3600) crackTime = `${Math.round(seconds / 3600)} hours`;
  else if (seconds >= 60) crackTime = `${Math.round(seconds / 60)} minutes`;

  const label =
    effectiveBits >= 85 ? 'Very Strong' :
    effectiveBits >= 65 ? 'Strong' :
    effectiveBits >= 45 ? 'Fair' :
    effectiveBits >= 28 ? 'Weak' : 'Critical';

  return {
    bits: effectiveBits,
    rawBits: bits,
    poolSize,
    label,
    crackTime,
    issues,
    checks: {
      minLength: value.length >= 12,
      mixedCase: hasLower && hasUpper,
      hasDigit,
      hasSymbol,
      noWeakSeq: !hasWeakSeq,
    },
  };
}

function randomInt(maxExclusive) {
  const limit = 256 - (256 % maxExclusive);
  const buf = new Uint8Array(4);
  while (true) {
    globalThis.crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length; i += 1) {
      if (buf[i] < limit) return buf[i] % maxExclusive;
    }
  }
}

export function generateSecurePassword(length = 18, includeSymbols = true) {
  const base = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const charset = includeSymbols ? `${base}!@#$%^&*-_=+?` : base;
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += charset[randomInt(charset.length)];
  }
  return out;
}

export function generatePassphrase(wordCount = 5, separator = '-', addNumber = true) {
  const words = [];
  for (let i = 0; i < wordCount; i += 1) {
    words.push(DICEWARE_WORDS[randomInt(DICEWARE_WORDS.length)]);
  }
  if (addNumber) {
    words[words.length - 1] = `${words[words.length - 1]}${randomInt(90) + 10}`;
  }
  return words.join(separator);
}

export async function computeDigest(algorithm, text) {
  const bytes = new TextEncoder().encode(text || '');
  const hashBuf = await globalThis.crypto.subtle.digest(algorithm, bytes);
  return Array.from(new Uint8Array(hashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function computeHmacSha256(secret, text) {
  const encoder = new TextEncoder();
  const key = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(secret || ''),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await globalThis.crypto.subtle.sign('HMAC', key, encoder.encode(text || ''));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function deriveAesKey(passphrase, salt, usages) {
  const encoder = new TextEncoder();
  const keyMaterial = await globalThis.crypto.subtle.importKey(
    'raw',
    encoder.encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return globalThis.crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: 120000, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  );
}

export async function aesGcmEncrypt(plaintext, passphrase) {
  if (!passphrase) throw new Error('Passphrase is required for AES-256-GCM encryption.');
  const salt = new Uint8Array(16);
  const iv = new Uint8Array(12);
  globalThis.crypto.getRandomValues(salt);
  globalThis.crypto.getRandomValues(iv);
  const key = await deriveAesKey(passphrase, salt, ['encrypt']);
  const ciphertext = await globalThis.crypto.subtle.encrypt(
    { name: 'AES-GCM', iv },
    key,
    new TextEncoder().encode(plaintext || ''),
  );
  const combined = new Uint8Array(salt.length + iv.length + ciphertext.byteLength);
  combined.set(salt, 0);
  combined.set(iv, salt.length);
  combined.set(new Uint8Array(ciphertext), salt.length + iv.length);
  return `cs1.${bytesToBase64(combined)}`;
}

export async function aesGcmDecrypt(envelope, passphrase) {
  if (!passphrase) throw new Error('Passphrase is required for decryption.');
  const cleaned = (envelope || '').trim();
  if (!cleaned.startsWith('cs1.')) throw new Error('Invalid CyberShield envelope prefix (expected cs1.).');
  const raw = base64ToBytes(cleaned.slice(4));
  if (raw.length < 29) throw new Error('Corrupted ciphertext envelope.');
  const salt = raw.slice(0, 16);
  const iv = raw.slice(16, 28);
  const ciphertext = raw.slice(28);
  const key = await deriveAesKey(passphrase, salt, ['decrypt']);
  const plainBuf = await globalThis.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new TextDecoder().decode(plainBuf);
}

const REQUIRED_SECURITY_HEADERS = [
  {
    name: 'strict-transport-security',
    label: 'Strict-Transport-Security',
    points: 22,
    recommendation: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    nginxLine: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
  },
  {
    name: 'content-security-policy',
    label: 'Content-Security-Policy',
    points: 26,
    recommendation: "Content-Security-Policy: default-src 'self'; object-src 'none'",
    nginxLine: "add_header Content-Security-Policy \"default-src 'self'; object-src 'none'\" always;",
  },
  {
    name: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    points: 14,
    recommendation: 'X-Content-Type-Options: nosniff',
    nginxLine: 'add_header X-Content-Type-Options "nosniff" always;',
  },
  {
    name: 'x-frame-options',
    label: 'X-Frame-Options',
    points: 14,
    recommendation: 'X-Frame-Options: DENY',
    nginxLine: 'add_header X-Frame-Options "DENY" always;',
  },
  {
    name: 'referrer-policy',
    label: 'Referrer-Policy',
    points: 12,
    recommendation: 'Referrer-Policy: strict-origin-when-cross-origin',
    nginxLine: 'add_header Referrer-Policy "strict-origin-when-cross-origin" always;',
  },
  {
    name: 'permissions-policy',
    label: 'Permissions-Policy',
    points: 12,
    recommendation: 'Permissions-Policy: geolocation=(), microphone=(), camera=()',
    nginxLine: 'add_header Permissions-Policy "geolocation=(), microphone=(), camera=()" always;',
  },
];

export function auditSecurityHeaders(rawHeaders) {
  const parsed = {};
  (rawHeaders || '')
    .split(/\r?\n/)
    .forEach((line) => {
      const idx = line.indexOf(':');
      if (idx > 0) {
        const k = line.slice(0, idx).trim().toLowerCase();
        const v = line.slice(idx + 1).trim();
        if (k && v) parsed[k] = v;
      }
    });

  let score = 0;
  const checks = REQUIRED_SECURITY_HEADERS.map((rule) => {
    const value = parsed[rule.name] || null;
    const present = Boolean(value);
    if (present) score += rule.points;
    return {
      header: rule.label,
      present,
      value,
      recommendation: rule.recommendation,
      nginxLine: rule.nginxLine,
    };
  });

  const grade =
    score >= 95 ? 'A+' :
    score >= 82 ? 'A' :
    score >= 68 ? 'B' :
    score >= 50 ? 'C' :
    score >= 30 ? 'D' : 'F';

  const missingNginxSnippet = checks
    .filter((c) => !c.present)
    .map((c) => c.nginxLine)
    .join('\n');

  return { score, grade, checks, missingNginxSnippet };
}

const TRACKING_PARAMS = new Set([
  'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
  'fbclid', 'gclid', 'mc_cid', 'mc_eid', 'ref', 'igshid',
]);

export function inspectUrlSecurity(rawUrl) {
  const input = (rawUrl || '').trim();
  if (!input) return { valid: false, error: 'Enter a URL to inspect.' };

  if (/^(javascript|data|vbscript):/i.test(input)) {
    return {
      valid: false,
      error: 'Dangerous executable URI scheme detected (XSS risk).',
      risks: [{ severity: 'high', text: `Blocked dangerous scheme: ${input.split(':')[0]}:` }],
    };
  }

  try {
    const url = new URL(input);
    const risks = [];
    if (url.protocol === 'http:') {
      risks.push({ severity: 'medium', text: 'Unencrypted HTTP transport; upgrade to HTTPS.' });
    }
    if (url.username || url.password) {
      risks.push({ severity: 'high', text: 'URL contains embedded credentials/userinfo (@ trick phishing risk).' });
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname)) {
      risks.push({ severity: 'medium', text: 'Raw IPv4 host literal instead of verified domain.' });
    }
    if (url.hostname.includes('xn--')) {
      risks.push({ severity: 'high', text: 'Punycode (IDN homograph) domain detected.' });
    }

    const params = [];
    const cleanUrl = new URL(url.toString());
    let strippedCount = 0;

    url.searchParams.forEach((value, key) => {
      const isTracking = TRACKING_PARAMS.has(key.toLowerCase());
      if (isTracking) {
        cleanUrl.searchParams.delete(key);
        strippedCount += 1;
      }
      params.push({ key, value, isTracking });
    });

    return {
      valid: true,
      protocol: url.protocol,
      host: url.hostname,
      port: url.port || '(default)',
      pathname: url.pathname,
      params,
      strippedCount,
      sanitizedUrl: cleanUrl.toString(),
      risks,
    };
  } catch {
    return { valid: false, error: 'Invalid URL syntax. Include scheme such as https://', risks: [] };
  }
}

export function transformEncoding(mode, input) {
  const text = input || '';
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  switch (mode) {
    case 'b64_enc':
      return bytesToBase64(encoder.encode(text));
    case 'b64_dec':
      return decoder.decode(base64ToBytes(text.trim()));
    case 'b64url_enc':
      return bytesToBase64Url(encoder.encode(text));
    case 'b64url_dec':
      return decoder.decode(base64UrlToBytes(text.trim()));
    case 'url_enc':
      return encodeURIComponent(text);
    case 'url_dec':
      return decodeURIComponent(text);
    case 'html_esc':
      return text
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
    case 'hex_enc':
      return Array.from(encoder.encode(text))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('');
    default:
      return text;
  }
}

export function normalizeDomainInput(raw) {
  let value = (raw || '').trim().toLowerCase();
  value = value.replace(/^https?:\/\//, '');
  value = value.split('/')[0].split(':')[0].replace(/^\*\./, '');
  return value;
}

export function evaluateDomainPosture({ domain, txtRecords = [], dmarcRecords = [], caaRecords = [], mxRecords = [], aRecords = [], aaaaRecords = [], dnssec = false }) {
  const spf = txtRecords.find((r) => /v=spf1\b/i.test(r)) || null;
  const dmarc = dmarcRecords.find((r) => /v=dmarc1\b/i.test(r)) || null;

  let dmarcPolicy = null;
  if (dmarc) {
    const match = dmarc.match(/\bp=(none|quarantine|reject)\b/i);
    dmarcPolicy = match ? match[1].toLowerCase() : 'unknown';
  }

  let spfStrict = false;
  if (spf) {
    spfStrict = /\s[-~]all\b/i.test(spf);
  }

  const checks = [
    {
      id: 'spf',
      label: 'SPF Email Sender Policy',
      passed: Boolean(spf),
      detail: spf || 'No SPF TXT record found (domain vulnerable to email spoofing).',
      points: spf ? (spfStrict ? 25 : 18) : 0,
      maxPoints: 25,
      fix: `Add TXT record on @: v=spf1 include:_spf.google.com ~all`,
    },
    {
      id: 'dmarc',
      label: 'DMARC Anti-Phishing Policy',
      passed: Boolean(dmarc && dmarcPolicy !== 'none'),
      detail: dmarc
        ? `${dmarc} (policy: p=${dmarcPolicy})`
        : 'No _dmarc TXT record found; spoofed emails are not quarantined or rejected.',
      points: dmarc ? (dmarcPolicy === 'reject' ? 30 : dmarcPolicy === 'quarantine' ? 24 : 10) : 0,
      maxPoints: 30,
      fix: `Add TXT record on _dmarc: v=DMARC1; p=quarantine; rua=mailto:security@${domain}`,
    },
    {
      id: 'caa',
      label: 'CAA Certificate Authority Lock',
      passed: caaRecords.length > 0,
      detail: caaRecords.length > 0 ? caaRecords.join(' | ') : 'No CAA record; any CA can issue TLS certs for this domain.',
      points: caaRecords.length > 0 ? 20 : 0,
      maxPoints: 20,
      fix: `Add CAA record: 0 issue "letsencrypt.org"`,
    },
    {
      id: 'mx',
      label: 'MX Mail Infrastructure',
      passed: mxRecords.length > 0,
      detail: mxRecords.length > 0 ? mxRecords.slice(0, 3).join(', ') : 'No MX records advertised.',
      points: mxRecords.length > 0 ? 15 : 0,
      maxPoints: 15,
      fix: 'Configure primary and backup MX records with TLS-capable mail provider.',
    },
    {
      id: 'dnssec',
      label: 'DNSSEC Cryptographic Signing',
      passed: Boolean(dnssec),
      detail: dnssec ? 'AD (Authenticated Data) flag verified by resolver.' : 'DNSSEC not enabled on this zone.',
      points: dnssec ? 10 : 0,
      maxPoints: 10,
      fix: 'Enable DNSSEC at your registrar / DNS provider (e.g., Cloudflare 1-click DNSSEC).',
    },
  ];

  const score = checks.reduce((sum, c) => sum + c.points, 0);
  const grade =
    score >= 90 ? 'A+' :
    score >= 80 ? 'A' :
    score >= 65 ? 'B' :
    score >= 50 ? 'C' :
    score >= 30 ? 'D' : 'F';

  return {
    domain,
    score,
    grade,
    aRecords,
    aaaaRecords,
    checks,
  };
}

async function queryDoh(name, type) {
  const url = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
  if (!res.ok) throw new Error(`DNS query failed (${res.status})`);
  return res.json();
}

function stripTxtQuotes(val) {
  return (val || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '');
}

export async function scanLiveDomain(rawDomain) {
  const domain = normalizeDomainInput(rawDomain);
  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) {
    throw new Error('Enter a valid domain name (e.g. github.com or cloudflare.com).');
  }

  const [txtRes, dmarcRes, caaRes, mxRes, aRes, aaaaRes] = await Promise.all([
    queryDoh(domain, 'TXT'),
    queryDoh(`_dmarc.${domain}`, 'TXT'),
    queryDoh(domain, 'CAA'),
    queryDoh(domain, 'MX'),
    queryDoh(domain, 'A'),
    queryDoh(domain, 'AAAA'),
  ]);

  const extractData = (res, typeNum) =>
    (res?.Answer || [])
      .filter((a) => !typeNum || a.type === typeNum)
      .map((a) => stripTxtQuotes(a.data));

  return evaluateDomainPosture({
    domain,
    txtRecords: extractData(txtRes, 16),
    dmarcRecords: extractData(dmarcRes, 16),
    caaRecords: extractData(caaRes, 257),
    mxRecords: extractData(mxRes, 15),
    aRecords: extractData(aRes, 1),
    aaaaRecords: extractData(aaaaRes, 28),
    dnssec: Boolean(aRes?.AD || txtRes?.AD),
  });
}
