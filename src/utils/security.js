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
    case 'hex_dec': {
      const cleaned = text.replace(/\s+/g, '');
      if (!cleaned) return '';
      if (cleaned.length % 2 !== 0 || /[^0-9a-f]/i.test(cleaned)) {
        throw new Error('Invalid hex byte sequence.');
      }
      const bytes = new Uint8Array(cleaned.length / 2);
      for (let i = 0; i < cleaned.length; i += 2) {
        bytes[i / 2] = parseInt(cleaned.slice(i, i + 2), 16);
      }
      return decoder.decode(bytes);
    }
    case 'json_pretty':
      return JSON.stringify(JSON.parse(text), null, 2);
    case 'upper':
      return text.toUpperCase();
    case 'lower':
      return text.toLowerCase();
    default:
      return text;
  }
}

export async function runTransformPipeline(input, steps = []) {
  let current = input ?? '';
  const trace = [];
  for (const step of steps) {
    try {
      if (step.op === 'sha256') {
        current = await computeDigest('SHA-256', current);
      } else {
        current = transformEncoding(step.op, current);
      }
      trace.push({ id: step.id, op: step.op, ok: true, output: current });
    } catch (err) {
      trace.push({ id: step.id, op: step.op, ok: false, error: err.message });
      return { ok: false, finalOutput: current, error: err.message, trace };
    }
  }
  return { ok: true, finalOutput: current, error: '', trace };
}

export function normalizeDomainInput(raw) {
  let value = (raw || '').trim().toLowerCase();
  value = value.replace(/^https?:\/\//, '');
  value = value.split('/')[0].split(':')[0].replace(/^\*\./, '');
  return value;
}

export function parseRdapPayload(rdap) {
  if (!rdap || typeof rdap !== 'object') return null;

  let registrar = '';
  if (Array.isArray(rdap.entities)) {
    const regEntity = rdap.entities.find((ent) => Array.isArray(ent.roles) && ent.roles.includes('registrar'));
    const vcard = regEntity?.vcardArray?.[1];
    if (Array.isArray(vcard)) {
      const fnEntry = vcard.find((row) => row[0] === 'fn');
      if (fnEntry?.[3]) registrar = String(fnEntry[3]);
    }
  }

  let createdAt = null;
  let expiresAt = null;
  if (Array.isArray(rdap.events)) {
    const regEvt = rdap.events.find((e) => e.eventAction === 'registration');
    const expEvt = rdap.events.find((e) => e.eventAction === 'expiration');
    createdAt = regEvt?.eventDate || null;
    expiresAt = expEvt?.eventDate || null;
  }

  let daysUntilExpiry = null;
  if (expiresAt) {
    const ms = new Date(expiresAt).getTime() - Date.now();
    if (!Number.isNaN(ms)) {
      daysUntilExpiry = Math.round(ms / 86400000);
    }
  }

  const statuses = Array.isArray(rdap.status) ? rdap.status : [];
  const transferLocked = statuses.some((s) => /transfer\s*prohibited/i.test(s));
  const nameservers = Array.isArray(rdap.nameservers)
    ? rdap.nameservers.map((ns) => ns.ldhName).filter(Boolean).slice(0, 4)
    : [];

  return {
    registrar: registrar || 'Disclosed by Registry',
    createdAt,
    expiresAt,
    daysUntilExpiry,
    transferLocked,
    statuses,
    nameservers,
  };
}

export function evaluateDomainPosture({
  domain,
  txtRecords = [],
  dmarcRecords = [],
  mtaStsRecords = [],
  tlsRptRecords = [],
  dkimSelectors = [],
  caaRecords = [],
  mxRecords = [],
  nsRecords = [],
  aRecords = [],
  aaaaRecords = [],
  dnssec = false,
  rdap = null,
  geo = null,
}) {
  const spf = txtRecords.find((r) => /v=spf1\b/i.test(r)) || null;
  const dmarc = dmarcRecords.find((r) => /v=dmarc1\b/i.test(r)) || null;
  const mtaSts = mtaStsRecords.find((r) => /v=STSv1\b/i.test(r)) || null;
  const tlsRpt = tlsRptRecords.find((r) => /v=TLSRPTv1\b/i.test(r)) || null;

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
      fix: 'Add TXT record on @: v=spf1 include:_spf.google.com ~all',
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
      fix: 'Add CAA record: 0 issue "letsencrypt.org"',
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

  const emailDefense = Math.min(
    100,
    Math.round(
      ((checks[0].points + checks[1].points) / 55) * 80 +
      (mtaSts ? 10 : 0) +
      (dkimSelectors.length > 0 ? 10 : 0),
    ),
  );
  const tlsCaLock = caaRecords.length > 0 ? (mtaSts || tlsRpt ? 100 : 85) : 15;
  const zoneIntegrity = dnssec ? 100 : nsRecords.length >= 2 ? 40 : 15;
  const edgeResilience = Math.min(
    100,
    (aRecords.length > 0 ? 45 : 0) +
    (aaaaRecords.length > 0 ? 35 : 0) +
    (aRecords.length > 1 || nsRecords.length >= 2 ? 20 : 0),
  );
  const lifecycleLock = rdap
    ? Math.min(100, (rdap.transferLocked ? 65 : 25) + (rdap.daysUntilExpiry > 60 ? 35 : 15))
    : 50;

  const radar = [
    { key: 'email', label: 'Email Auth', score: emailDefense },
    { key: 'tls', label: 'CA / TLS', score: tlsCaLock },
    { key: 'dnssec', label: 'DNSSEC', score: zoneIntegrity },
    { key: 'edge', label: 'Edge Stack', score: edgeResilience },
    { key: 'rdap', label: 'Registrar', score: lifecycleLock },
  ];

  const extendedSignals = [
    { label: 'MTA-STS', present: Boolean(mtaSts), value: mtaSts || 'Not advertised' },
    { label: 'TLS-RPT', present: Boolean(tlsRpt), value: tlsRpt || 'Not advertised' },
    {
      label: 'DKIM Probes',
      present: dkimSelectors.length > 0,
      value: dkimSelectors.length > 0 ? `Detected (${dkimSelectors.join(', ')})` : 'No common selector hit',
    },
    {
      label: 'Nameservers',
      present: nsRecords.length > 0,
      value: nsRecords.slice(0, 3).join(', ') || 'None resolved',
    },
  ];

  return {
    domain,
    score,
    grade,
    aRecords,
    aaaaRecords,
    nsRecords,
    mtaSts,
    tlsRpt,
    dkimSelectors,
    rdap,
    geo,
    radar,
    extendedSignals,
    checks,
  };
}

async function queryDoh(name, type) {
  const url = `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${encodeURIComponent(type)}`;
  const res = await fetch(url, { headers: { Accept: 'application/dns-json' } });
  if (!res.ok) throw new Error(`DNS query failed (${res.status})`);
  return res.json();
}

async function fetchJsonWithTimeout(url, timeoutMs = 4500) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function stripTxtQuotes(val) {
  return (val || '').replace(/^"|"$/g, '').replace(/"\s*"/g, '');
}

export async function scanLiveDomain(rawDomain) {
  const domain = normalizeDomainInput(rawDomain);
  if (!domain || !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) {
    throw new Error('Enter a valid domain name (e.g. github.com or cloudflare.com).');
  }

  const rdapUrl = domain.endsWith('.com')
    ? `https://rdap.verisign.com/com/v1/domain/${encodeURIComponent(domain)}`
    : domain.endsWith('.net')
      ? `https://rdap.verisign.com/net/v1/domain/${encodeURIComponent(domain)}`
      : `https://rdap.org/domain/${encodeURIComponent(domain)}`;

  const [
    txtRes,
    dmarcRes,
    mtaStsRes,
    tlsRptRes,
    caaRes,
    mxRes,
    nsRes,
    aRes,
    aaaaRes,
    dkimGoogle,
    dkimMs,
    dkimDefault,
    rdapRaw,
  ] = await Promise.all([
    queryDoh(domain, 'TXT'),
    queryDoh(`_dmarc.${domain}`, 'TXT'),
    queryDoh(`_mta-sts.${domain}`, 'TXT').catch(() => null),
    queryDoh(`_smtp._tls.${domain}`, 'TXT').catch(() => null),
    queryDoh(domain, 'CAA'),
    queryDoh(domain, 'MX'),
    queryDoh(domain, 'NS').catch(() => null),
    queryDoh(domain, 'A'),
    queryDoh(domain, 'AAAA'),
    queryDoh(`google._domainkey.${domain}`, 'TXT').catch(() => null),
    queryDoh(`selector1._domainkey.${domain}`, 'CNAME').catch(() => null),
    queryDoh(`default._domainkey.${domain}`, 'TXT').catch(() => null),
    fetchJsonWithTimeout(rdapUrl, 6000),
  ]);

  const extractData = (res, typeNum) =>
    (res?.Answer || [])
      .filter((a) => !typeNum || a.type === typeNum)
      .map((a) => stripTxtQuotes(a.data));

  const aRecords = extractData(aRes, 1);
  let geo = null;
  if (aRecords[0]) {
    const geoJson = await fetchJsonWithTimeout(`https://ipwho.is/${encodeURIComponent(aRecords[0])}`, 3800);
    if (geoJson && geoJson.success !== false) {
      geo = {
        ip: aRecords[0],
        asn: geoJson.connection?.asn ? `AS${geoJson.connection.asn}` : '',
        org: geoJson.connection?.org || geoJson.connection?.isp || '',
        country: geoJson.country || '',
        city: geoJson.city || '',
      };
    }
  }

  const dkimSelectors = [];
  if ((dkimGoogle?.Answer || []).length > 0) dkimSelectors.push('google');
  if ((dkimMs?.Answer || []).length > 0) dkimSelectors.push('selector1');
  if ((dkimDefault?.Answer || []).length > 0) dkimSelectors.push('default');

  return evaluateDomainPosture({
    domain,
    txtRecords: extractData(txtRes, 16),
    dmarcRecords: extractData(dmarcRes, 16),
    mtaStsRecords: extractData(mtaStsRes, 16),
    tlsRptRecords: extractData(tlsRptRes, 16),
    dkimSelectors,
    caaRecords: extractData(caaRes, 257),
    mxRecords: extractData(mxRes, 15),
    nsRecords: extractData(nsRes, 2),
    aRecords,
    aaaaRecords: extractData(aaaaRes, 28),
    dnssec: Boolean(aRes?.AD || txtRes?.AD),
    rdap: parseRdapPayload(rdapRaw),
    geo,
  });
}

export function buildDomainMarkdownReport(report) {
  if (!report) return '';
  const lines = [
    `# CyberShield Attack Surface Audit — ${report.domain}`,
    `Score: **${report.score}/100 (Grade ${report.grade})**`,
    '',
    '## Core Posture Checks',
    ...report.checks.map(
      (c) => `- [${c.passed ? 'x' : ' '}] **${c.label}** (${c.points}/${c.maxPoints} pts): ${c.detail}`,
    ),
  ];
  if (report.geo) {
    lines.push('', '## Edge Network & GeoIP', `- IPv4: ${report.geo.ip} (${report.geo.asn} ${report.geo.org}, ${report.geo.city}, ${report.geo.country})`);
  }
  if (report.rdap) {
    lines.push('', '## Registrar Telemetry (RDAP)', `- Registrar: ${report.rdap.registrar}`, `- Transfer Lock: ${report.rdap.transferLocked ? 'Protected' : 'Check registrar'}`, `- Expiry: ${report.rdap.expiresAt || 'N/A'}`);
  }
  return lines.join('\n');
}

export function parseDependencyManifest(rawText, defaultEcosystem = 'npm') {
  const input = (rawText || '').trim();
  if (!input) return [];

  const deps = [];
  const seen = new Set();
  const pushDep = (name, version, ecosystem) => {
    const cleanName = (name || '').trim();
    const cleanVer = (version || '').trim().replace(/^[\^~>=<=\s]+/, '').split(/\s+/)[0];
    if (!cleanName || !cleanVer || /^(\*|latest|workspace:|file:|git\+|https?:)/i.test(cleanVer)) return;
    const key = `${ecosystem}:${cleanName}:${cleanVer}`;
    if (!seen.has(key)) {
      seen.add(key);
      deps.push({ name: cleanName, version: cleanVer, ecosystem });
    }
  };

  if (input.startsWith('{')) {
    try {
      const pkg = JSON.parse(input);
      ['dependencies', 'devDependencies', 'peerDependencies'].forEach((section) => {
        if (pkg[section] && typeof pkg[section] === 'object') {
          Object.entries(pkg[section]).forEach(([name, ver]) => {
            if (typeof ver === 'string') pushDep(name, ver, 'npm');
          });
        }
      });
      return deps;
    } catch {
      // Fall through to line-based parser
    }
  }

  input.split(/\r?\n/).forEach((line) => {
    const cleanLine = line.split('#')[0].trim();
    if (!cleanLine || cleanLine.startsWith('-')) return;
    if (cleanLine.includes('==') || cleanLine.includes('~=') || cleanLine.includes('>=')) {
      const m = cleanLine.match(/^([a-zA-Z0-9._-]+)\s*(?:==|~=|>=)\s*([0-9a-zA-Z._-]+)/);
      if (m) pushDep(m[1], m[2], 'PyPI');
      return;
    }
    const atMatch = cleanLine.match(/^(@?[a-zA-Z0-9._/-]+)@([0-9][^\s]*)$/);
    if (atMatch) {
      pushDep(atMatch[1], atMatch[2], defaultEcosystem);
    }
  });

  return deps;
}

export function extractOsvFixVersion(vuln, pkgName) {
  if (!vuln?.affected) return null;
  for (const aff of vuln.affected) {
    if (pkgName && aff.package?.name && aff.package.name.toLowerCase() !== pkgName.toLowerCase()) continue;
    for (const range of aff.ranges || []) {
      for (const evt of range.events || []) {
        if (evt.fixed) return evt.fixed;
      }
    }
  }
  return null;
}

export function extractOsvSeverity(vuln) {
  const dbSev = vuln?.database_specific?.severity;
  if (dbSev) return String(dbSev).toUpperCase();
  const cvss = vuln?.severity?.[0]?.score;
  if (typeof cvss === 'string' && cvss.startsWith('CVSS:')) return 'HIGH';
  return 'MEDIUM';
}

export async function scanDependenciesOsv(deps) {
  const slice = (deps || []).slice(0, 35);
  if (slice.length === 0) throw new Error('No valid pinned package@version entries found to scan.');

  const batchRes = await fetch('https://api.osv.dev/v1/querybatch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      queries: slice.map((d) => ({
        package: { name: d.name, ecosystem: d.ecosystem },
        version: d.version,
      })),
    }),
  });
  if (!batchRes.ok) throw new Error(`OSV query failed (${batchRes.status})`);
  const batchData = await batchRes.json();
  const results = batchData?.results || [];

  const uniqueVulnIds = new Set();
  const depVulnPairs = [];
  results.forEach((entry, idx) => {
    const dep = slice[idx];
    const vulns = entry?.vulns || [];
    vulns.slice(0, 4).forEach((v) => {
      uniqueVulnIds.add(v.id);
      depVulnPairs.push({ dep, id: v.id });
    });
  });

  const detailMap = new Map();
  const idsToFetch = Array.from(uniqueVulnIds).slice(0, 18);
  await Promise.allSettled(
    idsToFetch.map(async (id) => {
      const r = await fetch(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`);
      if (r.ok) {
        detailMap.set(id, await r.json());
      }
    }),
  );

  const items = depVulnPairs
    .filter((p) => detailMap.has(p.id) || uniqueVulnIds.has(p.id))
    .map(({ dep, id }) => {
      const full = detailMap.get(id);
      const cveAlias = (full?.aliases || []).find((a) => a.startsWith('CVE-')) || null;
      return {
        package: dep.name,
        version: dep.version,
        ecosystem: dep.ecosystem,
        id,
        cve: cveAlias,
        severity: extractOsvSeverity(full),
        summary: full?.summary || full?.details?.slice(0, 160) || 'Known vulnerability reported in OSV advisory database.',
        fixedVersion: extractOsvFixVersion(full, dep.name),
        url: `https://osv.dev/vulnerability/${id}`,
      };
    });

  const vulnerablePackages = new Set(items.map((i) => `${i.ecosystem}:${i.package}`));
  return {
    totalDeps: slice.length,
    vulnerableDeps: vulnerablePackages.size,
    totalVulns: items.length,
    cleanDeps: slice.filter((d) => !vulnerablePackages.has(`${d.ecosystem}:${d.name}`)),
    items,
  };
}

export async function computeSha1Hex(text) {
  const bytes = new TextEncoder().encode(text || '');
  const buf = await globalThis.crypto.subtle.digest('SHA-1', bytes);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
    .toUpperCase();
}

export function matchHibpSuffixRange(sha1UpperHex, rangeBody) {
  const suffix = sha1UpperHex.slice(5).toUpperCase();
  const lines = (rangeBody || '').split(/\r?\n/);
  for (const line of lines) {
    const [cand, countStr] = line.trim().split(':');
    if (cand && cand.toUpperCase() === suffix) {
      return Number.parseInt(countStr || '0', 10) || 0;
    }
  }
  return 0;
}

export async function checkPasswordBreach(password) {
  if (!password) throw new Error('Enter a password first.');
  const sha1 = await computeSha1Hex(password);
  const prefix = sha1.slice(0, 5);
  const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`);
  if (!res.ok) throw new Error(`HIBP lookup failed (${res.status})`);
  const body = await res.text();
  return {
    prefix,
    breachCount: matchHibpSuffixRange(sha1, body),
  };
}
