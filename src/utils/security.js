const WEAK_SEQUENCES = ['1234', '2345', '3456', 'abcd', 'qwer', 'asdf', 'password', 'admin', 'passdrive'];

function base64UrlToBytes(input) {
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

function bytesToBase64Url(bytes) {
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

export function decodeJwt(token, nowSeconds = Math.floor(Date.now() / 1000)) {
  const trimmed = (token || '').trim();
  const parts = trimmed.split('.');
  if (parts.length !== 3) {
    return { valid: false, error: 'JWT must have 3 dot-separated segments (header.payload.signature).', warnings: [] };
  }

  try {
    const decoder = new TextDecoder();
    const header = JSON.parse(decoder.decode(base64UrlToBytes(parts[0])));
    const payload = JSON.parse(decoder.decode(base64UrlToBytes(parts[1])));
    const warnings = [];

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

    return {
      valid: true,
      header,
      payload,
      signature: parts[2],
      signingInput: `${parts[0]}.${parts[1]}`,
      warnings,
    };
  } catch (err) {
    return { valid: false, error: `Malformed JWT encoding: ${err.message}`, warnings: [] };
  }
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
    return { bits: 0, poolSize: 0, label: 'Empty', crackTime: 'Instant', issues: ['Enter a password to audit.'] };
  }

  let poolSize = 0;
  if (/[a-z]/.test(value)) poolSize += 26;
  if (/[A-Z]/.test(value)) poolSize += 26;
  if (/\d/.test(value)) poolSize += 10;
  if (/[^a-zA-Z0-9]/.test(value)) poolSize += 32;

  const bits = Math.round(value.length * Math.log2(Math.max(1, poolSize)));
  const issues = [];

  if (value.length < 12) issues.push('Use at least 12 characters to resist offline GPU cracking.');
  if (/(.)\1{2,}/.test(value)) issues.push('Avoid 3+ repeated consecutive characters.');
  const lower = value.toLowerCase();
  if (WEAK_SEQUENCES.some((seq) => lower.includes(seq))) {
    issues.push('Contains predictable keyboard or dictionary sequence.');
  }

  const effectiveBits = Math.max(0, bits - issues.length * 10);
  const guessesPerSec = 1e10; // ~10B/sec GPU hash benchmark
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

  return { bits: effectiveBits, rawBits: bits, poolSize, label, crackTime, issues };
}

export function generateSecurePassword(length = 18, includeSymbols = true) {
  const base = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const charset = includeSymbols ? `${base}!@#$%^&*-_=+?` : base;
  const maxValid = 256 - (256 % charset.length);
  let out = '';
  while (out.length < length) {
    const buf = new Uint8Array(length * 2);
    globalThis.crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && out.length < length; i += 1) {
      if (buf[i] < maxValid) {
        out += charset[buf[i] % charset.length];
      }
    }
  }
  return out;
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

const REQUIRED_SECURITY_HEADERS = [
  {
    name: 'strict-transport-security',
    label: 'Strict-Transport-Security',
    points: 22,
    recommendation: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
  },
  {
    name: 'content-security-policy',
    label: 'Content-Security-Policy',
    points: 26,
    recommendation: "Content-Security-Policy: default-src 'self'; object-src 'none'",
  },
  {
    name: 'x-content-type-options',
    label: 'X-Content-Type-Options',
    points: 14,
    recommendation: 'X-Content-Type-Options: nosniff',
  },
  {
    name: 'x-frame-options',
    label: 'X-Frame-Options',
    points: 14,
    recommendation: 'X-Frame-Options: DENY',
  },
  {
    name: 'referrer-policy',
    label: 'Referrer-Policy',
    points: 12,
    recommendation: 'Referrer-Policy: strict-origin-when-cross-origin',
  },
  {
    name: 'permissions-policy',
    label: 'Permissions-Policy',
    points: 12,
    recommendation: 'Permissions-Policy: geolocation=(), microphone=(), camera=()',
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
    };
  });

  const grade =
    score >= 95 ? 'A+' :
    score >= 82 ? 'A' :
    score >= 68 ? 'B' :
    score >= 50 ? 'C' :
    score >= 30 ? 'D' : 'F';

  return { score, grade, checks };
}
