import assert from 'node:assert/strict';
import test from 'node:test';
import {
  analyzePasswordEntropy,
  auditSecurityHeaders,
  computeDigest,
  decodeJwt,
  generateSecurePassword,
  verifyJwtHs256,
} from './security.js';

const SAMPLE_HS256_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMDQ2Iiwicm9sZSI6ImFkbWluIiwiZXhwIjoyMDAwMDAwMDAwfQ.' +
  'pB6wS2X4hX_z3V5wX8n9Q_c2z7l4Z1Q9G7yY7b5U2kQ';

test('decodes valid JWT and flags alg:none attack token', () => {
  const decoded = decodeJwt(SAMPLE_HS256_JWT, 1700000000);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.payload.role, 'admin');
  assert.equal(decoded.warnings.length, 0);

  const noneToken =
    'eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIxIiwiYWRtaW4iOnRydWV9.';
  const noneDecoded = decodeJwt(noneToken, 1700000000);
  assert.equal(noneDecoded.valid, true);
  assert.ok(noneDecoded.warnings.some((w) => w.text.includes('"none"')));
});

test('computes real SHA-256 digest and verifies HS256 JWT handling', async () => {
  const digest = await computeDigest('SHA-256', 'passdrive');
  assert.equal(digest.length, 64);

  const badVerify = await verifyJwtHs256(SAMPLE_HS256_JWT, 'wrong-secret');
  assert.equal(badVerify.verified, false);
});

test('audits password entropy and generates CSPRNG password', () => {
  const weak = analyzePasswordEntropy('admin1234');
  assert.ok(['Critical', 'Weak'].includes(weak.label));
  assert.ok(weak.issues.length >= 2);

  const generated = generateSecurePassword(20, true);
  assert.equal(generated.length, 20);
  const strong = analyzePasswordEntropy(generated);
  assert.ok(strong.bits >= 80);
});

test('grades hardened HTTP security headers as A+ and weak headers as F', () => {
  const hardened = [
    'Strict-Transport-Security: max-age=31536000; includeSubDomains',
    "Content-Security-Policy: default-src 'self'",
    'X-Content-Type-Options: nosniff',
    'X-Frame-Options: DENY',
    'Referrer-Policy: strict-origin-when-cross-origin',
    'Permissions-Policy: geolocation=()',
  ].join('\n');
  const resA = auditSecurityHeaders(hardened);
  assert.equal(resA.grade, 'A+');
  assert.equal(resA.score, 100);

  const resF = auditSecurityHeaders('Server: nginx\nContent-Type: text/html');
  assert.equal(resF.grade, 'F');
  assert.equal(resF.score, 0);
});
