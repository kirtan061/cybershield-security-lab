import assert from 'node:assert/strict';
import test from 'node:test';
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  analyzePasswordEntropy,
  auditSecurityHeaders,
  computeDigest,
  decodeJwt,
  evaluateDomainPosture,
  generatePassphrase,
  generateSecurePassword,
  inspectUrlSecurity,
  normalizeDomainInput,
  signJwtHs256,
  transformEncoding,
  verifyJwtHs256,
} from './security.js';

test('signs and verifies HS256 JWT round-trip and inspects timestamps', async () => {
  const token = await signJwtHs256(
    { alg: 'HS256', typ: 'JWT' },
    { sub: 'user_104', role: 'admin', exp: 2000000000 },
    'super-secret-key',
  );
  const decoded = decodeJwt(token, 1700000000);
  assert.equal(decoded.valid, true);
  assert.equal(decoded.payload.role, 'admin');
  assert.equal(decoded.timestamps.length, 1);

  const okVerify = await verifyJwtHs256(token, 'super-secret-key');
  assert.equal(okVerify.verified, true);

  const badVerify = await verifyJwtHs256(token, 'wrong-secret');
  assert.equal(badVerify.verified, false);
});

test('encrypts and decrypts payloads with AES-256-GCM + PBKDF2', async () => {
  const secretMsg = 'DATABASE_URL=postgres://passdrive@localhost:5432/passdrive';
  const envelope = await aesGcmEncrypt(secretMsg, 'master-passphrase-2026');
  assert.ok(envelope.startsWith('cs1.'));

  const recovered = await aesGcmDecrypt(envelope, 'master-passphrase-2026');
  assert.equal(recovered, secretMsg);

  await assert.rejects(() => aesGcmDecrypt(envelope, 'wrong-passphrase'));
});

test('audits password entropy and generates CSPRNG password & passphrase', () => {
  const weak = analyzePasswordEntropy('admin1234');
  assert.ok(['Critical', 'Weak'].includes(weak.label));
  assert.equal(weak.checks.noWeakSeq, false);

  const generated = generateSecurePassword(20, true);
  assert.equal(generated.length, 20);
  assert.ok(analyzePasswordEntropy(generated).bits >= 80);

  const phrase = generatePassphrase(5, '-', true);
  assert.equal(phrase.split('-').length, 5);
});

test('computes real SHA-256 digest and grades HTTP security headers + Nginx export', async () => {
  const digest = await computeDigest('SHA-256', 'passdrive');
  assert.equal(digest.length, 64);

  const resF = auditSecurityHeaders('Server: nginx\nContent-Type: text/html');
  assert.equal(resF.grade, 'F');
  assert.ok(resF.missingNginxSnippet.includes('Strict-Transport-Security'));
});

test('inspects URL phishing/XSS risks, strips tracking params, and encodes safely', () => {
  const xss = inspectUrlSecurity('javascript:alert(1)');
  assert.equal(xss.valid, false);
  assert.ok(xss.risks[0].text.includes('javascript'));

  const tracked = inspectUrlSecurity('http://admin@192.168.1.10/login?utm_source=x&fbclid=y&next=/home');
  assert.equal(tracked.valid, true);
  assert.equal(tracked.strippedCount, 2);
  assert.ok(tracked.risks.length >= 3);
  assert.ok(!tracked.sanitizedUrl.includes('utm_source'));

  assert.equal(transformEncoding('html_esc', '<script>"hi"</script>'), '&lt;script&gt;&quot;hi&quot;&lt;/script&gt;');
  assert.equal(transformEncoding('b64_dec', transformEncoding('b64_enc', 'PassDrive 2026')), 'PassDrive 2026');
});

test('normalizes domains and evaluates DNS security posture score accurately', () => {
  assert.equal(normalizeDomainInput('https://GitHub.com/kirtan061'), 'github.com');

  const strong = evaluateDomainPosture({
    domain: 'example.com',
    txtRecords: ['v=spf1 include:_spf.google.com -all'],
    dmarcRecords: ['v=DMARC1; p=reject; rua=mailto:sec@example.com'],
    caaRecords: ['0 issue "letsencrypt.org"'],
    mxRecords: ['10 mx.example.com.'],
    aRecords: ['93.184.216.34'],
    dnssec: true,
  });
  assert.equal(strong.score, 100);
  assert.equal(strong.grade, 'A+');

  const weak = evaluateDomainPosture({
    domain: 'insecure.example',
    txtRecords: [],
    dmarcRecords: [],
    caaRecords: [],
    mxRecords: [],
    dnssec: false,
  });
  assert.equal(weak.score, 0);
  assert.equal(weak.grade, 'F');
});
