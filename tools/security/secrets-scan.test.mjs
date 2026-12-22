// Self-test of the secrets scanner on known-bad and known-good input (lesson 12: test a check on a bad input before
// trusting it). Run: node --test tools/security/*.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { redact, scanLine } from './secrets-scan.mjs';

// Built at runtime so this file itself never contains a scanner-shaped secret.
const fakeGhp = 'ghp_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';
const fakeStripeLive = 'sk_' + 'live_' + 'Zx9Yw8Vu7Ts6Rq5Po4Nm3Lk2';
const fakeKey = '-----BEGIN ' + 'RSA PRIVATE KEY-----';

test('flags provider tokens and private keys in product code', () => {
  assert.deepEqual(scanLine(`const t = "${fakeGhp}";`, 'apps/api/src/x.ts').map((h) => [h.rule, h.allowed]), [['github-pat', false]]);
  assert.equal(scanLine(`key=${fakeStripeLive}`, 'deploy/prod/env').find((h) => h.rule === 'stripe-live-key')?.allowed, false);
  assert.equal(scanLine(fakeKey, 'deploy/prod/key.pem')[0]?.allowed, false);
});

test('a live key is not excused by living under test/', () => {
  assert.equal(scanLine(fakeStripeLive, 'apps/api/test/x.test.ts').find((h) => h.rule === 'stripe-live-key')?.allowed, false);
});

test('high-entropy generic assignments are flagged, placeholders are not', () => {
  assert.equal(scanLine(`client_secret: "Qm9vX3Rva2VuXzJrM3Ixc2VjcmV0"`, 'deploy/helm/values.yaml')[0]?.allowed, false);
  assert.deepEqual(scanLine(`password = "changeme-changeme-changeme"`, 'deploy/helm/values.yaml'), []);
});

test('redaction never reveals more than 4 characters', () => {
  assert.equal(redact(fakeGhp), 'ghp_…(40 chars)');
});
