// node --test tools/trust/*.test.mjs   (WP-109; not run by CI's turbo pipeline, see the PR)
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import assert from 'node:assert/strict';
import { canonicalJson, keyId, verifyReceipt } from './verify-receipt.mjs';
import { summarize, summaryMarkdown } from './summarize.mjs';

function signed() {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const pem = publicKey.export({ format: 'pem', type: 'spki' }).toString();
  const body = {
    version: 'cvecatcher.deletion-receipt/v1', receiptId: 'rcpt_000000000000000000000001', kind: 'workspace', subjectId: 't-1', subjectHash: 'a'.repeat(64),
    requestedAt: '2026-11-23T00:00:00.000Z', completedAt: '2026-11-30T00:00:00.000Z',
    deleted: [{ table: 'findings', rows: 3, status: 'deleted' }], external: [], retained: [{ table: 'audit_log', rows: 2, because: 'law', for: '1 year' }], statements: ['x'],
  };
  const signature = sign(null, Buffer.from(canonicalJson(body)), privateKey).toString('base64url');
  return { pem, receipt: { body, signature, keyId: keyId(pem), algorithm: 'Ed25519' } };
}

test('a valid receipt verifies; altered or foreign-key receipts do not', () => {
  const { pem, receipt } = signed();
  assert.deepEqual(verifyReceipt(receipt, pem), { ok: true });
  assert.equal(verifyReceipt({ ...receipt, body: { ...receipt.body, deleted: [] } }, pem).ok, false);
  const other = generateKeyPairSync('ed25519').publicKey.export({ format: 'pem', type: 'spki' }).toString();
  assert.match(verifyReceipt(receipt, other).reason, /different key/);
});

test('canonical JSON sorts keys and drops undefined (matches @cvecatcher/contracts canonicalJson)', () => {
  assert.equal(canonicalJson({ b: 1, a: [2, { d: undefined, c: 'x' }] }), '{"a":[2,{"c":"x"}],"b":1}');
});

test('the CLI exits 0 for valid and 1 for invalid receipts', () => {
  const { pem, receipt } = signed();
  const dir = mkdtempSync(join(tmpdir(), 'vc-receipt-'));
  writeFileSync(join(dir, 'r.json'), JSON.stringify(receipt));
  writeFileSync(join(dir, 'bad.json'), JSON.stringify({ ...receipt, body: { ...receipt.body, subjectId: 't-2' } }));
  writeFileSync(join(dir, 'k.pem'), pem);
  const script = fileURLToPath(new URL('./verify-receipt.mjs', import.meta.url));
  const ok = spawnSync(process.execPath, [script, join(dir, 'r.json'), join(dir, 'k.pem')], { encoding: 'utf8' });
  assert.equal(ok.status, 0, ok.stderr);
  assert.match(ok.stdout, /VALID receipt rcpt_/);
  assert.equal(spawnSync(process.execPath, [script, join(dir, 'bad.json'), join(dir, 'k.pem')]).status, 1);
  assert.equal(spawnSync(process.execPath, [script]).status, 2);
});

test('summarize dedupes findings, counts tiers and fixes, and keeps no absolute paths', () => {
  const f = (id, tier, fix) => ({ advisoryId: id, aliases: [], priority: { tier }, kev: false, asset: { name: 'lodash', version: '4.17.20', ecosystem: 'npm', direct: true, manifestPath: 'apps/web/package.json' }, fix: fix ? { targetVersion: fix } : null });
  const s = summarize({ target: '/home/me/repo', generatedAt: 'T', sourceRevision: 'abc', components: 10, findings: [f('GHSA-1', 'high', '4.17.21'), f('GHSA-1', 'high', '4.17.21'), f('GHSA-2', 'critical', null)], gaps: [{}] });
  assert.equal(s.openVulnerabilities, 2);
  assert.deepEqual(s.byTier, { critical: 1, high: 1, medium: 0, low: 0 });
  assert.equal(s.withFix, 1);
  assert.equal(s.open[0].advisory, 'GHSA-2');
  assert.doesNotMatch(JSON.stringify(s), /\/home\/me/);
  assert.match(summaryMarkdown(s), /2 open/);
});

test('self-scan --dry-run prints the CLI command', () => {
  const script = fileURLToPath(new URL('./self-scan.mjs', import.meta.url));
  const r = spawnSync(process.execPath, [script, '--dry-run'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /pnpm --filter @cvecatcher\/cli scan .* --sbom-out .*sbom\.cdx\.json/);
});
