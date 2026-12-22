// Tests for tools/support-matrix.mjs. Run: node --test tools/support-matrix.test.mjs
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  computeMatrix, loadInputs, parseCdxgenExcluded, parseGoldenCase, parseLockfileEditors, parseReaderFirst,
  parseReaderLockfiles, renderMarkdown,
} from './support-matrix.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT = join(ROOT, 'tools', 'support-matrix.mjs');

const info = (o) => ({ label: o.label ?? 'x', renovateManagers: [], supportTier: 1, ...o });

/** Minimal inputs: one ecosystem per behaviour under test. */
function inputs(cases) {
  return {
    ecosystemInfo: {
      cargo: info({ label: 'crates.io', manifests: /(^|\/)Cargo\.lock$/, renovateManagers: ['cargo'], supportTier: 1 }),
      composer: info({ label: 'Packagist', manifests: /(^|\/)composer\.lock$/, renovateManagers: ['composer'], supportTier: 1 }),
      hackage: info({ label: 'Hackage', manifests: /(^|\/)(cabal\.project(\.[^/]+)?\.freeze|stack\.yaml\.lock)$/, supportTier: 2 }),
      rubygems: info({ label: 'RubyGems', renovateManagers: ['bundler'], supportTier: 2 }),
      deb: info({ label: 'Debian', supportTier: 2 }),
      generic: info({ label: 'generic', supportTier: 3 }),
    },
    readerFirst: ['cargo', 'rubygems'],
    readerLockfiles: { rubygems: /(^|\/)Gemfile\.lock$/ },
    cdxgenExcluded: ['hackage'],
    lockfileEditors: [{ ecosystem: 'hackage', re: /(^|\/)cabal\.project(\.[^/]+)?\.freeze$/ }],
    baseImageBump: true,
    cases,
  };
}

const fixedCase = parseGoldenCase('rusty', {
  componentsByEcosystem: { cargo: 10 },
  rows: ['Cargo.lock | cargo | foo@1.0.0 | GHSA-aaaa | high transitive', 'Cargo.lock | cargo | bar@2.0.0 | GHSA-bbbb | low'],
  fixes: ['Cargo.lock | bar@2.0.0 | GHSA-bbbb -> none', 'Cargo.lock | foo@1.0.0 | GHSA-aaaa -> 1.0.1 (patch)'],
}, { checkFixes: true });
const detectCase = parseGoldenCase('php', {
  componentsByEcosystem: { composer: 5 },
  rows: ['sub/composer.lock | composer | a/b@1.0 | CVE-1 | medium'],
});

test('parses the declared facts out of the real sources', () => {
  const reconcile = readFileSync(join(ROOT, 'packages/inventory/src/reconcile.ts'), 'utf8');
  assert.ok(parseReaderFirst(reconcile).includes('npm'));
  const rl = parseReaderLockfiles(reconcile);
  assert.ok(rl.rubygems.test('a/Gemfile.lock'));
  assert.deepEqual(parseCdxgenExcluded("export const CDXGEN_EXCLUDED_TYPES = ['maven', 'gradle', 'go', 'haskell'] as const;"), ['maven', 'go', 'hackage']);
  const eds = parseLockfileEditors(readFileSync(join(ROOT, 'products/fix/src/remediators/lockfile-edit.ts'), 'utf8'));
  assert.equal(eds[0].ecosystem, 'hackage');
  assert.ok(eds[0].re.test('cabal.project.freeze'));
});

test('golden fixes are joined to their ecosystem via the finding row', () => {
  assert.deepEqual(fixedCase.fixes, [
    { path: 'Cargo.lock', ecosystem: 'cargo', fixed: false },
    { path: 'Cargo.lock', ecosystem: 'cargo', fixed: true },
  ]);
  assert.equal(fixedCase.checkFixes, true);
});

test('tiers come from evidence: fix verified = 1, detect only = 2, nothing = 3', () => {
  const m = computeMatrix(inputs([fixedCase, detectCase]));
  const by = Object.fromEntries(m.ecosystems.map((e) => [e.ecosystem, e]));
  assert.equal(by.cargo.computedTier, 1);
  assert.deepEqual(by.cargo.rows[0], {
    format: 'Cargo.lock', declared: true, inventory: 'reader-first', matchCases: ['rusty'], fixCases: ['rusty'], autoPr: 'Renovate (cargo)', tier: 1,
  });
  assert.equal(by.composer.computedTier, 2);
  assert.deepEqual(by.composer.rows[0].matchCases, ['php']);
  assert.equal(by.composer.inventory, 'cdxgen + reconcile');
  assert.equal(by.hackage.computedTier, 3);
  assert.equal(by.hackage.inventory, 'reader-first (no cdxgen)');
  assert.deepEqual(by.hackage.rows.map((r) => [r.format, r.autoPr]), [['cabal.project.freeze', 'lockfile-edit'], ['stack.yaml.lock', 'none']]);
  assert.deepEqual(by.rubygems.rows.map((r) => r.format), ['Gemfile.lock']); // from READER_LOCKFILES
  assert.deepEqual(by.deb.rows.map((r) => [r.format, r.inventory, r.autoPr]), [['(container image)', 'syft (image)', 'base-image-bump']]);
  assert.deepEqual(by.generic.rows.map((r) => [r.format, r.inventory, r.tier]), [['(none)', 'gap', 3]]);
});

test('a computed tier lower than declared is a warning; better than declared is a note', () => {
  const m = computeMatrix(inputs([detectCase]));
  assert.deepEqual(m.warnings, [
    'cargo: declared tier 1, evidence supports tier 3 (no golden case with findings)',
    'composer: declared tier 1, evidence supports tier 2 (no golden case with a verified fix (case.json checkFixes))',
    'hackage: declared tier 2, evidence supports tier 3 (no golden case with findings)',
    'rubygems: declared tier 2, evidence supports tier 3 (no golden case with findings)',
    'deb: declared tier 2, evidence supports tier 3 (no golden case with findings)',
  ]);
  const better = computeMatrix({ ...inputs([detectCase]), ecosystemInfo: { composer: info({ manifests: /(^|\/)composer\.lock$/, supportTier: 3 }) } });
  assert.deepEqual(better.warnings, []);
  assert.deepEqual(better.notes, ['composer: evidence supports tier 2, better than declared tier 3']);
});

test('golden-only formats are listed and flagged', () => {
  const pkgJson = parseGoldenCase('js', { componentsByEcosystem: { cargo: 1 }, rows: ['x/weird.lock | cargo | a@1 | CVE-2 | low'] });
  const m = computeMatrix(inputs([pkgJson]));
  const cargo = m.ecosystems.find((e) => e.ecosystem === 'cargo');
  assert.deepEqual(cargo.rows.map((r) => [r.format, r.declared, r.tier]), [['Cargo.lock', true, 3], ['weird.lock', false, 2]]);
  assert.match(renderMarkdown(m), /\| `cargo` \| `weird\.lock` \* \|/);
});

test('rendering is deterministic', () => {
  const a = renderMarkdown(computeMatrix(inputs([fixedCase, detectCase])));
  const b = renderMarkdown(computeMatrix(inputs([fixedCase, detectCase])));
  assert.equal(a, b);
  assert.ok(!/\d{4}-\d{2}-\d{2}T/.test(a));
});

test('the committed docs/support-matrix.md is up to date with the repo', async () => {
  const md = renderMarkdown(computeMatrix(await loadInputs(ROOT)));
  assert.equal(readFileSync(join(ROOT, 'docs/support-matrix.md'), 'utf8'), md);
});

test('--check exits non-zero on a stale file and zero after regeneration', () => {
  const dir = mkdtempSync(join(tmpdir(), 'vc-support-matrix-'));
  try {
    const out = join(dir, 'support-matrix.md');
    writeFileSync(out, '# stale\n');
    const stale = spawnSync(process.execPath, [SCRIPT, '--check', '--out', out], { encoding: 'utf8' });
    assert.equal(stale.status, 1);
    assert.match(stale.stderr, /is stale/);
    execFileSync(process.execPath, [SCRIPT, '--out', out], { stdio: 'pipe' });
    const fresh = spawnSync(process.execPath, [SCRIPT, '--check', '--out', out], { encoding: 'utf8' });
    assert.equal(fresh.status, 0, fresh.stderr);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
