// Tests for tools/check-test-inputs.mjs. Run: node --test tools/check-test-inputs.test.mjs
// Each case builds a tiny workspace in a temp dir; the known-bad cases come first (lesson 12: a check that never fails
// proves nothing).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, suggestGlob } from './check-test-inputs.mjs';

const SCRIPT = join(resolve(dirname(fileURLToPath(import.meta.url))), 'check-test-inputs.mjs');

/** A workspace with packages/a, packages/b, apps/app and shared/data.json. `files` overrides or adds files. */
function workspace(files = {}) {
  const root = mkdtempSync(join(tmpdir(), 'check-test-inputs-'));
  const base = {
    'pnpm-workspace.yaml': 'packages:\n  - "packages/*"\n  - "apps/*"\n',
    'turbo.json': JSON.stringify({ globalDependencies: ['vitest.shared.ts'], tasks: { test: {}, transit: {} } }),
    'vitest.shared.ts': 'export const sharedTestConfig = {};\n',
    'shared/data.json': '{}\n',
    'packages/a/package.json': JSON.stringify({ name: '@x/a', exports: { '.': './src/index.ts' } }),
    'packages/a/src/index.ts': 'export const a = 1;\n',
    'packages/a/vitest.config.ts': "import { sharedTestConfig } from '../../vitest.shared.js';\nexport default sharedTestConfig;\n",
    'packages/b/package.json': JSON.stringify({ name: '@x/b', exports: { '.': './src/index.ts' } }),
    'packages/b/src/index.ts': 'export const b = 2;\n',
    'packages/b/test/fixtures/x.txt': 'x\n',
    'apps/app/package.json': JSON.stringify({ name: '@x/app', dependencies: { '@x/a': 'workspace:*' } }),
    'apps/app/src/index.ts': "export { a } from '@x/a';\n",
  };
  for (const [p, c] of Object.entries({ ...base, ...files })) {
    if (c === null) continue;
    mkdirSync(dirname(join(root, p)), { recursive: true });
    writeFileSync(join(root, p), c);
  }
  return root;
}

const pkgTurbo = (task, inputs) => JSON.stringify({ extends: ['//'], tasks: { [task]: { inputs: ['$TURBO_DEFAULT$', ...inputs] } } });
const rels = (r) => r.violations.map((v) => `${v.pkg} ${v.task} ${v.rel}`).sort();

function withWorkspace(files, fn) {
  const root = workspace(files);
  try { return fn(root); } finally { rmSync(root, { recursive: true, force: true }); }
}

// --- known-bad: each must fail ------------------------------------------------------------------------------------

test('bad: a test reads a file outside the package through join(here, ..)', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { readFileSync } from 'node:fs';\nimport { dirname, join } from 'node:path';\nimport { fileURLToPath } from 'node:url';\nconst here = dirname(fileURLToPath(import.meta.url));\nreadFileSync(join(here, '..', '..', '..', 'shared', 'data.json'));\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a test shared/data.json']);
}));

test('bad: a REPO_ROOT constant imported from a helper, then a directory under it', () => withWorkspace({
  'packages/a/test/root.ts': "import { resolve } from 'node:path';\nexport const REPO_ROOT = resolve(import.meta.dirname, '../../..');\n",
  'packages/a/test/a.test.ts': "import { readdirSync } from 'node:fs';\nimport { join } from 'node:path';\nimport { REPO_ROOT } from './root.js';\nfor (const f of readdirSync(join(REPO_ROOT, 'packages/b/test/fixtures'))) console.log(f);\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a test packages/b/test/fixtures']);
}));

test('bad: a relative import of another package that is not a dependency (and its lockfile)', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { b } from '../../b/src/index.js';\nconsole.log(b);\n",
  'pnpm-lock.yaml': 'lockfileVersion: 9\n',
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a test packages/b/src/index.ts', '@x/a test pnpm-lock.yaml']);
}));

test('bad: a bare import of a workspace package that is not a dependency', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { b } from '@x/b';\nconsole.log(b);\n",
  'pnpm-lock.yaml': 'lockfileVersion: 9\n',
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a test packages/b/src/index.ts', '@x/a test pnpm-lock.yaml']);
}));

test('bad: a path built through a local helper function and new URL()', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { join } from 'node:path';\nimport { fileURLToPath } from 'node:url';\nconst ROOT = fileURLToPath(new URL('../../../', import.meta.url));\nconst at = (p: string) => join(ROOT, p);\nexport const f = at('shared/data.json');\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a test shared/data.json']);
}));

test('bad: a dependency\'s exported src reads outside itself; reported against its transit task', () => withWorkspace({
  'packages/a/src/index.ts': "import { readFileSync } from 'node:fs';\nimport { join } from 'node:path';\nexport const d = readFileSync(join(import.meta.dirname, '../../../shared/data.json'), 'utf8');\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/a transit shared/data.json']);
}));

test('bad: a dependent reads a dependency file that the dependency excludes from its transit hash', () => withWorkspace({
  'packages/a/test/fixtures/data.txt': 'x\n',
  'packages/a/turbo.json': pkgTurbo('transit', ['!test/**']),
  'apps/app/test/app.test.ts': "import { join } from 'node:path';\nexport const p = join(import.meta.dirname, '../../../packages/a/test/fixtures/data.txt');\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), ['@x/app test packages/a/test/fixtures/data.txt']);
}));

test('bad: the CLI exits 1 and names the turbo.json line to add', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { join } from 'node:path';\nexport const p = join(import.meta.dirname, '../../../shared/data.json');\n",
}, (root) => {
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
  assert.equal(r.status, 1, r.stdout + r.stderr);
  assert.match(r.stderr, /@x\/a \(test\): shared\/data\.json\s+read by packages\/a\/test\/a\.test\.ts; add "\$TURBO_ROOT\$\/shared\/\*\*"/);
}));

// --- good: each must pass -----------------------------------------------------------------------------------------

test('good: the same read declared in the package turbo.json', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { join } from 'node:path';\nexport const p = join(import.meta.dirname, '../../../shared/data.json');\n",
  'packages/a/turbo.json': pkgTurbo('test', ['$TURBO_ROOT$/shared/**']),
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
  const r = spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stdout + r.stderr);
}));

test('good: a read inside a workspace dependency is covered by the transit task', () => withWorkspace({
  'apps/app/test/app.test.ts': "import { join } from 'node:path';\nexport const p = join(import.meta.dirname, '../../../packages/a/src/index.ts');\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
}));

test('good: a dependency\'s transit input covers its dependents', () => withWorkspace({
  'packages/a/src/index.ts': "import { join } from 'node:path';\nexport const d = join(import.meta.dirname, '../../../shared/data.json');\n",
  'packages/a/turbo.json': pkgTurbo('transit', ['$TURBO_ROOT$/shared/**']),
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
}));

test('good: the excluded dependency file declared as a test input of the dependent', () => withWorkspace({
  'packages/a/test/fixtures/data.txt': 'x\n',
  'packages/a/turbo.json': pkgTurbo('transit', ['!test/**']),
  'apps/app/test/app.test.ts': "import { join } from 'node:path';\nexport const p = join(import.meta.dirname, '../../../packages/a/test/fixtures/data.txt');\n",
  'apps/app/turbo.json': pkgTurbo('test', ['$TURBO_ROOT$/packages/a/test/fixtures/**']),
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
}));

test('good: own files, the repo root constant, root globalDependencies, node: and external imports', () => withWorkspace({
  'packages/a/test/a.test.ts': [
    "import { readFileSync } from 'node:fs';",
    "import { join, resolve } from 'node:path';",
    "import { describe } from 'vitest';",
    "const ROOT = resolve(import.meta.dirname, '../../..');",
    "readFileSync(join(import.meta.dirname, 'fixtures', 'x.txt'));",
    "readFileSync(join(ROOT, 'vitest.shared.ts'));",
    "if (p.startsWith('../')) describe('x', () => {});",
  ].join('\n'),
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
}));

test('good: paths that do not exist (outputs a test creates) are not inputs', () => withWorkspace({
  'packages/a/test/a.test.ts': "import { join } from 'node:path';\nexport const out = join(import.meta.dirname, '../../../build-output/report.json');\n",
}, (root) => {
  assert.deepEqual(rels(check(root)), []);
}));

test('suggestGlob keeps package-level granularity', () => {
  assert.equal(suggestGlob('apps/cli/test/golden', true), 'apps/cli/test/golden/**');
  assert.equal(suggestGlob('deploy/prod/Caddyfile', false), 'deploy/prod/**');
  assert.equal(suggestGlob('package.json', false), 'package.json');
});

test('the repository itself passes', () => {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const r = check(root);
  assert.deepEqual(r.violations, []);
});
