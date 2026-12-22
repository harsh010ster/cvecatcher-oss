// deploy/prod least-privilege database logins (deploy/prod/migrate/roles.mjs), hermetic on PGlite. The test itself
// is ts/prod-roles.ts (it imports the apps' real stores).
//   node --test deploy/docker/tests/*.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runTsTest } from './ts/run.mjs';

test('deploy/prod database roles (ts/prod-roles.ts)', () => {
  const r = runTsTest('prod-roles.ts');
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stdout, /# fail 0/);
  // A failing before() hook cancels the tests and still prints "# fail 0" (lessons.md 13).
  assert.match(r.stdout, /# cancelled 0/);
  assert.doesNotMatch(r.stdout, /^not ok/m);
});
