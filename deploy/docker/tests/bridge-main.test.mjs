// apps/webhook-bridge/src/main.ts as the production stack starts it: Postgres repositories, Git-host
// webhooks, VC_TEMPORAL_ADDRESS. Hermetic (PGlite, recorded Temporal gateway). The test itself is ts/bridge-main.ts.
//   node --test deploy/docker/tests/*.test.mjs
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runTsTest } from './ts/run.mjs';

test('webhook-bridge main.ts (ts/bridge-main.ts)', () => {
  const r = runTsTest('bridge-main.ts');
  assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`);
  assert.match(r.stdout, /# fail 0/);
  // A failing before() hook cancels the tests and still prints "# fail 0" (lessons.md 13).
  assert.match(r.stdout, /# cancelled 0/);
  assert.doesNotMatch(r.stdout, /^not ok/m);
});
