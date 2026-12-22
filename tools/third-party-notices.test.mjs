// The published licence list (THIRD_PARTY_NOTICES.txt) matches the dependencies we ship.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

test('third-party notices are up to date and name no package with an unknown licence', () => {
  const r = spawnSync(process.execPath, [fileURLToPath(new URL('./third-party-notices.mjs', import.meta.url)), '--check'], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});
