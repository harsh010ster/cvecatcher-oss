// Runs a TypeScript test file of this directory under node:test with the repo's tsx loader (the deploy tests are
// plain node --test files; the TypeScript ones import app sources). Used by the *.test.mjs wrappers one level up.
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '..', '..', '..', '..');

/** Absolute URL of tsx's loader, resolved through an app that depends on tsx (no root install needed). */
export function tsxLoader() {
  const require = createRequire(join(repo, 'apps', 'worker', 'package.json'));
  return pathToFileURL(require.resolve('tsx')).href;
}

/** Spawns `node --import tsx --test <file>`; returns { status, stdout, stderr }. */
export function runTsTest(file, env = {}) {
  // Started from `node --test`, the child would inherit NODE_TEST_CONTEXT and report in the runner's binary protocol.
  const { NODE_TEST_CONTEXT: _ignored, ...parentEnv } = process.env;
  return spawnSync(process.execPath, ['--import', tsxLoader(), '--test', '--test-reporter=tap', join(here, file)], {
    cwd: repo,
    env: { ...parentEnv, ...env },
    encoding: 'utf8',
    timeout: 300_000,
  });
}
