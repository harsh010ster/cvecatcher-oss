/**
 * WP-131 acceptance runner (opt-in, like docker.integration.test.ts). Resolves real repository checkouts through the
 * tiered resolver (sandbox, deps.dev fallback) and writes each repo's outcomes as JSON for comparison with the dogfood
 * ground truth (numbers in the PR). Never runs in CI.
 *   CVC_RESOLVER_ACCEPTANCE="ha=/path/core,nia=/path/nowinandroid" CVC_RESOLVER_ACCEPTANCE_OUT=/path/out \
 *   [CVC_RESOLVER_SANDBOX_CA=/path/ca.pem] pnpm --filter @cvecatcher/resolver-sandbox exec vitest run test/acceptance.integration.test.ts
 */
import { mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { FetchHttpClient } from '@cvecatcher/platform-core';
import { describe, expect, it } from 'vitest';
import { createTieredResolver, DepsDevEstimator, DockerResolverSandbox, isToolInput, SKIP_DIRS, type DependencyFile } from '../src/index.js';
import { testCtx } from './helpers.js';

const spec = process.env.CVC_RESOLVER_ACCEPTANCE ?? '';
const outDir = process.env.CVC_RESOLVER_ACCEPTANCE_OUT ?? '';
const caPath = process.env.CVC_RESOLVER_SANDBOX_CA;
const LOCKS = /(^|\/)(poetry\.lock|uv\.lock|Pipfile\.lock|pdm\.lock|pylock(\.[^/]+)?\.toml|gradle\.lockfile)$/;

/** Like the inventory's dependency-file checkout: the files any resolver may read, plus lockfiles (planning). */
function dependencyFiles(root: string): DependencyFile[] {
  const out: DependencyFile[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d).sort()) {
      const full = join(d, name);
      const st = statSync(full, { throwIfNoEntry: false });
      if (!st || st.isSymbolicLink()) continue;
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(name) && name !== '.git') walk(full);
        continue;
      }
      const rel = relative(root, full).split(sep).join('/');
      if (!(['pip', 'maven', 'gradle'] as const).some((t) => isToolInput(t, rel)) && !LOCKS.test(rel)) continue;
      out.push({ path: rel, content: st.size <= 2 * 1024 * 1024 ? readFileSync(full, 'utf8') : '' });
    }
  };
  walk(root);
  return out;
}

const repos = spec.split(',').filter(Boolean).map((s) => s.split('=') as [string, string]);

describe.skipIf(repos.length === 0 || !outDir)('acceptance: real repositories', () => {
  for (const [name, path] of repos) {
    it(`resolves ${name}`, async () => {
      const sandbox = new DockerResolverSandbox({ limits: { timeoutMs: 30 * 60_000, memoryMb: 6144, cpus: 4, workTmpfsMb: 6144 }, ...(caPath ? { extraCaPem: readFileSync(caPath, 'utf8') } : {}) });
      const resolver = createTieredResolver({ sandbox, estimator: new DepsDevEstimator({ http: new FetchHttpClient() }), maxUnits: 50 });
      const files = dependencyFiles(path);
      const started = Date.now();
      const outcomes = await resolver.resolveAll(testCtx(), files);
      mkdirSync(outDir, { recursive: true });
      writeFileSync(join(outDir, `${name}.json`), JSON.stringify({ name, inputFiles: files.length, durationMs: Date.now() - started, outcomes }, null, 1));
      expect(outcomes.length).toBeGreaterThan(0);
    }, 3 * 60 * 60_000);
  }
});
