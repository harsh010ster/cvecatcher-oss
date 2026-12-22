/**
 * ReconcileSbom + manifestCensus on a fuzzed checkout, with every ecosystem reader wired in (readers-only).
 * Properties: neither ever throws (a bad file is a named coverage gap), both finish under a budget, the output is
 * deterministic, and no byte from outside the checkout reaches the SBOM (symlinks and traversal values point at a
 * directory beside the checkout whose manifests declare a canary package).
 * CI runs a few rounds; FUZZ_ITERATIONS=<n> runs n rounds locally (FUZZ_SEED picks the stream).
 */
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Sbom } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { createSchemeRegistry } from '../../../matching/src/schemes/registry.js';
import { createEcosystemAdapters } from '../../../ecosystems/src/stack.js';
import { seedsFor } from '../../../ecosystems/test/fuzz/corpus.js';
import { envNumber } from '../../../ecosystems/test/fuzz/engine.js';
import { fuzzTargets } from '../../../ecosystems/test/fuzz/targets.js';
import { LIGHT_MUTATORS, MUTATORS } from '../../../ecosystems/test/fuzz/mutators.js';
import { Rng, hash32 } from '../../../ecosystems/test/fuzz/prng.js';
import { censusGaps, manifestCensus } from '../../src/census.js';
import { manifestSourcesFrom, reconcileSbom, type ManifestAdapterLike } from '../../src/reconcile.js';

const CANARY = 'vc-canary-outside-checkout';
const OWNED_FILES = /(^|\/)(Cargo\.(lock|toml)|composer\.(lock|json)|Gemfile(\.lock)?|mix\.(lock|exs))$/;

const sbom = (): Sbom => ({
  id: 's', tenantId: 't', targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-11-29T00:00:00Z',
  generator: { name: 'cvecatcher', version: 'fuzz' }, sourceRevision: 'abc', components: [],
});

/** Manifests outside the checkout that name the canary: reading any of them would leak it into the output. */
const OUTSIDE: Record<string, string> = {
  'package.json': JSON.stringify({ name: CANARY, dependencies: { [CANARY]: '1.0.0' } }),
  'composer.json': JSON.stringify({ require: { [`${CANARY}/x`]: '1.0.0' } }),
  'composer.lock': JSON.stringify({ packages: [{ name: `${CANARY}/x`, version: '1.0.0' }] }),
  'Cargo.lock': `[[package]]\nname = "${CANARY}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`,
  'Gemfile.lock': `GEM\n  remote: https://rubygems.org/\n  specs:\n    ${CANARY} (1.0.0)\n\nDEPENDENCIES\n  ${CANARY}\n`,
  'mix.exs': `defp deps do\n  [{:${CANARY.replace(/-/g, '_')}, "~> 1.0"}]\nend\n`,
  'mix.lock': `%{"${CANARY}": {:hex, :${CANARY.replace(/-/g, '_')}, "1.0.0", "a", [:mix], [], "hexpm", "b"}}\n`,
  'pyproject.toml': `[project]\nname = "${CANARY}"\ndependencies = ["${CANARY}==1.0.0"]\n`,
  'requirements.txt': `${CANARY}==1.0.0\n`,
};
/** Traversal values that aim at the canary directory specifically (beside the generic ones in the mutators). */
const AIMED = ['../outside', '../../outside', '../outside/package.json', 'link-out', 'link-out/package.json', '../outside/requirements.txt', 'file:../outside', 'link:../outside', `${'../'.repeat(12)}etc/passwd`];

const schemes = createSchemeRegistry({ genericFallback: true });
const adapters = createEcosystemAdapters({ http: new RecordedHttpClient({}), scheme: (e) => schemes.get(e) });
const sources = manifestSourcesFrom(adapters as unknown as Record<string, ManifestAdapterLike>, { readersOnly: true });

/** One small checkout file set: every reader's first seed (cut to 8 kB) in its own directory, with its siblings. */
function baseFiles(): Map<string, string> {
  const files = new Map<string, string>();
  const seen = new Set<string>();
  const cut = (s: string) => (s.length > 8_000 ? s.slice(0, s.lastIndexOf('\n', 8_000) + 1) : s);
  let i = 0;
  for (const s of seedsFor(fuzzTargets())) {
    if (seen.has(s.target.ecosystem + s.path)) continue;
    seen.add(s.target.ecosystem + s.path);
    const dir = `r${String(i++).padStart(2, '0')}`;
    files.set(`${dir}/${s.path}`, cut(s.content));
    for (const [k, v] of s.siblings) if (k !== s.path && k.split('/').length === s.path.split('/').length) files.set(`${dir}/${k}`, cut(v));
  }
  // A workspace root whose globs and paths aim outside the checkout.
  files.set('ws/package.json', JSON.stringify({ name: 'ws', workspaces: ['../outside', 'link-out', '../../*', '/etc', 'packages/*'] }));
  files.set('ws/requirements.txt', '-r ../outside/requirements.txt\n-r ../../outside/requirements.txt\n-c /etc/passwd\nrequests==2.31.0\n');
  return files;
}

let base: Map<string, string>;
let work: string;
beforeAll(async () => {
  base = baseFiles();
  work = await mkdtemp(join(tmpdir(), 'vc-fuzz-'));
  await mkdir(join(work, 'outside'));
  for (const [k, v] of Object.entries(OUTSIDE)) await writeFile(join(work, 'outside', k), v);
});
afterAll(async () => {
  await rm(work, { recursive: true, force: true });
});

async function checkout(round: number, files: Map<string, string>): Promise<string> {
  const root = join(work, `checkout-${round}`);
  for (const [rel, content] of files) {
    await mkdir(dirname(join(root, rel)), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  // Symlinks out of the checkout: a directory, and files named like manifests.
  await symlink(join(work, 'outside'), join(root, 'link-out'));
  await symlink(join(work, 'outside'), join(root, 'ws', 'link-out'));
  for (const name of ['Cargo.lock', 'composer.lock', 'mix.lock', 'Gemfile.lock']) await symlink(join(work, 'outside', name), join(root, `ws/${name}`));
  return root;
}

/** Mutates a random share of the files; owned formats sometimes get heavy mutations (10^5 entries, deep nesting). */
function mutateFiles(rng: Rng, files: Map<string, string>): Map<string, string> {
  const out = new Map(files);
  for (const [k, v] of files) {
    if (!rng.bool(0.35)) continue;
    let s = v;
    for (let n = 1 + rng.int(2); n > 0; n--) {
      const m = OWNED_FILES.test(k) && rng.bool(0.1) ? rng.pick(MUTATORS) : rng.pick(LIGHT_MUTATORS);
      s = m.apply(rng, s);
    }
    if (rng.bool(0.15)) s = s.replace(/"[^"\n]{1,80}"/, `"${rng.pick(AIMED)}"`);
    out.set(k, s);
  }
  return out;
}

async function run(root: string) {
  const t0 = performance.now();
  const r = await reconcileSbom(sbom(), { root, sources });
  const census = await manifestCensus(r.sbom, { root, alreadyReported: new Set(r.failures.map((f) => f.relPath)) });
  const gaps = censusGaps(census);
  return { ms: performance.now() - t0, json: JSON.stringify({ sbom: r.sbom, changes: r.changes, failures: r.failures, census, gaps }), failures: r.failures, sbom: r.sbom };
}

// CI runs every package's suite in parallel on a small runner (this file: ~5 s per round locally, >30 s there).
describe('reconcileSbom + manifestCensus on a fuzzed checkout', { timeout: 180_000 }, () => {
  const rounds = envNumber('FUZZ_ITERATIONS', 3);
  const seed = envNumber('FUZZ_SEED', 67);

  it('the unmutated checkout inventories packages and never reads the canary', async () => {
    const root = await checkout(-1, base);
    const r = await run(root);
    expect(r.sbom.components.length).toBeGreaterThan(50);
    expect(r.json).not.toContain(CANARY);
  });

  for (let round = 0; round < rounds; round++) {
    it(`round ${round}: never throws, stays in budget, deterministic, nothing from outside the checkout`, async () => {
      const files = mutateFiles(new Rng(hash32(`${seed}|reconcile|${round}`)), base);
      const root = await checkout(round, files);
      const bytes = [...files.values()].reduce((n, s) => n + s.length, 0);
      const a = await run(root);
      const b = await run(root);
      expect(a.json).not.toContain(CANARY);
      expect(a.json).not.toContain('root:x:0:0');
      expect(b.json, 'deterministic').toBe(a.json);
      expect(a.ms, `${bytes} bytes`).toBeLessThan((3_000 + bytes / 500) * (Number(process.env.FUZZ_BUDGET_SCALE ?? '3') || 3));
      // Every unreadable file is a named, path-free coverage gap.
      for (const f of a.failures) {
        expect(f.reason).toMatch(/^[A-Za-z]+(Error)?(: |$)|^larger than/);
        expect(f.reason).not.toContain(root);
        expect(a.sbom.coverageGaps?.some((g) => g.startsWith(`${f.relPath}: could not be read`))).toBe(true);
      }
      await rm(root, { recursive: true, force: true });
    });
  }
});
