/** Manifest lines and dependency chains applied after every reader (real readers: apps/cli golden where-to-fix test). */
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { T, fixedClock, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import type { Asset, ManifestDeclaration, Sbom } from '@cvecatcher/contracts';
import { manifestSourcesFrom, type ManifestAdapterLike } from '../src/reconcile.js';
import { applyWhereToFix, topChains } from '../src/where-to-fix.js';
import { createReadersOnlyDirectoryInventory } from '../src/upload/source.js';

const dirs: string[] = [];
afterEach(async () => { await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true }))); });
async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'vc-where-'));
  dirs.push(root);
  for (const [p, c] of Object.entries(files)) {
    await mkdir(dirname(join(root, p)), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

/**
 * A tiny npm-like adapter: "lock" lines are "name version direct|transitive parent..." and the manifest lists one
 * name per line. Enough to exercise the wiring without @cvecatcher/ecosystems (inventory does not depend on it).
 */
const toyAdapter: ManifestAdapterLike = {
  parseManifest: (path, content) => content.split('\n').filter(Boolean).map((name): ManifestDeclaration => ({ name, constraint: '*', direct: true, manifestPath: path })),
  parseLockfile: (path, content) => String(content).split('\n').filter(Boolean).map((l): ManifestDeclaration => {
    const [name, version, kind, member] = l.split(' ') as [string, string, string, string | undefined];
    return { name, constraint: version, resolved: version, direct: kind === 'direct', manifestPath: member && member !== '-' ? member : path };
  }),
  declarationLines: (path, content) => (path.endsWith('package.json') ? new Map(content.split('\n').map((n, i) => [n, i + 1] as [string, number]).filter(([n]) => n)) : undefined),
  dependencyChains: (path, content) => (path.endsWith('package-lock.json')
    ? String(content).split('\n').filter(Boolean).flatMap((l) => {
      const [name, version, kind, , ...via] = l.split(' ');
      return kind === 'transitive' ? [{ name: name!, version: version!, chains: [via.filter((v) => v !== '-')] }] : [];
    })
    : undefined),
};

const asset = (name: string, version: string, manifestPath: string, direct: boolean): Asset => ({
  id: `${manifestPath}:${name}@${version}`, tenantId: T, kind: 'package', ecosystem: 'npm', purl: `pkg:npm/${name}@${version}`, name, version,
  location: { targetId: 't1', manifestPath, direct },
});
const sbomOf = (components: Asset[]): Sbom => ({
  id: 's', tenantId: T, targetId: 't1', format: 'cyclonedx-1.6', generatedAt: '2026-12-01T00:00:00.000Z', generator: { name: 'x', version: '1' }, sourceRevision: 'abc', components,
});

describe('applyWhereToFix', () => {
  it('lines for direct assets of a manifest, chains for transitive assets of a lockfile, nothing guessed', async () => {
    const root = await repo({
      'package.json': 'express\nLodash\n',
      'package-lock.json': 'express 4.17.1 direct - -\nqs 6.7.0 transitive - express@4.17.1 body-parser@1.19.0\n',
      'apps/web/package.json': '\nkoa\n',
    });
    const sources = manifestSourcesFrom({ npm: toyAdapter });
    expect(sources.every((s) => s.whereToFix?.lines && s.whereToFix.chains)).toBe(true);
    const { sbom, lines, chains } = await applyWhereToFix(sbomOf([
      asset('express', '4.17.1', 'package.json', true),
      asset('lodash', '4.17.21', 'package.json', true), // names compare in the ecosystem's normal form (npm: lower-case)
      asset('koa', '2.0.0', 'apps/web/package.json', true),
      asset('qs', '6.7.0', 'package-lock.json', false),
      asset('missing', '1.0.0', 'package-lock.json', false),
      asset('lockdirect', '1.0.0', 'package-lock.json', true), // attributed to the lockfile: no line (not its declaration)
    ]), { root, sources });
    const at = (n: string) => sbom.components.find((a) => a.name === n)!.location;
    expect(at('express').line).toBe(1);
    expect(at('lodash').line).toBe(2);
    expect(at('koa').line).toBe(2);
    expect(at('qs').introducedBy).toEqual([['express@4.17.1', 'body-parser@1.19.0']]);
    expect(at('missing').introducedBy).toBeUndefined();
    expect(at('lockdirect').line).toBeUndefined();
    expect({ lines, chains }).toEqual({ lines: 3, chains: 1 });
  });

  it('a reader that throws or a missing/escaping path never fails the scan', async () => {
    const root = await repo({ 'package.json': 'a\n' });
    const errors: string[] = [];
    const broken: ManifestAdapterLike = { ...toyAdapter, declarationLines: () => { throw new Error('boom'); } };
    const r = await applyWhereToFix(sbomOf([asset('a', '1', 'package.json', true), asset('b', '1', '../outside/package.json', true), asset('c', '1', 'gone/package.json', true)]), {
      root, sources: manifestSourcesFrom({ npm: broken }), onError: (p) => errors.push(p),
    });
    expect(r.lines).toBe(0);
    expect(errors).toEqual(['package.json']);
  });

  it('adapters without where-to-fix methods change nothing', async () => {
    const plain: ManifestAdapterLike = { parseManifest: toyAdapter.parseManifest };
    const sources = manifestSourcesFrom({ npm: plain });
    expect(sources.some((s) => s.whereToFix)).toBe(false);
    const sbom = sbomOf([asset('a', '1', 'package.json', true)]);
    expect((await applyWhereToFix(sbom, { root: '/nonexistent', sources })).sbom).toBe(sbom);
  });

  it('runs inside the inventory pipeline (readers-only directory inventory, workspace member manifests)', async () => {
    const root = await repo({
      'package.json': 'express\n',
      'package-lock.json': 'express 4.17.1 direct\nkoa 2.0.0 direct apps/web/package.json\nqs 6.7.0 transitive - express@4.17.1\n',
      'apps/web/package.json': '# web\nkoa\n',
    });
    const inv = createReadersOnlyDirectoryInventory({ clock: fixedClock('2026-12-01T00:00:00.000Z'), manifestSources: manifestSourcesFrom({ npm: toyAdapter }, { readersOnly: true }) });
    const sbom = await inv.fromDirectory(tenantContext(T), sampleTarget(), root, 'a'.repeat(40));
    const got = Object.fromEntries(sbom.components.map((a) => [`${a.location.manifestPath} ${a.name}`, { line: a.location.line, introducedBy: a.location.introducedBy }]));
    expect(got).toEqual({
      'package-lock.json express': { line: undefined, introducedBy: undefined },
      'apps/web/package.json koa': { line: 2, introducedBy: undefined },
      'package-lock.json qs': { line: undefined, introducedBy: [['express@4.17.1']] },
    });
  });

  // AssetLocation.declaredIn for direct dependencies attributed to a file that does not declare them.
  const withCandidates: ManifestAdapterLike = {
    ...toyAdapter,
    declarationCandidates: (path) => (path.endsWith('package-lock.json')
      ? ['package.json', 'apps/web/package.json', 'apps/unreadable/package.json', '../escape/package.json']
      : path === 'apps/api/package.json' ? ['package.json'] : []),
  };

  it('declaredIn: the first candidate manifest that declares the package, with its line; nothing guessed', async () => {
    const root = await repo({
      'package.json': 'express\nLodash\n',
      'apps/web/package.json': '\n\nkoa\nexpress\n',
      'apps/api/package.json': 'fastify\n',
      'package-lock.json': '',
    });
    const sources = manifestSourcesFrom({ npm: withCandidates });
    expect(sources.every((s) => s.whereToFix?.candidates)).toBe(true);
    const { sbom, lines, declared } = await applyWhereToFix(sbomOf([
      asset('express', '4.17.1', 'package-lock.json', true), // in both: the first candidate (root) wins
      asset('lodash', '4.17.21', 'package-lock.json', true), // npm names compare lower-case
      asset('koa', '2.0.0', 'package-lock.json', true), // a workspace member declares it
      asset('ghost', '1.0.0', 'package-lock.json', true), // no candidate declares it
      asset('qs', '6.7.0', 'package-lock.json', false), // transitive: never declaredIn
      asset('express', '4.17.1', 'apps/api/package.json', true), // inherited from a parent manifest (no own line)
      asset('fastify', '4.0.0', 'apps/api/package.json', true), // has its own line: declaredIn stays absent
    ]), { root, sources });
    const at = (n: string, p = 'package-lock.json') => sbom.components.find((a) => a.name === n && a.location.manifestPath === p)!.location;
    expect(at('express').declaredIn).toEqual({ path: 'package.json', line: 1 });
    expect(at('lodash').declaredIn).toEqual({ path: 'package.json', line: 2 });
    expect(at('koa').declaredIn).toEqual({ path: 'apps/web/package.json', line: 3 });
    expect(at('ghost').declaredIn).toBeUndefined();
    expect(at('qs').declaredIn).toBeUndefined();
    expect(at('express', 'apps/api/package.json')).toMatchObject({ declaredIn: { path: 'package.json', line: 1 } });
    expect(at('express', 'apps/api/package.json').line).toBeUndefined();
    expect(at('fastify', 'apps/api/package.json')).toMatchObject({ line: 1 });
    expect(at('fastify', 'apps/api/package.json').declaredIn).toBeUndefined();
    expect(at('express').line).toBeUndefined(); // the lockfile is still the attribution; line stays "in manifestPath"
    expect({ lines, declared }).toEqual({ lines: 1, declared: 4 });
  });

  it('declaredIn: a candidate reader that throws is reported and skipped, never fails the scan', async () => {
    const root = await repo({ 'package.json': 'express\n', 'apps/web/package.json': 'express\n', 'package-lock.json': '' });
    const errors: string[] = [];
    let calls = 0;
    const flaky: ManifestAdapterLike = { ...withCandidates, declarationLines: (p, c) => { if (p === 'package.json') { calls++; throw new Error('boom'); } return toyAdapter.declarationLines!(p, c); } };
    const { sbom } = await applyWhereToFix(sbomOf([asset('express', '1', 'package-lock.json', true), asset('koa', '1', 'package-lock.json', true)]), {
      root, sources: manifestSourcesFrom({ npm: flaky }), onError: (p) => errors.push(p),
    });
    expect(sbom.components[0]!.location.declaredIn).toEqual({ path: 'apps/web/package.json', line: 1 });
    expect(errors).toEqual(['package.json']);
    expect(calls).toBe(1); // each candidate is read and located once per scan
  });

  it('declaredIn inside the pipeline: readers-only inventory of a workspace lockfile', async () => {
    const root = await repo({
      'package.json': 'express\n',
      'package-lock.json': 'express 4.17.1 direct\nkoa 2.0.0 direct\nqs 6.7.0 transitive - express@4.17.1\n',
      'apps/web/package.json': '# web\nkoa\n',
    });
    const inv = createReadersOnlyDirectoryInventory({ clock: fixedClock('2026-12-01T00:00:00.000Z'), manifestSources: manifestSourcesFrom({ npm: withCandidates }, { readersOnly: true }) });
    const sbom = await inv.fromDirectory(tenantContext(T), sampleTarget(), root, 'a'.repeat(40));
    const got = Object.fromEntries(sbom.components.map((a) => [`${a.location.manifestPath} ${a.name}`, a.location.declaredIn]));
    expect(got).toEqual({
      'package-lock.json express': { path: 'package.json', line: 1 },
      'package-lock.json koa': { path: 'apps/web/package.json', line: 2 },
      'package-lock.json qs': undefined,
    });
  });

  it('topChains: shortest first, unique, at most 5, empty chains dropped', () => {
    expect(topChains([['a', 'b'], ['c'], [], ['c'], ['d'], ['e'], ['f'], ['g']])).toEqual([['c'], ['d'], ['e'], ['f'], ['g']]);
  });
});
