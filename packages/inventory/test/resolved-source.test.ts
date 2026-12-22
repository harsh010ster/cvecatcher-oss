import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { assetId, type Asset, type GitHubClient, type InventorySource, type Sbom, type Target, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { afterEach, describe, expect, it } from 'vitest';
import {
  applyResolvedInventory,
  isResolutionInput,
  mergeResolvedInventory,
  readResolutionInputs,
  ResolvedInventorySource,
  type LabelledAsset,
  type ResolutionOutcomeLike,
  type ResolvedDependenciesPort,
  type ResolvedPackageLike,
} from '../src/resolved-source.js';

const T = 't1' as TenantId;
const logs: { msg: string; fields?: Record<string, unknown> }[] = [];
const logger = { debug: () => undefined, info: (msg: string, fields?: Record<string, unknown>) => logs.push({ msg, fields }), warn: (msg: string) => logs.push({ msg }), error: () => undefined, child: () => logger };
const ctx = { tenantId: T, region: 'eu', logger } as unknown as TenantContext;

const asset = (name: string, version: string, manifestPath: string, o: Partial<Asset> & { eco?: 'pypi' | 'maven' } = {}): Asset => {
  const eco = o.eco ?? 'pypi';
  const purl = eco === 'pypi' ? `pkg:pypi/${name}@${version}` : `pkg:maven/${name.replace(':', '/')}@${version}`;
  return { id: assetId(T, 'tg', manifestPath, purl), tenantId: T, kind: 'package', purl, ecosystem: eco, name, version, location: { targetId: 'tg', manifestPath, direct: true }, ...o };
};
const sbomOf = (components: Asset[], extra: Partial<Sbom> = {}): Sbom => ({
  id: 's1', tenantId: T, targetId: 'tg', format: 'cyclonedx-1.6', generatedAt: '2026-12-02T00:00:00Z', generator: { name: 'cvecatcher', version: '1' }, sourceRevision: 'abc', components, ...extra,
});
const pkg = (name: string, version: string, o: Partial<ResolvedPackageLike> = {}): ResolvedPackageLike => ({
  ecosystem: 'pypi', name, version, purl: `pkg:pypi/${name}@${version}`, direct: false, scope: 'runtime', manifestPath: 'requirements.txt', ...o,
});
const pipUnit = { tool: 'pip' as const, root: '', manifest: 'requirements.txt' };

describe('mergeResolvedInventory', () => {
  it('locked wins, ranges are replaced, missing transitives are added, all labelled', () => {
    const sbom = sbomOf([
      asset('requests', '2.31.0', 'requirements.txt'), // exact pin = locked
      asset('flask', '3.0', 'requirements.txt', { versionStatus: 'range' }),
      asset('django', '4.2.0', 'other/requirements.txt'), // another build: untouched
    ]);
    const outcome: ResolutionOutcomeLike = {
      unit: pipUnit, status: 'resolved', label: 'resolved', tool: 'uv 0.13.12', notes: [],
      packages: [pkg('requests', '2.32.3', { direct: true }), pkg('flask', '3.0.3', { direct: true }), pkg('urllib3', '2.2.1', { introducedBy: [['requests@2.32.3']] })],
    };
    const { sbom: out, stats } = mergeResolvedInventory(sbom, [outcome]);
    expect(stats).toEqual({ units: 1, resolvedUnits: 1, estimatedUnits: 0, failedUnits: 0, added: 1, replaced: 1, keptLocked: 1 });
    const byName = new Map((out.components as LabelledAsset[]).map((a) => [a.name, a]));
    expect(byName.get('requests')).toMatchObject({ version: '2.31.0' });
    expect(byName.get('requests')?.versionSource).toBeUndefined();
    expect(byName.get('flask')).toMatchObject({ version: '3.0.3', versionStatus: 'exact', versionSource: 'resolved', purl: 'pkg:pypi/flask@3.0.3', location: { direct: true, manifestPath: 'requirements.txt' } });
    expect(byName.get('flask')?.id).toBe(assetId(T, 'tg', 'requirements.txt', 'pkg:pypi/flask@3.0.3'));
    expect(byName.get('urllib3')).toMatchObject({ version: '2.2.1', versionSource: 'resolved', location: { direct: false, introducedBy: [['requests@2.32.3']] } });
    expect(byName.get('django')?.version).toBe('4.2.0');
    expect(out.components.map((a) => a.id)).toEqual([...out.components.map((a) => a.id)].sort());
  });

  it('Maven/Gradle: a sandbox version replaces a static-resolution version; an estimate never does', () => {
    const sbom = sbomOf([asset('com.google.guava:guava', '31.1-jre', 'app/build.gradle.kts', { eco: 'maven', location: { targetId: 'tg', manifestPath: 'app/build.gradle.kts', direct: false } })]);
    const unit = { tool: 'gradle' as const, root: '', manifest: 'settings.gradle.kts' };
    const guava = pkg('com.google.guava:guava', '31.1-android', { ecosystem: 'maven', purl: '', manifestPath: 'app/build.gradle.kts', configurations: ['releaseRuntimeClasspath'] });
    const resolved = mergeResolvedInventory(sbom, [{ unit, status: 'resolved', label: 'resolved', tool: 'gradle 8.14.3', notes: [], packages: [guava] }]).sbom;
    expect(resolved.components).toMatchObject([{ version: '31.1-android', purl: 'pkg:maven/com.google.guava/guava@31.1-android', versionSource: 'resolved', location: { configuration: 'releaseRuntimeClasspath' } }]);
    const estimated = mergeResolvedInventory(sbom, [{ unit, status: 'resolved', label: 'estimated', tool: 'deps.dev v3', notes: [], packages: [guava] }]).sbom;
    expect(estimated.components).toMatchObject([{ version: '31.1-jre' }]);
  });

  it('every unresolved build is a named gap with the reason; partial notes too (not the sandbox fallback note)', () => {
    const { sbom, stats } = mergeResolvedInventory(sbomOf([], { coverageGaps: ['older gap'] }), [
      { unit: { tool: 'gradle', root: 'android', manifest: 'android/settings.gradle.kts' }, status: 'failed', reason: 'network-blocked', detail: 'needs a host the sandbox does not allow' },
      { unit: pipUnit, status: 'resolved', label: 'estimated', tool: 'deps.dev v3', packages: [], notes: ['sandbox: timeout (x)', 'deps.dev had no graph for 1 of 3 pinned dependencies'] },
      { unit: { tool: 'maven', root: '', manifest: 'pom.xml' }, status: 'failed', reason: 'disabled', detail: 'resolution is off for this workspace' },
    ]);
    expect(stats).toMatchObject({ units: 3, failedUnits: 2, estimatedUnits: 1 });
    expect(sbom.gaps).toEqual([
      { kind: 'resolution-failed', path: 'android/settings.gradle.kts', ecosystem: 'maven', count: 1, detail: 'Gradle build android/settings.gradle.kts has no lockfile and could not be resolved (network-blocked: needs a host the sandbox does not allow); its transitive dependencies are missing' },
      { kind: 'resolution-failed', path: 'pom.xml', ecosystem: 'maven', count: 1, detail: 'Maven build pom.xml has no lockfile and could not be resolved: resolution is off for this workspace; its transitive dependencies are missing' },
      { kind: 'resolution-failed', path: 'requirements.txt', ecosystem: 'pypi', count: 1, detail: 'Python (uv / pip) build requirements.txt resolved partially: deps.dev had no graph for 1 of 3 pinned dependencies' },
    ]);
    expect(sbom.coverageGaps).toHaveLength(4);
    expect(sbom.coverageGaps).toContain('older gap');
  });

  it('is deterministic and order-independent', () => {
    const a: ResolutionOutcomeLike = { unit: pipUnit, status: 'resolved', label: 'resolved', tool: 'uv', notes: [], packages: [pkg('a', '1'), pkg('b', '2')] };
    const b: ResolutionOutcomeLike = { unit: { tool: 'pip', root: 'x', manifest: 'x/requirements.txt' }, status: 'resolved', label: 'resolved', tool: 'uv', notes: [], packages: [pkg('c', '3', { manifestPath: 'x/requirements.txt' })] };
    expect(JSON.stringify(mergeResolvedInventory(sbomOf([]), [a, b]))).toBe(JSON.stringify(mergeResolvedInventory(sbomOf([]), [b, a])));
  });

  it('PyPI names are compared normalised', () => {
    const { stats } = mergeResolvedInventory(sbomOf([asset('Zope.Interface', '6.0', 'requirements.txt')]), [{ unit: pipUnit, status: 'resolved', label: 'resolved', tool: 'uv', notes: [], packages: [pkg('zope-interface', '6.1')] }]);
    expect(stats.keptLocked).toBe(1);
  });
});

describe('resolution inputs and the source decorator', () => {
  const dirs: string[] = [];
  afterEach(async () => {
    await Promise.all(dirs.splice(0).map((d) => rm(d, { recursive: true, force: true })));
  });
  async function checkout(files: Record<string, string>): Promise<string> {
    const d = await mkdtemp(join(tmpdir(), 'wp131-'));
    dirs.push(d);
    for (const [p, c] of Object.entries(files)) {
      await mkdir(dirname(join(d, p)), { recursive: true });
      await writeFile(join(d, p), c);
    }
    return d;
  }

  it('reads dependency files only by default; convention-plugin sources only with their own opt-in', async () => {
    const d = await checkout({
      'requirements.txt': 'flask\n', 'app/main.py': 'secret', 'build-logic/convention/src/main/kotlin/X.kt': 'class X', 'app/src/main/kotlin/App.kt': 'class App',
      'settings.gradle.kts': '', 'node_modules/x/package.json': '{}', '.venv/lib/requirements.txt': 'x',
    });
    expect((await readResolutionInputs(d)).map((f) => f.path)).toEqual(['requirements.txt', 'settings.gradle.kts']);
    expect((await readResolutionInputs(d, { conventionPlugins: true })).map((f) => f.path)).toEqual(['build-logic/convention/src/main/kotlin/X.kt', 'requirements.txt', 'settings.gradle.kts']);
    expect(isResolutionInput('app/src/main/kotlin/App.kt')).toBe(false);
  });

  it('a throwing port is a gap, not a crash', async () => {
    const d = await checkout({ 'requirements.txt': 'flask\n' });
    const port: ResolvedDependenciesPort = { resolveAll: async () => { throw new Error('boom'); } };
    const { sbom } = await applyResolvedInventory(ctx, sbomOf([]), d, port);
    expect(sbom.gaps).toMatchObject([{ kind: 'resolution-failed', count: 1 }]);
  });

  it('decorates the repo source: off by default; when enabled fetches dependency files only at the SBOM revision', async () => {
    const d = await checkout({ 'requirements.txt': 'flask>=3\n' });
    const inner: InventorySource = { key: 'cdxgen-repo', supports: () => true, generateSbom: async () => sbomOf([asset('flask', '3', 'requirements.txt', { versionStatus: 'range' })]) };
    const fetched: { repo: string; ref: string; probe: boolean[] }[] = [];
    const github = {
      checkout: async () => { throw new Error('full checkout must not be used'); },
      checkoutFiles: async (_c: TenantContext, repo: string, ref: string, match: (p: string) => boolean) => {
        fetched.push({ repo, ref, probe: [match('requirements.txt'), match('src/app.py'), match('build-logic/x/src/main/kotlin/A.kt')] });
        return { path: d, commit: ref, files: [], cleanup: async () => undefined };
      },
    } as unknown as GitHubClient;
    const seenFiles: string[][] = [];
    const port: ResolvedDependenciesPort = {
      resolveAll: async (_c, files) => {
        seenFiles.push(files.map((f) => f.path));
        return [{ unit: pipUnit, status: 'resolved', label: 'resolved', tool: 'uv', notes: [], packages: [pkg('flask', '3.1.0', { direct: true })] }];
      },
    };
    const target = { id: 'tg', tenantId: T, kind: 'repo', ref: 'acme/app', internetFacing: false, environment: 'prod' } as Target;

    const off = new ResolvedInventorySource({ inner, port, github });
    expect(off.key).toBe('cdxgen-repo');
    expect((await off.generateSbom(ctx, target)).components[0]?.version).toBe('3');
    expect(fetched).toEqual([]);

    const on = new ResolvedInventorySource({ inner, port, github, enabled: () => true });
    const out = await on.generateSbom(ctx, target);
    expect(out.components).toMatchObject([{ name: 'flask', version: '3.1.0', versionSource: 'resolved' }]);
    expect(fetched).toEqual([{ repo: 'acme/app', ref: 'abc', probe: [true, false, false] }]); // convention-plugin sources only with conventionPlugins: true
    expect(seenFiles).toEqual([['requirements.txt']]);
    expect(JSON.stringify(logs)).not.toMatch(/flask|requirements/);

    // An unchanged SBOM (the inner source returned `previous`) is not resolved again.
    const prev = sbomOf([]);
    const same = new ResolvedInventorySource({ inner: { ...inner, generateSbom: async () => prev }, port, github, enabled: () => true });
    await same.generateSbom(ctx, target, { previous: prev });
    expect(fetched).toHaveLength(1);
  });
});
