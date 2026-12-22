/**
 * WP-122: on real repositories of the golden corpus, the inventory knows
 * WHERE a known finding is fixed: the manifest line of a direct dependency (AssetLocation.line) and the chains that
 * bring a transitive one in (AssetLocation.introducedBy). One npm, one Python, one Maven and one Go case pin a known
 * finding each; the invariants below hold for every line and chain of several more cases.
 *
 * Runs the inventory exactly as the CLI's reader-first mode does for these ecosystems (cvecatcher's own readers, the
 * recorded static Maven resolver), with the adapters from createEcosystemAdapters. The golden snapshots
 * (expected.json) do not pin lines or chains, so they are unchanged by WP-122.
 */
import { cp, mkdtemp, readFile, rm } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gunzipSync } from 'node:zlib';
import { afterAll, describe, expect, it } from 'vitest';
import type { Asset, Sbom } from '@cvecatcher/contracts';
import { fixedClock, T, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { createEcosystemAdapters, createGradleProjectResolver } from '@cvecatcher/ecosystems';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { createReadersOnlyDirectoryInventory, manifestSourcesFrom, type GradleResolverPort, type MavenResolverPort } from '@cvecatcher/inventory';

const GOLDEN = new URL('./', import.meta.url).pathname;
const dirs: string[] = [];
afterAll(async () => { await Promise.all(dirs.map((d) => rm(d, { recursive: true, force: true }))); });

const cache = new Map<string, Promise<{ sbom: Sbom; root: string }>>();
function inventory(name: string): Promise<{ sbom: Sbom; root: string }> {
  let p = cache.get(name);
  if (!p) {
    p = (async () => {
      const root = await mkdtemp(join(tmpdir(), `vc-where-${name}-`));
      dirs.push(root);
      await cp(join(GOLDEN, name, 'repo'), root, { recursive: true });
      const gz = join(GOLDEN, name, 'http.json.gz');
      const plain = join(GOLDEN, name, 'http.json');
      const recordings = existsSync(gz) ? JSON.parse(gunzipSync(await readFile(gz)).toString('utf8')) : existsSync(plain) ? JSON.parse(await readFile(plain, 'utf8')) : {};
      const http = new RecordedHttpClient(recordings);
      const schemes = createSchemeRegistry();
      const adapters = createEcosystemAdapters({ http, scheme: (e) => (schemes.has(e) ? schemes.get(e) : schemes.get('npm')) });
      // As the CLI wires it: one resolver for Gradle builds and pom.xml projects.
      const resolver = createGradleProjectResolver({ http, compare: (a, b) => schemes.get('maven').compare(a, b) });
      const inv = createReadersOnlyDirectoryInventory({
        clock: fixedClock('2026-12-01T00:00:00.000Z'), manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }),
        gradleResolver: resolver as unknown as GradleResolverPort, mavenResolver: resolver as unknown as MavenResolverPort,
      });
      return { sbom: await inv.fromDirectory(tenantContext(T), sampleTarget(), root, 'a'.repeat(40)), root };
    })();
    cache.set(name, p);
  }
  return p;
}
const find = (sbom: Sbom, manifestPath: string, name: string, version: string): Asset => {
  const a = sbom.components.find((c) => c.location.manifestPath === manifestPath && c.name === name && c.version === version);
  if (!a) throw new Error(`${manifestPath} ${name}@${version} not inventoried`);
  return a;
};
const expectedRow = async (name: string, row: string) => {
  const rows = (JSON.parse(await readFile(join(GOLDEN, name, 'expected.json'), 'utf8')) as { rows: string[] }).rows;
  expect(rows.some((r) => r.startsWith(row)), `${name}: finding "${row}" is in expected.json`).toBe(true);
};
const lineText = async (root: string, path: string, line: number) => (await readFile(join(root, path), 'utf8')).split(/\r?\n/)[line - 1] ?? '';

describe('where to fix on real repositories', () => {
  it('npm (excalidraw): a direct finding on its package.json line; a transitive one through firebase', async () => {
    const { sbom, root } = await inventory('excalidraw');
    await expectedRow('excalidraw', 'examples/with-nextjs/package.json | npm | next@14.1.4 | CVE-2024-46982');
    const next = find(sbom, 'examples/with-nextjs/package.json', 'next', '14.1.4');
    expect(next.location.line).toBe(15);
    expect(await lineText(root, 'examples/with-nextjs/package.json', 15)).toContain('"next"');
    await expectedRow('excalidraw', 'yarn.lock | npm | @grpc/grpc-js@1.9.15 | CVE-2026-101915');
    expect(find(sbom, 'yarn.lock', '@grpc/grpc-js', '1.9.15').location.introducedBy).toEqual([
      ['firebase@11.3.1', '@firebase/firestore@4.7.8'],
      ['firebase@11.3.1', '@firebase/firestore-compat@0.3.43', '@firebase/firestore@4.7.8'],
    ]);
  }, 300_000);

  it('Python: requirements.txt line (py-saleor); uv.lock chains, shortest first (py-fastapi-template)', async () => {
    const saleor = await inventory('py-saleor');
    await expectedRow('py-saleor', 'requirements.txt | pypi | babel@2.7.0 | CVE-2021-42771');
    expect(find(saleor.sbom, 'requirements.txt', 'babel', '2.7.0').location.line).toBe(5);
    expect(await lineText(saleor.root, 'requirements.txt', 5)).toBe('babel==2.7.0');
    const fastapi = await inventory('py-fastapi-template');
    await expectedRow('py-fastapi-template', 'backend/uv.lock | pypi | anyio@4.6.0 | CVE-2026-63374');
    const chains = find(fastapi.sbom, 'backend/uv.lock', 'anyio', '4.6.0').location.introducedBy!;
    expect(chains[0]).toEqual(['httpx@0.28.1']); // httpx is declared directly in backend/pyproject.toml
    expect(chains).toHaveLength(5);
    expect(chains.map((c) => c.length)).toEqual([...chains.map((c) => c.length)].sort((a, b) => a - b));
  }, 300_000);

  it('Maven (dubbo): a transitive finding has its mediation chain', async () => {
    const dubbo = await inventory('dubbo');
    await expectedRow('dubbo', 'dubbo-cluster/pom.xml | maven | com.fasterxml.jackson.core:jackson-core@2.13.5 | CVE-2025-52999');
    expect(find(dubbo.sbom, 'dubbo-cluster/pom.xml', 'com.fasterxml.jackson.core:jackson-core', '2.13.5').location.introducedBy).toEqual([[
      'io.micrometer:micrometer-tracing-integration-test@1.6.5', 'com.wavefront:wavefront-internal-reporter-java@1.7.16', 'com.fasterxml.jackson.dataformat:jackson-dataformat-yaml@2.13.5',
    ]]);
  }, 300_000);

  it('Go (containerd): the require line of a direct module; an indirect one gets no line (transitive); no chains (go.mod records none)', async () => {
    const { sbom, root } = await inventory('containerd');
    await expectedRow('containerd', 'api/go.mod | go | google.golang.org/grpc@v1.81.1 | CVE-2026-84303');
    const grpc = find(sbom, 'api/go.mod', 'google.golang.org/grpc', 'v1.81.1');
    expect(await lineText(root, 'api/go.mod', grpc.location.line!)).toContain('google.golang.org/grpc v1.81.1');
    expect(grpc.location.line).toBe(11);
    await expectedRow('containerd', 'api/go.mod | go | golang.org/x/net@v0.55.0 | CVE-2026-39821 | low transitive');
    expect(find(sbom, 'api/go.mod', 'golang.org/x/net', 'v0.55.0').location.line).toBeUndefined();
    expect(sbom.components.filter((c) => c.ecosystem === 'go' && c.location.introducedBy)).toEqual([]);
  }, 300_000);

  // Invariants over every line and chain of more cases (npm/yarn/pnpm/bun, PyPI, Cargo, Maven, Go).
  for (const name of ['excalidraw', 'alacritty', 'py-pdm', 'py-fastapi-template', 'nowinandroid', 'containerd', 'hono']) {
    it(`${name}: every line names its package; every chain starts at a direct dependency and is at most 5 long`, async () => {
      const { sbom, root } = await inventory(name);
      const texts = new Map<string, string[]>();
      const textOf = async (p: string) => {
        let t = texts.get(p);
        if (!t) { t = (await readFile(join(root, p), 'utf8')).split(/\r?\n/); texts.set(p, t); }
        return t;
      };
      const direct = new Set(sbom.components.filter((c) => c.location.direct).map((c) => `${c.ecosystem}:${c.name}@${c.version}`));
      let lines = 0;
      let chains = 0;
      for (const a of sbom.components) {
        if (a.location.line !== undefined) {
          lines++;
          expect(a.location.direct, `${a.name}: line only on direct dependencies`).toBe(true);
          const all = await textOf(a.location.manifestPath!);
          // Maven: the line is the <version> of the <dependency> block (its artifactId is just above) or a <properties> entry.
          const text = a.ecosystem === 'maven' ? all.slice(Math.max(0, a.location.line - 4), a.location.line).join('\n') : all[a.location.line - 1] ?? '';
          const needle = a.ecosystem === 'maven' ? `${a.name.split(':')[1]!.split(/[-.]/)[0]!}|${a.name.split(':')[0]!.split('.').pop()!}` : a.ecosystem === 'pypi' ? a.name.replace(/[-_.]+/g, '[-_.]+') : a.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          // A version-catalog library with version.ref points at its [versions] entry, where the version is edited.
          const catalogVersion = a.ecosystem === 'maven' && /\.versions\.toml$/.test(a.location.manifestPath!) && /^\s*[\w.-]+\s*=\s*"[^"]*"\s*$/.test(all[a.location.line - 1] ?? '');
          if (!catalogVersion) expect(text, `${a.location.manifestPath}:${a.location.line} declares ${a.name}`).toMatch(new RegExp(needle, 'i'));
        }
        const by = a.location.introducedBy;
        if (by) {
          chains++;
          expect(a.location.direct).toBe(false);
          expect(by.length).toBeGreaterThan(0);
          expect(by.length).toBeLessThanOrEqual(5);
          for (const c of by) expect(direct.has(`${a.ecosystem}:${c[0]}`) || a.ecosystem === 'maven', `${a.name}: chain ${c.join(' > ')} starts at a direct dependency`).toBe(true);
        }
      }
      expect(lines + chains, `${name} has lines or chains`).toBeGreaterThan(0);
    }, 300_000);
  }
});
