/**
 * WP-125 (contracts v0.12 AssetLocation.declaredIn): on real repositories,
 * a direct dependency attributed to a lockfile (or inherited by a Maven module) names the manifest and line a person
 * edits; NuGet packages.lock.json gives chains. One known package per ecosystem is pinned (most with a
 * finding in expected.json); the invariants hold for every declaredIn of every case.
 *
 * Runs the inventory as the CLI's reader-first mode does (same wiring as where-to-fix.test.ts). expected.json does not
 * pin declaredIn or chains, so the golden snapshots are unchanged.
 */
import { cp, mkdtemp, readFile, rm } from 'node:fs/promises';
import { existsSync, readdirSync } from 'node:fs';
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

async function inventory(name: string): Promise<{ sbom: Sbom; root: string }> {
  const root = await mkdtemp(join(tmpdir(), `vc-declared-${name}-`));
  dirs.push(root);
  await cp(join(GOLDEN, name, 'repo'), root, { recursive: true });
  const gz = join(GOLDEN, name, 'http.json.gz');
  const plain = join(GOLDEN, name, 'http.json');
  const recordings = existsSync(gz) ? JSON.parse(gunzipSync(await readFile(gz)).toString('utf8')) : existsSync(plain) ? JSON.parse(await readFile(plain, 'utf8')) : {};
  const http = new RecordedHttpClient(recordings);
  const schemes = createSchemeRegistry();
  const adapters = createEcosystemAdapters({ http, scheme: (e) => (schemes.has(e) ? schemes.get(e) : schemes.get('npm')) });
  const resolver = createGradleProjectResolver({ http, compare: (a, b) => schemes.get('maven').compare(a, b) });
  const inv = createReadersOnlyDirectoryInventory({
    clock: fixedClock('2026-12-01T00:00:00.000Z'), manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }),
    gradleResolver: resolver as unknown as GradleResolverPort, mavenResolver: resolver as unknown as MavenResolverPort,
  });
  return { sbom: await inv.fromDirectory(tenantContext(T), sampleTarget(), root, 'a'.repeat(40)), root };
}
const find = (sbom: Sbom, manifestPath: string, name: string, version: string): Asset => {
  const a = sbom.components.find((c) => c.location.manifestPath === manifestPath && c.name === name && c.version === version);
  if (!a) throw new Error(`${manifestPath} ${name}@${version} not inventoried`);
  return a;
};
const hasRow = async (name: string, row: string) => {
  const rows = (JSON.parse(await readFile(join(GOLDEN, name, 'expected.json'), 'utf8')) as { rows: string[] }).rows;
  return rows.some((r) => r.startsWith(row));
};
const lineText = async (root: string, path: string, line: number) => (await readFile(join(root, path), 'utf8')).split(/\r?\n/)[line - 1] ?? '';

/** [case, attributed file, package, version, declaredIn path, line, text on that line, expected.json row prefix (a finding) or ''] */
const PINS: [string, string, string, string, string, number, string, string][] = [
  ['excalidraw', 'examples/with-nextjs/yarn.lock', 'next', '14.0.4', 'examples/with-nextjs/package.json', 15, '"next"', 'examples/with-nextjs/yarn.lock | npm | next@14.0.4 |'],
  ['hono', 'benchmarks/jsx/yarn.lock', 'hono', '3.10.4', 'benchmarks/jsx/package.json', 21, '"hono"', 'benchmarks/jsx/yarn.lock | npm | hono@3.10.4 |'],
  ['py-fastapi-template', 'backend/uv.lock', 'pydantic-settings', '2.12.0', 'backend/pyproject.toml', 21, '"pydantic-settings', 'backend/uv.lock | pypi | pydantic-settings@2.12.0 |'],
  ['py-pdm', 'chatbot/pdm.lock', 'llama-index-core', '0.10.52.post2', 'chatbot/pyproject.toml', 12, '"llama-index-core', 'chatbot/pdm.lock | pypi | llama-index-core@0.10.52.post2 |'],
  // Cargo workspace: declared by a member crate, not by the root Cargo.toml.
  ['alacritty', 'Cargo.lock', 'rustix', '1.1.2', 'alacritty_terminal/Cargo.toml', 35, 'rustix =', 'Cargo.lock | cargo | rustix@1.1.2 |'],
  // Maven: a module inherits the dependency from its parent POM.
  ['dubbo', 'dubbo-demo/dubbo-demo-spring-boot-idl/dubbo-demo-spring-boot-idl-consumer/pom.xml', 'com.google.protobuf:protobuf-java-util', '4.35.0', 'dubbo-demo/dubbo-demo-spring-boot-idl/pom.xml', 82, 'protobuf-java-util', ''],
];

const cache = new Map<string, Promise<{ sbom: Sbom; root: string }>>();
const inv = (name: string) => { let p = cache.get(name); if (!p) { p = inventory(name); cache.set(name, p); } return p; };

describe('declaredIn on real repositories', () => {
  for (const [name, file, pkg, version, path, line, text, row] of PINS) {
    it(`${name}: ${pkg}@${version} in ${file} is declared at ${path}:${line}`, async () => {
      if (row) expect(await hasRow(name, row), `${name}: finding "${row}" is in expected.json`).toBe(true);
      const { sbom, root } = await inv(name);
      const a = find(sbom, file, pkg, version);
      expect(a.location.direct).toBe(true);
      expect(a.location.line).toBeUndefined();
      expect(a.location.declaredIn).toEqual({ path, line });
      expect(await lineText(root, path, line)).toContain(text);
    }, 300_000);
  }

  it('chains from NuGet packages.lock.json (Flow Launcher) for a known transitive finding', async () => {
    expect(await hasRow('nuget-flow-launcher', 'Flow.Launcher.Core/packages.lock.json | nuget | MessagePack@2.5.192 |')).toBe(true);
    expect(find((await inv('nuget-flow-launcher')).sbom, 'Flow.Launcher.Core/packages.lock.json', 'MessagePack', '2.5.192').location.introducedBy).toEqual([['StreamJsonRpc@2.22.11']]);
  }, 300_000);

  // Every case of the corpus: declaredIn only on direct dependencies without a line of their own, and its line declares the package.
  const cases = readdirSync(GOLDEN).filter((d) => existsSync(join(GOLDEN, d, 'repo'))).sort();
  for (const name of cases) {
    it(`${name}: every declaredIn names its package on that line`, async () => {
      const { sbom, root } = await inv(name);
      const texts = new Map<string, string[]>();
      const textOf = async (p: string) => {
        let t = texts.get(p);
        if (!t) { t = (await readFile(join(root, p), 'utf8')).split(/\r?\n/); texts.set(p, t); }
        return t;
      };
      const directs = new Set(sbom.components.filter((c) => c.location.direct).flatMap((c) => [`${c.ecosystem}:${c.name.toLowerCase()}@${c.version}`, `${c.ecosystem}:${c.name.toLowerCase()}`]));
      for (const a of sbom.components) {
        const d = a.location.declaredIn;
        if (d) {
          expect(a.location.direct, `${a.name}: declaredIn only on direct dependencies`).toBe(true);
          expect(a.location.line, `${a.name}: declaredIn only without an own line`).toBeUndefined();
          expect(d.path).not.toBe(a.location.manifestPath);
          expect(d.line).toBeGreaterThan(0);
          const all = await textOf(d.path);
          const eco = a.ecosystem!;
          const text = eco === 'maven' ? all.slice(Math.max(0, d.line! - 4), d.line!).join('\n') : all[d.line! - 1] ?? '';
          const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
          const needle = eco === 'maven' ? `${esc(a.name.split(':')[1]!.split(/[-.]/)[0]!)}|${esc(a.name.split(':')[0]!.split('.').pop()!)}`
            : eco === 'pypi' ? a.name.replace(/[-_.]+/g, '[-_.]+')
              : eco === 'swift' ? esc(a.name.split('/').pop()!)
                : eco === 'hex' ? `:[a-z0-9_]+|${esc(a.name)}` // mix.exs names the app, which may differ from the Hex package
                  : esc(a.name);
          expect(text, `${d.path}:${d.line} declares ${a.name}`).toMatch(new RegExp(needle, 'i'));
        }
        if (a.location.introducedBy && (a.ecosystem === 'nuget' || a.ecosystem === 'hex')) {
          expect(a.location.direct).toBe(false);
          expect(a.location.introducedBy.length).toBeLessThanOrEqual(5);
          // NuGet: a chain may start at a package a referenced project declares, resolved here to another version than in
          // that project's own inventory: its name is still declared.
          for (const c of a.location.introducedBy) {
            const head = c[0]!.toLowerCase();
            const key = a.ecosystem === 'nuget' ? head.slice(0, head.lastIndexOf('@')) : head;
            expect(directs.has(`${a.ecosystem}:${key}`), `${a.name}: ${c.join(' > ')} starts at a declared package`).toBe(true);
          }
        }
      }
    }, 300_000);
  }
});
