import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  createMavenSubtreeCache, createMavenSubtreeMetadata, createMavenSubtreeResolver, resolveMavenProjectGraph, resolveSubtree, type MavenSubtreeContext,
} from '../../src/maven/resolve.js';

// One artifact version's transitive closure, mediated like resolveMavenTree. All HTTP is recorded.
const C = 'https://repo1.maven.org/maven2';
const D = 'https://api.deps.dev/v3/systems/maven/packages';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const cmp = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true });
const reqUrl = (n: string, v: string) => `GET ${D}/${encodeURIComponent(n)}/versions/${encodeURIComponent(v)}:requirements`;
const reqs = (...deps: { name: string; version: string; scope?: string; optional?: boolean; exclusions?: string[] }[]) => ({
  body: { maven: { dependencies: deps.map((d) => ({
    name: d.name, version: d.version, resolvedName: d.name, resolvedVersion: d.version, scope: d.scope ?? 'compile', resolvedScope: d.scope ?? 'compile',
    optional: d.optional ? 'true' : 'false', resolvedOptional: d.optional ? 'true' : 'false', exclusions: d.exclusions ?? [], type: '', origin: '',
  })) } },
});
const ctxOf = (rec: Recordings, extra: Partial<MavenSubtreeContext> = {}) => {
  const http = new RecordedHttpClient(rec);
  return { http, ctx: { http, compare: cmp, ...extra } satisfies MavenSubtreeContext };
};

// root -> a 1.0 -> c 1.0 (depth 2), root -> b 1.0 -> c 2.0 (depth 2, later), root -> b -> d (excluded on a path)
const TREE: Recordings = {
  [reqUrl('g:root', '1.0')]: reqs(
    { name: 'g:a', version: '1.0' },
    { name: 'g:b', version: '1.0', exclusions: ['g:d'] },
    { name: 'g:t', version: '1.0', scope: 'test' },
    { name: 'g:o', version: '1.0', optional: true },
    { name: 'g:r', version: '1.0', scope: 'runtime' },
  ),
  [reqUrl('g:a', '1.0')]: reqs({ name: 'g:c', version: '1.0' }),
  [reqUrl('g:b', '1.0')]: reqs({ name: 'g:c', version: '2.0' }, { name: 'g:d', version: '1.0' }),
  [reqUrl('g:c', '1.0')]: reqs(),
  [reqUrl('g:c', '3.0')]: reqs({ name: 'g:e', version: '1.0' }),
  [reqUrl('g:e', '1.0')]: reqs(),
  [reqUrl('g:r', '1.0')]: reqs(),
};

describe('resolveSubtree', () => {
  it('nearest wins (first declaration at equal depth), exclusions per path, transitive test/optional dropped', async () => {
    const { ctx } = ctxOf(TREE);
    const s = await resolveSubtree('g:root', '1.0', ctx);
    expect(Object.fromEntries(s!.versions)).toEqual({ 'g:a': '1.0', 'g:b': '1.0', 'g:c': '1.0', 'g:r': '1.0' });
    expect(s!.packages.map((p) => [p.name, p.scope, p.via])).toEqual([
      ['g:a', 'runtime', ['g:root']], ['g:b', 'runtime', ['g:root']], ['g:c', 'runtime', ['g:root']], ['g:r', 'runtime', ['g:root']],
    ]);
    expect(s!.gaps).toEqual([]);
  });

  it("the project's dependencyManagement (BOM imports included) pins transitive versions, also the subtree under them", async () => {
    const { ctx } = ctxOf(TREE, { managed: new Map([['g:c', { version: '3.0' }]]) });
    const s = await resolveSubtree('g:root', '1.0', ctx);
    expect(s!.versions.get('g:c')).toBe('3.0');
    expect(s!.versions.get('g:e')).toBe('1.0'); // c 3.0's own requirement
  });

  it("the declaration's exclusions and scope apply to the whole closure", async () => {
    const { ctx } = ctxOf(TREE, { exclusions: [['g', 'a']], scope: 'test' });
    const s = await resolveSubtree('g:root', '1.0', ctx);
    expect(s!.versions.has('g:a')).toBe(false);
    expect(s!.versions.get('g:c')).toBe('2.0'); // only b's copy remains
    expect(s!.packages.every((p) => p.scope === 'development')).toBe(true);
  });

  it('caches per coordinate@version and shares requirement lookups across roots', async () => {
    const { http, ctx } = ctxOf(TREE);
    await resolveSubtree('g:root', '1.0', ctx);
    const n = http.requests.length;
    await resolveSubtree('g:root', '1.0', ctx);
    await resolveSubtree('g:a', '1.0', ctx); // a and c already fetched for root
    expect(http.requests.length).toBe(n);
    expect(new Set(http.requests).size).toBe(http.requests.length);
  });

  it('a shared cache keeps contexts apart (different managed pins give different subtrees)', async () => {
    const http = new RecordedHttpClient(TREE);
    const cache = createMavenSubtreeCache();
    const meta = createMavenSubtreeMetadata({ http, compare: cmp, cache });
    expect((await meta.resolveSubtree('g:root', '1.0'))?.get('g:c')).toBe('1.0');
    expect((await meta.resolveSubtree('g:root', '1.0', { managed: new Map([['g:c', '3.0']]) }))?.get('g:c')).toBe('3.0');
    expect((await meta.resolveSubtree('g:root', '1.0', { exclusions: [['g', undefined]] }))?.size).toBe(0);
  });

  it('an unknown root version is null, not an empty (seemingly fixed) tree', async () => {
    const { ctx } = ctxOf({ [reqUrl('g:root', '9.9')]: { status: 404, body: '' } });
    expect(await resolveSubtree('g:root', '9.9', ctx)).toBeNull();
    expect(await createMavenSubtreeResolver(ctx)('g:root', '9.9')).toBeNull();
  });

  it('real (recorded deps.dev): moshi 1.11.0 pulls okio 1.17.5; moshi 1.15.1 pulls okio-jvm 3.7.0 and no okio', async () => {
    const rec = JSON.parse(readFileSync(fileURLToPath(new URL('./resolve-subtree.moshi.http.json', import.meta.url)), 'utf8')) as Recordings;
    const resolve = createMavenSubtreeResolver({ http: new RecordedHttpClient(rec), compare: cmp });
    expect(Object.fromEntries((await resolve('com.squareup.moshi:moshi', '1.11.0'))!)).toEqual({ 'com.squareup.okio:okio': '1.17.5' });
    const after = (await resolve('com.squareup.moshi:moshi', '1.15.1'))!;
    expect(after.has('com.squareup.okio:okio')).toBe(false);
    expect(after.get('com.squareup.okio:okio-jvm')).toBe('3.7.0');
    // kotlin-stdlib: okio-jvm (declared first) and kotlin-stdlib-jdk8 both require it at depth 2; the first wins.
    expect(after.get('org.jetbrains.kotlin:kotlin-stdlib')).toBe('1.9.21');
  });
});

describe('resolveMavenProjectGraph', () => {
  const pom = (body: string) => `<project><modelVersion>4.0.0</modelVersion>${body}</project>`;
  it('reads the local parent chain, applies its dependencyManagement and reports via per package', async () => {
    const files: Record<string, string> = {
      'pom.xml': pom(`<groupId>x</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>
        <dependencyManagement><dependencies><dependency><groupId>g</groupId><artifactId>c</artifactId><version>3.0</version></dependency></dependencies></dependencyManagement>`),
      'app/pom.xml': pom(`<parent><groupId>x</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>app</artifactId>
        <dependencies><dependency><groupId>g</groupId><artifactId>root</artifactId><version>1.0</version>
          <exclusions><exclusion><groupId>g</groupId><artifactId>r</artifactId></exclusion></exclusions></dependency></dependencies>`),
    };
    const http = new RecordedHttpClient(TREE);
    const g = await resolveMavenProjectGraph('app/pom.xml', async (p) => files[p] ?? null, { http, compare: cmp, cache: createMavenSubtreeCache() });
    expect(g!.managed.get('g:c')).toBe('3.0');
    expect(g!.directs).toEqual([{ name: 'g:root', version: '1.0', exclusions: [['g', 'r']] }]);
    expect(g!.packages.find((p) => p.name === 'g:c')).toMatchObject({ version: '3.0', via: ['g:root'] });
    expect(g!.packages.some((p) => p.name === 'g:r')).toBe(false);
    expect(http.requests.every((r) => r.startsWith(`GET ${D}`))).toBe(true); // the parent is local: nothing fetched from ${C}
  });

  it('null when the manifest is missing or not a POM', async () => {
    const http = new RecordedHttpClient({});
    expect(await resolveMavenProjectGraph('pom.xml', async () => null, { http, compare: cmp })).toBeNull();
    expect(await resolveMavenProjectGraph('pom.xml', async () => '<x/>', { http, compare: cmp })).toBeNull();
  });
});
