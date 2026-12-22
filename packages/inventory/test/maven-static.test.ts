import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { assetId, type Asset } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { applyMavenResolution, findPomFiles, isMavenResolverPort, type MavenResolverPort } from '../src/sources.js';

// Maven pom.xml inventory without running the build (dogfood WebGoat: 80% of Maven components missing).
async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'maven-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

const mavenAsset = (s: ReturnType<typeof sampleSbom>, name: string, version: string, manifestPath: string, extra: Partial<Asset> = {}): Asset => {
  const [g, a] = name.split(':');
  const purl = `pkg:maven/${g}/${a}@${version}`;
  return { id: assetId(s.tenantId, s.targetId, manifestPath, purl), tenantId: s.tenantId, kind: 'package', purl, ecosystem: 'maven', name, version, location: { targetId: s.targetId, manifestPath, direct: true }, ...extra };
};

describe('findPomFiles', () => {
  it('finds project POMs, never build output, dot dirs or test fixtures under src/', async () => {
    const root = await repo({
      'pom.xml': '<project/>', 'core/pom.xml': '<project/>', 'target/pom.xml': '<project/>', '.mvn/pom.xml': '<project/>',
      'core/src/test/resources/fixture/pom.xml': '<project/>', 'node_modules/x/pom.xml': '<project/>', 'excluded/pom.xml': '<project/>',
    });
    expect(await findPomFiles(root, (rel) => rel.startsWith('excluded'))).toEqual(['core/pom.xml', 'pom.xml']);
  });
});

describe('applyMavenResolution', () => {
  it('reports a coverage gap per checkout when resolution is off, and does nothing without pom.xml', async () => {
    const sbom = sampleSbom([]);
    const off = await applyMavenResolution(sbom, { root: await repo({ 'pom.xml': '<project/>' }) });
    expect(off.added).toBe(0);
    expect(off.sbom.coverageGaps).toEqual([expect.stringMatching(/^Maven: 1 pom\.xml project\(s\) \(pom\.xml\): transitive resolution is off/)]);
    const none = await applyMavenResolution(sbom, { root: await repo({ 'package.json': '{}' }), resolver: { resolvePoms: async () => { throw new Error('not called'); } } });
    expect(none.sbom).toBe(sbom);
  });

  it('merges resolved packages (scope, direct), replaces stale local-only versions, keeps other assets, records gaps', async () => {
    const root = await repo({ 'pom.xml': '<project/>' });
    const base = sampleSbom([]);
    const stale = mavenAsset(base, 'org.apache.commons:commons-lang3', '3.19.0', 'pom.xml');
    const same = mavenAsset(base, 'com.thoughtworks.xstream:xstream', '1.4.5', 'pom.xml', { location: { targetId: base.targetId, manifestPath: 'pom.xml', direct: false } });
    const other = mavenAsset(base, 'org.apache.commons:commons-lang3', '3.19.0', 'tools/pom.xml');
    const sbom = { ...base, components: [stale, same, other] };
    const seen: string[] = [];
    const resolver: MavenResolverPort = {
      resolvePoms: async (files) => {
        seen.push(...files.map((f) => `${f.relPath}:${f.content}`));
        return {
          packages: [
            { name: 'org.apache.commons:commons-lang3', version: '3.14.0', direct: true, scope: 'runtime', manifestPath: 'pom.xml' },
            { name: 'com.thoughtworks.xstream:xstream', version: '1.4.5', direct: true, scope: 'runtime', manifestPath: 'pom.xml' },
            { name: 'org.junit.jupiter:junit-jupiter', version: '5.12.0', direct: true, scope: 'development', manifestPath: 'pom.xml' },
            { name: 'xmlpull:xmlpull', version: '1.1.3.1', direct: false, scope: 'runtime', manifestPath: 'pom.xml' },
          ],
          gaps: ['pom.xml: com.example:unmanaged has no resolvable version (none)'],
        };
      },
    };
    expect(isMavenResolverPort(resolver)).toBe(true);
    const res = await applyMavenResolution(sbom, { root, resolver });
    expect(seen).toEqual(['pom.xml:<project/>']);
    expect(res.added).toBe(3);
    expect(res.sbom.components.map((a) => [a.purl, a.location.manifestPath, a.location.direct, a.location.scope ?? null])).toEqual([
      ['pkg:maven/com.thoughtworks.xstream/xstream@1.4.5', 'pom.xml', true, 'runtime'],
      ['pkg:maven/org.apache.commons/commons-lang3@3.14.0', 'pom.xml', true, 'runtime'],
      ['pkg:maven/org.apache.commons/commons-lang3@3.19.0', 'tools/pom.xml', true, null],
      ['pkg:maven/org.junit.jupiter/junit-jupiter@5.12.0', 'pom.xml', true, 'development'],
      ['pkg:maven/xmlpull/xmlpull@1.1.3.1', 'pom.xml', false, 'runtime'],
    ]);
    expect(res.sbom.components.find((a) => a.name === 'xmlpull:xmlpull')?.id).toBe(assetId(base.tenantId, base.targetId, 'pom.xml', 'pkg:maven/xmlpull/xmlpull@1.1.3.1'));
    expect(res.sbom.coverageGaps).toEqual(['Maven pom.xml: com.example:unmanaged has no resolvable version (none)']);
  });

  it('keeps the local view and records a gap when the resolver fails', async () => {
    const root = await repo({ 'pom.xml': '<project/>' });
    const base = sampleSbom([]);
    const sbom = { ...base, components: [mavenAsset(base, 'a:b', '1', 'pom.xml')] };
    const res = await applyMavenResolution(sbom, { root, resolver: { resolvePoms: async () => { throw new Error('HTTP 429 for x'); } } });
    expect(res.sbom.components).toHaveLength(1);
    expect(res.sbom.coverageGaps).toEqual(['Maven: static resolution failed (HTTP 429 for x); only versions written in the pom.xml are known']);
  });
});
