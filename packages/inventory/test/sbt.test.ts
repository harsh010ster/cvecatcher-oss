import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { assetId } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { applySbtResolution, findSbtBuilds, jvmPurl, mergeJvmPackages, type SbtResolverPort } from '../src/sbt.js';

async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sbt-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

describe('sbt builds (dogfood lila: an sbt build scanned as 0 Maven packages, no gap)', () => {
  it('finds builds and their definition files; meta-meta-build, src/ and nested builds are kept apart', async () => {
    const root = await repo({
      'build.sbt': '', 'project/build.properties': 'sbt.version=2.1.1\n', 'project/Dependencies.scala': '', 'project/BuildSettings.scala': '',
      'project/plugins.sbt': '', 'project/project/metabuild.sbt': '', 'project/README.md': '',
      'modules/core/build.sbt': '', 'modules/core/src/sbt-test/plugin/simple/build.sbt': '',
      'tools/other/project/build.properties': 'sbt.version=1.10.0\n', 'tools/other/build.sbt': '', 'tools/other/project/Deps.scala': '',
      'docs/project/build.properties': '# not sbt\n', 'target/streams/build.sbt': '', 'node_modules/x/build.sbt': '',
    });
    expect(await findSbtBuilds(root)).toEqual([
      { root: '', files: ['build.sbt', 'modules/core/build.sbt', 'project/BuildSettings.scala', 'project/Dependencies.scala', 'project/plugins.sbt'] },
      { root: 'tools/other', files: ['tools/other/build.sbt', 'tools/other/project/Deps.scala'] },
    ]);
    expect(await findSbtBuilds(root, (rel) => rel.startsWith('tools'))).toHaveLength(1);
  });

  it('reports every build as a coverage gap when resolution is off, and nothing for repos without sbt', async () => {
    const root = await repo({ 'build.sbt': 'libraryDependencies += "a" % "b" % "1"\n' });
    const off = await applySbtResolution(sampleSbom([]), { root });
    expect(off.added).toBe(0);
    expect(off.sbom.coverageGaps).toEqual(['sbt build (repository root): not inventoried (sbt is never run and transitive resolution is off)']);
    const none = await applySbtResolution(sampleSbom([]), { root: await repo({ 'package.json': '{}' }) });
    expect(none).toEqual({ sbom: sampleSbom([]), added: 0, gaps: [] });
  });

  it('merges resolved packages: pkg:maven with repository_url off Central, scope, configuration, prefixed gaps', async () => {
    const root = await repo({ 'build.sbt': '...', 'project/Dependencies.scala': '...' });
    const seen: string[][] = [];
    const resolver: SbtResolverPort = {
      async resolveSbt(files) {
        seen.push(files.map((f) => f.relPath));
        return {
          packages: [
            { name: 'com.github.lichess-org.liplay:play-netty-server_3', version: '3.2.0', direct: true, scope: 'runtime', manifestPath: 'project/Dependencies.scala', configuration: 'compile', repositoryUrl: 'https://jitpack.io' },
            { name: 'io.netty:netty-codec-http', version: '4.2.6.Final', direct: false, scope: 'runtime', manifestPath: 'project/Dependencies.scala' },
            { name: 'org.scalameta:munit_3', version: '1.3.6', direct: true, scope: 'development', manifestPath: 'project/Dependencies.scala', configuration: 'test' },
          ],
          gaps: ['project/Dependencies.scala: a module\'s group or artifact is not statically known (notifier is not a statically known value)'],
        };
      },
    };
    const res = await applySbtResolution(sampleSbom([]), { root, resolver });
    expect(seen).toEqual([['build.sbt', 'project/Dependencies.scala']]);
    expect(res.added).toBe(3);
    expect(res.sbom.components.map((a) => `${a.purl} ${a.location.manifestPath} ${a.location.scope}${a.location.direct ? ' direct' : ''}${a.location.configuration ? ` ${a.location.configuration}` : ''}`)).toEqual([
      'pkg:maven/com.github.lichess-org.liplay/play-netty-server_3@3.2.0?repository_url=https%3A%2F%2Fjitpack.io project/Dependencies.scala runtime direct compile',
      'pkg:maven/io.netty/netty-codec-http@4.2.6.Final project/Dependencies.scala runtime',
      'pkg:maven/org.scalameta/munit_3@1.3.6 project/Dependencies.scala development direct test',
    ]);
    const a = res.sbom.components[1]!;
    expect(a.id).toBe(assetId(a.tenantId, a.location.targetId, 'project/Dependencies.scala', a.purl!));
    expect(a.ecosystem).toBe('maven');
    expect(res.sbom.coverageGaps).toEqual(['sbt build (repository root): project/Dependencies.scala: a module\'s group or artifact is not statically known (notifier is not a statically known value)']);
  });

  it('turns resolver failures and empty results into gaps', async () => {
    const root = await repo({ 'build.sbt': '' });
    const failing = await applySbtResolution(sampleSbom([]), { root, resolver: { resolveSbt: () => Promise.reject(new Error('deps.dev unreachable')) } });
    expect(failing.sbom.coverageGaps).toEqual(['sbt build (repository root): static resolution failed (deps.dev unreachable)']);
    const empty = await applySbtResolution(sampleSbom([]), { root, resolver: { resolveSbt: async () => ({ packages: [], gaps: [] }) } });
    expect(empty.sbom.coverageGaps).toEqual(['sbt build (repository root): no dependencies could be read statically']);
  });

  it('merging is idempotent and keeps the strongest scope', () => {
    const p = { name: 'g:a', version: '1', direct: false, scope: 'development' as const, manifestPath: 'build.sbt' };
    const once = mergeJvmPackages(sampleSbom([]), [p], []);
    const twice = mergeJvmPackages(once.sbom, [{ ...p, direct: true, scope: 'runtime' }], []);
    expect(twice.added).toBe(0);
    expect(twice.sbom.components.map((c) => [c.location.direct, c.location.scope])).toEqual([[true, 'runtime']]);
    expect(jvmPurl({ name: 'g:a', version: '1', repositoryUrl: 'https://repo.clojars.org' })).toBe('pkg:maven/g/a@1?repository_url=https%3A%2F%2Frepo.clojars.org');
    expect(jvmPurl({ name: 'nogroup', version: '1' })).toBeUndefined();
  });
});
