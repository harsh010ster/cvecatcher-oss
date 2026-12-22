import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { Asset } from '@cvecatcher/contracts';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { applyClojureResolution, findClojureProjects, type ClojureResolverPort } from '../src/clojure.js';

async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'clj-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

describe('Clojure projects (dogfood metabase: 0 of 20 Clojure findings, no gap naming Clojure)', () => {
  it('finds deps.edn and project.clj files, skipping build output and dot directories', async () => {
    const root = await repo({
      'deps.edn': '{}', 'modules/drivers/deps.edn': '{}', 'modules/drivers/athena/deps.edn': '{}', 'legacy/project.clj': '(defproject x "1")',
      'shadow-cljs.edn': '{}', 'bb.edn': '{}', 'node_modules/x/deps.edn': '{}', '.cpcache/deps.edn': '{}', 'target/classes/deps.edn': '{}',
    });
    expect(await findClojureProjects(root)).toEqual(['deps.edn', 'legacy/project.clj', 'modules/drivers/athena/deps.edn', 'modules/drivers/deps.edn']);
    expect(await findClojureProjects(root, (rel) => rel.startsWith('legacy'))).toHaveLength(3);
  });

  it('names the stack in a coverage gap when resolution is off', async () => {
    const root = await repo({ 'deps.edn': '{}', 'bin/tool/deps.edn': '{}' });
    const off = await applyClojureResolution(sampleSbom([]), { root });
    expect(off.sbom.coverageGaps).toEqual(['Clojure: 2 deps.edn/project.clj file(s) (bin/tool/deps.edn, deps.edn) not inventoried (clojure/lein are never run and transitive resolution is off)']);
    expect(await applyClojureResolution(sampleSbom([]), { root: await repo({ 'pom.xml': '' }) })).toEqual({ sbom: sampleSbom([]), added: 0, gaps: [] });
  });

  it("merges pkg:maven packages (Clojars as repository_url, aliases as configuration) and drops cdxgen's pkg:clojars", async () => {
    const root = await repo({ 'deps.edn': '{:deps {}}' });
    const cdxgen: Asset = {
      id: 'x', tenantId: 'tenant-1', kind: 'package', purl: 'pkg:clojars/medley/medley@1.4.0', name: 'medley/medley', version: '1.4.0',
      location: { targetId: 'tgt-payments', manifestPath: 'deps.edn', direct: true },
    };
    const resolver: ClojureResolverPort = {
      resolveClojure: async () => ({
        packages: [
          { name: 'com.h2database:h2', version: '2.1.214', direct: true, scope: 'runtime', manifestPath: 'deps.edn' },
          { name: 'medley:medley', version: '1.4.0', direct: true, scope: 'runtime', manifestPath: 'deps.edn', repositoryUrl: 'https://repo.clojars.org' },
          { name: 'io.undertow:undertow-core', version: '2.3.10.Final', direct: false, scope: 'development', manifestPath: 'deps.edn', configuration: ':cljs' },
          { name: 'org.codehaus.plexus:plexus-utils', version: '3.4.1', direct: false, scope: 'build', manifestPath: 'deps.edn', configuration: ':build' },
        ],
        gaps: ['deps.edn: git dependency io.github.eerohele:pp is not resolved'],
      }),
    };
    const res = await applyClojureResolution(sampleSbom([cdxgen]), { root, resolver });
    expect(res.added).toBe(4);
    expect(res.sbom.components.map((a) => `${a.purl} ${a.location.scope}${a.location.configuration ? ` ${a.location.configuration}` : ''}`)).toEqual([
      'pkg:maven/com.h2database/h2@2.1.214 runtime',
      'pkg:maven/io.undertow/undertow-core@2.3.10.Final development :cljs',
      'pkg:maven/medley/medley@1.4.0?repository_url=https%3A%2F%2Frepo.clojars.org runtime',
      'pkg:maven/org.codehaus.plexus/plexus-utils@3.4.1 build :build',
    ]);
    expect(res.sbom.coverageGaps).toEqual(['Clojure deps.edn: git dependency io.github.eerohele:pp is not resolved']);
  });

  it('keeps the SBOM and reports a gap when the resolver fails', async () => {
    const root = await repo({ 'deps.edn': '{}' });
    const res = await applyClojureResolution(sampleSbom([]), { root, resolver: { resolveClojure: () => Promise.reject(new Error('timeout')) } });
    expect(res.sbom.components).toEqual([]);
    expect(res.sbom.coverageGaps).toEqual(['Clojure: static resolution failed for 1 file(s) (deps.edn): timeout']);
  });
});
