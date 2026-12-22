import { describe, expect, it } from 'vitest';
import { assetId } from '@cvecatcher/contracts';
import {
  codeownersFor, FIXTURE_TENANT, fixtureAssets, fixtureCycloneDx, fixtureSbom, listRepoFiles, readRepoFile, REPO_FIXTURE_KEYS,
  repoFixture, repoFixtureByTargetId, repoFiles, teamIdFromOwner,
} from '../src/index.js';

describe('fixture repos', () => {
  it('has the five repos with manifests and a CODEOWNERS file', () => {
    expect(REPO_FIXTURE_KEYS).toEqual(['node-lodash', 'python-requests', 'java-log4j', 'monorepo', 'go-negative']);
    for (const key of REPO_FIXTURE_KEYS) {
      const f = repoFixture(key);
      const files = listRepoFiles(key);
      expect(files).toContain(f.codeownersPath);
      for (const c of f.components) expect(files, `${key}: ${c.manifestPath}`).toContain(c.manifestPath);
      expect(f.expectedFindings.length).toBeGreaterThan(0);
    }
  });

  it('(a) node service pins lodash@4.17.20 in package-lock.json', () => {
    const lock = JSON.parse(readRepoFile('node-lodash', 'package-lock.json')) as { lockfileVersion: number; packages: Record<string, { version?: string; integrity?: string }> };
    expect(lock.lockfileVersion).toBe(3);
    expect(lock.packages['node_modules/lodash']?.version).toBe('4.17.20');
    expect(lock.packages['node_modules/lodash']?.integrity).toMatch(/^sha512-/);
    expect(readRepoFile('node-lodash', 'src/render.js')).toContain('_.template(');
  });

  it('(b) python service pins requests==2.25.0 and its transitive deps', () => {
    const req = readRepoFile('python-requests', 'requirements.txt');
    expect(req).toMatch(/^requests==2\.25\.0$/m);
    for (const c of repoFixture('python-requests').components) expect(req).toContain(`${c.name}==${c.version}`);
    expect(repoFixture('python-requests').components.filter((c) => c.direct).map((c) => c.name)).toEqual(['requests']);
  });

  it('(c) java service depends on log4j-core 2.14.1', () => {
    const pom = readRepoFile('java-log4j', 'pom.xml');
    expect(pom).toContain('<artifactId>log4j-core</artifactId>');
    expect(pom).toContain('<log4j2.version>2.14.1</log4j2.version>');
  });

  it('(d) monorepo routes services/payments and services/search to different teams sharing lodash', () => {
    const f = repoFixture('monorepo');
    const co = readRepoFile('monorepo', '.github/CODEOWNERS');
    const owner = (p: string) => teamIdFromOwner(codeownersFor(co, p)!.owners[0]!);
    expect(owner('services/payments/package-lock.json')).toBe('payments');
    expect(owner('services/search/package-lock.json')).toBe('search');
    expect(owner('README.md')).toBe('platform');
    const lodash = f.components.filter((c) => c.name === 'lodash');
    expect(lodash.map((c) => c.manifestPath)).toEqual(['services/payments/package-lock.json', 'services/search/package-lock.json']);
    expect(new Set(lodash.map((c) => c.version))).toEqual(new Set(['4.17.20']));
    expect(f.expectedFindings.map((x) => x.teamId)).toEqual(['payments', 'search']);
  });

  it('(e) go service imports x/text/language but never calls the vulnerable symbols', () => {
    expect(readRepoFile('go-negative', 'go.mod')).toContain('require golang.org/x/text v0.3.7');
    expect(readRepoFile('go-negative', 'go.sum')).toContain('golang.org/x/text v0.3.7 h1:');
    const main = readRepoFile('go-negative', 'main.go');
    expect(main).toContain('"golang.org/x/text/language"');
    expect(main).not.toMatch(/ParseAcceptLanguage\(|MatchStrings\(/);
    expect(repoFixture('go-negative').expectedFindings[0]).toMatchObject({ advisoryId: 'CVE-2022-32149', reachable: false });
  });

  it('builds deterministic SBOMs with contract asset ids', () => {
    const a = fixtureSbom('monorepo');
    const b = fixtureSbom('monorepo');
    expect(a).toEqual(b);
    expect(a.format).toBe('cyclonedx-1.6');
    const lodash = a.components.find((c) => c.name === 'lodash' && c.location.manifestPath === 'services/search/package-lock.json')!;
    expect(lodash.id).toBe(assetId(FIXTURE_TENANT, 'tgt-monorepo', 'services/search/package-lock.json', 'pkg:npm/lodash@4.17.20'));
    expect(new Set(a.components.map((c) => c.id)).size).toBe(a.components.length);
    expect(fixtureAssets('go-negative', 't-other')[0]!.tenantId).toBe('t-other');
  });

  it('emits a CycloneDX 1.6 document equivalent to the SBOM', () => {
    for (const key of REPO_FIXTURE_KEYS) {
      const bom = fixtureCycloneDx(key);
      expect(bom.bomFormat).toBe('CycloneDX');
      expect(bom.specVersion).toBe('1.6');
      expect(bom.serialNumber).toMatch(/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/);
      expect(bom.components.map((c) => c.purl)).toEqual(fixtureSbom(key).components.map((c) => c.purl));
      expect(JSON.stringify(bom)).toBe(JSON.stringify(fixtureCycloneDx(key)));
    }
    expect(fixtureCycloneDx('java-log4j').components[1]).toMatchObject({ group: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1' });
  });

  it('returns copies and resolves fixtures by target id', () => {
    const f = repoFixture('node-lodash');
    f.components.length = 0;
    expect(repoFixture('node-lodash').components.length).toBe(2);
    expect(repoFixtureByTargetId('tgt-java-log4j')?.key).toBe('java-log4j');
    expect(repoFixtureByTargetId('nope')).toBeUndefined();
    expect(Object.keys(repoFiles('go-negative'))).toEqual(['CODEOWNERS', 'go.mod', 'go.sum', 'main.go']);
  });
});
