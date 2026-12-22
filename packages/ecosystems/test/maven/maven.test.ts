import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { Advisory, VersionScheme } from '@cvecatcher/contracts';
import { ecosystemAdapterConformance } from '@cvecatcher/contracts/conformance';
import { ADV_LOG4J, RecordingLogger, SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { isMavenPrerelease, MavenAdapter, mavenMetadataPath, parseMavenMetadata, RegistryResponseError } from '../../src/maven/index.js';
import { parseXml, XmlParseError } from '../../src/maven/xml.js';
import { LooseScheme } from './loose-scheme.js';

const fx = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), 'utf8');
const LOG4J = 'org.apache.logging.log4j:log4j-core';
const LOG4J_URL = 'GET https://repo1.maven.org/maven2/org/apache/logging/log4j/log4j-core/maven-metadata.xml';
const NOW = '2026-01-01T00:00:00Z';

function recorded(extra: ConstructorParameters<typeof RecordedHttpClient>[0] = {}) {
  return new RecordedHttpClient({ [LOG4J_URL]: { body: fx('log4j-core.maven-metadata.xml') }, ...extra });
}
function adapter(http = recorded(), scheme: VersionScheme = new SimpleSemverScheme('maven')) {
  return new MavenAdapter({ http, scheme, logger: new RecordingLogger() });
}
function log4jAdv(id: string, fixed: string, introduced = '2.0.1'): Advisory {
  return { ...ADV_LOG4J, id, aliases: [], affected: [{ ecosystem: 'maven', packageName: LOG4J, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced }, { fixed }] }] }] };
}
// The Log4Shell follow-ups (simplified ranges).
const CVE_45046 = log4jAdv('CVE-2021-45046', '2.16.0');
const CVE_45105 = log4jAdv('CVE-2021-45105', '2.17.0');
const CVE_44832 = log4jAdv('CVE-2021-44832', '2.17.1');

ecosystemAdapterConformance('maven (recorded Maven Central)', () => adapter(), {
  packageName: LOG4J, vulnerable: '2.14.1', expectedFix: '2.15.0', advisory: ADV_LOG4J,
});

describe('MavenAdapter.listVersions', () => {
  it('reads maven-metadata.xml from Maven Central in document order', async () => {
    const http = recorded();
    const versions = await adapter(http).listVersions(LOG4J);
    expect(http.requests).toEqual([LOG4J_URL]);
    expect(versions[0]).toEqual({ version: '2.0-alpha1' });
    expect(versions.map((v) => v.version)).toContain('2.17.1');
    expect(versions.at(-1)).toEqual({ version: '3.0.0-beta3' });
    expect(versions).toHaveLength(78);
  });
  it('honours a mirror URL', async () => {
    const http = new RecordedHttpClient({ 'GET https://mirror.example/repo/junit/junit/maven-metadata.xml': { body: '<metadata><versioning><versions><version>4.13.2</version></versions></versioning></metadata>' } });
    const a = new MavenAdapter({ http, scheme: new SimpleSemverScheme('maven'), repositoryUrl: 'https://mirror.example/repo/' });
    expect(await a.listVersions('junit:junit')).toEqual([{ version: '4.13.2' }]);
  });
  it('returns [] for unknown artifacts and throws on server errors', async () => {
    const http = new RecordedHttpClient({
      'GET https://repo1.maven.org/maven2/com/example/nope/maven-metadata.xml': { status: 404, body: '' },
      'GET https://repo1.maven.org/maven2/com/example/boom/maven-metadata.xml': { status: 503, body: 'unavailable' },
    });
    const a = adapter(http);
    expect(await a.listVersions('com.example:nope')).toEqual([]);
    expect(await a.minimalSafeUpgrade({ packageName: 'com.example:nope', currentVersion: '1.0', advisory: ADV_LOG4J, otherAdvisories: [], now: NOW })).toBeNull();
    await expect(a.listVersions('com.example:boom')).rejects.toBeInstanceOf(RegistryResponseError);
  });
  it('rejects malformed coordinates', () => {
    expect(() => mavenMetadataPath('log4j-core')).toThrow(/groupId:artifactId/);
    expect(() => mavenMetadataPath('a:b:c')).toThrow();
    expect(mavenMetadataPath('org.apache.logging.log4j:log4j-core')).toBe('org/apache/logging/log4j/log4j-core/maven-metadata.xml');
  });
  it('releaseNotes is empty', async () => {
    expect(await adapter().releaseNotes(LOG4J, '2.14.1', '2.15.0')).toBe('');
  });
});

describe('MavenAdapter.minimalSafeUpgrade', () => {
  it('skips past versions still affected by other advisories', async () => {
    const fix = await adapter().minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', advisory: ADV_LOG4J, otherAdvisories: [CVE_44832, CVE_45105, CVE_45046], now: NOW });
    expect(fix).toMatchObject({ currentVersion: '2.14.1', targetVersion: '2.17.1', bump: 'minor', remainingAdvisories: [], withinConstraint: true, foundAt: NOW });
    expect(fix?.fixedVersions.slice(0, 4)).toEqual(['2.15.0', '2.16.0', '2.17.0', '2.17.1']);
  });
  it('prefers a version within the constraint, else reports withinConstraint=false', async () => {
    const a = adapter();
    const inC = await a.minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', constraint: '>=2.14,<2.17', advisory: ADV_LOG4J, otherAdvisories: [CVE_45046], now: NOW });
    expect(inC).toMatchObject({ targetVersion: '2.16.0', withinConstraint: true, remainingAdvisories: [] });
    const outC = await a.minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', constraint: '>=2.14,<2.17', advisory: ADV_LOG4J, otherAdvisories: [CVE_44832], now: NOW });
    expect(outC).toMatchObject({ targetVersion: '2.17.1', withinConstraint: false, remainingAdvisories: [] });
  });
  it('reports remaining advisories when no clean version exists', async () => {
    const never = log4jAdv('CVE-X', '99.0');
    const fix = await adapter().minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', advisory: ADV_LOG4J, otherAdvisories: [never], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '2.15.0', remainingAdvisories: ['CVE-X'] });
  });
  it('ignores advisory ranges for other ecosystems', async () => {
    const npmOnly: Advisory = { ...ADV_LOG4J, affected: [{ ...ADV_LOG4J.affected[0]!, ecosystem: 'npm' }] };
    const fix = await adapter().minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.0', advisory: npmOnly, otherAdvisories: [], now: NOW });
    expect(fix?.targetVersion).toBe('2.14.1');
  });
  it('returns null when nothing is fixed yet', async () => {
    const unfixed: Advisory = { ...ADV_LOG4J, affected: [{ ecosystem: 'maven', packageName: LOG4J, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }] };
    expect(await adapter().minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', advisory: unfixed, otherAdvisories: [], now: NOW })).toBeNull();
  });
  it('does not propose pre-releases while a stable fix exists', async () => {
    const a = adapter(recorded(), new LooseScheme('maven'));
    const fix = await a.minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.0-beta9', advisory: log4jAdv('CVE-Y', '2.0-rc1', '0'), otherAdvisories: [], now: NOW });
    // current is a pre-release, so 2.0-rc1 is acceptable
    expect(fix?.targetVersion).toBe('2.0-rc1');
    const stable = await a.minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.25.0', advisory: log4jAdv('CVE-Z', '2.26.0', '0'), otherAdvisories: [], now: NOW });
    expect(stable?.targetVersion).toBe('2.26.0');
    expect(stable?.fixedVersions).toEqual(['2.26.0', '2.26.1']);
  });
  it('falls back to a pre-release when it is the only fix', async () => {
    const a = adapter(recorded(), new LooseScheme('maven'));
    const fix = await a.minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.26.1', advisory: log4jAdv('CVE-W', '3.0.0-beta2', '0'), otherAdvisories: [], now: NOW });
    expect(fix).toMatchObject({ targetVersion: '3.0.0-beta2', bump: 'major', fixedVersions: ['3.0.0-beta2', '3.0.0-beta3'] });
  });
  it('is deterministic', async () => {
    const run = () => adapter().minimalSafeUpgrade({ packageName: LOG4J, currentVersion: '2.14.1', advisory: ADV_LOG4J, otherAdvisories: [CVE_45105, CVE_45046], now: NOW });
    expect(JSON.stringify(await run())).toBe(JSON.stringify(await run()));
  });
});

describe('MavenAdapter.parseManifest', () => {
  it('parses pom.xml dependencies, properties and dependencyManagement', () => {
    expect(adapter().parseManifest('services/payments/pom.xml', fx('pom.xml'))).toEqual([
      { name: 'com.acme:payments-model', constraint: '7.1.0', resolved: '7.1.0', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'com.fasterxml.jackson.core:jackson-databind', constraint: '2.13.0', resolved: '2.13.0', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'com.google.guava:guava', constraint: '[31.0,33.0)', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'junit:junit', constraint: '4.13.2', resolved: '4.13.2', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'org.apache.logging.log4j:log4j-core', constraint: '2.14.1', resolved: '2.14.1', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'org.slf4j:slf4j-api', constraint: '1.7.36', resolved: '1.7.36', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'org.springframework.boot:spring-boot-dependencies', constraint: '2.7.18', resolved: '2.7.18', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'org.springframework.boot:spring-boot-starter-web', constraint: '', direct: true, manifestPath: 'services/payments/pom.xml' },
      { name: 'org.yaml:snakeyaml', constraint: '1.33', resolved: '1.33', direct: false, role: 'constraint', manifestPath: 'services/payments/pom.xml' },
    ]);
  });
  it('leaves unresolvable properties as written', () => {
    const pom = '<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId><version>${missing.version}</version></dependency></dependencies></project>';
    expect(adapter().parseManifest('pom.xml', pom)).toEqual([{ name: 'a:b', constraint: '${missing.version}', direct: true, manifestPath: 'pom.xml' }]);
  });
  it('parses gradle.lockfile', () => {
    const d = adapter().parseManifest('app/gradle.lockfile', fx('gradle.lockfile'));
    expect(d.map((x) => `${x.name}@${x.resolved}`)).toEqual([
      'com.fasterxml.jackson.core:jackson-annotations@2.15.2',
      'com.fasterxml.jackson.core:jackson-core@2.15.2',
      'com.fasterxml.jackson.core:jackson-databind@2.15.2',
      'com.google.guava:guava@32.1.2-jre',
      'org.apache.logging.log4j:log4j-api@2.14.1',
      'org.apache.logging.log4j:log4j-core@2.14.1',
    ]);
    expect(d.every((x) => x.direct === false && x.constraint === x.resolved && x.manifestPath === 'app/gradle.lockfile')).toBe(true);
  });
  it('combines build.gradle.kts with gradle.lockfile', () => {
    const d = adapter().parseManifest('app/build.gradle.kts', fx('build.gradle.kts'), { path: 'app/gradle.lockfile', content: fx('gradle.lockfile') });
    const by = Object.fromEntries(d.map((x) => [x.name, x]));
    expect(by['com.fasterxml.jackson.core:jackson-databind']).toEqual({ name: 'com.fasterxml.jackson.core:jackson-databind', constraint: '2.15.+', resolved: '2.15.2', direct: true, manifestPath: 'app/build.gradle.kts' });
    expect(by['org.apache.logging.log4j:log4j-core']).toMatchObject({ resolved: '2.14.1', direct: true });
    expect(by['org.apache.logging.log4j:log4j-api']).toMatchObject({ resolved: '2.14.1', direct: false });
    expect(by['commented.out:thing']).toBeUndefined();
    expect(by['also.commented:out']).toBeUndefined();
    expect(d.map((x) => x.name)).toEqual([...d.map((x) => x.name)].sort());
  });
  it('build.gradle without a lockfile keeps dynamic versions unresolved', () => {
    const d = adapter().parseManifest('build.gradle', fx('build.gradle.kts'));
    expect(d.find((x) => x.name === 'com.fasterxml.jackson.core:jackson-databind')).toEqual({ name: 'com.fasterxml.jackson.core:jackson-databind', constraint: '2.15.+', direct: true, manifestPath: 'build.gradle' });
    expect(d.find((x) => x.name === 'com.google.guava:guava')?.resolved).toBe('32.1.2-jre');
  });
  it('rejects unsupported manifests', () => {
    expect(() => adapter().parseManifest('package.json', '{}')).toThrow(/unsupported manifest/);
  });
});

describe('maven helpers', () => {
  it('detects pre-releases', () => {
    for (const v of ['2.0-alpha1', '2.0-beta9', '2.0-rc1', '1.0-SNAPSHOT', '5.0.0-M3', '1.0.0.CR1', '3.0.0-beta3', '21-ea']) expect(isMavenPrerelease(v), v).toBe(true);
    for (const v of ['2.17.1', '32.1.2-jre', '5.3.30.RELEASE', '2.0.0.Final', '1.33', '4.1.100.Final']) expect(isMavenPrerelease(v), v).toBe(false);
  });
  it('parses XML with comments, CDATA, entities and attributes', () => {
    const doc = parseXml('<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><metadata a=\'1\'><!-- c --><versioning><versions><version>1&amp;2</version><version><![CDATA[3<4]]></version><version/></versions></versioning></metadata>');
    expect(doc.children[0]?.attrs).toEqual({ a: '1' });
    expect(parseMavenMetadata('<metadata><versioning><versions><version> 1.0 </version><version/></versions></versioning></metadata>')).toEqual(['1.0']);
    expect(doc.children[0]?.children[0]?.children[0]?.children.map((c) => c.text)).toEqual(['1&2', '3<4', '']);
  });
  it('rejects malformed XML', () => {
    expect(() => parseXml('<a><b></a>')).toThrow(XmlParseError);
    expect(() => parseXml('<a>')).toThrow(XmlParseError);
    expect(() => parseXml('<a><!-- x')).toThrow(XmlParseError);
  });
});
