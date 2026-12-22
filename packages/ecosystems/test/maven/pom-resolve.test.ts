import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  createGradleProjectResolver, createMavenProjectResolver, depsDevRequirements, EffectivePomBuilder, readRawPom, repositoryPomSource, resolveMavenTree,
} from '../../src/maven/index.js';

// Maven pom.xml inventory without running Maven. All HTTP is recorded (Maven Central + deps.dev).
const C = 'https://repo1.maven.org/maven2';
const D = 'https://api.deps.dev/v3/systems/maven/packages';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const cmp = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true });
const noSleep = async () => {};

const pom = (body: string) => `<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>${body}</project>`;
const dep = (g: string, a: string, extra = '') => `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${extra}</dependency>`;
const pomUrl = (g: string, a: string, v: string) => `GET ${C}/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;
const reqUrl = (n: string, v: string) => `GET ${D}/${encodeURIComponent(n)}/versions/${encodeURIComponent(v)}:requirements`;
const reqs = (...deps: { name: string; version: string; scope?: string; optional?: boolean; exclusions?: string[]; type?: string }[]) => ({
  body: { maven: { dependencies: deps.map((d) => ({
    name: d.name, version: d.version, resolvedName: d.name, resolvedVersion: d.version, scope: d.scope ?? 'compile', resolvedScope: d.scope ?? 'compile',
    optional: d.optional ? 'true' : 'false', resolvedOptional: d.optional ? 'true' : 'false', exclusions: d.exclusions ?? [], type: d.type ?? '', origin: '',
  })) } },
});

// The WebGoat shape: project -> spring-boot-starter-parent (local props) -> spring-boot-dependencies (managed
// ${commons-lang3.version}), plus an imported BOM; the project overrides commons-lang3.version.
const STARTER_PARENT = pom(`
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>4.1.2</version></parent>
  <artifactId>spring-boot-starter-parent</artifactId><packaging>pom</packaging>
  <properties><java.version>17</java.version></properties>`);
const BOOT_DEPENDENCIES = pom(`
  <groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>4.1.2</version><packaging>pom</packaging>
  <properties><commons-lang3.version>3.19.0</commons-lang3.version><jackson-bom.version>2.21.0</jackson-bom.version></properties>
  <dependencyManagement><dependencies>
    ${dep('org.apache.commons', 'commons-lang3', '<version>${commons-lang3.version}</version>')}
    ${dep('org.springframework.boot', 'spring-boot-starter-web', '<version>4.1.2</version>')}
    ${dep('com.fasterxml.jackson', 'jackson-bom', '<version>${jackson-bom.version}</version><type>pom</type><scope>import</scope>')}
    ${dep('org.yaml', 'snakeyaml', '<version>2.5</version>')}
  </dependencies></dependencyManagement>`);
const JACKSON_BOM = pom(`
  <groupId>com.fasterxml.jackson</groupId><artifactId>jackson-bom</artifactId><version>2.21.0</version><packaging>pom</packaging>
  <properties><commons-lang3.version>1.0-never-used</commons-lang3.version></properties>
  <dependencyManagement><dependencies>
    ${dep('com.fasterxml.jackson.core', 'jackson-databind', '<version>2.21.0</version>')}
    ${dep('org.apache.commons', 'commons-lang3', '<version>${commons-lang3.version}</version>')}
  </dependencies></dependencyManagement>`);
const PROJECT = pom(`
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>4.1.2</version><relativePath/></parent>
  <groupId>org.owasp.webgoat</groupId><artifactId>webgoat</artifactId><version>2026.1-SNAPSHOT</version>
  <properties><commons-lang3.version>3.14.0</commons-lang3.version><xstream.version>1.4.5</xstream.version></properties>
  <dependencies>
    ${dep('org.springframework.boot', 'spring-boot-starter-web')}
    ${dep('org.apache.commons', 'commons-lang3')}
    ${dep('com.thoughtworks.xstream', 'xstream', '<version>${xstream.version}</version>')}
    ${dep('org.junit.jupiter', 'junit-jupiter', '<version>5.12.0</version><scope>test</scope>')}
    ${dep('jakarta.servlet', 'jakarta.servlet-api', '<version>6.1.0</version><scope>provided</scope>')}
    ${dep('com.example', 'unmanaged')}
  </dependencies>`);

const CENTRAL: Recordings = {
  [pomUrl('org.springframework.boot', 'spring-boot-starter-parent', '4.1.2')]: { body: STARTER_PARENT },
  [pomUrl('org.springframework.boot', 'spring-boot-dependencies', '4.1.2')]: { body: BOOT_DEPENDENCIES },
  [pomUrl('com.fasterxml.jackson', 'jackson-bom', '2.21.0')]: { body: JACKSON_BOM },
};
const DEPSDEV: Recordings = {
  [reqUrl('org.springframework.boot:spring-boot-starter-web', '4.1.2')]: reqs(
    { name: 'com.fasterxml.jackson.core:jackson-databind', version: '2.20.1' },
    { name: 'org.apache.commons:commons-lang3', version: '3.20.0' },
    { name: 'org.yaml:snakeyaml', version: '2.4', scope: 'runtime' },
  ),
  [reqUrl('com.fasterxml.jackson.core:jackson-databind', '2.21.0')]: reqs(),
  [reqUrl('org.apache.commons:commons-lang3', '3.14.0')]: reqs(),
  [reqUrl('org.yaml:snakeyaml', '2.5')]: reqs(),
  [reqUrl('com.thoughtworks.xstream:xstream', '1.4.5')]: reqs(
    { name: 'xmlpull:xmlpull', version: '1.1.3.1' },
    { name: 'org.junit:junit', version: '4.13', scope: 'test' },
    { name: 'cglib:cglib-nodep', version: '2.2', optional: true },
  ),
  [reqUrl('xmlpull:xmlpull', '1.1.3.1')]: reqs(),
  [reqUrl('org.junit.jupiter:junit-jupiter', '5.12.0')]: reqs({ name: 'org.junit.jupiter:junit-jupiter-api', version: '5.12.0' }),
  [reqUrl('org.junit.jupiter:junit-jupiter-api', '5.12.0')]: reqs(),
  [reqUrl('jakarta.servlet:jakarta.servlet-api', '6.1.0')]: reqs(),
};

describe('EffectivePomBuilder (parent chain, properties, BOM imports)', () => {
  it('inherits managed versions through the parent chain, interpolated with the CHILD properties (WebGoat commons-lang3 3.14.0)', async () => {
    const http = new RecordedHttpClient(CENTRAL);
    const b = new EffectivePomBuilder({ source: repositoryPomSource({ http, sleep: noSleep }) });
    const m = await b.forLocal('pom.xml', readRawPom(PROJECT));
    expect(m.name).toBe('org.owasp.webgoat:webgoat');
    expect(m.parents).toEqual(['org.springframework.boot:spring-boot-starter-parent:4.1.2', 'org.springframework.boot:spring-boot-dependencies:4.1.2']);
    expect(m.boms).toEqual(['com.fasterxml.jackson:jackson-bom:2.21.0']);
    // Child property overrides the parent-managed ${commons-lang3.version}; the imported BOM's own property does not leak.
    expect(m.managed.get('org.apache.commons:commons-lang3')?.version).toBe('3.14.0');
    expect(m.managed.get('com.fasterxml.jackson.core:jackson-databind')?.version).toBe('2.21.0');
    expect(m.dependencies.map((d) => `${d.name}@${d.version ?? '-'} ${d.scope ?? 'compile'}`)).toEqual([
      'org.springframework.boot:spring-boot-starter-web@4.1.2 compile',
      'org.apache.commons:commons-lang3@3.14.0 compile',
      'com.thoughtworks.xstream:xstream@1.4.5 compile',
      'org.junit.jupiter:junit-jupiter@5.12.0 test',
      'jakarta.servlet:jakarta.servlet-api@6.1.0 provided',
      'com.example:unmanaged@- compile',
    ]);
    expect(m.gaps).toEqual([]);
  });

  it('prefers a local parent via relativePath and reports unreadable parents/BOMs as gaps', async () => {
    const parent = pom(`<groupId>acme</groupId><artifactId>parent</artifactId><version>1</version><packaging>pom</packaging>
      <properties><lib.version>2.0</lib.version></properties>
      <dependencyManagement><dependencies>${dep('acme', 'missing-bom', '<version>9</version><type>pom</type><scope>import</scope>')}${dep('acme', 'lib', '<version>${lib.version}</version>')}</dependencies></dependencyManagement>`);
    const child = pom(`<parent><groupId>acme</groupId><artifactId>parent</artifactId><version>1</version></parent><artifactId>child</artifactId>
      <dependencies>${dep('acme', 'lib')}</dependencies>`);
    const http = new RecordedHttpClient({ [pomUrl('acme', 'missing-bom', '9')]: { status: 404, body: '' } });
    const local = new Map([['pom.xml', readRawPom(parent)], ['child/pom.xml', readRawPom(child)]]);
    const m = await new EffectivePomBuilder({ source: repositoryPomSource({ http, sleep: noSleep }), local }).forLocal('child/pom.xml', local.get('child/pom.xml')!);
    expect(m.dependencies[0]).toMatchObject({ name: 'acme:lib', version: '2.0' });
    expect(m.gaps).toEqual(['BOM acme:missing-bom:9 could not be read (acme:missing-bom:9 not found in the repository)']);
    expect(http.requests).toEqual([pomUrl('acme', 'missing-bom', '9')]); // the local parent was never fetched
  });
});

describe('repositoryPomSource (Maven Central rate limits)', () => {
  it('retries 429/5xx with backoff, caches, and returns undefined on 404', async () => {
    const statuses = [429, 503, 200];
    const requests: string[] = [];
    const http: HttpClient = {
      request: async (r) => {
        requests.push(r.url);
        const status = r.url.includes('/gone/') ? 404 : statuses.shift()!;
        return { status, headers: {}, body: new TextEncoder().encode(status === 200 ? '<project/>' : '') };
      },
    };
    const sleeps: number[] = [];
    const src = repositoryPomSource({ http, sleep: async (ms) => { sleeps.push(ms); } });
    expect(await src.fetch('a.b', 'c', '1')).toBe('<project/>');
    expect(await src.fetch('a.b', 'c', '1')).toBe('<project/>');
    expect(await src.fetch('a.b', 'gone', '1')).toBeUndefined();
    expect(sleeps).toEqual([1000, 2000]);
    expect(requests).toHaveLength(4);
    await expect(src.fetch('a/../b', 'c', '1')).rejects.toThrow(/invalid coordinates/);
  });
});

describe('resolveMavenTree (Maven 3 semantics)', () => {
  it('nearest wins, first declaration wins at equal depth, management pins transitive versions (also lower), exclusions prune', async () => {
    const http = new RecordedHttpClient({
      [reqUrl('a:a', '1')]: reqs({ name: 'x:x', version: '1.0' }, { name: 'c:c', version: '5' }),
      [reqUrl('b:b', '1')]: reqs({ name: 'x:x', version: '2.0' }, { name: 'y:y', version: '1', exclusions: ['z:*'] }),
      [reqUrl('x:x', '1.0')]: reqs({ name: 'deep:deep', version: '1' }),
      [reqUrl('c:c', '3')]: reqs(),
      [reqUrl('y:y', '1')]: reqs({ name: 'z:z', version: '1' }, { name: 'w:w', version: '1' }),
      [reqUrl('deep:deep', '1')]: reqs(),
      [reqUrl('w:w', '1')]: reqs({ name: 'x:x', version: '9.9' }),
      [reqUrl('e:e', '1')]: reqs({ name: 'ex:ex', version: '1' }),
    });
    const res = await resolveMavenTree({
      directs: [
        { name: 'a:a', version: '1', exclusions: [] },
        { name: 'b:b', version: '1', exclusions: [] },
        { name: 'e:e', version: '1', exclusions: [['ex', undefined]] },
      ],
      managed: new Map([['c:c', { version: '3' }], ['a:a', { version: '0.1' }]]),
    }, { http, compare: cmp });
    expect(res.packages.map((p) => `${p.name}@${p.version}${p.direct ? ' direct' : ''}`)).toEqual([
      'a:a@1 direct', // management never overrides a direct dependency's version
      'b:b@1 direct',
      'c:c@3', // managed LOWER than the transitive 5
      'deep:deep@1',
      'e:e@1 direct',
      'w:w@1',
      'x:x@1.0', // depth 1 via a:a (declared first) beats 2.0 via b:b and 9.9 at depth 3
      'y:y@1',
    ]);
    expect(res.packages.find((p) => p.name === 'x:x')?.via).toEqual(['a:a', 'b:b']);
    // The chain mediation selected each transitive package through; direct ones have none.
    expect(Object.fromEntries(res.packages.map((p) => [p.name, p.introducedBy]))).toEqual({
      'a:a': undefined, 'b:b': undefined, 'e:e': undefined,
      'c:c': [['a:a@1']], 'deep:deep': [['a:a@1', 'x:x@1.0']], 'w:w': [['b:b@1', 'y:y@1']], 'x:x': [['a:a@1']], 'y:y': [['b:b@1']],
    });
    expect(http.requests).not.toContain(reqUrl('x:x', '2.0')); // losing subtrees are never visited
    expect(res.gaps).toEqual([]);
  });

  it('mediates scopes: test/provided -> development, runtime stays runtime; drops transitive test/optional', async () => {
    const http = new RecordedHttpClient(DEPSDEV);
    const res = await resolveMavenTree({
      directs: [
        { name: 'org.junit.jupiter:junit-jupiter', version: '5.12.0', scope: 'test', exclusions: [] },
        { name: 'com.thoughtworks.xstream:xstream', version: '1.4.5', exclusions: [] },
        { name: 'jakarta.servlet:jakarta.servlet-api', version: '6.1.0', scope: 'provided', exclusions: [] },
        { name: 'sys:sys', version: '1', scope: 'system', exclusions: [] },
        { name: 'no:version', version: '', exclusions: [] },
      ],
      managed: new Map(),
    }, { http, compare: cmp });
    expect(res.packages.map((p) => `${p.name}@${p.version} ${p.scope}`)).toEqual([
      'com.thoughtworks.xstream:xstream@1.4.5 runtime',
      'jakarta.servlet:jakarta.servlet-api@6.1.0 development',
      'org.junit.jupiter:junit-jupiter@5.12.0 development',
      'org.junit.jupiter:junit-jupiter-api@5.12.0 development',
      'xmlpull:xmlpull@1.1.3.1 runtime',
    ]);
    expect(res.gaps).toEqual(['no:version has no resolvable version (none)']);
  });
});

describe('depsDevRequirements', () => {
  it('uses resolvedName when deps.dev leaves name empty (${project.groupId}) and ignores the raw unexpanded twin', async () => {
    const http = new RecordedHttpClient({
      [reqUrl('org.flywaydb:flyway-database-hsqldb', '12.4.0')]: { body: { maven: { dependencies: [
        { name: '', resolvedName: 'org.flywaydb:flyway-core', resolvedVersion: '12.4.0', resolvedOptional: 'false' },
        { name: 'org.flywaydb:flyway-parent', resolvedName: 'org.flywaydb:flyway-parent', resolvedVersion: '12.4.0', origin: 'parent' },
        { name: '${project.groupId}:flyway-core', version: '${project.parent.version}', optional: 'false' },
        { name: '${project.groupId}:flyway-extra', resolvedVersion: '${project.version}' },
        { name: 'org.projectlombok:lombok', resolvedName: 'org.projectlombok:lombok', resolvedVersion: '1.18.44', resolvedScope: 'provided' },
      ] } } },
    });
    const gaps: string[] = [];
    const r = await depsDevRequirements({ http, compare: cmp }, gaps)('org.flywaydb:flyway-database-hsqldb', '12.4.0');
    expect(r.map((x) => `${x.name}@${x.version}`)).toEqual(['org.flywaydb:flyway-core@12.4.0', 'org.flywaydb:flyway-extra@12.4.0']);
    expect(gaps).toEqual([]);
  });
});

describe('createMavenProjectResolver (pom.xml without running Maven)', () => {
  it('resolves the WebGoat shape end to end: parent + BOM + property override + transitive, scopes and gaps', async () => {
    const http = new RecordedHttpClient({ ...CENTRAL, ...DEPSDEV });
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([{ relPath: 'pom.xml', content: PROJECT }]);
    expect(res.packages.map((p) => `${p.name}@${p.version} ${p.direct ? 'direct' : 'transitive'} ${p.scope} ${p.manifestPath}`)).toEqual([
      'com.fasterxml.jackson.core:jackson-databind@2.21.0 transitive runtime pom.xml', // BOM import pins 2.20.1 -> 2.21.0
      'com.thoughtworks.xstream:xstream@1.4.5 direct runtime pom.xml',
      'jakarta.servlet:jakarta.servlet-api@6.1.0 direct development pom.xml',
      'org.apache.commons:commons-lang3@3.14.0 direct runtime pom.xml',
      'org.junit.jupiter:junit-jupiter@5.12.0 direct development pom.xml',
      'org.junit.jupiter:junit-jupiter-api@5.12.0 transitive development pom.xml',
      'org.springframework.boot:spring-boot-starter-web@4.1.2 direct runtime pom.xml',
      'org.yaml:snakeyaml@2.5 transitive runtime pom.xml', // managed 2.5 over the requirement's 2.4
      'xmlpull:xmlpull@1.1.3.1 transitive runtime pom.xml',
    ]);
    expect(res.gaps).toEqual(['pom.xml: com.example:unmanaged has no resolvable version (none)']);
  });

  it('resolves a reactor: sibling modules are local (never fetched), their dependencies are transitive', async () => {
    const parent = pom(`<groupId>acme</groupId><artifactId>root</artifactId><version>\${revision}</version><packaging>pom</packaging>
      <modules><module>core</module><module>app</module></modules>
      <properties><revision>1.0</revision></properties>`);
    const core = pom(`<parent><groupId>acme</groupId><artifactId>root</artifactId><version>\${revision}</version></parent><artifactId>core</artifactId>
      <dependencies>${dep('xmlpull', 'xmlpull', '<version>1.1.3.1</version>')}${dep('org.junit.jupiter', 'junit-jupiter', '<version>5.12.0</version><scope>test</scope>')}</dependencies>
      <profiles><profile><id>x</id><dependencies>${dep('p', 'p', '<version>1</version>')}</dependencies></profile></profiles>`);
    const app = pom(`<parent><groupId>acme</groupId><artifactId>root</artifactId><version>\${revision}</version></parent><artifactId>app</artifactId>
      <dependencies>${dep('acme', 'core', '<version>${project.version}</version>')}</dependencies>`);
    const http = new RecordedHttpClient(DEPSDEV);
    const resolver = createGradleProjectResolver({ http, compare: cmp, sleep: noSleep }); // the Gradle resolver serves pom.xml too
    const res = await resolver.resolvePoms([
      { relPath: 'pom.xml', content: parent }, { relPath: 'core/pom.xml', content: core }, { relPath: 'app/pom.xml', content: app },
    ]);
    expect(res.packages.map((p) => `${p.manifestPath} ${p.name}@${p.version} ${p.direct ? 'direct' : 'transitive'} ${p.scope}`)).toEqual([
      'app/pom.xml xmlpull:xmlpull@1.1.3.1 transitive runtime',
      'core/pom.xml org.junit.jupiter:junit-jupiter@5.12.0 direct development',
      'core/pom.xml org.junit.jupiter:junit-jupiter-api@5.12.0 transitive development',
      'core/pom.xml xmlpull:xmlpull@1.1.3.1 direct runtime',
    ]);
    expect(res.gaps).toEqual(['core/pom.xml: dependencies declared in <profiles> are not evaluated']);
    expect(http.requests.some((u) => u.includes('acme'))).toBe(false);
  });
});
