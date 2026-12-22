import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { createMavenProjectResolver, EffectivePomBuilder, readRawPom, resolveMavenTree, type PomSource } from '../../src/maven/index.js';

// B3 (reactor BOMs and parents read from the checkout) and B4 (managed exclusions/scope on transitive occurrences).
const C = 'https://repo1.maven.org/maven2';
const D = 'https://api.deps.dev/v3/systems/maven/packages';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
const cmp = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true });
const noSleep = async () => {};

const pom = (body: string) => `<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>${body}</project>`;
const dep = (g: string, a: string, extra = '') => `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${extra}</dependency>`;
const pomUrl = (g: string, a: string, v: string) => `GET ${C}/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;
const reqUrl = (n: string, v: string) => `GET ${D}/${encodeURIComponent(n)}/versions/${encodeURIComponent(v)}:requirements`;
const reqs = (...deps: { name: string; version: string; scope?: string; exclusions?: string[] }[]) => ({
  body: { maven: { dependencies: deps.map((d) => ({
    name: d.name, version: d.version, resolvedName: d.name, resolvedVersion: d.version, scope: d.scope ?? 'compile', resolvedScope: d.scope ?? 'compile',
    optional: 'false', resolvedOptional: 'false', exclusions: d.exclusions ?? [], type: '', origin: '',
  })) } },
});
const row = (p: { manifestPath?: string; name: string; version: string; direct: boolean; scope: string }) =>
  `${p.manifestPath ? `${p.manifestPath} ` : ''}${p.name}@${p.version} ${p.direct ? 'direct' : 'transitive'} ${p.scope}`;

// The apache/dubbo shape: dubbo-parent ${revision} (CI-friendly) imports dubbo-dependencies-bom ${project.version}, a
// module of the same checkout with its own ${revision}; registry modules inherit through dubbo-registry.
const ROOT = pom(`
  <parent><groupId>org.apache</groupId><artifactId>apache</artifactId><version>31</version></parent>
  <groupId>org.apache.dubbo</groupId><artifactId>dubbo-parent</artifactId><version>\${revision}</version><packaging>pom</packaging>
  <modules><module>dubbo-dependencies-bom</module><module>dubbo-registry</module></modules>
  <properties><revision>3.3.8-SNAPSHOT</revision></properties>
  <dependencyManagement><dependencies>
    ${dep('org.apache.dubbo', 'dubbo-dependencies-bom', '<version>${project.version}</version><type>pom</type><scope>import</scope>')}
  </dependencies></dependencyManagement>`);
const BOM = pom(`
  <parent><groupId>org.apache</groupId><artifactId>apache</artifactId><version>31</version><relativePath/></parent>
  <groupId>org.apache.dubbo</groupId><artifactId>dubbo-dependencies-bom</artifactId><version>\${revision}</version><packaging>pom</packaging>
  <properties><revision>3.3.8-SNAPSHOT</revision><nacos_version>2.5.2</nacos_version></properties>
  <dependencyManagement><dependencies>
    ${dep('com.alibaba.nacos', 'nacos-client', '<version>${nacos_version}</version>')}
    ${dep('com.alibaba.fastjson2', 'fastjson2', '<version>2.0.57</version>')}
  </dependencies></dependencyManagement>`);
const REGISTRY = pom(`
  <parent><groupId>org.apache.dubbo</groupId><artifactId>dubbo-parent</artifactId><version>\${revision}</version><relativePath>../pom.xml</relativePath></parent>
  <artifactId>dubbo-registry</artifactId><packaging>pom</packaging>`);
const NACOS = pom(`
  <parent><groupId>org.apache.dubbo</groupId><artifactId>dubbo-registry</artifactId><version>\${revision}</version></parent>
  <artifactId>dubbo-registry-nacos</artifactId>
  <dependencies>${dep('com.alibaba.nacos', 'nacos-client')}${dep('org.apache.dubbo', 'dubbo-registry-api', '<version>${project.version}</version>')}</dependencies>`);
const API = pom(`
  <parent><groupId>org.apache.dubbo</groupId><artifactId>dubbo-registry</artifactId><version>\${revision}</version></parent>
  <artifactId>dubbo-registry-api</artifactId>
  <dependencies>${dep('com.alibaba.fastjson2', 'fastjson2')}</dependencies>`);
const APACHE = pom(`<groupId>org.apache</groupId><artifactId>apache</artifactId><version>31</version><packaging>pom</packaging>`);

const DUBBO_FILES = [
  { relPath: 'pom.xml', content: ROOT },
  { relPath: 'dubbo-dependencies-bom/pom.xml', content: BOM },
  { relPath: 'dubbo-registry/pom.xml', content: REGISTRY },
  { relPath: 'dubbo-registry/dubbo-registry-nacos/pom.xml', content: NACOS },
  { relPath: 'dubbo-registry/dubbo-registry-api/pom.xml', content: API },
];

describe('B3: reactor BOMs and parents come from the checkout', () => {
  it('resolves BOM-managed versions through a ${revision} BOM module of the same reactor (apache/dubbo)', async () => {
    const http = new RecordedHttpClient({
      [pomUrl('org.apache', 'apache', '31')]: { body: APACHE },
      [reqUrl('com.alibaba.nacos:nacos-client', '2.5.2')]: reqs({ name: 'com.alibaba.fastjson2:fastjson2', version: '2.0.50' }),
      [reqUrl('com.alibaba.fastjson2:fastjson2', '2.0.57')]: reqs(),
    });
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms(DUBBO_FILES);
    expect(res.packages.map(row)).toEqual([
      'dubbo-registry/dubbo-registry-api/pom.xml com.alibaba.fastjson2:fastjson2@2.0.57 direct runtime',
      'dubbo-registry/dubbo-registry-nacos/pom.xml com.alibaba.fastjson2:fastjson2@2.0.57 transitive runtime',
      'dubbo-registry/dubbo-registry-nacos/pom.xml com.alibaba.nacos:nacos-client@2.5.2 direct runtime',
    ]);
    expect(res.gaps).toEqual([]);
    expect(http.requests.some((u) => u.includes('dubbo'))).toBe(false);
  });

  it('reads a reactor parent by coordinates when relativePath does not point at it', async () => {
    const parent = pom(`<groupId>acme</groupId><artifactId>acme-parent</artifactId><version>\${revision}</version><packaging>pom</packaging>
      <properties><revision>1.0-SNAPSHOT</revision><lib.version>2.0</lib.version></properties>
      <dependencyManagement><dependencies>${dep('lib', 'lib', '<version>${lib.version}</version>')}</dependencies></dependencyManagement>`);
    const child = pom(`<parent><groupId>acme</groupId><artifactId>acme-parent</artifactId><version>\${revision}</version><relativePath/></parent>
      <artifactId>app</artifactId><dependencies>${dep('lib', 'lib')}</dependencies>`);
    const http = new RecordedHttpClient({ [reqUrl('lib:lib', '2.0')]: reqs() });
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([
      { relPath: 'parent/pom.xml', content: parent }, { relPath: 'app/pom.xml', content: child },
    ]);
    expect(res.packages.map(row)).toEqual(['app/pom.xml lib:lib@2.0 direct runtime']);
    expect(res.gaps).toEqual([]);
  });

  it('fetches a released BOM whose concrete version differs from the checkout module', async () => {
    const local = readRawPom(pom(`<groupId>acme</groupId><artifactId>bom</artifactId><version>2.0</version><packaging>pom</packaging>
      <dependencyManagement><dependencies>${dep('lib', 'lib', '<version>2.0</version>')}</dependencies></dependencyManagement>`));
    const app = readRawPom(pom(`<groupId>acme</groupId><artifactId>app</artifactId><version>1</version>
      <dependencyManagement><dependencies>${dep('acme', 'bom', '<version>1.0</version><type>pom</type><scope>import</scope>')}</dependencies></dependencyManagement>`));
    const fetched: string[] = [];
    const source: PomSource = {
      async fetch(g, a, v) {
        fetched.push(`${g}:${a}:${v}`);
        return pom(`<groupId>acme</groupId><artifactId>bom</artifactId><version>1.0</version><packaging>pom</packaging>
          <dependencyManagement><dependencies>${dep('lib', 'lib', '<version>1.0</version>')}</dependencies></dependencyManagement>`);
      },
    };
    const m = await new EffectivePomBuilder({ source, local: new Map([['bom/pom.xml', local], ['app/pom.xml', app]]) }).forLocal('app/pom.xml', app);
    expect(fetched).toEqual(['acme:bom:1.0']);
    expect(m.managed.get('lib:lib')?.version).toBe('1.0');
  });

  it('does not hang on a reactor BOM that imports itself', async () => {
    const self = readRawPom(pom(`<groupId>acme</groupId><artifactId>bom</artifactId><version>\${revision}</version><packaging>pom</packaging>
      <properties><revision>1</revision></properties>
      <dependencyManagement><dependencies>${dep('acme', 'bom', '<version>${revision}</version><type>pom</type><scope>import</scope>')}${dep('lib', 'lib', '<version>3</version>')}</dependencies></dependencyManagement>`));
    const source: PomSource = { async fetch() { return undefined; } };
    const m = await new EffectivePomBuilder({ source, local: new Map([['pom.xml', self]]) }).forLocal('pom.xml', self);
    expect(m.managed.get('lib:lib')?.version).toBe('3');
    expect(m.gaps).toEqual(['BOM acme:bom:1 could not be read (acme:bom:1 not found in the repository)']);
  });
});

describe('B4: dependencyManagement exclusions and scope apply to transitive occurrences', () => {
  const DEPS: Recordings = {
    [reqUrl('org.springframework.boot:spring-boot-starter', '2.7.18')]: reqs(
      { name: 'org.springframework.boot:spring-boot-starter-logging', version: '2.7.18' },
      { name: 'junit:junit', version: '4.13.2' },
    ),
    [reqUrl('org.springframework.boot:spring-boot-starter-logging', '2.7.18')]: reqs(
      { name: 'ch.qos.logback:logback-classic', version: '1.2.12' },
      { name: 'org.slf4j:jul-to-slf4j', version: '1.7.36' },
    ),
    [reqUrl('org.slf4j:jul-to-slf4j', '1.7.36')]: reqs(),
    [reqUrl('ch.qos.logback:logback-classic', '1.2.12')]: reqs({ name: 'ch.qos.logback:logback-core', version: '1.2.12' }),
    [reqUrl('ch.qos.logback:logback-core', '1.2.12')]: reqs(),
    [reqUrl('junit:junit', '4.13.2')]: reqs({ name: 'org.hamcrest:hamcrest-core', version: '1.3' }),
    [reqUrl('org.hamcrest:hamcrest-core', '1.3')]: reqs(),
  };

  it('a managed exclusion prunes the subtree wherever the managed artifact is reached (dubbo -compatible: logback-classic)', async () => {
    const res = await resolveMavenTree({
      directs: [{ name: 'org.springframework.boot:spring-boot-starter', version: '2.7.18', exclusions: [] }],
      managed: new Map([
        ['org.springframework.boot:spring-boot-starter-logging', { version: '2.7.18', exclusions: [['ch.qos.logback', 'logback-classic']] as [string, string][] }],
      ]),
    }, { http: new RecordedHttpClient(DEPS), compare: cmp });
    expect(res.packages.map(row)).toEqual([
      'junit:junit@4.13.2 transitive runtime',
      'org.hamcrest:hamcrest-core@1.3 transitive runtime',
      'org.slf4j:jul-to-slf4j@1.7.36 transitive runtime',
      'org.springframework.boot:spring-boot-starter@2.7.18 direct runtime',
      'org.springframework.boot:spring-boot-starter-logging@2.7.18 transitive runtime',
    ]);
  });

  it('a managed scope replaces the transitive scope before mediation (test stays test, its subtree too)', async () => {
    const res = await resolveMavenTree({
      directs: [{ name: 'org.springframework.boot:spring-boot-starter', version: '2.7.18', exclusions: [] }],
      managed: new Map([['junit:junit', { scope: 'test' }], ['org.slf4j:jul-to-slf4j', { scope: 'provided' }]]),
    }, { http: new RecordedHttpClient(DEPS), compare: cmp });
    expect(res.packages.map(row)).toEqual([
      'ch.qos.logback:logback-classic@1.2.12 transitive runtime',
      'ch.qos.logback:logback-core@1.2.12 transitive runtime',
      'junit:junit@4.13.2 transitive development',
      'org.hamcrest:hamcrest-core@1.3 transitive development',
      'org.slf4j:jul-to-slf4j@1.7.36 transitive development',
      'org.springframework.boot:spring-boot-starter@2.7.18 direct runtime',
      'org.springframework.boot:spring-boot-starter-logging@2.7.18 transitive runtime',
    ]);
  });

  it('end to end: a parent POM manages the exclusion, the child only declares the starter', async () => {
    const parent = pom(`<groupId>acme</groupId><artifactId>compat</artifactId><version>1</version><packaging>pom</packaging>
      <dependencyManagement><dependencies>
        ${dep('org.springframework.boot', 'spring-boot-starter', '<version>2.7.18</version>')}
        ${dep('org.springframework.boot', 'spring-boot-starter-logging', '<version>2.7.18</version><exclusions><exclusion><groupId>ch.qos.logback</groupId><artifactId>logback-classic</artifactId></exclusion></exclusions>')}
        ${dep('junit', 'junit', '<version>4.13.2</version><scope>test</scope>')}
      </dependencies></dependencyManagement>`);
    const child = pom(`<parent><groupId>acme</groupId><artifactId>compat</artifactId><version>1</version></parent><artifactId>actuator</artifactId>
      <dependencies>${dep('org.springframework.boot', 'spring-boot-starter')}</dependencies>`);
    const res = await createMavenProjectResolver({ http: new RecordedHttpClient(DEPS), compare: cmp, sleep: noSleep }).resolvePoms([
      { relPath: 'pom.xml', content: parent }, { relPath: 'actuator/pom.xml', content: child },
    ]);
    expect(res.packages.map(row)).toEqual([
      'actuator/pom.xml junit:junit@4.13.2 transitive development',
      'actuator/pom.xml org.hamcrest:hamcrest-core@1.3 transitive development',
      'actuator/pom.xml org.slf4j:jul-to-slf4j@1.7.36 transitive runtime',
      'actuator/pom.xml org.springframework.boot:spring-boot-starter@2.7.18 direct runtime',
      'actuator/pom.xml org.springframework.boot:spring-boot-starter-logging@2.7.18 transitive runtime',
    ]);
    expect(res.gaps).toEqual([]);
  });
});
