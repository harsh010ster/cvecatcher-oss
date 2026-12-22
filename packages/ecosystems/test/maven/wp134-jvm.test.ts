/**
 * B6 (resource-filtering placeholders are not exact versions) and public `<repositories>` of pom.xml builds
 * (Google Maven for Android/Firebase Maven builds; non-public repositories named as gaps, never contacted).
 */
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { createMavenProjectResolver, isMavenPlaceholder, parsePom, readRawPom } from '../../src/maven/index.js';
import { pomRepositories } from '../../src/maven/repositories.js';

const C = 'https://repo1.maven.org/maven2';
const G = 'https://maven.google.com';
const D = 'https://api.deps.dev/v3/systems/maven/packages';
const cmp = (a: string, b: string) => a.localeCompare(b, 'en', { numeric: true });
const noSleep = async () => {};
const pom = (body: string) => `<?xml version="1.0"?>\n<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion>${body}</project>`;
const dep = (g: string, a: string, extra = '') => `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${extra}</dependency>`;
const pomPath = (g: string, a: string, v: string) => `/${g.replace(/\./g, '/')}/${a}/${v}/${a}-${v}.pom`;

/** Recorded GETs; everything else is 404 (as Maven Central / deps.dev answer for unknown coordinates). */
class MapHttp implements HttpClient {
  readonly requests: string[] = [];
  constructor(private readonly map: Record<string, string | object>) {}
  async request(req: Parameters<HttpClient['request']>[0]) {
    this.requests.push(req.url);
    const b = this.map[req.url];
    if (b === undefined) return { status: 404, headers: {}, body: new Uint8Array() };
    return { status: 200, headers: {}, body: new TextEncoder().encode(typeof b === 'string' ? b : JSON.stringify(b)) };
  }
}

describe('B6: Maven resource-filtering placeholders are unresolved, never exact', () => {
  it('isMavenPlaceholder knows ${...} and @...@', () => {
    expect(['${revision}', '@project.version@', '@spring-boot.version@', '1.0-${x}'].every((v) => isMavenPlaceholder(v))).toBe(true);
    expect(['1.0.0', '[1.0,2.0)', 'user@example', '2.0.0-RC1'].every((v) => !isMavenPlaceholder(v))).toBe(true);
  });

  it('parsePom keeps the placeholder as the constraint and resolves nothing (spring-boot intTest fixture shape)', () => {
    const decls = parsePom('src/intTest/projects/war/pom.xml', pom(`
      <groupId>org.test</groupId><artifactId>war</artifactId><version>0.0.1</version>
      <dependencies>${dep('org.springframework.boot', 'spring-boot-starter-web', '<version>@project.version@</version>')}${dep('org.slf4j', 'slf4j-api', '<version>2.0.13</version>')}</dependencies>`));
    expect(decls.map((d) => `${d.name} ${d.constraint} ${d.resolved ?? '-'}`)).toEqual([
      'org.slf4j:slf4j-api 2.0.13 2.0.13',
      'org.springframework.boot:spring-boot-starter-web @project.version@ -',
    ]);
  });

  it('static resolution names a placeholder version as an unresolved-version gap instead of resolving it', async () => {
    const http = new MapHttp({ [`${D}/org.slf4j%3Aslf4j-api/versions/2.0.13:requirements`]: { maven: { dependencies: [] } } });
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([{ relPath: 'pom.xml', content: pom(`
      <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
      <dependencies>${dep('org.springframework.boot', 'spring-boot-starter-web', '<version>@project.version@</version>')}${dep('org.slf4j', 'slf4j-api', '<version>2.0.13</version>')}</dependencies>`) }]);
    expect(res.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['org.slf4j:slf4j-api@2.0.13']);
    expect(res.gaps).toEqual(['pom.xml: org.springframework.boot:spring-boot-starter-web has no resolvable version (@project.version@: a resource-filtering placeholder, unresolvable version)']);
    expect(http.requests.some((u) => u.includes('spring-boot-starter-web'))).toBe(false);
  });

  it('a BOM import with a placeholder version is a gap, never fetched', async () => {
    const http = new MapHttp({});
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([{ relPath: 'pom.xml', content: pom(`
      <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
      <dependencyManagement><dependencies>${dep('org.springframework.boot', 'spring-boot-dependencies', '<version>@project.version@</version><type>pom</type><scope>import</scope>')}</dependencies></dependencyManagement>`) }]);
    expect(res.gaps).toEqual(['pom.xml: BOM org.springframework.boot:spring-boot-dependencies has no resolvable version (@project.version@)']);
    expect(http.requests).toEqual([]);
  });
});

describe('pom.xml <repositories>: Google Maven and other public repositories', () => {
  const APP = pom(`
    <groupId>org.test</groupId><artifactId>android-app</artifactId><version>1</version>
    <repositories>
      <repository><id>google</id><url>https://dl.google.com/dl/android/maven2/</url></repository>
      <repository><id>corp</id><url>https://nexus.corp.example/repository/private?token=x</url></repository>
      <repository><id>prop</id><url>\${repo.url}</url></repository>
    </repositories>
    <dependencyManagement><dependencies>${dep('com.google.firebase', 'firebase-bom', '<version>33.1.0</version><type>pom</type><scope>import</scope>')}</dependencies></dependencyManagement>
    <dependencies>${dep('com.google.firebase', 'firebase-analytics')}</dependencies>`);

  it('pomRepositories: public URLs normalised (dl.google.com = Google Maven), others named by host only', () => {
    const out = pomRepositories(new Map([['pom.xml', readRawPom(APP)]]));
    expect(out.repositories).toEqual([G]);
    expect(out.skipped).toEqual([{ relPath: 'pom.xml', host: 'nexus.corp.example' }, { relPath: 'pom.xml', host: 'unknown host' }]);
  });

  it('reads a Google-Maven-only BOM and artifact POM after Maven Central 404s; never contacts the private repository', async () => {
    const http = new MapHttp({
      [`${G}${pomPath('com.google.firebase', 'firebase-bom', '33.1.0')}`]: pom(`
        <groupId>com.google.firebase</groupId><artifactId>firebase-bom</artifactId><version>33.1.0</version><packaging>pom</packaging>
        <dependencyManagement><dependencies>${dep('com.google.firebase', 'firebase-analytics', '<version>22.0.2</version>')}</dependencies></dependencyManagement>`),
      [`${G}${pomPath('com.google.firebase', 'firebase-analytics', '22.0.2')}`]: pom(`
        <groupId>com.google.firebase</groupId><artifactId>firebase-analytics</artifactId><version>22.0.2</version>
        <dependencies>${dep('com.google.android.gms', 'play-services-measurement', '<version>22.0.2</version>')}</dependencies>`),
      [`${G}${pomPath('com.google.android.gms', 'play-services-measurement', '22.0.2')}`]: pom(`
        <groupId>com.google.android.gms</groupId><artifactId>play-services-measurement</artifactId><version>22.0.2</version>`),
    });
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([{ relPath: 'pom.xml', content: APP }]);
    expect(res.packages.map((p) => `${p.name}@${p.version} ${p.direct ? 'direct' : 'transitive'}`)).toEqual([
      'com.google.android.gms:play-services-measurement@22.0.2 transitive',
      'com.google.firebase:firebase-analytics@22.0.2 direct',
    ]);
    expect(res.gaps).toEqual([
      'pom.xml: repository at nexus.corp.example is not a public repository and was not contacted; artifacts published only there could not be resolved',
      'pom.xml: repository at unknown host is not a public repository and was not contacted; artifacts published only there could not be resolved',
    ]);
    expect(http.requests.some((u) => u.includes('corp.example') || u.includes('token'))).toBe(false);
    // Central is asked first for the BOM (it is the default repository).
    expect(http.requests.indexOf(`${C}${pomPath('com.google.firebase', 'firebase-bom', '33.1.0')}`)).toBeLessThan(http.requests.indexOf(`${G}${pomPath('com.google.firebase', 'firebase-bom', '33.1.0')}`));
  });

  it('without declared repositories, nothing but Maven Central and deps.dev is contacted (unchanged behaviour)', async () => {
    const http = new MapHttp({});
    const res = await createMavenProjectResolver({ http, compare: cmp, sleep: noSleep }).resolvePoms([{ relPath: 'pom.xml', content: pom(`
      <groupId>org.test</groupId><artifactId>app</artifactId><version>1</version>
      <dependencyManagement><dependencies>${dep('com.google.firebase', 'firebase-bom', '<version>33.1.0</version><type>pom</type><scope>import</scope>')}</dependencies></dependencyManagement>`) }]);
    expect(res.gaps).toEqual(['pom.xml: BOM com.google.firebase:firebase-bom:33.1.0 could not be read (com.google.firebase:firebase-bom:33.1.0 not found in the repository)']);
    expect(http.requests.every((u) => u.startsWith(C) || u.startsWith('https://api.deps.dev'))).toBe(true);
  });
});
