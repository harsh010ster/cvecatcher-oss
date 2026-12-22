import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { MavenAdapter, gradleConfigurationScope, gradleLockScope, parseGradleLockfile } from '../../src/maven/adapter.js';
import { LooseScheme } from './loose-scheme.js';

const adapter = () => new MavenAdapter({ http: new RecordedHttpClient({}), scheme: new LooseScheme('maven') });

// Dogfood round 2 (teahouse / dd-trace-java): Gradle sorts lock lines lexically, so the patched test version 4.5.13
// precedes the vulnerable runtime 4.5.3; keeping the first line per artifact hid CVE-2020-13956.
const LOCK = `# This is a Gradle generated file for dependency locking.
# Manual edits can break the build and are not advised.
ch.qos.logback:logback-core:1.2.13=testRuntimeClasspath
ch.qos.logback:logback-core:1.2.3=runtimeClasspath
org.apache.httpcomponents:httpclient:4.5.13=testCompileClasspath,testRuntimeClasspath
org.apache.httpcomponents:httpclient:4.5.3=compileClasspath,productionRuntimeClasspath,runtimeClasspath
org.projectlombok:lombok:1.18.30=annotationProcessor,compileClasspath
com.github.spotbugs:spotbugs:4.8.3=spotbugs
empty=testAnnotationProcessor
`;

describe('parseGradleLockfile', () => {
  it('keeps every (artifact, version) line with its configurations', () => {
    expect(parseGradleLockfile(LOCK).map((e) => `${e.name}@${e.version}=${e.configurations.join(',')}`)).toEqual([
      'ch.qos.logback:logback-core@1.2.13=testRuntimeClasspath',
      'ch.qos.logback:logback-core@1.2.3=runtimeClasspath',
      'com.github.spotbugs:spotbugs@4.8.3=spotbugs',
      'org.apache.httpcomponents:httpclient@4.5.13=testCompileClasspath,testRuntimeClasspath',
      'org.apache.httpcomponents:httpclient@4.5.3=compileClasspath,productionRuntimeClasspath,runtimeClasspath',
      'org.projectlombok:lombok@1.18.30=annotationProcessor,compileClasspath',
    ]);
  });

  it('merges a repeated coordinate, tolerates CRLF and lines without configurations, and is order-independent', () => {
    const a = parseGradleLockfile('g:a:1=b\r\ng:a:1=a,b\r\ng:c:2\r\nbroken\r\n');
    expect(a).toEqual([{ name: 'g:a', version: '1', configurations: ['a', 'b'] }, { name: 'g:c', version: '2', configurations: [] }]);
    const lines = LOCK.split('\n');
    expect(JSON.stringify(parseGradleLockfile([...lines].reverse().join('\n')))).toBe(JSON.stringify(parseGradleLockfile(LOCK)));
  });

  // Keep this table identical to packages/inventory/test/gradle.test.ts (the two implementations must agree).
  it('maps configurations to scopes: test*/androidTest* -> development, *CompileClasspath/annotationProcessor -> build', () => {
    const cases: [string, string][] = [
      ['runtimeClasspath', 'runtime'], ['releaseRuntimeClasspath', 'runtime'], ['productionRuntimeClasspath', 'runtime'], ['someCustomConf', 'runtime'],
      ['compileClasspath', 'build'], ['main_java11CompileClasspath', 'build'], ['annotationProcessor', 'build'], ['kapt', 'build'],
      ['spotbugs', 'build'], ['codenarc', 'build'], ['jacocoAnt', 'build'], ['zinc', 'build'], ['muzzleTooling', 'build'], ['compileProtoPath', 'build'],
      ['testRuntimeClasspath', 'development'], ['testCompileClasspath', 'development'], ['testAnnotationProcessor', 'development'],
      ['androidTestRuntimeClasspath', 'development'], ['debugAndroidTestRuntimeClasspath', 'development'], ['latestDepTestRuntimeClasspath', 'development'],
      ['iastLatestDepTest3RuntimeClasspath', 'development'], ['test_spark24RuntimeClasspath', 'development'], ['jmhRuntimeClasspath', 'development'],
      ['testFixturesRuntimeClasspath', 'development'], ['smokeTestTracerClasspath', 'development'], ['latestMuleServices', 'development'],
      ['debugRuntimeClasspath', 'development'],
    ];
    expect(cases.map(([c]) => [c, gradleConfigurationScope(c)])).toEqual(cases);
    expect(gradleLockScope(['testRuntimeClasspath', 'compileClasspath'])).toBe('build');
    expect(gradleLockScope(['compileClasspath', 'runtimeClasspath'])).toBe('runtime');
    expect(gradleLockScope(['runtimeClasspath'], 'buildscript-gradle.lockfile')).toBe('build');
  });
});

describe('MavenAdapter.parseManifest on Gradle lockfiles', () => {
  it('emits one declaration per (artifact, version) with scope and configuration (contracts v0.4)', () => {
    const d = adapter().parseManifest('app/gradle.lockfile', LOCK);
    expect(d.filter((x) => x.name.endsWith(':httpclient'))).toEqual([
      { name: 'org.apache.httpcomponents:httpclient', constraint: '4.5.13', resolved: '4.5.13', direct: false, manifestPath: 'app/gradle.lockfile', scope: 'development', configuration: 'testCompileClasspath,testRuntimeClasspath' },
      { name: 'org.apache.httpcomponents:httpclient', constraint: '4.5.3', resolved: '4.5.3', direct: false, manifestPath: 'app/gradle.lockfile', scope: 'runtime', configuration: 'compileClasspath,productionRuntimeClasspath,runtimeClasspath' },
    ]);
    expect(d.map((x) => `${x.name}@${x.resolved}:${x.scope}`)).toEqual([
      'ch.qos.logback:logback-core@1.2.13:development',
      'ch.qos.logback:logback-core@1.2.3:runtime',
      'com.github.spotbugs:spotbugs@4.8.3:build',
      'org.apache.httpcomponents:httpclient@4.5.13:development',
      'org.apache.httpcomponents:httpclient@4.5.3:runtime',
      'org.projectlombok:lombok@1.18.30:build',
    ]);
  });

  it('reads buildscript-gradle.lockfile and settings-gradle.lockfile as the build classpath', () => {
    for (const p of ['buildscript-gradle.lockfile', 'sub/settings-gradle.lockfile']) {
      expect(adapter().parseManifest(p, 'com.google.guava:guava:33.7.1-jre=classpath\n')).toEqual([
        { name: 'com.google.guava:guava', constraint: '33.7.1-jre', resolved: '33.7.1-jre', direct: false, manifestPath: p, scope: 'build', configuration: 'classpath' },
      ]);
    }
  });

  it('build script + lockfile: the direct version is the production one, other locked versions stay as transitive', () => {
    const d = adapter().parseManifest('app/build.gradle', "dependencies {\n  implementation 'org.apache.httpcomponents:httpclient:4.5.3'\n}\n", { path: 'app/gradle.lockfile', content: LOCK });
    expect(d.filter((x) => x.name.endsWith(':httpclient'))).toEqual([
      { name: 'org.apache.httpcomponents:httpclient', constraint: '4.5.3', resolved: '4.5.3', direct: true, manifestPath: 'app/build.gradle' },
      { name: 'org.apache.httpcomponents:httpclient', constraint: '4.5.13', resolved: '4.5.13', direct: false, manifestPath: 'app/build.gradle', scope: 'development', configuration: 'testCompileClasspath,testRuntimeClasspath' },
    ]);
    // A buildscript lockfile can be passed as the lockfile too.
    const b = adapter().parseManifest('build.gradle', 'dependencies {}', { path: 'buildscript-gradle.lockfile', content: 'g:plugin:1.0=classpath\n' });
    expect(b).toEqual([{ name: 'g:plugin', constraint: '1.0', resolved: '1.0', direct: false, manifestPath: 'build.gradle', scope: 'build', configuration: 'classpath' }]);
  });

  it('pom.xml + lockfile resolves the strongest-scope version', () => {
    const pom = '<project><dependencies><dependency><groupId>ch.qos.logback</groupId><artifactId>logback-core</artifactId><version>1.2.3</version></dependency></dependencies></project>';
    expect(adapter().parseManifest('pom.xml', pom, { path: 'gradle.lockfile', content: LOCK })[0]?.resolved).toBe('1.2.3');
  });
});
