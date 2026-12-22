import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import { assetId, type Asset } from '@cvecatcher/contracts';
import {
  applyGradleResolution, findGradleBuilds, gradleConfigurationScope, gradleLockScope, parseGradleLockLines, type GradleResolverPort,
} from '../src/gradle.js';
import { reconcileSbom, type ManifestSource } from '../src/reconcile.js';

async function repo(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'gradle-'));
  for (const [p, c] of Object.entries(files)) {
    await mkdir(join(root, p, '..'), { recursive: true });
    await writeFile(join(root, p), c);
  }
  return root;
}

describe('Gradle builds (dogfood D5: a Gradle repo scanned as 0 packages)', () => {
  it('finds one build per settings file; build-logic belongs to it; lockfiles mark a build as locked', async () => {
    const root = await repo({
      'settings.gradle.kts': '', 'build.gradle.kts': '', 'app/build.gradle.kts': '', 'gradle/libs.versions.toml': '', 'gradle.properties': '',
      'build-logic/settings.gradle.kts': '', 'build-logic/build.gradle.kts': '',
      'build-logic/convention/src/main/kotlin/AndroidHiltConventionPlugin.kt': '', 'build-logic/convention/src/test/kotlin/NotAPlugin.kt': '',
      'app/src/main/kotlin/App.kt': '',
      'tools/other/settings.gradle': '', 'tools/other/build.gradle': '', 'tools/other/gradle.lockfile': '',
    });
    const builds = await findGradleBuilds(root);
    expect(builds).toEqual([{
      root: '', locked: true, catalogs: ['gradle/libs.versions.toml'], properties: ['gradle.properties'],
      buildFiles: ['app/build.gradle.kts', 'build-logic/build.gradle.kts', 'build.gradle.kts', 'tools/other/build.gradle'],
      // Convention plugins (build-logic/buildSrc main sources) are read for the dependencies they add.
      conventionPlugins: ['build-logic/convention/src/main/kotlin/AndroidHiltConventionPlugin.kt'],
      lockfiles: ['tools/other/gradle.lockfile'],
      // Settings files (declared repositories) and dependency-guard baselines.
      settingsFiles: ['build-logic/settings.gradle.kts', 'settings.gradle.kts', 'tools/other/settings.gradle'],
      baselines: [],
    }]);
  });

  it('merges resolved packages into the SBOM, or reports a coverage gap when resolution is off', async () => {
    const root = await repo({ 'settings.gradle.kts': '', 'build.gradle.kts': 'dependencies {}', 'gradle/libs.versions.toml': '' });
    const sbom = sampleSbom([]);
    const off = await applyGradleResolution(sbom, { root });
    expect(off.added).toBe(0);
    expect(off.sbom.coverageGaps?.[0]).toMatch(/no gradle\.lockfile and transitive resolution is off/);

    const resolver: GradleResolverPort = {
      resolve: async (f) => {
        expect(f.buildFiles.map((b) => b.relPath)).toEqual(['build.gradle.kts']);
        return {
          packages: [
            { name: 'io.netty:netty-handler', version: '4.1.65.Final', direct: true, scope: 'runtime', manifestPath: 'build.gradle.kts' },
            { name: 'junit:junit', version: '4.13.2', direct: true, scope: 'development', manifestPath: 'gradle/libs.versions.toml' },
          ],
          gaps: ['com.example:x (implementation) has no resolvable version'],
        };
      },
    };
    const on = await applyGradleResolution(sbom, { root, resolver });
    expect(on.added).toBe(2);
    expect(on.sbom.components.map((a) => [a.purl, a.location.manifestPath, a.location.direct, a.location.scope])).toEqual([
      ['pkg:maven/io.netty/netty-handler@4.1.65.Final', 'build.gradle.kts', true, 'runtime'],
      ['pkg:maven/junit/junit@4.13.2', 'gradle/libs.versions.toml', true, 'development'],
    ]);
    expect(on.sbom.coverageGaps).toEqual(['Gradle build (repository root): com.example:x (implementation) has no resolvable version']);
  });
});

// Dogfood round 2 (dd-trace-java, teahouse): Gradle orders lock lines lexically, so the patched test version 4.5.13
// sorts before the vulnerable runtime 4.5.3 and "first line per artifact" hid the runtime one.
const APP_LOCK = `# This is a Gradle generated file for dependency locking.
org.apache.httpcomponents:httpclient:4.5.13=testCompileClasspath,testRuntimeClasspath
org.apache.httpcomponents:httpclient:4.5.3=compileClasspath,productionRuntimeClasspath,runtimeClasspath
org.projectlombok:lombok:1.18.30=annotationProcessor,compileClasspath
com.github.spotbugs:spotbugs:4.8.3=spotbugs
ch.qos.logback:logback-core:1.2.13=latestDepTestRuntimeClasspath
empty=testAnnotationProcessor
`;
const BUILDSCRIPT_LOCK = 'com.fasterxml.jackson.core:jackson-databind:2.22.2=classpath\nempty=\n';

describe('Gradle lockfile fidelity', () => {
  it('parses every (artifact, version) line with its configurations, sorted', () => {
    expect(parseGradleLockLines(APP_LOCK + 'org.apache.httpcomponents:httpclient:4.5.3=testRuntimeClasspath\n')).toEqual([
      { name: 'ch.qos.logback:logback-core', version: '1.2.13', configurations: ['latestDepTestRuntimeClasspath'] },
      { name: 'com.github.spotbugs:spotbugs', version: '4.8.3', configurations: ['spotbugs'] },
      { name: 'org.apache.httpcomponents:httpclient', version: '4.5.13', configurations: ['testCompileClasspath', 'testRuntimeClasspath'] },
      { name: 'org.apache.httpcomponents:httpclient', version: '4.5.3', configurations: ['compileClasspath', 'productionRuntimeClasspath', 'runtimeClasspath', 'testRuntimeClasspath'] },
      { name: 'org.projectlombok:lombok', version: '1.18.30', configurations: ['annotationProcessor', 'compileClasspath'] },
    ]);
  });

  it('maps lock configurations to scopes (brief: test*/androidTest* -> development, *CompileClasspath/annotationProcessor -> build)', () => {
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
    expect(gradleLockScope(['runtimeClasspath'], 'buildSrc/buildscript-gradle.lockfile')).toBe('build');
    expect(gradleLockScope([])).toBe('runtime');
  });

  it('replaces reconcile\'s one-version-per-artifact assets with every lock line, scope and configuration; reads buildscript/settings locks', async () => {
    const root = await repo({
      'settings.gradle': '', 'build.gradle': '', 'app/build.gradle': '', 'app/gradle.lockfile': APP_LOCK,
      'buildscript-gradle.lockfile': BUILDSCRIPT_LOCK, 'settings-gradle.lockfile': 'org.example:settings-plugin:1.0=classpath\n',
      'tests/fixture-app/settings.gradle': '', 'tests/fixture-app/build.gradle': '', 'tests/fixture-app/gradle.lockfile': 'org.yaml:snakeyaml:1.17=runtimeClasspath\n',
    });
    // What cdxgen + reconcile hand over today: one asset per artifact (the lexically first version), marked direct.
    const sbom = sampleSbom([]);
    const pre: Asset = {
      id: 'x', tenantId: sbom.tenantId, kind: 'package', purl: 'pkg:maven/org.apache.httpcomponents/httpclient@4.5.13', ecosystem: 'maven',
      name: 'org.apache.httpcomponents:httpclient', version: '4.5.13', location: { targetId: sbom.targetId, manifestPath: 'app/gradle.lockfile', direct: true },
    };
    const other: Asset = { ...pre, id: 'y', purl: 'pkg:maven/junit/junit@4.13.2', name: 'junit:junit', version: '4.13.2', location: { targetId: sbom.targetId, manifestPath: 'app/build.gradle', direct: true } };
    const res = await applyGradleResolution(sampleSbom([pre, other]), { root });
    expect(res.lockfileComponents).toBe(8);
    expect(res.sbom.components.map((a) => [a.location.manifestPath, a.name, a.version, a.location.scope ?? null, a.location.configuration ?? null, a.location.direct])).toEqual([
      ['app/gradle.lockfile', 'ch.qos.logback:logback-core', '1.2.13', 'development', 'latestDepTestRuntimeClasspath', false],
      ['buildscript-gradle.lockfile', 'com.fasterxml.jackson.core:jackson-databind', '2.22.2', 'build', 'classpath', false],
      ['app/gradle.lockfile', 'com.github.spotbugs:spotbugs', '4.8.3', 'build', 'spotbugs', false],
      ['app/build.gradle', 'junit:junit', '4.13.2', null, null, true],
      ['app/gradle.lockfile', 'org.apache.httpcomponents:httpclient', '4.5.13', 'development', 'testCompileClasspath,testRuntimeClasspath', true],
      ['app/gradle.lockfile', 'org.apache.httpcomponents:httpclient', '4.5.3', 'runtime', 'compileClasspath,productionRuntimeClasspath,runtimeClasspath', false],
      ['settings-gradle.lockfile', 'org.example:settings-plugin', '1.0', 'build', 'classpath', false],
      ['app/gradle.lockfile', 'org.projectlombok:lombok', '1.18.30', 'build', 'annotationProcessor,compileClasspath', false],
      // A lockfile under a tests/ tree never ships (reconcile's dev-tree rule).
      ['tests/fixture-app/gradle.lockfile', 'org.yaml:snakeyaml', '1.17', 'development', 'runtimeClasspath', false],
    ]);
    const http = res.sbom.components.find((a) => a.version === '4.5.3')!;
    expect(http.id).toBe(assetId(sbom.tenantId, sbom.targetId, 'app/gradle.lockfile', 'pkg:maven/org.apache.httpcomponents/httpclient@4.5.3'));
    // Locked builds are never statically resolved, and a buildscript lock alone does not lock the dependencies.
    expect(res.added).toBe(0);
    expect(res.sbom.coverageGaps).toBeUndefined();
    // Deterministic.
    expect(JSON.stringify((await applyGradleResolution(sampleSbom([other, pre]), { root })).sbom)).toBe(JSON.stringify(res.sbom));
  });

  it('a build with only a buildscript lockfile is still resolved (or reported) for its dependencies', async () => {
    const root = await repo({ 'settings.gradle': '', 'build.gradle': 'dependencies {}', 'buildscript-gradle.lockfile': BUILDSCRIPT_LOCK });
    const [b] = await findGradleBuilds(root);
    expect(b).toMatchObject({ locked: false, lockfiles: ['buildscript-gradle.lockfile'] });
    const res = await applyGradleResolution(sampleSbom([]), { root });
    expect(res.sbom.components.map((a) => a.purl)).toEqual(['pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.22.2']);
    expect(res.gaps[0]).toMatch(/no gradle\.lockfile and transitive resolution is off/);
  });

  it('end to end after reconcile: both httpclient versions survive (reconcile alone corrects one onto the other)', async () => {
    const root = await repo({ 'settings.gradle': '', 'app/build.gradle': '', 'app/gradle.lockfile': APP_LOCK });
    // A maven ManifestSource as the CLI wires it: one declaration per lock line (WP-44 adapter output shape).
    const source: ManifestSource = {
      ecosystem: 'maven', matches: (p) => p.endsWith('gradle.lockfile'),
      parse: (p, c) => parseGradleLockLines(c).map((e) => ({ name: e.name, constraint: e.version, resolved: e.version, direct: false, manifestPath: p })),
    };
    const { sbom: reconciled } = await reconcileSbom(sampleSbom([]), { root, sources: [source] });
    const http = (s: typeof reconciled) => s.components.filter((a) => a.name.endsWith(':httpclient')).map((a) => a.version).sort();
    expect(http(reconciled)).toHaveLength(1); // the reconcile limitation applyGradleResolution corrects
    const { sbom } = await applyGradleResolution(reconciled, { root });
    expect(http(sbom)).toEqual(['4.5.13', '4.5.3']);
  });
});
