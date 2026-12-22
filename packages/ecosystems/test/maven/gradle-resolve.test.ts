import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import {
  createGradleProjectResolver, gradleCatalogIndex, gradleVariables, interpolateGradle, parseGradleBuild, resolveMavenGraph,
} from '../../src/maven/index.js';

// Plain numeric comparison is enough for these fixtures (the real worker passes the Maven VersionScheme).
const cmp = (a: string, b: string) => {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
};

const CATALOG = `
[versions]
xodus = "1.2.3"
kotlin = "2.4.21"
[libraries]
xodus-environment = { module = "org.jetbrains.xodus:xodus-environment", version.ref = "xodus" }
kotlin-stdlib = { module = "org.jetbrains.kotlin:kotlin-stdlib", version.ref = "kotlin" }
guice = { module = "com.google.inject:guice", version = "5.1.0" }
bc-bom = { module = "org.bouncycastle:bc-jdk18on-bom", version = "1.87" }
bc-prov = { module = "org.bouncycastle:bcprov-jdk18on" }
junit = { module = "junit:junit", version = "4.13.2" }
`;

const BUILD = `
plugins { java }
buildscript { dependencies { classpath("com.example:plugin:1.0") } }
dependencies {
    implementation(libs.xodus.environment) {
        exclude("org.jetbrains", "annotations")
    }
    // override vulnerable transitive dependencies
    constraints {
        implementation(libs.kotlin.stdlib)
    }
    implementation(libs.guice) { exclude(group = "com.google.guava", module = "guava") }
    implementation(platform(libs.bc.bom))
    implementation(libs.bc.prov)
    implementation("io.netty:netty-handler:\${property("netty.version")}")
    implementation("org.slf4j:slf4j-api:$slf4jVersion")
    implementation("com.example:unknown:\${property("missing.version")}")
    testImplementation(libs.junit)
}
`;

describe('parseGradleBuild', () => {
  const index = gradleCatalogIndex('gradle/libs.versions.toml', CATALOG);
  const vars = gradleVariables('val slf4jVersion = "2.0.20"\n', ['netty.version=4.1.65.Final\n# comment\n']);

  it('reads catalog accessors, inline coordinates with variables, platforms, constraints, exclusions and test scope', () => {
    const deps = parseGradleBuild(BUILD, index, vars);
    expect(deps.map((d) => [d.kind, d.scope, d.name, d.version ?? null, d.source, d.excludes])).toEqual([
      ['dependency', 'runtime', 'org.jetbrains.xodus:xodus-environment', '1.2.3', 'catalog', [['org.jetbrains', 'annotations']]],
      ['constraint', 'runtime', 'org.jetbrains.kotlin:kotlin-stdlib', '2.4.21', 'catalog', []],
      ['dependency', 'runtime', 'com.google.inject:guice', '5.1.0', 'catalog', [['com.google.guava', 'guava']]],
      ['platform', 'runtime', 'org.bouncycastle:bc-jdk18on-bom', '1.87', 'catalog', []],
      ['dependency', 'runtime', 'org.bouncycastle:bcprov-jdk18on', null, 'catalog', []],
      ['dependency', 'runtime', 'io.netty:netty-handler', '4.1.65.Final', 'inline', []],
      ['dependency', 'runtime', 'org.slf4j:slf4j-api', '2.0.20', 'inline', []],
      ['dependency', 'runtime', 'com.example:unknown', null, 'inline', []],
      ['dependency', 'development', 'junit:junit', '4.13.2', 'catalog', []],
    ]);
  });

  it('never reads buildscript classpath (build tooling) as a product dependency', () => {
    expect(parseGradleBuild(BUILD, index, vars).some((d) => d.name === 'com.example:plugin')).toBe(false);
  });

  it('interpolates the common variable forms and leaves unknown ones', () => {
    const v = new Map([['a.b', '1'], ['c', '2']]);
    expect(interpolateGradle('${property("a.b")} ${project.property("a.b")} ${rootProject.extra["c"]} ${c} $c $zz', v)).toBe('1 1 2 2 2 $zz');
  });
});

describe('resolveMavenGraph: Gradle semantics on deps.dev graphs (hermetic)', () => {
  const DD = 'https://api.deps.dev/v3/systems/maven/packages';
  const MC = 'https://repo1.maven.org/maven2';
  const http = new RecordedHttpClient({
    // xodus: full graph; kotlin-stdlib old (raised by the constraint), annotations excluded with its subtree.
    [`GET ${DD}/org.jetbrains.xodus%3Axodus-environment/versions/1.2.3:dependencies`]: { body: {
      nodes: [
        { versionKey: { name: 'org.jetbrains.xodus:xodus-environment', version: '1.2.3' }, relation: 'SELF' },
        { versionKey: { name: 'org.jetbrains.kotlin:kotlin-stdlib', version: '1.2.10' }, relation: 'DIRECT' },
        { versionKey: { name: 'org.jetbrains:annotations', version: '13.0' }, relation: 'DIRECT' },
        { versionKey: { name: 'org.example:only-via-annotations', version: '1.0' }, relation: 'INDIRECT' },
      ],
      edges: [{ fromNode: 0, toNode: 1 }, { fromNode: 0, toNode: 2 }, { fromNode: 2, toNode: 3 }],
    } },
    // guice: graph not computed yet (404) -> per-version requirements walk; guava excluded; parent POM skipped.
    [`GET ${DD}/com.google.inject%3Aguice/versions/5.1.0:dependencies`]: { status: 404, body: '' },
    [`GET ${DD}/com.google.inject%3Aguice/versions/5.1.0:requirements`]: { body: { maven: { dependencies: [
      { name: '', resolvedName: 'com.google.inject:guice-parent', resolvedVersion: '5.1.0', origin: 'parent' },
      { name: 'javax.inject:javax.inject', resolvedName: 'javax.inject:javax.inject', resolvedVersion: '1', scope: '' },
      { name: 'com.google.guava:guava', resolvedName: 'com.google.guava:guava', resolvedVersion: '30.1-jre', scope: '' },
      { name: 'junit:junit', resolvedName: 'junit:junit', resolvedVersion: '4.13', scope: 'test' },
      { name: 'org.ow2.asm:asm', resolvedName: 'org.ow2.asm:asm', resolvedVersion: '9.2', optional: 'true' },
    ] } } },
    [`GET ${DD}/javax.inject%3Ajavax.inject/versions/1:requirements`]: { body: { maven: { dependencies: [] } } },
    // BOM supplies the bcprov version.
    [`GET ${MC}/org/bouncycastle/bc-jdk18on-bom/1.87/bc-jdk18on-bom-1.87.pom`]: { body:
      '<project><modelVersion>4.0.0</modelVersion><groupId>org.bouncycastle</groupId><artifactId>bc-jdk18on-bom</artifactId><version>1.87</version>'
      + '<dependencyManagement><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.87</version></dependency></dependencies></dependencyManagement></project>' },
    [`GET ${DD}/org.bouncycastle%3Abcprov-jdk18on/versions/1.87:dependencies`]: { body: { nodes: [{ versionKey: { name: 'org.bouncycastle:bcprov-jdk18on', version: '1.87' }, relation: 'SELF' }], edges: [] } },
    [`GET ${DD}/junit%3Ajunit/versions/4.13.2:dependencies`]: { body: {
      nodes: [{ versionKey: { name: 'junit:junit', version: '4.13.2' } }, { versionKey: { name: 'org.hamcrest:hamcrest-core', version: '1.3' } }],
      edges: [{ fromNode: 0, toNode: 1 }],
    } },
    [`GET ${DD}/io.netty%3Anetty-handler/versions/4.1.65.Final:dependencies`]: { status: 500, body: 'boom' },
    [`GET ${DD}/org.slf4j%3Aslf4j-api/versions/2.0.20:dependencies`]: { body: { nodes: [{ versionKey: { name: 'org.slf4j:slf4j-api', version: '2.0.20' } }], edges: [] } },
  });

  it('applies exclusions, constraints (raise only), BOM versions, test scope and reports every gap', async () => {
    const index = gradleCatalogIndex('gradle/libs.versions.toml', CATALOG);
    const declared = parseGradleBuild(BUILD, index, gradleVariables('val slf4jVersion = "2.0.20"', ['netty.version=4.1.65.Final']));
    const r = await resolveMavenGraph(declared, { http, compare: cmp });
    const by = Object.fromEntries(r.packages.map((p) => [p.name, `${p.version}|${p.direct ? 'd' : 't'}|${p.scope}`]));
    expect(by).toEqual({
      'com.google.inject:guice': '5.1.0|d|runtime',
      'io.netty:netty-handler': '4.1.65.Final|d|runtime',
      'javax.inject:javax.inject': '1|t|runtime',
      'junit:junit': '4.13.2|d|development',
      'org.bouncycastle:bcprov-jdk18on': '1.87|d|runtime',
      'org.hamcrest:hamcrest-core': '1.3|t|development',
      'org.jetbrains.kotlin:kotlin-stdlib': '2.4.21|t|runtime',
      'org.jetbrains.xodus:xodus-environment': '1.2.3|d|runtime',
      'org.slf4j:slf4j-api': '2.0.20|d|runtime',
    });
    expect(r.gaps).toEqual([
      'com.example:unknown (implementation) has no resolvable version',
      'transitive dependencies of io.netty:netty-handler:4.1.65.Final unknown (deps.dev: HTTP 500)',
    ]);
  });

  it('attributes catalog-declared packages to the catalog and transitives to their parent\'s file', async () => {
    const res = await createGradleProjectResolver({ http, compare: cmp }).resolve({
      buildFiles: [{ relPath: 'build.gradle.kts', content: BUILD }, { relPath: 'build-logic/build.gradle.kts', content: 'dependencies {\n implementation("org.slf4j:slf4j-api:2.0.20")\n}\n' }],
      catalogs: [{ relPath: 'gradle/libs.versions.toml', content: CATALOG }],
      properties: [{ relPath: 'gradle.properties', content: 'netty.version=4.1.65.Final\nslf4jVersion=2.0.20' }],
    });
    const m = Object.fromEntries(res.packages.map((p) => [p.name, p.manifestPath]));
    expect(m['org.jetbrains.xodus:xodus-environment']).toBe('gradle/libs.versions.toml');
    expect(m['org.jetbrains.kotlin:kotlin-stdlib']).toBe('gradle/libs.versions.toml');
    expect(m['io.netty:netty-handler']).toBe('build.gradle.kts');
    // slf4j declared both in the product and in build-logic: runtime wins.
    expect(res.packages.find((p) => p.name === 'org.slf4j:slf4j-api')?.scope).toBe('runtime');
  });
});

describe('Gradle scope and coverage (dogfood nowinandroid)', () => {
  it('maps Android variant and build-tool configurations to development', async () => {
    const { configurationScope } = await import('../../src/maven/index.js');
    for (const c of ['implementation', 'api', 'runtimeOnly', 'releaseImplementation', 'demoImplementation', 'prodReleaseImplementation', 'coreLibraryDesugaring']) {
      expect([c, configurationScope(c)]).toEqual([c, 'runtime']);
    }
    for (const c of [
      'testImplementation', 'androidTestImplementation', 'debugImplementation', 'demoDebugImplementation', 'testDemoDebugImplementation',
      'demoAndroidTestImplementation', 'prodUnitTestImplementation', 'testFixturesApi', 'kspTest', 'kspDebug', 'kapt', 'lintChecks',
      'benchmarkImplementation', 'demoBenchmarkImplementation', 'compileOnly', 'demoCompileOnly', 'baselineProfile', 'classpath', 'screenshotTestImplementation',
    ]) {
      expect([c, configurationScope(c)]).toEqual([c, 'development']);
    }
  });

  it('reads convention plugins through the catalog API and reports what it cannot read (configuration names only)', async () => {
    const { parseConventionPlugin, parseGradleBuildDetailed } = await import('../../src/maven/index.js');
    const index = gradleCatalogIndex('gradle/libs.versions.toml', `
[versions]
hilt = "2.57"
[libraries]
hilt-android = { module = "com.google.dagger:hilt-android", version.ref = "hilt" }
androidx-compose-bom = { module = "androidx.compose:compose-bom", version = "2026.01.00" }
androidx-junit = { module = "androidx.test.ext:junit", version = "1.3.0" }
`);
    const plugin = `
class AndroidFeatureConventionPlugin : Plugin<Project> {
  override fun apply(target: Project) = with(target) {
    dependencies {
      add("implementation", libs.findLibrary("hilt.android").get())
      "implementation"(platform(libs.findLibrary("androidx-compose-bom").get()))
      "androidTestImplementation"(libs.findLibrary("androidx.junit").get())
      add("implementation", libs.findBundle("compose").get())
      add("testImplementation", libs.findLibrary("not-in-catalog").get())
    }
  }
}`;
    const p = parseConventionPlugin(plugin, index);
    expect(p.dependencies.map((d) => [d.configuration, d.kind, d.name, d.version ?? null, d.scope])).toEqual([
      ['implementation', 'dependency', 'com.google.dagger:hilt-android', '2.57', 'runtime'],
      ['implementation', 'platform', 'androidx.compose:compose-bom', '2026.01.00', 'runtime'],
      ['androidTestImplementation', 'dependency', 'androidx.test.ext:junit', '1.3.0', 'development'],
    ]);
    expect(p.unrecognized).toEqual(['implementation', 'testImplementation']);

    const build = parseGradleBuildDetailed(`
dependencies {
    implementation(projects.core.data)
    implementation(project(":core:model"))
    implementation(libs.hilt.android)
    implementation(libs.unknown.alias)
    debugImplementation(myCustomHelper())
    testImplementation(kotlin("test"))
    implementation(files("libs/a.jar"))
}`, index);
    expect(build.dependencies.map((d) => d.name)).toEqual(['com.google.dagger:hilt-android']);
    expect(build.unrecognized).toEqual(['implementation', 'debugImplementation']);
  });

  it('resolves convention plugin dependencies and reports unparsed declarations as gaps', async () => {
    const http = new RecordedHttpClient({
      'GET https://api.deps.dev/v3/systems/maven/packages/com.google.dagger%3Ahilt-android/versions/2.57:dependencies': { body: { nodes: [{ versionKey: { name: 'com.google.dagger:hilt-android', version: '2.57' } }], edges: [] } },
    });
    const resolver = createGradleProjectResolver({ http, compare: cmp });
    const res = await resolver.resolve({
      buildFiles: [{ relPath: 'app/build.gradle.kts', content: 'dependencies {\n  implementation(libs.missing)\n}\n' }],
      catalogs: [{ relPath: 'gradle/libs.versions.toml', content: '[libraries]\nhilt-android = { module = "com.google.dagger:hilt-android", version = "2.57" }\n' }],
      conventionPlugins: [{ relPath: 'build-logic/convention/src/main/kotlin/Hilt.kt', content: 'dependencies { add("implementation", libs.findLibrary("hilt.android").get()) }' }],
    });
    expect(res.packages.map((p) => [p.name, p.version, p.direct, p.scope, p.manifestPath])).toEqual([
      ['com.google.dagger:hilt-android', '2.57', true, 'runtime', 'gradle/libs.versions.toml'],
    ]);
    expect(res.gaps).toEqual(['app/build.gradle.kts: 1 dependency declaration(s) not understood statically (configurations: implementation)']);
  });
});
