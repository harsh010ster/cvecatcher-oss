import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { androidFlavor, baselineUnit, createGradleProjectResolver, declarationKind, parseGradleBuildDetailed } from '../../src/maven/index.js';

// Gradle resolves every configuration of every module on its own (WP-58 open question 1). Shapes from
// nowinandroid; all HTTP is recorded.
const cmp = (a: string, b: string) => {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
};
const D = 'https://api.deps.dev/v3/systems/maven/packages';
const C = 'https://repo1.maven.org/maven2';
type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];
/** A deps.dev :dependencies answer: root -> each child (one level). */
const graph = (name: string, version: string, ...children: [string, string][]): Recordings => ({
  [`GET ${D}/${encodeURIComponent(name)}/versions/${encodeURIComponent(version)}:dependencies`]: {
    body: {
      nodes: [{ versionKey: { name, version }, relation: 'SELF' }, ...children.map(([n, v]) => ({ versionKey: { name: n, version: v }, relation: 'DIRECT' }))],
      edges: children.map((_, i) => ({ fromNode: 0, toNode: i + 1 })),
    },
  },
});

const CATALOG = `
[libraries]
firebase = { module = "com.google.firebase:firebase-analytics", version = "1.0" }
coroutines-guava = { module = "org.jetbrains.kotlinx:kotlinx-coroutines-guava", version = "1.0" }
robolectric = { module = "org.robolectric:robolectric", version = "4.16" }
roborazzi = { module = "io.github.takahirom.roborazzi:roborazzi", version = "1.0" }
lint-api = { module = "com.android.tools.lint:lint-api", version = "1.0" }
hilt-compiler = { module = "com.google.dagger:hilt-compiler", version = "2.0" }
compose-bom = { module = "androidx.compose:compose-bom", version = "2025.01.00" }
compose-material3 = { module = "androidx.compose.material3:material3" }
[plugins]
nia-android-application = { id = "nia.android.application" }
nia-android-library = { id = "nia.android.library" }
nia-android-lint = { id = "nia.android.lint" }
`;
const file = (relPath: string, content: string) => ({ relPath, content });
const BUILD = [
  file('app/build.gradle.kts', `plugins {
    alias(libs.plugins.nia.android.application)
    alias(libs.plugins.nia.android.lint)
}
dependencies {
    implementation(projects.core.data)
    implementation(projects.core.ui)
    implementation(libs.coroutines.guava)
    testImplementation(projects.core.testing)
    testImplementation(libs.robolectric)
    lintChecks(projects.lint)
    ksp(libs.hilt.compiler)
    implementation(projects.core.missing)
}`),
  file('core/data/build.gradle.kts', `plugins { alias(libs.plugins.nia.android.library) }
dependencies {
    implementation(libs.firebase)
}`),
  file('core/testing/build.gradle.kts', `plugins { alias(libs.plugins.nia.android.library) }
dependencies {
    api(libs.roborazzi)
}`),
  file('core/ui/build.gradle.kts', `plugins { alias(libs.plugins.nia.android.library) }
dependencies {
    api(libs.compose.material3)
}`),
  file('core/notifications/build.gradle.kts', `plugins { alias(libs.plugins.nia.android.library) }
dependencies {
    compileOnly(platform(libs.compose.bom))
}`),
  file('lint/build.gradle.kts', `plugins {
    alias(libs.plugins.nia.android.lint)
    kotlin("jvm")
}
dependencies {
    compileOnly(libs.lint.api)
}`),
];
const HTTP: Recordings = {
  ...graph('com.google.firebase:firebase-analytics', '1.0', ['com.google.guava:guava', '31.1-android']),
  ...graph('org.jetbrains.kotlinx:kotlinx-coroutines-guava', '1.0', ['com.google.guava:guava', '31.0.1-jre']),
  ...graph('org.robolectric:robolectric', '4.16', ['com.google.guava:guava', '33.4.8-jre'], ['org.bouncycastle:bcprov-jdk18on', '1.81']),
  ...graph('io.github.takahirom.roborazzi:roborazzi', '1.0', ['com.google.protobuf:protobuf-javalite', '3.19.1']),
  ...graph('com.android.tools.lint:lint-api', '1.0', ['com.google.guava:guava', '33.4.0-jre'], ['org.bouncycastle:bcprov-jdk18on', '1.79']),
  ...graph('com.google.dagger:hilt-compiler', '2.0', ['com.google.guava:guava', '33.0.0-jre']),
  ...graph('androidx.compose.material3:material3', '1.3.1'),
  [`GET ${C}/androidx/compose/compose-bom/2025.01.00/compose-bom-2025.01.00.pom`]: {
    body: `<project><groupId>androidx.compose</groupId><artifactId>compose-bom</artifactId><version>2025.01.00</version><packaging>pom</packaging>
      <dependencyManagement><dependencies><dependency><groupId>androidx.compose.material3</groupId><artifactId>material3</artifactId><version>1.3.1</version></dependency></dependencies></dependencyManagement></project>`,
  },
};
const row = (p: { name: string; version: string; scope: string; configurations?: string[] }) => `${p.name}@${p.version} ${p.scope} ${(p.configurations ?? []).join(',')}`;

describe('declarations and project dependencies', () => {
  it('classifies configurations into classpaths', () => {
    expect(['implementation', 'api', 'runtimeOnly', 'prodImplementation', 'releaseApi', 'compileOnly', 'compileOnlyApi', 'debugImplementation', 'demoDebugImplementation',
      'testImplementation', 'testDemoImplementation', 'testFixturesApi', 'androidTestImplementation', 'ksp', 'kspTest', 'lintChecks', 'spotbugsPlugins', 'coreLibraryDesugaring']
      .map((c) => `${c}=${declarationKind(c)}`)).toEqual([
      'implementation=runtime', 'api=runtime', 'runtimeOnly=runtime', 'prodImplementation=runtime', 'releaseApi=runtime', 'compileOnly=compile', 'compileOnlyApi=compile',
      'debugImplementation=debug', 'demoDebugImplementation=debug', 'testImplementation=test', 'testDemoImplementation=test', 'testFixturesApi=test',
      'androidTestImplementation=androidTest', 'ksp=tooling', 'kspTest=tooling', 'lintChecks=tooling', 'spotbugsPlugins=tooling', 'coreLibraryDesugaring=tooling',
    ]);
    expect(['prodReleaseRuntimeClasspath', 'releaseRuntimeClasspath', 'releaseCompileClasspath', 'debugRuntimeClasspath', 'demoDebugAndroidTestRuntimeClasspath', 'releaseUnitTestRuntimeClasspath']
      .map((c) => baselineUnit(c) ?? '-')).toEqual(['runtimeClasspath', 'runtimeClasspath', 'compileClasspath', '-', '-', '-']);
  });

  it('reads type-safe accessors and project(":x") paths, never as coverage gaps', () => {
    const parsed = parseGradleBuildDetailed(`dependencies {
    api(projects.core.screenshotTesting)
    testImplementation(project(":core:testing"))
    implementation(project(path = ":lib"))
    testImplementation(testFixtures(projects.core.data))
    "kapt"(libs.nope)
}`, new Map());
    expect(parsed.projects).toEqual([
      { configuration: 'api', ref: { accessor: 'core.screenshotTesting' } },
      { configuration: 'testImplementation', ref: { path: ':core:testing' } },
      { configuration: 'implementation', ref: { path: ':lib' } },
      { configuration: 'testImplementation', ref: { accessor: 'core.data' }, variant: 'testFixtures' },
    ]);
    expect(parsed.unrecognized).toEqual([]);
  });

  it('flavors Guava >= 32.1 -jre as -android (Gradle module metadata variants), nothing else', () => {
    expect([['com.google.guava:guava', '33.4.8-jre'], ['com.google.guava:guava', '32.1.0-jre'], ['com.google.guava:guava', '31.1-jre'], ['com.google.guava:guava', '33.2.1-android'], ['x:y', '33.4.8-jre']]
      .map(([n, v]) => androidFlavor(n!, v!))).toEqual(['33.4.8-android', '32.1.0-android', '31.1-jre', '33.2.1-android', '33.4.8-jre']);
  });
});

describe('per-configuration resolution (nowinandroid shapes)', () => {
  const files = { buildFiles: BUILD, catalogs: [file('gradle/libs.versions.toml', CATALOG)], settingsFiles: [file('settings.gradle.kts', 'include(":app")')] };

  it('resolves each module classpath on its own: a test or tooling requirement never raises a shipped version', async () => {
    const res = await createGradleProjectResolver({ http: new RecordedHttpClient(HTTP), compare: cmp }).resolve(files);
    expect(res.packages.filter((p) => /guava:guava|bcprov|protobuf/.test(p.name)).map(row)).toEqual([
      // core:data runtime (ships through the app); the app's compile classpath is aligned with its runtime (AGP), so
      // kotlinx-coroutines-guava's 31.0.1-jre never wins there.
      'com.google.guava:guava@31.1-android runtime compileClasspath,runtimeClasspath',
      // ksp runs on the build JVM: not flavored.
      'com.google.guava:guava@33.0.0-jre development ksp',
      // lint is a JVM module only lintChecks uses.
      'com.google.guava:guava@33.4.0-jre development compileClasspath',
      // robolectric's 33.4.8-jre in the app's (Android) unit-test classpath is the -android jar.
      'com.google.guava:guava@33.4.8-android development testRuntimeClasspath',
      // core:testing is only used by testImplementation: its own runtime classpath does not ship.
      'com.google.protobuf:protobuf-javalite@3.19.1 development compileClasspath,runtimeClasspath,testRuntimeClasspath',
      'org.bouncycastle:bcprov-jdk18on@1.79 development compileClasspath',
      'org.bouncycastle:bcprov-jdk18on@1.81 development testRuntimeClasspath',
    ]);
    // The Compose BOM declared only compileOnly in another module supplies material3 (a convention plugin applies it).
    expect(res.packages.filter((p) => p.name.endsWith('material3')).map(row)).toEqual(['androidx.compose.material3:material3@1.3.1 runtime compileClasspath,runtimeClasspath,testRuntimeClasspath']);
    expect(res.gaps).toEqual([
      // AGP's build-time configurations (UTP, lint) are named, never missed silently.
      '5 Android modules: configurations the Android Gradle plugin creates at build time (Unified Test Platform, lint, D8/R8, AAPT2) are not resolved statically; their dependencies are build tooling (e.g. netty in the test platform), not shipped',
      'app/build.gradle.kts: project dependency projects.core.missing is not a project of this build',
    ]);
  });

  it('a dependency-guard baseline replaces its module classpath and the others align to it', async () => {
    const baseline = file('app/dependencies/prodReleaseRuntimeClasspath.txt', 'com.google.guava:guava:31.1-android\norg.jetbrains.kotlinx:kotlinx-coroutines-guava:1.0\n:core:data\n');
    const res = await createGradleProjectResolver({ http: new RecordedHttpClient(HTTP), compare: cmp }).resolve({ ...files, baselines: [baseline] });
    const guava = res.packages.filter((p) => p.name === 'com.google.guava:guava').map(row);
    // The app's runtime classpath is the baseline (inventoried at its own path); core:data still resolves its own.
    expect(guava[0]).toBe('com.google.guava:guava@31.1-android runtime compileClasspath,runtimeClasspath');
    expect(res.packages.some((p) => p.version === '31.0.1-jre')).toBe(false);
  });
});
