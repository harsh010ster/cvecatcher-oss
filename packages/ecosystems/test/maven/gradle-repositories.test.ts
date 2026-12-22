/**
 * WP-58 (golden corpus: nowinandroid): catalog bundles, declared public repositories (Google Maven) and deps.dev graphs
 * that failed to resolve. Hermetic: a recorded HttpClient that answers 404 for anything not recorded.
 */
import { describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { gradleCatalogIndex } from '../../src/maven/adapter.js';
import { gradleCatalogBundles, parseConventionPlugin, parseGradleBuildDetailed } from '../../src/maven/gradle-build.js';
import { createGradleProjectResolver, GOOGLE_MAVEN, gradleRepositories, withFailedGraphsAsMissing } from '../../src/maven/gradle-project.js';

const cmp = (a: string, b: string) => {
  const pa = a.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.-]/).map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) - (pb[i] ?? 0);
  return 0;
};

/** Recorded responses; everything else is 404 (like an unrecorded URL in the golden replay). */
function http(recordings: Record<string, { status?: number; body: string | object }>): HttpClient & { requests: string[] } {
  const requests: string[] = [];
  return {
    requests,
    async request(req) {
      const key = `${req.method} ${req.url}`;
      requests.push(key);
      const r = recordings[key];
      if (!r) return { status: 404, headers: {}, body: new Uint8Array() };
      return { status: r.status ?? 200, headers: {}, body: new TextEncoder().encode(typeof r.body === 'string' ? r.body : JSON.stringify(r.body)) };
    },
  };
}

const DD = 'https://api.deps.dev/v3/systems/maven/packages';
const MC = 'https://repo1.maven.org/maven2';
const pom = (g: string, a: string, v: string, inner = '') =>
  `<project><modelVersion>4.0.0</modelVersion><groupId>${g}</groupId><artifactId>${a}</artifactId><version>${v}</version>${inner}</project>`;
const dep = (g: string, a: string, v?: string) => `<dependency><groupId>${g}</groupId><artifactId>${a}</artifactId>${v ? `<version>${v}</version>` : ''}</dependency>`;

const CATALOG = `
[versions]
firebaseBom = "33.7.0"
[bundles]
androidx-compose-ui-test = ["androidx-compose-ui-test", "androidx-compose-ui-testManifest"]
broken = ["androidx-compose-ui-test", "no-such-library"]
[libraries]
androidx-compose-ui-test = { group = "androidx.compose.ui", name = "ui-test-junit4", version = "1.9.0" }
androidx-compose-ui-testManifest = { group = "androidx.compose.ui", name = "ui-test-manifest", version = "1.9.0" }
firebase-bom = { group = "com.google.firebase", name = "firebase-bom", version.ref = "firebaseBom" }
firebase-analytics = { group = "com.google.firebase", name = "firebase-analytics" }
roborazzi = { group = "io.github.takahirom.roborazzi", name = "roborazzi", version = "1.56.0" }
`;

describe('version catalog bundles (dogfood nowinandroid: libs.bundles.* was "not understood")', () => {
  const index = gradleCatalogIndex('gradle/libs.versions.toml', CATALOG);
  const bundles = gradleCatalogBundles(CATALOG);

  it('reads [bundles] as accessor -> library accessors', () => {
    expect([...bundles.entries()]).toEqual([
      ['androidx.compose.ui.test', ['androidx.compose.ui.test', 'androidx.compose.ui.testmanifest']],
      ['broken', ['androidx.compose.ui.test', 'no.such.library']],
    ]);
    expect(gradleCatalogBundles('not = [valid')).toEqual(new Map());
  });

  it('expands libs.bundles.x in build scripts and findBundle in convention plugins; unknown bundles stay gaps', () => {
    const build = parseGradleBuildDetailed(`dependencies {
    api(libs.bundles.androidx.compose.ui.test)
    androidTestImplementation(libs.bundles.broken)
    testImplementation(libs.bundles.missing)
}`, index, new Map(), bundles);
    expect(build.dependencies.map((d) => [d.configuration, d.name, d.version, d.scope, d.source])).toEqual([
      ['api', 'androidx.compose.ui:ui-test-junit4', '1.9.0', 'runtime', 'catalog'],
      ['api', 'androidx.compose.ui:ui-test-manifest', '1.9.0', 'runtime', 'catalog'],
    ]);
    expect(build.unrecognized).toEqual(['androidTestImplementation', 'testImplementation']);
    // Without the bundles table (old callers) the declaration is still a gap, never a guess.
    expect(parseGradleBuildDetailed('dependencies {\n  api(libs.bundles.androidx.compose.ui.test)\n}', index).unrecognized).toEqual(['api']);

    const plugin = parseConventionPlugin('dependencies { add("testImplementation", libs.findBundle("androidx.compose.ui.test").get()) }', index, bundles);
    expect(plugin.dependencies.map((d) => [d.configuration, d.name, d.scope])).toEqual([
      ['testImplementation', 'androidx.compose.ui:ui-test-junit4', 'development'],
      ['testImplementation', 'androidx.compose.ui:ui-test-manifest', 'development'],
    ]);
    expect(parseConventionPlugin('add("api", libs.findBundle("nope").get())', index, bundles).unrecognized).toEqual(['api']);
  });
});

describe('gradleRepositories: declared public repositories only', () => {
  it('reads google(), maven(url) forms in declaration order, skips Central, comments and non-public hosts', () => {
    expect(gradleRepositories([`
pluginManagement { repositories { gradlePluginPortal(); google() } }
dependencyResolutionManagement {
    repositories {
        google {
            content { includeGroupByRegex("androidx.*") }
        }
        mavenCentral()
        maven("https://jitpack.io")
        // maven("https://repo.typesafe.com/typesafe/releases")
        maven { url = uri("https://nexus.corp.example/repository/releases") }
    }
}`, `repositories {
    maven(url = "https://dl.google.com/dl/android/maven2/")
    maven { url "https://oss.sonatype.org/content/repositories/releases" }
    maven { setUrl("http://insecure.example/repo") }
    mavenLocal()
}`])).toEqual({ repositories: [GOOGLE_MAVEN, 'https://jitpack.io', 'https://oss.sonatype.org/content/repositories/releases'], skipped: 2 });
    expect(gradleRepositories(['repositories { mavenCentral() }'])).toEqual({ repositories: [], skipped: 0 });
  });
});

describe('Gradle resolution through declared repositories (dogfood nowinandroid: Firebase BOM 404 on Central)', () => {
  const GM = GOOGLE_MAVEN;
  const recordings = {
    // The BOM is on Google Maven only.
    [`GET ${GM}/com/google/firebase/firebase-bom/33.7.0/firebase-bom-33.7.0.pom`]: { body: pom('com.google.firebase', 'firebase-bom', '33.7.0',
      `<dependencyManagement><dependencies>${dep('com.google.firebase', 'firebase-analytics', '22.1.2')}</dependencies></dependencyManagement>`) },
    // deps.dev knows nothing about it: its requirements come from the Google Maven POM.
    [`GET ${GM}/com/google/firebase/firebase-analytics/22.1.2/firebase-analytics-22.1.2.pom`]: { body: pom('com.google.firebase', 'firebase-analytics', '22.1.2',
      `<dependencies>${dep('com.google.guava', 'guava', '31.1-android')}</dependencies>`) },
    [`GET ${DD}/com.google.guava%3Aguava/versions/31.1-android:requirements`]: { body: { maven: { dependencies: [] } } },
  };
  const files = {
    buildFiles: [{ relPath: 'app/build.gradle.kts', content: 'dependencies {\n  implementation(platform(libs.firebase.bom))\n  implementation(libs.firebase.analytics)\n}\n' }],
    catalogs: [{ relPath: 'gradle/libs.versions.toml', content: CATALOG }],
  };

  it('reads BOMs and POMs from Google Maven when settings.gradle.kts declares google()', async () => {
    const client = http(recordings);
    const res = await createGradleProjectResolver({ http: client, compare: cmp }).resolve({
      ...files, settingsFiles: [{ relPath: 'settings.gradle.kts', content: 'dependencyResolutionManagement {\n  repositories {\n    google()\n    mavenCentral()\n  }\n}\n' }],
    });
    expect(res.packages.map((p) => [p.name, p.version, p.direct, p.manifestPath])).toEqual([
      ['com.google.firebase:firebase-analytics', '22.1.2', true, 'gradle/libs.versions.toml'],
      ['com.google.guava:guava', '31.1-android', false, 'gradle/libs.versions.toml'],
    ]);
    expect(res.gaps).toEqual([]);
    // Central first (deps.dev and the Central POM), Google Maven only after a 404.
    expect(client.requests.filter((r) => r.includes('firebase-bom'))).toEqual([
      `GET ${MC}/com/google/firebase/firebase-bom/33.7.0/firebase-bom-33.7.0.pom`,
      `GET ${GM}/com/google/firebase/firebase-bom/33.7.0/firebase-bom-33.7.0.pom`,
    ]);
  });

  it('never contacts Google Maven when the build does not declare it (the BOM stays a named gap)', async () => {
    const client = http(recordings);
    const res = await createGradleProjectResolver({ http: client, compare: cmp }).resolve(files);
    expect(res.packages).toEqual([]);
    expect(res.gaps).toEqual([
      'com.google.firebase:firebase-analytics (implementation) has no resolvable version',
      'platform com.google.firebase:firebase-bom:33.7.0 could not be read (HTTP 404)',
    ]);
    expect(client.requests.some((r) => r.includes(GM))).toBe(false);
  });

  it('reports declared repositories that are not known public hosts as a gap (coordinates are never sent there)', async () => {
    const client = http(recordings);
    const res = await createGradleProjectResolver({ http: client, compare: cmp }).resolve({
      ...files, settingsFiles: [{ relPath: 'settings.gradle', content: "repositories { google(); maven { url 'https://nexus.corp.example/releases' } }" }],
    });
    expect(res.gaps).toEqual(['1 declared repository URL(s) are not known public repositories and were not queried; artifacts only published there are missing']);
    expect(client.requests.some((r) => r.includes('corp.example'))).toBe(false);
  });
});

describe('deps.dev graphs that failed to resolve (dogfood nowinandroid: roborazzi, robolectric)', () => {
  const failed = { nodes: [{ versionKey: { name: 'io.github.takahirom.roborazzi:roborazzi', version: '1.56.0' }, relation: 'SELF' }], edges: [], error: 'unexpected symbolic version: Maven:androidx.test.espresso:espresso-core[Symbolic:]' };
  const recordings = {
    [`GET ${DD}/io.github.takahirom.roborazzi%3Aroborazzi/versions/1.56.0:dependencies`]: { body: failed },
    [`GET ${DD}/io.github.takahirom.roborazzi%3Aroborazzi/versions/1.56.0:requirements`]: { body: { maven: { dependencies: [
      { name: 'org.jsoup:jsoup', resolvedName: 'org.jsoup:jsoup', resolvedVersion: '1.15.1', scope: 'compile' },
    ] } } },
    [`GET ${DD}/org.jsoup%3Ajsoup/versions/1.15.1:requirements`]: { body: { maven: { dependencies: [] } } },
  };

  it('turns a 200 graph with an error and no edges into a 404, other answers pass through', async () => {
    const wrapped = withFailedGraphsAsMissing(http({
      ...recordings,
      [`GET ${DD}/a%3Ab/versions/1:dependencies`]: { body: { nodes: [{}, {}], edges: [{ fromNode: 0, toNode: 1 }], error: 'partial' } },
    }));
    const get = async (url: string) => (await wrapped.request({ method: 'GET', url })).status;
    expect(await get(`${DD}/io.github.takahirom.roborazzi%3Aroborazzi/versions/1.56.0:dependencies`)).toBe(404);
    expect(await get(`${DD}/a%3Ab/versions/1:dependencies`)).toBe(200);
    expect(await get(`${DD}/io.github.takahirom.roborazzi%3Aroborazzi/versions/1.56.0:requirements`)).toBe(200);
  });

  it('walks per-version requirements instead of reporting the artifact without dependencies', async () => {
    const res = await createGradleProjectResolver({ http: http(recordings), compare: cmp }).resolve({
      buildFiles: [{ relPath: 'core/screenshot-testing/build.gradle.kts', content: 'dependencies {\n  api(libs.roborazzi)\n}\n' }],
      catalogs: [{ relPath: 'gradle/libs.versions.toml', content: CATALOG }],
    });
    expect(res.packages.map((p) => [p.name, p.version, p.direct])).toEqual([
      ['io.github.takahirom.roborazzi:roborazzi', '1.56.0', true],
      ['org.jsoup:jsoup', '1.15.1', false],
    ]);
  });
});
