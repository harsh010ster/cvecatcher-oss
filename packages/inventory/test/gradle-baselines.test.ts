/**
 * WP-58 (golden corpus: nowinandroid): committed dependency-guard baselines are the exact resolved classpath of one
 * configuration; settings files reach the resolver (their declared repositories).
 */
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { sampleSbom } from '@cvecatcher/contracts/fakes';
import {
  applyGradleResolution, baselineConfiguration, findGradleBuilds, parseDependencyGuardBaseline, type GradleResolverPort,
} from '../src/gradle.js';

async function checkout(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'gradle-baselines-'));
  for (const [rel, content] of Object.entries(files)) {
    await mkdir(join(root, rel, '..'), { recursive: true });
    await writeFile(join(root, rel), content);
  }
  return root;
}

const APP_BASELINE = `androidx.activity:activity:1.12.0
com.google.guava:guava:31.1-android
com.google.guava:guava:31.1-android
:core:data
com.google.guava:failureaccess
`;

describe('dependency-guard baselines (dogfood nowinandroid: the only source of the shipped guava 31.1-android)', () => {
  it('parses g:a:v lines (sorted, deduplicated) and names the configuration from the file name', () => {
    expect(parseDependencyGuardBaseline(APP_BASELINE)).toEqual([
      { name: 'androidx.activity:activity', version: '1.12.0' },
      { name: 'com.google.guava:guava', version: '31.1-android' },
    ]);
    expect(baselineConfiguration('app/dependencies/prodReleaseRuntimeClasspath.txt')).toBe('prodReleaseRuntimeClasspath');
  });

  it('finds baselines next to a module build script, and settings files, per build', async () => {
    const root = await checkout({
      'settings.gradle.kts': 'dependencyResolutionManagement { repositories { google() } }',
      'app/build.gradle.kts': 'dependencies { }',
      'app/dependencies/prodReleaseRuntimeClasspath.txt': APP_BASELINE,
      'docs/dependencies/releaseRuntimeClasspath.txt': 'x:y:1\n', // no module build script: not a baseline
      'app/dependencies/notes.txt': 'x:y:1\n',
    });
    const [b] = await findGradleBuilds(root);
    expect(b?.baselines).toEqual(['app/dependencies/prodReleaseRuntimeClasspath.txt']);
    expect(b?.settingsFiles).toEqual(['settings.gradle.kts']);
  });

  it('adds baseline packages as exact assets of the baseline file (scope from the configuration), next to the resolved graph', async () => {
    const root = await checkout({
      'settings.gradle.kts': 'dependencyResolutionManagement { repositories { google() } }',
      'app/build.gradle.kts': 'dependencies { implementation(libs.guava) }',
      'app/dependencies/prodReleaseRuntimeClasspath.txt': APP_BASELINE,
      'benchmarks/build.gradle.kts': 'dependencies { }',
      'benchmarks/dependencies/benchmarkReleaseCompileClasspath.txt': 'junit:junit:4.13.2\n',
    });
    // Without a resolver: the baselines are still read (they are exact, like lockfiles); the build is a gap.
    const off = await applyGradleResolution(sampleSbom([]), { root });
    expect(off.sbom.components.map((a) => [a.purl, a.location.manifestPath, a.location.direct, a.location.scope, a.location.configuration])).toEqual([
      ['pkg:maven/androidx.activity/activity@1.12.0', 'app/dependencies/prodReleaseRuntimeClasspath.txt', false, 'runtime', 'prodReleaseRuntimeClasspath'],
      ['pkg:maven/com.google.guava/guava@31.1-android', 'app/dependencies/prodReleaseRuntimeClasspath.txt', false, 'runtime', 'prodReleaseRuntimeClasspath'],
      ['pkg:maven/junit/junit@4.13.2', 'benchmarks/dependencies/benchmarkReleaseCompileClasspath.txt', false, 'development', 'benchmarkReleaseCompileClasspath'],
    ]);
    expect(off.added).toBe(3);

    let settingsSeen: string[] = [];
    const resolver: GradleResolverPort = {
      resolve: async (f) => {
        settingsSeen = (f.settingsFiles ?? []).map((s) => s.relPath);
        return { packages: [{ name: 'com.google.guava:guava', version: '33.4.8-jre', direct: false, scope: 'runtime', manifestPath: 'gradle/libs.versions.toml' }], gaps: [] };
      },
    };
    const on = await applyGradleResolution(sampleSbom([]), { root, resolver });
    expect(settingsSeen).toEqual(['settings.gradle.kts']);
    // The merged static graph has one guava; the baseline keeps the version that ships.
    expect(on.sbom.components.filter((a) => a.name === 'com.google.guava:guava').map((a) => [a.version, a.location.manifestPath])).toEqual([
      ['31.1-android', 'app/dependencies/prodReleaseRuntimeClasspath.txt'],
      ['33.4.8-jre', 'gradle/libs.versions.toml'],
    ]);
    expect(on.sbom.coverageGaps).toBeUndefined();
  });
});

describe('baselines reach a per-configuration resolver; configurations are recorded', () => {
  it('passes every readable baseline of the build to the resolver and keeps the classpaths a version was resolved in', async () => {
    const root = await checkout({
      'settings.gradle.kts': 'include(":app")',
      'app/build.gradle.kts': 'dependencies { implementation(libs.guava) }',
      'app/dependencies/prodReleaseRuntimeClasspath.txt': APP_BASELINE,
    });
    let seen: { relPath: string; lines: number }[] = [];
    const resolver: GradleResolverPort = {
      resolve: async (f) => {
        seen = (f.baselines ?? []).map((b) => ({ relPath: b.relPath, lines: b.content.split('\n').filter(Boolean).length }));
        return {
          packages: [
            { name: 'org.robolectric:robolectric', version: '4.16', direct: true, scope: 'development', manifestPath: 'gradle/libs.versions.toml', configurations: ['testRuntimeClasspath'] },
            { name: 'com.google.guava:guava', version: '33.4.8-android', direct: false, scope: 'development', manifestPath: 'gradle/libs.versions.toml', configurations: ['compileClasspath', 'testRuntimeClasspath'] },
          ],
          gaps: [],
        };
      },
    };
    const on = await applyGradleResolution(sampleSbom([]), { root, resolver });
    expect(seen).toEqual([{ relPath: 'app/dependencies/prodReleaseRuntimeClasspath.txt', lines: 5 }]);
    expect(on.sbom.components.map((a) => [a.name, a.version, a.location.manifestPath, a.location.scope, a.location.configuration])).toEqual([
      ['com.google.guava:guava', '31.1-android', 'app/dependencies/prodReleaseRuntimeClasspath.txt', 'runtime', 'prodReleaseRuntimeClasspath'],
      ['com.google.guava:guava', '33.4.8-android', 'gradle/libs.versions.toml', 'development', 'compileClasspath,testRuntimeClasspath'],
      ['androidx.activity:activity', '1.12.0', 'app/dependencies/prodReleaseRuntimeClasspath.txt', 'runtime', 'prodReleaseRuntimeClasspath'],
      ['org.robolectric:robolectric', '4.16', 'gradle/libs.versions.toml', 'development', 'testRuntimeClasspath'],
    ].sort((x, y) => (`pkg:maven/${x[0]!.replace(':', '/')}@${x[1]}` < `pkg:maven/${y[0]!.replace(':', '/')}@${y[1]}` ? -1 : 1)));
  });
});
