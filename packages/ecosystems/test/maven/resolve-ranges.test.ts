import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { inMavenRange, mavenVersionNormaliser, parseMavenRange, resolveMavenGraph, resolveMavenTree } from '../../src/maven/resolve.js';
import type { GradleDependency } from '../../src/maven/gradle-build.js';
import { LooseScheme } from './loose-scheme.js';

// Throws "invalid version" on "[2.6.2]", like the real Maven scheme did on immich (dogfood round 2, bug 2).
const scheme = new LooseScheme('maven');
const compare = (a: string, b: string) => scheme.compare(a, b);
const DD = 'https://api.deps.dev/v3/systems/maven/packages';
const MC = 'https://repo1.maven.org/maven2';
const dep = (name: string, version: string, over: Partial<GradleDependency> = {}): GradleDependency => (
  { name, version, configuration: 'implementation', kind: 'dependency', excludes: [], scope: 'runtime', source: 'catalog', ...over });
const metadata = (...versions: string[]) => `<metadata><versioning><versions>${versions.map((v) => `<version>${v}</version>`).join('')}</versions></versioning></metadata>`;

describe('Maven version ranges', () => {
  it('parses the range syntax and rejects plain versions and malformed input', () => {
    expect(parseMavenRange('[2.6.2]')).toEqual([{ lower: { version: '2.6.2', inclusive: true }, upper: { version: '2.6.2', inclusive: true } }]);
    expect(parseMavenRange('[1.0, 2.0)')).toEqual([{ lower: { version: '1.0', inclusive: true }, upper: { version: '2.0', inclusive: false } }]);
    expect(parseMavenRange('(,1.0],[1.2,)')).toEqual([{ upper: { version: '1.0', inclusive: true } }, { lower: { version: '1.2', inclusive: true } }]);
    for (const bad of ['1.0', '', '[1.0', '(1.0)', '[1,2,3]', '[1.0],', '[1.0]x']) expect(parseMavenRange(bad), bad).toBeUndefined();
  });

  it('evaluates membership, with bounds inclusive or exclusive; versions outside the scheme are never in range', () => {
    const r = parseMavenRange('[1.0,2.0)')!;
    expect(['0.9', '1.0', '1.5', '2.0', '2.1'].filter((v) => inMavenRange(v, r, compare))).toEqual(['1.0', '1.5']);
    expect(inMavenRange('not a version', r, compare)).toBe(false);
    expect(['0.5', '1.0', '1.1', '1.2'].filter((v) => inMavenRange(v, parseMavenRange('(,1.0],[1.2,)')!, compare))).toEqual(['0.5', '1.0', '1.2']);
  });

  it('normalises: hard version -> version; range -> highest published non-SNAPSHOT version in it; else a gap', async () => {
    const http = new RecordedHttpClient({
      [`GET ${MC}/org/example/lib/maven-metadata.xml`]: { body: metadata('1.0', '1.4', '1.9', '2.0', '1.10', '1.11-SNAPSHOT') },
      [`GET ${MC}/org/example/gone/maven-metadata.xml`]: { status: 404, body: '' },
    });
    const gaps: string[] = [];
    const norm = mavenVersionNormaliser({ http, compare }, gaps);
    expect(await norm('org.example:lib', '[2.6.2]')).toBe('2.6.2');
    expect(await norm('org.example:lib', ' 3.1 ')).toBe('3.1');
    expect(await norm('org.example:lib', '[1.0,2.0)')).toBe('1.10');
    expect(await norm('org.example:lib', '[1.0,1.5]')).toBe('1.4');
    expect(await norm('org.example:lib', '[5.0,)')).toBeUndefined();
    expect(await norm('org.example:gone', '[1,2)')).toBeUndefined();
    expect(await norm('org.example:lib', '[1,2')).toBeUndefined();
    expect(await norm('org.example:lib', '${lib.version}')).toBeUndefined();
    expect(http.requests.filter((r) => r.includes('example/lib'))).toHaveLength(1); // listings are cached
    expect(gaps).toEqual([
      'org.example:lib: version range [5.0,) not resolved (no published version matches)',
      'org.example:gone: version range [1,2) not resolved (versions unavailable: HTTP 404)',
      'org.example:lib: version range [1,2 is malformed',
      'org.example:lib: version ${lib.version} is an unresolved property',
    ]);
  });
});

describe('resolveMavenGraph with deps.dev ranges (dogfood round 2, immich: one "[2.6.2]" dropped 142 components)', () => {
  const http = new RecordedHttpClient({
    // Graph not computed -> requirements walk; AndroidX pins its sibling with a hard range.
    [`GET ${DD}/androidx.lifecycle%3Alifecycle-runtime-ktx/versions/2.6.2:dependencies`]: { status: 404, body: '' },
    [`GET ${DD}/androidx.lifecycle%3Alifecycle-runtime-ktx/versions/2.6.2:requirements`]: { body: { maven: { dependencies: [
      { name: 'androidx.lifecycle:lifecycle-runtime', resolvedName: 'androidx.lifecycle:lifecycle-runtime', resolvedVersion: '[2.6.2]' },
      { name: 'org.example:ranged', resolvedName: 'org.example:ranged', resolvedVersion: '[1.0,2.0)' },
      { name: 'org.example:unmatched', resolvedName: 'org.example:unmatched', resolvedVersion: '[9,)' },
    ] } } },
    [`GET ${DD}/androidx.lifecycle%3Alifecycle-runtime/versions/2.6.2:requirements`]: { body: { maven: { dependencies: [
      { name: 'com.google.protobuf:protobuf-javalite', resolvedName: 'com.google.protobuf:protobuf-javalite', resolvedVersion: '3.22.3' },
    ] } } },
    [`GET ${DD}/com.google.protobuf%3Aprotobuf-javalite/versions/3.22.3:requirements`]: { body: { maven: { dependencies: [] } } },
    [`GET ${DD}/org.example%3Aranged/versions/1.9:requirements`]: { body: { maven: { dependencies: [] } } },
    [`GET ${MC}/org/example/ranged/maven-metadata.xml`]: { body: metadata('1.0', '1.9', '2.0') },
    [`GET ${MC}/org/example/unmatched/maven-metadata.xml`]: { body: metadata('1.0') },
    // A full graph whose node carries a hard range, plus a range declared in the build itself.
    [`GET ${DD}/org.example%3Agraph/versions/1.0:dependencies`]: { body: {
      nodes: [{ versionKey: { name: 'org.example:graph', version: '1.0' } }, { versionKey: { name: 'androidx.core:core', version: '[1.12.0]' } }],
      edges: [{ fromNode: 0, toNode: 1 }],
    } },
    [`GET ${MC}/org/example/declared/maven-metadata.xml`]: { body: metadata('3.0', '3.2', '4.0') },
    [`GET ${DD}/org.example%3Adeclared/versions/3.2:dependencies`]: { body: { nodes: [{ versionKey: { name: 'org.example:declared', version: '3.2' } }], edges: [] } },
  });

  it('never passes a raw range to compare or to a URL, and keeps the rest of the build', async () => {
    const r = await resolveMavenGraph([
      dep('androidx.lifecycle:lifecycle-runtime-ktx', '2.6.2'),
      dep('org.example:graph', '1.0'),
      dep('org.example:declared', '[3.0,4.0)'),
      dep('androidx.core:core', '1.10.0', { kind: 'constraint' }),
    ], { http, compare });
    expect(r.packages.map((p) => `${p.name}@${p.version}${p.direct ? ' (direct)' : ''}`)).toEqual([
      'androidx.core:core@1.12.0',
      'androidx.lifecycle:lifecycle-runtime@2.6.2',
      'androidx.lifecycle:lifecycle-runtime-ktx@2.6.2 (direct)',
      'com.google.protobuf:protobuf-javalite@3.22.3',
      'org.example:declared@3.2 (direct)',
      'org.example:graph@1.0 (direct)',
      'org.example:ranged@1.9',
    ]);
    expect(r.gaps).toEqual(['org.example:unmatched: version range [9,) not resolved (no published version matches)']);
    expect(http.requests.some((u) => /%5B|%5D|\[|\]/.test(u))).toBe(false);
  });

  it('a version outside the scheme loses a conflict instead of aborting the build', async () => {
    const h = new RecordedHttpClient({
      [`GET ${DD}/org.example%3Aa/versions/1.0:dependencies`]: { body: { nodes: [{ versionKey: { name: 'org.example:a', version: '1.0' } }, { versionKey: { name: 'org.example:c', version: '2.0' } }], edges: [{ fromNode: 0, toNode: 1 }] } },
      [`GET ${DD}/org.example%3Ab/versions/1.0:dependencies`]: { body: { nodes: [{ versionKey: { name: 'org.example:b', version: '1.0' } }, { versionKey: { name: 'org.example:c', version: 'weird!' } }], edges: [{ fromNode: 0, toNode: 1 }] } },
    });
    const r = await resolveMavenGraph([dep('org.example:a', '1.0'), dep('org.example:b', '1.0')], { http: h, compare, concurrency: 1 });
    expect(r.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['org.example:a@1.0', 'org.example:b@1.0', 'org.example:c@2.0']);
    expect(r.gaps).toEqual(['cannot order versions 2.0 and weird! (invalid version: weird!)']);
  });
});

describe('resolveMavenTree with ranges', () => {
  it('resolves a ranged direct dependency and a hard-ranged managed version instead of dropping them', async () => {
    const http = new RecordedHttpClient({
      [`GET ${MC}/org/example/direct/maven-metadata.xml`]: { body: metadata('1.0', '1.5', '2.0') },
      [`GET ${DD}/org.example%3Adirect/versions/1.5:requirements`]: { body: { maven: { dependencies: [
        { name: 'org.example:child', resolvedName: 'org.example:child', resolvedVersion: '[1.1]' },
      ] } } },
      [`GET ${DD}/org.example%3Achild/versions/1.3:requirements`]: { body: { maven: { dependencies: [] } } },
    });
    const r = await resolveMavenTree({
      directs: [{ name: 'org.example:direct', version: '[1.0,2.0)', exclusions: [] }],
      managed: new Map([['org.example:child', { version: '[1.3]' }]]),
    }, { http, compare });
    expect(r.packages.map((p) => `${p.name}@${p.version}`)).toEqual(['org.example:child@1.3', 'org.example:direct@1.5']);
    expect(r.gaps).toEqual([]);
  });
});
