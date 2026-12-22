import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { MavenAdapter, mavenHardVersion } from '../../src/maven/adapter.js';
import { LooseScheme } from './loose-scheme.js';

const adapter = () => new MavenAdapter({ http: new RecordedHttpClient({}), scheme: new LooseScheme('maven') });

describe('Maven hard requirements "[x]" (WP-44, dogfood round 2 immich)', () => {
  it('mavenHardVersion only accepts a single-version range', () => {
    expect(mavenHardVersion('[2.6.2]')).toBe('2.6.2');
    expect(mavenHardVersion(' [ 1.0-jre ] ')).toBe('1.0-jre');
    for (const v of ['2.6.2', '[1.0,2.0)', '(1.0)', '[]', '[1.0],[2.0]', '']) expect(mavenHardVersion(v), v).toBeUndefined();
  });

  it('pom.xml: "[x]" resolves to x; a real range stays unresolved', () => {
    const pom = '<project><dependencies>'
      + '<dependency><groupId>androidx.lifecycle</groupId><artifactId>lifecycle-runtime</artifactId><version>[2.6.2]</version></dependency>'
      + '<dependency><groupId>org.example</groupId><artifactId>ranged</artifactId><version>[1.0,2.0)</version></dependency>'
      + '</dependencies></project>';
    expect(adapter().parseManifest('pom.xml', pom)).toEqual([
      { name: 'androidx.lifecycle:lifecycle-runtime', constraint: '[2.6.2]', resolved: '2.6.2', direct: true, manifestPath: 'pom.xml' },
      { name: 'org.example:ranged', constraint: '[1.0,2.0)', direct: true, manifestPath: 'pom.xml' },
    ]);
  });

  it('version catalog and build script: "[x]" resolves to x', () => {
    const cat = adapter().parseManifest('gradle/libs.versions.toml', '[libraries]\na = { module = "g:a", version = "[1.2]" }\nb = { module = "g:b", version = "[1,2)" }\n');
    expect(cat.map((d) => [d.name, d.resolved ?? null])).toEqual([['g:a', '1.2'], ['g:b', null]]);
    const build = adapter().parseManifest('build.gradle', "dependencies {\n  implementation 'g:c:[3.1]'\n}\n");
    expect(build).toEqual([{ name: 'g:c', constraint: '[3.1]', resolved: '3.1', direct: true, manifestPath: 'build.gradle' }]);
  });
});
