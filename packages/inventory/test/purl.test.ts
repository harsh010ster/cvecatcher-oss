import { describe, expect, it } from 'vitest';
import { ecosystemFromPurlType, packageNameFromPurl, parsePurl } from '../src/purl.js';

describe('parsePurl', () => {
  it('parses npm scoped packages (percent-encoded and raw)', () => {
    expect(parsePurl('pkg:npm/%40babel/core@7.24.0')).toEqual({ type: 'npm', namespace: '@babel', name: 'core', version: '7.24.0', qualifiers: {} });
    expect(parsePurl('pkg:npm/@babel/core@7.24.0')).toMatchObject({ namespace: '@babel', name: 'core', version: '7.24.0' });
  });

  it('parses qualifiers and subpath', () => {
    expect(parsePurl('pkg:apk/alpine/musl@1.2.5-r0?arch=x86_64&distro=alpine-3.20.3#lib/x')).toEqual({
      type: 'apk', namespace: 'alpine', name: 'musl', version: '1.2.5-r0', qualifiers: { arch: 'x86_64', distro: 'alpine-3.20.3' }, subpath: 'lib/x',
    });
  });

  it('parses multi-segment namespaces and versionless purls', () => {
    expect(parsePurl('pkg:golang/github.com/gin-gonic/gin@v1.9.1')).toMatchObject({ namespace: 'github.com/gin-gonic', name: 'gin', version: 'v1.9.1' });
    expect(parsePurl('pkg:pypi/requests')).toEqual({ type: 'pypi', name: 'requests', qualifiers: {} });
  });

  it('rejects non-purls', () => {
    for (const bad of ['', 'npm/lodash@1', 'pkg:', 'pkg:npm', 'pkg:npm/', 'pkg:1bad/x@1']) expect(parsePurl(bad)).toBeNull();
  });
});

describe('ecosystem and names', () => {
  it('maps purl types to ecosystems', () => {
    expect(['npm', 'pypi', 'maven', 'golang', 'cargo', 'nuget', 'gem', 'oci', 'docker', 'apk', 'deb'].map(ecosystemFromPurlType)).toEqual([
      'npm', 'pypi', 'maven', 'go', 'cargo', 'nuget', 'rubygems', 'oci', 'oci', 'apk', 'deb',
    ]);
  });
  it('spells names the way advisories do', () => {
    expect(packageNameFromPurl(parsePurl('pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1')!)).toBe('org.apache.logging.log4j:log4j-core');
    expect(packageNameFromPurl(parsePurl('pkg:npm/%40babel/core@7.24.0')!)).toBe('@babel/core');
    expect(packageNameFromPurl(parsePurl('pkg:golang/github.com/gin-gonic/gin@v1.9.1')!)).toBe('github.com/gin-gonic/gin');
    expect(packageNameFromPurl(parsePurl('pkg:pypi/requests@2.31.0')!)).toBe('requests');
    expect(packageNameFromPurl(parsePurl('pkg:apk/alpine/musl@1.2.5-r0')!)).toBe('musl');
  });
});
