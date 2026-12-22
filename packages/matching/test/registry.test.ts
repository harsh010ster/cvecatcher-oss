import { describe, expect, it } from 'vitest';
import { ECOSYSTEMS, UnknownFactoryKeyError } from '@cvecatcher/contracts';
import { createSchemeRegistry, parsePurl } from '../src/index.js';

describe('createSchemeRegistry', () => {
  it('registers npm, pypi, maven, go and the Wave 4 ecosystems keyed by ecosystem', () => {
    const r = createSchemeRegistry();
    expect(r.list().map((s) => s.key)).toEqual(['npm', 'pypi', 'maven', 'go', 'cargo', 'rubygems', 'composer', 'hex', 'nuget', 'deb', 'apk', 'rpm', 'hackage', 'cran', 'pub', 'swift']);
    // Every ecosystem in the table except oci/generic has a dedicated scheme (contracts v0.5).
    expect(ECOSYSTEMS.filter((e) => e !== 'oci' && e !== 'generic').every((e) => r.has(e))).toBe(true);
    for (const s of r.list()) expect(s.ecosystem).toBe(s.key);
    expect(r.get('pypi').compare('1.0', '1.0.0')).toBe(0);
  });
  it('throws for ecosystems without a scheme unless the generic fallback is on', () => {
    expect(() => createSchemeRegistry().get('oci')).toThrow(UnknownFactoryKeyError);
    const r = createSchemeRegistry({ genericFallback: true });
    for (const e of ['oci'] as const) expect(r.get(e).ecosystem).toBe(e);
  });
  it('returns independent registries', () => {
    expect(createSchemeRegistry()).not.toBe(createSchemeRegistry());
  });
});

describe('parsePurl', () => {
  it.each([
    ['pkg:npm/%40angular/core@11.0.0', { type: 'npm', namespace: '@angular', name: 'core', version: '11.0.0' }],
    ['pkg:npm/@angular/core', { type: 'npm', namespace: '@angular', name: 'core', version: null }],
    ['pkg:npm/lodash@4.17.21?foo=bar#x/y', { type: 'npm', namespace: null, name: 'lodash', version: '4.17.21' }],
    ['pkg:pypi/Django_Rest.Framework@3.0', { type: 'pypi', namespace: null, name: 'django-rest-framework', version: '3.0' }],
    ['pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1', { type: 'maven', namespace: 'org.apache.logging.log4j', name: 'log4j-core', version: '2.14.1' }],
    ['pkg:golang/github.com/Foo/bar@v1.2.3', { type: 'golang', namespace: 'github.com/Foo', name: 'bar', version: 'v1.2.3' }],
    ['PKG:NPM/lodash', { type: 'npm', namespace: null, name: 'lodash', version: null }],
  ])('%s', (purl, want) => expect(parsePurl(purl)).toEqual(want));
  it.each(['', 'npm/lodash', 'pkg:npm', 'pkg:npm/', 'pkg:npm/%E0%A4%A'])('rejects %j', (purl) => expect(parsePurl(purl)).toBeNull());
});
