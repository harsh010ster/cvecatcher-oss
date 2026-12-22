import { describe, expect, it } from 'vitest';
import { compileCodeownersPattern, globToRegExp, normalizeRepoPath } from '../src/glob.js';
import { matchCodeowners, parseCodeowners } from '../src/codeowners.js';

const m = (pattern: string, path: string) => compileCodeownersPattern(pattern).matches(path);

describe('CODEOWNERS patterns (gitignore semantics)', () => {
  it('matches everything with *', () => {
    expect(m('*', 'package.json')).toBe(true);
    expect(m('*', 'services/payments/package.json')).toBe(true);
  });
  it('unanchored extension patterns match at any depth', () => {
    expect(m('*.js', 'a/b/c.js')).toBe(true);
    expect(m('*.js', 'a/b/c.ts')).toBe(false);
  });
  it('leading slash anchors at the root', () => {
    expect(m('/services/payments/', 'services/payments/package.json')).toBe(true);
    expect(m('/services/payments/', 'x/services/payments/package.json')).toBe(false);
  });
  it('a slash in the middle anchors too', () => {
    expect(m('services/payments', 'services/payments/package.json')).toBe(true);
    expect(m('services/payments', 'vendor/services/payments/package.json')).toBe(false);
  });
  it('trailing slash only matches directories, at any depth when unanchored', () => {
    expect(m('apps/', 'apps/web/package.json')).toBe(true);
    expect(m('apps/', 'x/apps/web/package.json')).toBe(true);
    expect(m('apps/', 'apps')).toBe(false);
  });
  it('a bare name matches a file or a directory anywhere', () => {
    expect(m('docs', 'docs/package.json')).toBe(true);
    expect(m('docs', 'a/docs/package.json')).toBe(true);
    expect(m('package.json', 'a/b/package.json')).toBe(true);
  });
  it('* does not cross directories', () => {
    expect(m('/services/*.json', 'services/a.json')).toBe(true);
    expect(m('/services/*.json', 'services/payments/a.json')).toBe(false);
    expect(m('/services/*', 'services/payments/a.json')).toBe(true); // matches directory services/payments
  });
  it('supports ** forms', () => {
    expect(m('**/logs', 'a/b/logs/x.json')).toBe(true);
    expect(m('**/logs', 'logs/x.json')).toBe(true);
    expect(m('/a/**', 'a/x/y.json')).toBe(true);
    expect(m('/a/**', 'b/a/x.json')).toBe(false);
    expect(m('a/**/b', 'a/b/c.json')).toBe(true);
    expect(m('a/**/b', 'a/x/y/b/c.json')).toBe(true);
  });
  it('is case-sensitive', () => {
    expect(m('/Services/', 'services/x.json')).toBe(false);
  });
  it('escapes regex metacharacters', () => {
    expect(m('/a+b/', 'a+b/x.json')).toBe(true);
    expect(m('/a+b/', 'aab/x.json')).toBe(false);
  });
});

describe('generic globs', () => {
  it('anchors full string; * stays within a segment, ** crosses', () => {
    expect(globToRegExp('acme/payments-*').test('acme/payments-api')).toBe(true);
    expect(globToRegExp('acme/payments-*').test('acme/payments-api/x')).toBe(false);
    expect(globToRegExp('ghcr.io/acme/base-*').test('ghcr.io/acme/base-node:20')).toBe(true);
    expect(globToRegExp('ghcr.io/acme/base-*').test('ghcr.io/acmeXbase-node')).toBe(false);
    expect(globToRegExp('**/package.json').test('package.json')).toBe(true);
    expect(globToRegExp('services/**').test('services/a/b/package.json')).toBe(true);
  });
  it('normalizes repo paths', () => {
    expect(normalizeRepoPath('./services//a/package.json')).toBe('services/a/package.json');
    expect(normalizeRepoPath('/package.json')).toBe('package.json');
  });
});

describe('parseCodeowners', () => {
  const text = [
    '# global owners',
    '*                     @acme/platform',
    '',
    '/services/payments/   @acme/payments @alice  # inline comment',
    '/services/search/     alice@example.com',
    '!/ignored/            @acme/x',
    '/services/legacy/',
    '/weird\\#dir/         @acme/weird',
  ].join('\n');
  const entries = parseCodeowners(text);

  it('parses entries, owners, line numbers; skips comments, blanks and negations', () => {
    expect(entries.map((e) => [e.line, e.pattern.source, e.owners])).toEqual([
      [2, '*', ['@acme/platform']],
      [4, '/services/payments/', ['@acme/payments', '@alice']],
      [5, '/services/search/', ['alice@example.com']],
      [7, '/services/legacy/', []],
      [8, '/weird\\#dir/', ['@acme/weird']],
    ]);
  });
  it('last match wins', () => {
    expect(matchCodeowners(entries, 'services/payments/package.json')?.line).toBe(4);
    expect(matchCodeowners(entries, 'services/other/package.json')?.line).toBe(2);
    expect(matchCodeowners(entries, 'services/legacy/package.json')?.owners).toEqual([]);
    expect(matchCodeowners(entries, 'weird#dir/package.json')?.line).toBe(8);
  });
  it('returns null when nothing matches', () => {
    expect(matchCodeowners(parseCodeowners('/a/ @acme/a'), 'b/package.json')).toBeNull();
  });
});
