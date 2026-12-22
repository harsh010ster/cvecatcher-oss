import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { SimpleSemverScheme } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { ManifestParseError, NpmAdapter, parseGitHubRepo, parseNpmManifest, tagToVersion } from '../../src/npm/index.js';

const fx = (f: string) => readFileSync(fileURLToPath(new URL(`./fixtures/${f}`, import.meta.url)), 'utf8');
const P = 'services/payments/package.json';

describe('parseNpmManifest', () => {
  it('parses package.json alone (direct deps, dependencies win over devDependencies)', () => {
    expect(parseNpmManifest(P, fx('package.json'))).toEqual([
      { name: '@acme/widgets', constraint: '^1.0.0', direct: true, manifestPath: P },
      { name: 'express', constraint: '~4.18.0', direct: true, manifestPath: P },
      { name: 'lodash', constraint: '^4.17.0', direct: true, manifestPath: P },
      { name: 'vitest', constraint: '^2.1.0', direct: true, manifestPath: P },
    ]);
  });

  it('adds resolved versions and transitive deps from a v3 lockfile', () => {
    const decls = parseNpmManifest(P, fx('package.json'), { path: 'services/payments/package-lock.json', content: fx('package-lock.v3.json') });
    expect(decls).toEqual([
      { name: '@acme/widgets', constraint: '^1.0.0', resolved: '1.0.0', direct: true, manifestPath: P },
      // body-parser is required as "1.20.1" by express only
      { name: 'body-parser', constraint: '1.20.1', resolved: '1.20.1', direct: false, manifestPath: P },
      { name: 'express', constraint: '~4.18.0', resolved: '4.18.2', direct: true, manifestPath: P },
      { name: 'lodash', constraint: '^4.17.0', resolved: '4.17.20', direct: true, manifestPath: P },
      // nested node_modules/@acme/widgets/node_modules/lodash: a second, transitive copy
      { name: 'lodash', constraint: '^3.10.0', resolved: '3.10.1', direct: false, manifestPath: P },
      // qs is requested as "6.11.0" (express, body-parser) and "^6.0.0" (vitest): no single range, so exact version
      { name: 'qs', constraint: '6.11.0', resolved: '6.11.0', direct: false, manifestPath: P },
      { name: 'vitest', constraint: '^2.1.0', resolved: '2.1.9', direct: true, manifestPath: P },
    ]);
    // linked workspace packages are not registry packages
    expect(decls.some((d) => d.name === 'local-lib')).toBe(false);
  });

  it('treats lockfileVersion 2 the same as 3 (uses "packages")', () => {
    const v2 = { ...JSON.parse(fx('package-lock.v3.json')), lockfileVersion: 2, dependencies: { lodash: { version: '0.0.0' } } };
    const a = parseNpmManifest(P, fx('package.json'), { path: 'package-lock.json', content: JSON.stringify(v2) });
    const b = parseNpmManifest(P, fx('package.json'), { path: 'package-lock.json', content: fx('package-lock.v3.json') });
    expect(a).toEqual(b);
  });

  it('parses a lockfile on its own (direct deps from the root package entry)', () => {
    const L = 'package-lock.json';
    const decls = parseNpmManifest(L, fx('package-lock.v3.json'));
    expect(decls.filter((d) => d.direct).map((d) => `${d.name}@${d.resolved}`)).toEqual(['@acme/widgets@1.0.0', 'express@4.18.2', 'lodash@4.17.20', 'vitest@2.1.9']);
    expect(decls.every((d) => d.manifestPath === L)).toBe(true);
  });

  it('reads legacy v1 lockfiles', () => {
    const pkg = JSON.stringify({ dependencies: { lodash: '^4.17.0', request: '^2.88.0' } });
    expect(parseNpmManifest('package.json', pkg, { path: 'package-lock.json', content: fx('package-lock.v1.json') })).toEqual([
      { name: 'lodash', constraint: '^4.17.0', resolved: '4.17.15', direct: true, manifestPath: 'package.json' },
      { name: 'qs', constraint: '~6.5.2', resolved: '6.5.2', direct: false, manifestPath: 'package.json' },
      { name: 'request', constraint: '^2.88.0', resolved: '2.88.0', direct: true, manifestPath: 'package.json' },
    ]);
  });

  it('is deterministic regardless of key order', () => {
    const lock = JSON.parse(fx('package-lock.v3.json')) as { packages: Record<string, unknown> };
    const reversed = { ...lock, packages: Object.fromEntries(Object.entries(lock.packages).reverse()) };
    const a = parseNpmManifest(P, fx('package.json'), { path: 'l', content: fx('package-lock.v3.json') });
    const b = parseNpmManifest(P, fx('package.json'), { path: 'l', content: JSON.stringify(reversed) });
    expect(canonicalJson(a)).toBe(canonicalJson(b));
  });

  it('rejects invalid input with ManifestParseError', () => {
    expect(() => parseNpmManifest(P, '{nope')).toThrow(ManifestParseError);
    expect(() => parseNpmManifest(P, '[]')).toThrow(ManifestParseError);
    expect(() => parseNpmManifest(P, '{}', { path: 'package-lock.json', content: '{"lockfileVersion":3}' })).toThrow(ManifestParseError);
  });

  it('is exposed through NpmAdapter.parseManifest', () => {
    const a = new NpmAdapter(new RecordedHttpClient({}), new SimpleSemverScheme());
    expect(a.parseManifest(P, fx('package.json'))).toEqual(parseNpmManifest(P, fx('package.json')));
  });
});

describe('repository and tag helpers', () => {
  it.each([
    ['git+https://github.com/lodash/lodash.git', 'lodash/lodash'],
    ['git+ssh://git@github.com/o/r.git', 'o/r'],
    ['git@github.com:o/r.git', 'o/r'],
    ['https://github.com/o/r/tree/main/packages/x', 'o/r'],
    ['github:o/r', 'o/r'],
    ['https://gitlab.com/o/r', null],
    ['', null],
  ])('parseGitHubRepo(%s)', (raw, want) => {
    const r = parseGitHubRepo(raw);
    expect(r ? `${r.owner}/${r.repo}` : null).toBe(want);
  });

  it('accepts npm "owner/repo" shorthand only when asked', () => {
    expect(parseGitHubRepo('o/r')).toBeNull();
    expect(parseGitHubRepo('o/r', { allowShorthand: true })).toEqual({ owner: 'o', repo: 'r' });
  });

  it('maps tags to versions', () => {
    const s = new SimpleSemverScheme();
    expect(tagToVersion('v1.2.3', 'x', s)).toBe('1.2.3');
    expect(tagToVersion('1.2.3', 'x', s)).toBe('1.2.3');
    expect(tagToVersion('release-1.2.3', 'x', s)).toBe('1.2.3');
    expect(tagToVersion('@s/x@1.2.3', '@s/x', s)).toBe('1.2.3');
    expect(tagToVersion('x@1.2.3', '@s/x', s)).toBe('1.2.3');
    expect(tagToVersion('@s/y@1.2.3', '@s/x', s)).toBeNull();
    expect(tagToVersion('nightly', 'x', s)).toBeNull();
  });
});

describe('parsePnpmLock (via parseNpmManifest)', () => {
  it('lists direct deps of every importer (v9), skipping workspace links and stripping peer suffixes', () => {
    const v9 = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    devDependencies:',
      '      vitest:',
      '        specifier: ^2.1.0',
      '        version: 2.1.9(@types/node@22.10.0)(happy-dom@15.11.7)',
      '  apps/web:',
      '    dependencies:',
      "      '@cvecatcher/contracts':",
      '        specifier: workspace:*',
      '        version: link:../../packages/contracts',
      '    devDependencies:',
      '      happy-dom:',
      '        specifier: ^15.0.0',
      '        version: 15.11.7',
      '      vitest:',
      '        specifier: ^2.1.0',
      '        version: 2.1.9(@types/node@22.10.0)(happy-dom@15.11.7)',
      'packages:',
      '  tinypool@1.1.1:',
      '    resolution: {integrity: sha512-x}',
    ].join('\n');
    expect(parseNpmManifest('pnpm-lock.yaml', v9)).toEqual([
      { name: 'happy-dom', constraint: '^15.0.0', resolved: '15.11.7', direct: true, manifestPath: 'pnpm-lock.yaml' },
      { name: 'vitest', constraint: '^2.1.0', resolved: '2.1.9', direct: true, manifestPath: 'pnpm-lock.yaml' },
    ]);
  });
  it('reads v5.4 single-project lockfiles (specifiers + plain versions)', () => {
    const v5 = ['lockfileVersion: 5.4', 'specifiers:', '  lodash: ^4.17.0', 'dependencies:', '  lodash: 4.17.20', ''].join('\n');
    expect(parseNpmManifest('sub/pnpm-lock.yaml', v5)).toEqual([
      { name: 'lodash', constraint: '^4.17.0', resolved: '4.17.20', direct: true, manifestPath: 'sub/pnpm-lock.yaml' },
    ]);
  });
  it('rejects non-lockfile YAML', () => {
    expect(() => parseNpmManifest('pnpm-lock.yaml', '- a\n- b\n')).toThrow(/pnpm lockfile/);
  });
});
