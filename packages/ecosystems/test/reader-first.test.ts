/** Wave 6 C (reader-first inventory): reader fixes found by the golden-corpus shadow run against cdxgen. */
import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { CargoVersionScheme } from '../../matching/src/schemes/cargo.js';
import { ComposerVersionScheme } from '../../matching/src/schemes/composer.js';
import { CargoAdapter, cargoLockCoverageGaps } from '../src/cargo/index.js';
import { ComposerAdapter } from '../src/composer/index.js';
import { parseNpmLockfile, type ManifestFiles } from '../src/npm/index.js';

const files = (m: Record<string, string>): ManifestFiles => ({ read: (p) => m[p], listDirs: () => [] });

describe('composer.lock with its composer.json (dogfood monica)', () => {
  const lock = JSON.stringify({
    packages: [
      { name: 'guzzlehttp/guzzle', version: '7.8.1', require: { 'guzzlehttp/psr7': '^2.0' } },
      { name: 'guzzlehttp/psr7', version: '2.6.2', require: {} },
      { name: 'laravel/framework', version: 'v10.0.0', require: { 'guzzlehttp/guzzle': '^7.2' } },
    ],
  });
  const adapter = new ComposerAdapter({ http: new RecordedHttpClient({}), scheme: new ComposerVersionScheme() });
  const rows = (ds: { name: string; resolved?: string; direct: boolean; manifestPath: string }[]) =>
    ds.map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct ? 'direct' : 'transitive'}`).sort();

  it('takes direct from the root require, keeping the lockfile path', () => {
    const json = JSON.stringify({ require: { php: '^8.1', 'guzzlehttp/guzzle': '^7.2', 'laravel/framework': '^10', 'ext-json': '*' } });
    expect(rows(adapter.parseManifestWithFiles('app/composer.lock', lock, files({ 'app/composer.json': json })))).toEqual([
      'app/composer.lock|guzzlehttp/guzzle@7.8.1|direct',
      'app/composer.lock|guzzlehttp/psr7@2.6.2|transitive',
      'app/composer.lock|laravel/framework@v10.0.0|direct',
    ]);
  });

  it('falls back to the lock-only guess without a readable composer.json', () => {
    expect(rows(adapter.parseManifestWithFiles('composer.lock', lock, files({})))).toEqual([
      'composer.lock|guzzlehttp/guzzle@7.8.1|transitive',
      'composer.lock|guzzlehttp/psr7@2.6.2|transitive',
      'composer.lock|laravel/framework@v10.0.0|direct',
    ]);
    expect(rows(adapter.parseManifestWithFiles('composer.lock', lock, files({ 'composer.json': '{ not json' })))).toHaveLength(3);
  });
});

describe('yarn v1: a workspace: descriptor resolved from the registry (dogfood excalidraw)', () => {
  it('is the installed registry release when no workspace provides it', () => {
    const lock = [
      '# yarn lockfile v1', '',
      '"@excalidraw/excalidraw@workspace:^":', '  version "0.17.2"', '  resolved "https://registry.yarnpkg.com/@excalidraw/excalidraw/-/excalidraw-0.17.2.tgz#9a63"', '',
    ].join('\n');
    const f = files({ 'ex/package.json': JSON.stringify({ name: 'ex', dependencies: { '@excalidraw/excalidraw': 'workspace:^' } }) });
    expect(parseNpmLockfile('ex/yarn.lock', lock, f).map((d) => `${d.manifestPath}|${d.name}@${d.resolved}|${d.direct}`)).toEqual([
      'ex/yarn.lock|@excalidraw/excalidraw@0.17.2|true',
    ]);
  });

  it('stays first-party without a registry tarball', () => {
    const lock = '# yarn lockfile v1\n\n"shared@workspace:^":\n  version "1.0.0"\n';
    expect(parseNpmLockfile('yarn.lock', lock, files({}))).toEqual([]);
  });
});

describe('Cargo.lock coverage gaps (dogfood alacritty)', () => {
  const lock = [
    'version = 3', '',
    '[[package]]', 'name = "app"', 'version = "0.1.0"', '',
    '[[package]]', 'name = "memchr"', 'version = "2.7.4"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', '',
    '[[package]]', 'name = "x11-clipboard"', 'version = "0.9.3"', 'source = "git+https://github.com/quininer/x11-clipboard.git?rev=19ab#19ab"', '',
    '[[package]]', 'name = "internal"', 'version = "1.0.0"', 'source = "registry+https://my-registry.example/index"', '',
  ].join('\n');

  it('names git and alternative-registry crates; workspace members are first-party', () => {
    expect(cargoLockCoverageGaps('Cargo.lock', lock)).toEqual([
      'Cargo.lock: 1 crates from git have no crates.io release and were not checked (x11-clipboard)',
      'Cargo.lock: 1 crates from an alternative registry are not covered by public advisories (internal)',
    ]);
    const adapter = new CargoAdapter({ http: new RecordedHttpClient({}), scheme: new CargoVersionScheme() });
    expect(adapter.coverageGaps('Cargo.toml', '[package]\nname = "app"\n')).toEqual([]);
    expect(adapter.parseManifest('Cargo.lock', lock).map((d) => d.name)).toEqual(['memchr']);
  });
});

describe('pnpm v9: registry mirror tarballs (WP-70 B1, jeecgboot)', () => {
  const lock = (tarball: string) => [
    "lockfileVersion: '9.0'", '', 'importers:', '  .:', '    dependencies:', "      '@intlify/core-base':", '        specifier: ^9.14.5', '        version: 9.14.5', '',
    'packages:', "  '@intlify/core-base@9.14.5':", `    resolution: {integrity: sha512-x, tarball: ${tarball}}`, '', 'snapshots:', "  '@intlify/core-base@9.14.5': {}", '',
  ].join('\n');
  const rows = (t: string) => parseNpmLockfile('pnpm-lock.yaml', lock(t), files({ 'package.json': '{"dependencies":{"@intlify/core-base":"^9.14.5"}}' }))
    .map((d) => `${d.name}@${d.resolved}${(d as { nonRegistry?: boolean }).nonRegistry ? ' nonRegistry' : ''}`);
  it('a registry tarball (/-/) is the registry release', () => {
    expect(rows('https://registry.npmmirror.com/@intlify/core-base/-/core-base-9.14.5.tgz')).toEqual(['@intlify/core-base@9.14.5']);
  });
  it('a git / codeload tarball is not', () => {
    expect(rows('https://codeload.github.com/intlify/core/tar.gz/abc123')).toEqual(['@intlify/core-base@9.14.5 nonRegistry']);
  });
});
