/** Every lockfile type reaches Renovate; every ecosystem has managers or a reported reason. */
import { describe, expect, it } from 'vitest';
import type { Ecosystem, RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  buildPackageConfig,
  ECOSYSTEM_MANAGERS,
  includePathsFor,
  LOCKFILE,
  managersFor,
  renovateUnsupportedReason,
  UNSUPPORTED_ECOSYSTEMS,
} from '../../src/remediators/renovate-config.js';
import { RenovateRemediator } from '../../src/remediators/renovate.js';
import { RecordingRunner } from './helpers.js';

function req(name: string, ecosystem: Ecosystem, manifestPath: string): RemediationRequest {
  const asset = sampleAsset(name, '1.0.0', ecosystem, { location: { targetId: 'tgt-payments', manifestPath, direct: true } });
  return { ctx: tenantContext(), finding: sampleFinding(asset), target: sampleTarget(), fix: sampleFix({ currentVersion: '1.0.0', targetVersion: '1.0.1' }), context: '' };
}

describe('LOCKFILE / includePathsFor', () => {
  // Round 2 lockfiles: each scopes Renovate to the directory tree holding it, never to the lockfile itself (a lockfile
  // in includePaths makes Renovate extract nothing and report "no upgrade", which would close the finding as FIXED).
  const cases: [string, string | undefined][] = [
    ['bun.lock', undefined],
    ['apps/web/bun.lock', 'apps/web/**'],
    ['apps/web/bun.lockb', 'apps/web/**'],
    ['www/deno.lock', 'www/**'],
    ['apps/api/mix.lock', 'apps/api/**'],
    ['plugins/woocommerce/composer.lock', 'plugins/woocommerce/**'],
    ['dd-java-agent/gradle.lockfile', 'dd-java-agent/**'],
    ['dd-java-agent/buildscript-gradle.lockfile', 'dd-java-agent/**'],
    ['mobile/pubspec.lock', 'mobile/**'],
    ['Modules/Package.resolved', 'Modules/**'],
    ['renv.lock', undefined],
    ['analysis/renv.lock', 'analysis/**'],
  ];
  it.each(cases)('%s -> %s', (path, scope) => {
    expect(LOCKFILE.test(path)).toBe(true);
    expect(includePathsFor(path)).toEqual(scope ? { includePaths: [scope] } : {});
  });

  it('scopes Xcode and legacy Gradle lockfiles to the project that owns the tool directory', () => {
    expect(includePathsFor('WordPress/WordPress.xcworkspace/xcshareddata/swiftpm/Package.resolved')).toEqual({ includePaths: ['WordPress/**'] });
    expect(includePathsFor('ios/Runner.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved')).toEqual({ includePaths: ['ios/**'] });
    expect(includePathsFor('App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/Package.resolved')).toEqual({});
    expect(includePathsFor('core/gradle/dependency-locks/runtimeClasspath.lockfile')).toEqual({ includePaths: ['core/**'] });
  });

  it('keeps manifests (not lockfiles) as exact include paths', () => {
    expect(includePathsFor('plugins/woocommerce/composer.json')).toEqual({ includePaths: ['plugins/woocommerce/composer.json'] });
    expect(includePathsFor('mix.exs')).toEqual({ includePaths: ['mix.exs'] });
    expect(includePathsFor('Package.swift')).toEqual({ includePaths: ['Package.swift'] });
    expect(LOCKFILE.test('not-a-bun.lock.txt')).toBe(false);
  });
});

describe('ECOSYSTEM_MANAGERS', () => {
  it('maps the round 2 ecosystems to Renovate managers', () => {
    expect(ECOSYSTEM_MANAGERS.composer).toEqual(['composer']);
    expect(ECOSYSTEM_MANAGERS.hex).toEqual(['mix']);
    expect(ECOSYSTEM_MANAGERS.pub).toEqual(['pub']);
    expect(ECOSYSTEM_MANAGERS.swift).toEqual(['swift']);
    expect(ECOSYSTEM_MANAGERS.oci).toEqual(['dockerfile']);
  });

  it('adds the bun / deno manager when the finding comes from their lockfile', () => {
    expect(managersFor('npm', 'pnpm-lock.yaml')).toEqual(['npm']);
    expect(managersFor('npm', 'apps/web/bun.lock')).toEqual(['bun', 'npm']);
    expect(managersFor('npm', 'bun.lockb')).toEqual(['bun', 'npm']);
    expect(managersFor('npm', 'www/deno.lock')).toEqual(['deno', 'npm']);
    expect(managersFor('cran', 'renv.lock')).toBeUndefined();
  });

  it('builds a bun.lock config with the bun manager, scoped to the lockfile directory', () => {
    const c = buildPackageConfig(req('next', 'npm', 'bin/embedding-sdk/templates/bun.lock'));
    expect(c.enabledManagers).toEqual(['bun', 'npm']);
    expect(c.includePaths).toEqual(['bin/embedding-sdk/templates/**']);
    expect(c.packageRules[1]).toMatchObject({ matchPackageNames: ['next'], matchManagers: ['bun', 'npm'], allowedVersions: '/^1\\.0\\.1$/' });
  });

  it('builds a composer.lock config (woocommerce)', () => {
    const c = buildPackageConfig(req('symfony/process', 'composer', 'packages/js/admin-layout/composer.lock'));
    expect(c.enabledManagers).toEqual(['composer']);
    expect(c.includePaths).toEqual(['packages/js/admin-layout/**']);
  });

  it('reports why cran and hackage cannot be remediated by Renovate (none: report)', () => {
    const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    for (const [eco, path] of [['cran', 'renv.lock'], ['hackage', 'cabal.project.freeze']] as const) {
      expect(ECOSYSTEM_MANAGERS[eco]).toBeUndefined();
      expect(renovateUnsupportedReason(eco)).toBe(UNSUPPORTED_ECOSYSTEMS[eco]);
      expect(r.supports(req('pkg', eco, path))).toBe(false);
      expect(() => buildPackageConfig(req('pkg', eco, path))).toThrow(UNSUPPORTED_ECOSYSTEMS[eco]!);
    }
    expect(renovateUnsupportedReason('cran')).toMatch(/renv/);
    expect(renovateUnsupportedReason('hackage')).toMatch(/cabal\.project\.freeze/);
    expect(renovateUnsupportedReason('npm')).toBeNull();
    expect(renovateUnsupportedReason(undefined)).toMatch(/no ecosystem/);
  });

  it('supports the new ecosystems for direct findings', () => {
    const r = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    expect(r.supports(req('phoenix', 'hex', 'mix.lock'))).toBe(true);
    expect(r.supports(req('http', 'pub', 'pubspec.lock'))).toBe(true);
    expect(r.supports(req('https://github.com/apple/swift-nio.git', 'swift', 'Package.resolved'))).toBe(true);
    expect(r.supports(req('league/flysystem', 'composer', 'composer.lock'))).toBe(true);
  });
});
