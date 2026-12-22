import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { sampleAsset, sampleFinding, sampleFix, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { buildPackageConfig, includePathsFor, RENOVATE_VERSION } from '../../src/remediators/renovate-config.js';

describe('Renovate config (dogfood regressions)', () => {
  it('scopes lockfile findings to the package files around the lockfile, never to the lockfile itself', () => {
    expect(includePathsFor('pnpm-lock.yaml')).toEqual({});
    expect(includePathsFor('services/api/package-lock.json')).toEqual({ includePaths: ['services/api/**'] });
    expect(includePathsFor('py/poetry.lock')).toEqual({ includePaths: ['py/**'] });
    expect(includePathsFor('svc/package.json')).toEqual({ includePaths: ['svc/package.json'] });
    expect(includePathsFor(undefined)).toEqual({});
    // Gradle (dogfood D5): a build script's version may live in gradle.properties -> whole build; a catalog is a package file.
    expect(includePathsFor('build.gradle.kts')).toEqual({});
    expect(includePathsFor('services/api/build.gradle')).toEqual({ includePaths: ['services/api/**'] });
    expect(includePathsFor('gradle/libs.versions.toml')).toEqual({ includePaths: ['gradle/libs.versions.toml'] });
  });

  it("targets the target's branch", () => {
    const asset = sampleAsset('vitest', '2.1.9', 'npm', { location: { targetId: 't', manifestPath: 'pnpm-lock.yaml', direct: true } });
    const req = {
      ctx: tenantContext('t-acme'), finding: sampleFinding(asset), context: '',
      target: sampleTarget({ ref: 'acme/app', defaultBranch: 'dogfood/sandbox' }),
      fix: sampleFix({ currentVersion: '2.1.9', targetVersion: '4.1.11' }),
    } as Parameters<typeof buildPackageConfig>[0];
    const c = buildPackageConfig(req);
    expect(c.baseBranchPatterns).toEqual(['dogfood/sandbox']);
    expect(c.includePaths).toBeUndefined();
    expect(c.dependencyDashboard).toEqual({ enabled: false }); // Renovate >= 45 form (no "config needs migrating")
  });

  it('pins the same Renovate version as the worker image', () => {
    const dockerfile = readFileSync(fileURLToPath(new URL('../../../../deploy/docker/worker.Dockerfile', import.meta.url)), 'utf8');
    expect(dockerfile.match(/^ARG RENOVATE_VERSION=(\S+)$/m)?.[1]).toBe(RENOVATE_VERSION);
  });
});
