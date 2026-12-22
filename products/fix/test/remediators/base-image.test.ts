import { describe, expect, it } from 'vitest';
import type { RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { BaseImageBumpRemediator, imageNameVariants, RenovateRemediator } from '../../src/remediators/index.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

function request(over: Partial<RemediationRequest> = {}): RemediationRequest {
  const asset = sampleAsset('node', '22.10.0-alpine3.20', 'npm', {
    ecosystem: 'oci',
    purl: 'pkg:docker/library/node@22.10.0-alpine3.20',
    location: { targetId: 'tgt-payments', manifestPath: 'Dockerfile', direct: true },
  });
  return {
    ctx: tenantContext(),
    finding: sampleFinding(asset),
    target: sampleTarget(),
    fix: sampleFix({ currentVersion: '22.10.0-alpine3.20', targetVersion: '22.11.0-alpine3.20', bump: 'minor', fixedVersions: ['22.11.0-alpine3.20'] }),
    context: 'Base image fix',
    ...over,
  };
}

async function secrets() {
  const s = new InMemorySecretStore();
  await s.put(T, 'github.token', 'ghs_x');
  return s;
}

describe('BaseImageBumpRemediator', () => {
  it('restricts Renovate to the dockerfile manager and the FROM image', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    const ref = await new BaseImageBumpRemediator({ runner, secrets: await secrets() }).propose(request());
    expect(ref).toMatchObject({ id: '77', url: 'https://github.com/acme/payments/pull/77', branch: 'cvecatcher/node-22.11.0-alpine3.20', remediator: 'base-image-bump', aiAuthored: false });
    const cfg = runner.config();
    expect(cfg['enabledManagers']).toEqual(['dockerfile']);
    expect(cfg['includePaths']).toEqual(['Dockerfile']);
    const rules = cfg['packageRules'] as Record<string, unknown>[];
    expect(rules[0]).toEqual({ matchPackageNames: ['*'], enabled: false });
    expect(rules[1]).toMatchObject({
      matchManagers: ['dockerfile'],
      matchDatasources: ['docker'],
      enabled: true,
      pinDigests: false,
      allowedVersions: '/^22\\.11\\.0-alpine3\\.20$/',
    });
    expect(rules[1]!['matchPackageNames']).toContain('node');
  });

  it('expands Docker Hub name variants deterministically', () => {
    expect(imageNameVariants('node')).toEqual(['docker.io/library/node', 'library/node', 'node']);
    expect(imageNameVariants('docker.io/library/node:22')).toEqual(['docker.io/library/node', 'library/node', 'node']);
    expect(imageNameVariants('ghcr.io/acme/base')).toEqual(['ghcr.io/acme/base']);
    expect(imageNameVariants('bitnami/redis')).toEqual(['bitnami/redis', 'docker.io/bitnami/redis']);
    expect(imageNameVariants('localhost:5000/app:1')).toEqual(['localhost:5000/app']);
  });

  it('supports oci assets in repos only, and the package remediator does not', () => {
    const b = new BaseImageBumpRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    const p = new RenovateRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    expect(b.supports(request())).toBe(true);
    expect(p.supports(request())).toBe(false);
    expect(b.supports(request({ target: sampleTarget({ kind: 'image', ref: 'ghcr.io/acme/payments:1' }) }))).toBe(false);
    expect(b.supports(request({ finding: sampleFinding() }))).toBe(false);
  });
});
