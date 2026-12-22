/**
 * WP-104 (PR #97 finding 2): a base-image bump for an image target opens its PR in the repository that builds the
 * image, on that repository's Git host: Target.sourceProvider / sourceHost / sourceConnectionId (contracts v0.10).
 */
import { describe, expect, it } from 'vitest';
import type { RemediationRequest, Target } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { baseImageChange, baseImageProvider, DockerfileBaseImageRemediator, sourceRepoTarget, toDockerfileRequest } from '../../src/remediators/base-image.js';
import type { HostAccessResolver } from '../../src/remediators/hosts.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

const TOKEN = 'glpat-SECRET-TOKEN-xyz';

function imageRequest(target: Partial<Target>): RemediationRequest {
  const asset = sampleAsset('openssl', '3.3.1-r0', 'apk', {
    purl: 'pkg:apk/alpine/openssl@3.3.1-r0?distro=alpine-3.20', distro: { name: 'alpine', version: '3.20' },
    location: { targetId: 'tgt-payments-image', direct: false },
  });
  return {
    ctx: tenantContext(),
    finding: sampleFinding(asset),
    target: sampleTarget({ id: 'tgt-payments-image', kind: 'image', ref: 'registry.example.com/acme/payments:1.4.2', sourceRepo: 'acme/payments', dockerfilePath: 'Dockerfile', ...target }),
    fix: sampleFix({
      currentVersion: '3.3.1-r0', targetVersion: '3.3.2-r0', bump: 'patch', fixedVersions: ['3.3.2-r0'],
      parent: { name: 'node', currentVersion: '22.10.0-alpine3.20', targetVersion: '22.11.0-alpine3.20', bump: 'minor' },
    }),
    context: '',
  };
}

describe('base-image bumps go to the source repository host', () => {
  it('sourceRepoTarget takes the source fields and drops the image target\'s own host fields', () => {
    const t = sampleTarget({
      kind: 'image', ref: 'registry/x:1', provider: 'github', host: 'https://registry.example.com', connectionId: 'img-conn',
      sourceRepo: 'group/sub/payments', sourceProvider: 'gitlab', sourceHost: 'https://git.example.com', sourceConnectionId: 'gl-conn',
    });
    const repo = sourceRepoTarget(t, 'group/sub/payments');
    expect(repo).toMatchObject({ kind: 'repo', ref: 'group/sub/payments', provider: 'gitlab', host: 'https://git.example.com', connectionId: 'gl-conn' });
    expect(repo).not.toHaveProperty('sourceProvider');
    // No source fields: GitHub, and nothing of the image target's connection leaks into the repo target.
    const plain = sourceRepoTarget(sampleTarget({ kind: 'image', ref: 'r/x:1', provider: 'gitlab', connectionId: 'img-conn', sourceRepo: 'acme/p' }), 'acme/p');
    expect(plain.provider).toBe('github');
    expect(plain).not.toHaveProperty('connectionId');
    expect(plain).not.toHaveProperty('host');
  });

  it('baseImageProvider: image targets use sourceProvider (default github), repo targets their own provider', () => {
    expect(baseImageProvider(sampleTarget({ kind: 'image', sourceRepo: 'a/b', provider: 'gitlab' }))).toBe('github');
    expect(baseImageProvider(sampleTarget({ kind: 'image', sourceRepo: 'a/b', sourceProvider: 'gitea' }))).toBe('gitea');
    expect(baseImageProvider(sampleTarget({ kind: 'repo', provider: 'bitbucket' }))).toBe('bitbucket');
  });

  it('accepts GitLab subgroups and Azure DevOps project paths as source repositories, still refuses junk', () => {
    expect(baseImageChange(imageRequest({ sourceRepo: 'group/sub/payments', sourceProvider: 'gitlab' }))?.repo).toBe('group/sub/payments');
    expect(baseImageChange(imageRequest({ sourceRepo: 'acme/Pay Ments/payments', sourceProvider: 'azure-devops' }))?.repo).toBe('acme/Pay Ments/payments');
    expect(baseImageChange(imageRequest({ sourceRepo: 'group/sub/payments' }))).toBeNull(); // GitHub has no subgroups
    expect(baseImageChange(imageRequest({ sourceRepo: 'not a repo', sourceProvider: 'gitlab' }))).toBeNull();
  });

  it('runs Renovate on the source GitLab with the source connection, and links the GitLab MR', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    const seen: { provider: string; target: Target }[] = [];
    const access: HostAccessResolver = async (req, provider) => {
      seen.push({ provider, target: req.target });
      return { token: TOKEN, host: 'https://git.example.com' };
    };
    const r = new DockerfileBaseImageRemediator({ runner, secrets: new InMemorySecretStore(), access });
    const req = imageRequest({ sourceProvider: 'gitlab', sourceHost: 'https://git.example.com', sourceConnectionId: 'gl-conn', provider: 'github', connectionId: 'img-conn' });
    expect(r.supports(req)).toBe(true);
    const ref = await r.propose(req);
    expect(ref).toMatchObject({ kind: 'pr', provider: 'gitlab', id: '77', url: 'https://git.example.com/acme/payments/-/merge_requests/77', remediator: 'base-image-bump' });
    expect(runner.config()).toMatchObject({ platform: 'gitlab', endpoint: 'https://git.example.com/api/v4/' });
    // The credential is resolved for the source repo's connection, not the image's.
    expect(seen).toHaveLength(1);
    expect(seen[0]).toMatchObject({ provider: 'gitlab', target: { kind: 'repo', ref: 'acme/payments', connectionId: 'gl-conn', host: 'https://git.example.com' } });
    expect(JSON.stringify(runner.cmds.map((c) => c.args))).not.toContain(TOKEN);
  });

  it('an image built from a GitHub repo keeps the GitHub path even when the image target names another provider', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, 'github.token', 'ghs_x');
    const r = new DockerfileBaseImageRemediator({ runner, secrets, access: async () => { throw new Error('not for GitHub'); } });
    const req = imageRequest({ provider: 'gitlab', connectionId: 'img-conn' });
    const ref = await r.propose(req);
    expect(ref).toMatchObject({ provider: 'github', id: '77' });
    expect(runner.config()['platform'] ?? 'github').toBe('github');
    expect(toDockerfileRequest(req, baseImageChange(req)!).target.provider).toBe('github');
  });

  it('a generic source host is not supported (no pull requests)', () => {
    const r = new DockerfileBaseImageRemediator({ runner: new RecordingRunner({}), secrets: new InMemorySecretStore() });
    expect(r.supports(imageRequest({ sourceProvider: 'generic' }))).toBe(false);
  });
});
