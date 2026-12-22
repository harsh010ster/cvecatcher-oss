/** DockerfileBaseImageRemediator (repo Dockerfile FROM bumps and image targets built from a repo). */
import { describe, expect, it } from 'vitest';
import type { RemediationRequest } from '@cvecatcher/contracts';
import { ADV_LODASH, InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  baseImageChange,
  baseImageTagVariant,
  DockerfileBaseImageRemediator,
  isDockerfilePath,
  renderBaseImagePrBody,
  sameBaseImageVariant,
  toDockerfileRequest,
} from '../../src/remediators/base-image.js';
import { parseFindingMarkers } from '../../src/remediators/renovate-config.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

/** Repo target: the FROM image of services/api/Dockerfile. */
function repoRequest(over: Partial<RemediationRequest> = {}): RemediationRequest {
  const asset = sampleAsset('node', '22.10.0-alpine3.20', 'oci', {
    kind: 'image',
    purl: 'pkg:docker/library/node@22.10.0-alpine3.20',
    location: { targetId: 'tgt-payments', manifestPath: 'services/api/Dockerfile', direct: true },
  });
  return {
    ctx: tenantContext(),
    finding: sampleFinding(asset),
    target: sampleTarget(),
    fix: sampleFix({ currentVersion: '22.10.0-alpine3.20', targetVersion: '22.11.0-alpine3.20', bump: 'minor', fixedVersions: ['22.11.0-alpine3.20'] }),
    context: '### Security fix: CVE-2099-0001',
    ...over,
  };
}

/** Image target ghcr.io/acme/payments:1.4.2 built from acme/payments; the finding is openssl inside the node base image. */
function imageRequest(over: Partial<RemediationRequest> = {}): RemediationRequest {
  const asset = sampleAsset('openssl', '3.3.1-r0', 'apk', {
    purl: 'pkg:apk/alpine/openssl@3.3.1-r0?distro=alpine-3.20',
    distro: { name: 'alpine', version: '3.20' },
    location: { targetId: 'tgt-payments-image', direct: false },
  });
  return {
    ctx: tenantContext(),
    finding: sampleFinding(asset),
    target: sampleTarget({ id: 'tgt-payments-image', kind: 'image', ref: 'ghcr.io/acme/payments:1.4.2', sourceRepo: 'acme/payments', dockerfilePath: 'Dockerfile' }),
    fix: sampleFix({
      currentVersion: '3.3.1-r0', targetVersion: '3.3.2-r0', bump: 'patch', fixedVersions: ['3.3.2-r0'],
      parent: { name: 'node', currentVersion: '22.10.0-alpine3.20', targetVersion: '22.11.0-alpine3.20', bump: 'minor' },
    }),
    context: '### Security fix: CVE-2099-0002',
    ...over,
  };
}

async function secrets() {
  const s = new InMemorySecretStore();
  await s.put(T, 'github.token', 'ghs_x');
  return s;
}

const remediator = async (runner = new RecordingRunner({})) => new DockerfileBaseImageRemediator({ runner, secrets: await secrets() });

describe('tag variants (Fix-side guard)', () => {
  it('keeps alpine, slim, distroless and codenames; lets the Alpine release and dated builds move', () => {
    expect(baseImageTagVariant('22.10.0-alpine3.20')).toBe('|-alpine');
    expect(sameBaseImageVariant('22.10.0-alpine3.20', '22.11.0-alpine3.21')).toBe(true);
    expect(sameBaseImageVariant('22.10-alpine', '22.11-bookworm')).toBe(false);
    expect(sameBaseImageVariant('22.10-slim', '22.11')).toBe(false);
    expect(sameBaseImageVariant('v1.13.1-distroless', 'v1.13.2-distroless')).toBe(true);
    expect(sameBaseImageVariant('v1.13.1', '1.13.2')).toBe(false);
    expect(sameBaseImageVariant('20230617_a144551', '20240102_0bcd123')).toBe(true);
    expect(sameBaseImageVariant('22.10', 'latest')).toBe(false);
    expect(isDockerfilePath('services/api/Dockerfile')).toBe(true);
    expect(isDockerfilePath('build/api.Dockerfile')).toBe(true);
    expect(isDockerfilePath('charts/app/values.yaml')).toBe(false);
  });
});

describe('baseImageChange', () => {
  it('reads a repo Dockerfile FROM bump', () => {
    expect(baseImageChange(repoRequest())).toEqual({
      image: 'node', from: '22.10.0-alpine3.20', to: '22.11.0-alpine3.20', bump: 'minor', repo: 'acme/payments', dockerfilePath: 'services/api/Dockerfile', via: 'dockerfile-asset',
    });
  });
  it('reads an image target base-image bump from fix.parent and Target.sourceRepo', () => {
    expect(baseImageChange(imageRequest())).toEqual({
      image: 'node', from: '22.10.0-alpine3.20', to: '22.11.0-alpine3.20', bump: 'minor', repo: 'acme/payments', dockerfilePath: 'Dockerfile', via: 'image-target',
      package: { name: 'openssl', version: '3.3.1-r0', fixedIn: '3.3.2-r0' },
    });
  });
  it('refuses variant changes, non-Dockerfile manifests, image targets without a source repo or base image, and no-ops', () => {
    const r = repoRequest();
    expect(baseImageChange({ ...r, fix: { ...r.fix, targetVersion: '22.11.0-bookworm' } })).toBeNull();
    expect(baseImageChange({ ...r, fix: { ...r.fix, targetVersion: 'latest' } })).toBeNull();
    expect(baseImageChange({ ...r, fix: { ...r.fix, targetVersion: r.fix.currentVersion } })).toBeNull();
    expect(baseImageChange({ ...r, finding: { ...r.finding, asset: { ...r.finding.asset, location: { ...r.finding.asset.location, manifestPath: 'charts/app/values.yaml' } } } })).toBeNull();
    const i = imageRequest();
    const { sourceRepo: _s, ...noRepo } = i.target;
    expect(baseImageChange({ ...i, target: noRepo })).toBeNull();
    const { parent: _p, ...noParent } = i.fix;
    expect(baseImageChange({ ...i, fix: noParent })).toBeNull();
    expect(baseImageChange({ ...i, target: { ...i.target, dockerfilePath: 'deploy/compose.yaml' } })).toBeNull();
    expect(baseImageChange({ ...i, target: { ...i.target, sourceRepo: 'not a repo' } })).toBeNull();
    // A package finding in a repo is the package remediator's job.
    expect(baseImageChange({ ...r, finding: sampleFinding() })).toBeNull();
  });
});

describe('DockerfileBaseImageRemediator', () => {
  it('supports both shapes and nothing else', async () => {
    const b = await remediator();
    expect(b.key).toBe('base-image-bump');
    expect(b.supports(repoRequest())).toBe(true);
    expect(b.supports(imageRequest())).toBe(true);
    expect(b.supports(repoRequest({ finding: sampleFinding() }))).toBe(false);
  });

  it('opens the image target fix as a Dockerfile FROM bump in the source repository', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    const req = imageRequest();
    const ref = await (await remediator(runner)).propose(req);
    expect(ref).toMatchObject({ kind: 'pr', id: '77', branch: 'cvecatcher/node-22.11.0-alpine3.20', remediator: 'base-image-bump', aiAuthored: false });
    const main = runner.cmds.find((c) => c.env?.['RENOVATE_CONFIG'])!;
    expect(main.args).toEqual(['acme/payments']);
    const cfg = runner.config();
    expect(cfg['repositories']).toEqual(['acme/payments']);
    expect(cfg['enabledManagers']).toEqual(['dockerfile']);
    expect(cfg['includePaths']).toEqual(['Dockerfile']);
    const rules = cfg['packageRules'] as Record<string, unknown>[];
    expect(rules[1]).toMatchObject({
      matchPackageNames: ['docker.io/library/node', 'library/node', 'node'],
      matchManagers: ['dockerfile'],
      matchDatasources: ['docker'],
      pinDigests: false,
      allowedVersions: '/^22\\.11\\.0-alpine3\\.20$/',
    });
    const notes = rules[1]!['prBodyNotes'] as string[];
    expect(parseFindingMarkers(notes.join('\n'))).toEqual([req.finding.id]);
    expect(notes[1]).toContain('### Base image update: `node` `22.10.0-alpine3.20` → `22.11.0-alpine3.20`');
    expect(notes[1]).toContain('`openssl` `3.3.1-r0` inside the image');
    expect(notes[1]).toContain('### Security fix: CVE-2099-0002');
  });

  it('bumps a repo Dockerfile FROM exactly like WP-16, scoped to that Dockerfile', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, 'renovate acme/payments': { stdout: fixture('base-image-created.jsonl') } });
    await (await remediator(runner)).propose(repoRequest());
    const cfg = runner.config();
    expect(cfg['includePaths']).toEqual(['services/api/Dockerfile']);
    expect((cfg['packageRules'] as Record<string, unknown>[])[1]!['allowedVersions']).toBe('/^22\\.11\\.0-alpine3\\.20$/');
  });

  it('builds the same config for the original and the normalised request (idempotent, deterministic)', async () => {
    const b = await remediator();
    const req = imageRequest();
    const norm = toDockerfileRequest(req, baseImageChange(req)!);
    expect(JSON.stringify(b.buildConfig(norm))).toBe(JSON.stringify(b.buildConfig(req)));
    expect(norm.target).toMatchObject({ kind: 'repo', ref: 'acme/payments' });
    expect(norm.fix.parent).toBeUndefined();
    expect(norm.finding.id).toBe(req.finding.id);
  });

  it('refuses unsupported requests before running anything', async () => {
    const runner = new RecordingRunner({});
    const r = repoRequest();
    await expect((await remediator(runner)).propose({ ...r, fix: { ...r.fix, targetVersion: '22.11.0-bookworm' } })).rejects.toThrow(/not supported/);
    expect(runner.cmds).toEqual([]);
  });
});

describe('renderBaseImagePrBody', () => {
  it('puts the base-image section above the standard body and escapes values', () => {
    const req = imageRequest();
    const change = baseImageChange(req)!;
    const body = renderBaseImagePrBody(req.finding, req.fix, ADV_LODASH, { ...change, dockerfilePath: 'docker/`evil`|Dockerfile' });
    expect(body.startsWith('### Base image update: `node` `22.10.0-alpine3.20` → `22.11.0-alpine3.20`')).toBe(true);
    expect(body).toContain('| Dockerfile | `` docker/`evil`\\|Dockerfile `` |');
    expect(body).toContain('### Security fix: ');
    expect(body).toContain('| Fixed by | `node` `22.10.0-alpine3.20` → `22.11.0-alpine3.20` (minor) |');
    expect(renderBaseImagePrBody(req.finding, req.fix, ADV_LODASH, change)).toBe(renderBaseImagePrBody(req.finding, req.fix, ADV_LODASH, change));
  });
});
