import { describe, expect, it } from 'vitest';
import type { Advisory, EcosystemAdapter, GitHubClient, ReleaseRiskClassifier, TenantContext } from '@cvecatcher/contracts';
import { buildFakeWorld, FIXTURE_NOW } from '@cvecatcher/testkit';
import { createWatchActivities, fallbackReleaseRisk } from '../src/index.js';
import { GatedAdapter, seedFinding, watchDeps } from './helpers.js';

const AT = '2026-11-28T12:00:00.000Z';

describe('checkFixAvailability', () => {
  it('computes the minimal safe upgrade for the lodash finding (4.17.20 -> 4.17.21, patch)', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const a = createWatchActivities(watchDeps(w));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(fix).toMatchObject({ currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', remainingAdvisories: [], foundAt: AT });
    expect(fix!.fixedVersions).toContain('4.17.21');
  });

  it('passes the other advisories on the same package so remainingAdvisories is filled', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    // A second (synthetic) lodash advisory that also affects 4.17.21.
    const other: Advisory = {
      ...(await w.advisories.store.get(f.advisoryId))!,
      id: 'GHSA-test-0000-0000', aliases: ['GHSA-test-0000-0000'], vulnerableSymbols: undefined,
      affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '9.0.0' }] }] }],
    } as Advisory;
    await w.advisories.store.upsert([other]);
    const gated = new GatedAdapter(w.ecosystems.get('npm'));
    gated.release();
    const a = createWatchActivities(watchDeps(w, { ecosystems: [gated] }));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(gated.calls[0]!.others).toEqual(['GHSA-test-0000-0000']);
    expect(gated.calls[0]!.others).not.toContain(f.advisoryId);
    expect(fix!.remainingAdvisories).toEqual(['GHSA-test-0000-0000']);
  });

  it('returns null when the registry has no fixed version yet', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const gated = new GatedAdapter(w.ecosystems.get('npm'));
    const a = createWatchActivities(watchDeps(w, { ecosystems: [gated] }));
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).toBeNull();
    expect(gated.calls).toHaveLength(1);
  });

  it('returns null when no adapter is registered for the asset ecosystem', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const a = createWatchActivities(watchDeps(w, { ecosystems: [] }));
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).toBeNull();
  });

  it('picks the adapter by asset.ecosystem (pypi requests finding)', async () => {
    const w = await buildFakeWorld({ repos: ['python-requests'] });
    const f = await seedFinding(w, 'python-requests');
    const a = createWatchActivities(watchDeps(w));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(fix).toMatchObject({ currentVersion: '2.25.0', targetVersion: '2.31.0' });
  });

  it('throws FindingNotFoundError for an unknown finding (non-retryable in the workflow)', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const a = createWatchActivities(watchDeps(w));
    await expect(a.checkFixAvailability(w.tenantId, 'finding:nope', AT)).rejects.toMatchObject({ name: 'FindingNotFoundError' });
  });

  it('reads the manifest constraint through GitHubClient + parseManifest when manifests deps are wired', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const gated = new GatedAdapter(w.ecosystems.get('npm'));
    gated.release();
    const reads: string[] = [];
    const github = {
      readFile: async (_ctx: TenantContext, repo: string, path: string, ref?: string) => {
        reads.push(`${repo}:${path}@${ref ?? ''}`);
        return JSON.stringify({ dependencies: { lodash: '^4.17.0' } });
      },
    } as unknown as GitHubClient;
    const a = createWatchActivities(watchDeps(w, { ecosystems: [gated], manifests: { targets: w.inventory.targets, github, sboms: w.inventory.sboms } }));
    const fix = await a.checkFixAvailability(w.tenantId, f.id, AT);
    expect(f.asset.location).toMatchObject({ direct: true, manifestPath: expect.any(String) });
    expect(reads).toHaveLength(1);
    expect(gated.calls[0]!.constraint).toBe('^4.17.0');
    expect(fix!.withinConstraint).toBe(true);
  });

  it('never fails the check when the manifest cannot be read, and does not log its content', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const github = { readFile: async () => { throw new Error('boom secret-token-123'); } } as unknown as GitHubClient;
    const a = createWatchActivities(watchDeps(w, { manifests: { targets: w.inventory.targets, github } }));
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).not.toBeNull();
    expect(w.logger.lines.some((l) => l.level === 'warn' && l.msg === 'could not read manifest constraint')).toBe(true);
    expect(JSON.stringify(w.logger.lines)).not.toContain('secret-token-123');
  });
});

describe('classifyReleaseRisk', () => {
  it('passes release notes, bump and ecosystem to the classifier', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const seen: unknown[] = [];
    const releaseRisk: ReleaseRiskClassifier = {
      async classify(_ctx, input) { seen.push(input); return { breaking: false, areas: ['template'], confidence: 0.95, source: 'ai', modelId: 'm', promptHash: 'h' }; },
    };
    const a = createWatchActivities(watchDeps(w, { releaseRisk }));
    const fix = (await a.checkFixAvailability(w.tenantId, f.id, AT))!;
    const risk = await a.classifyReleaseRisk(w.tenantId, f.id, fix);
    expect(risk).toMatchObject({ source: 'ai', breaking: false, confidence: 0.95 });
    expect(seen[0]).toMatchObject({ packageName: 'lodash', from: '4.17.20', to: '4.17.21', bump: 'patch', ecosystem: 'npm' });
    expect((seen[0] as { notes: string }).notes.length).toBeGreaterThan(0); // fixture release notes lodash@4.17.20..4.17.21
  });

  it('classifies without notes when the registry fails, and falls back when the classifier throws', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const inner = w.ecosystems.get('npm');
    const broken: EcosystemAdapter = Object.assign(Object.create(Object.getPrototypeOf(inner)), inner, {
      releaseNotes: async () => { throw new Error('registry down'); },
    });
    const notes: string[] = [];
    const a = createWatchActivities(watchDeps(w, { ecosystems: [broken], releaseRisk: { async classify(_c, i) { notes.push(i.notes); throw new Error('provider exploded'); } } }));
    const fix = (await a.checkFixAvailability(w.tenantId, f.id, AT))!;
    const risk = await a.classifyReleaseRisk(w.tenantId, f.id, fix);
    expect(notes).toEqual(['']);
    expect(risk).toEqual(fallbackReleaseRisk('patch'));
    expect(fallbackReleaseRisk('major')).toEqual({ breaking: true, areas: [], confidence: 0, source: 'none' });
  });

  it('works with the fake world stub classifier (deterministic, no AI)', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'], now: FIXTURE_NOW });
    const f = await seedFinding(w);
    const a = createWatchActivities(watchDeps(w));
    const fix = (await a.checkFixAvailability(w.tenantId, f.id, AT))!;
    expect(await a.classifyReleaseRisk(w.tenantId, f.id, fix)).toEqual({ breaking: false, areas: [], confidence: 0.9, source: 'deterministic' });
  });
});

describe('checkFixAvailability: "affected, no fix released yet" lane (owner decision 3)', () => {
  it('records fixStatus not-released on the finding when the advisory has no fix, once', async () => {
    const w = await buildFakeWorld({ repos: ['node-lodash'] });
    const f = await seedFinding(w);
    const open: Advisory = { ...(await w.advisories.store.get(f.advisoryId))!, affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }] } as Advisory;
    await w.advisories.store.upsert([open]);
    const a = createWatchActivities(watchDeps(w));
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).toBeNull();
    const after = await w.platform.findings.get(w.ctx, f.id);
    expect(after).toMatchObject({ fixStatus: 'not-released', state: f.state });
    expect(await a.checkFixAvailability(w.tenantId, f.id, AT)).toBeNull();
    expect((await w.platform.findings.get(w.ctx, f.id))!.updatedAt).toBe(after!.updatedAt);
  });
});
