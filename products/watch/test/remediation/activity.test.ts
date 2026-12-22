/** checkFixAvailability / classifyReleaseRisk with WP-40 remediation planning wired in (hermetic stubs). */
import { describe, expect, it } from 'vitest';
import type { Finding, FindingRepository, GitHubClient, ReleaseRiskClassifier, TargetRepository } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createNpmParentMetadata, createWatchActivities } from '../../src/index.js';
import { advisory, cvecatcherLock, memoryLogger, npmAdapter, npmScheme, PackumentHttp } from './helpers.js';

const NOW = '2026-11-28T00:00:00.000Z';

function setup(finding: Finding, opts: { remediation?: boolean } = {}) {
  const log = memoryLogger();
  const target = sampleTarget({ id: 'tgt-self', ref: 'acme/cvecatcher', defaultBranch: 'main' });
  const reads: string[] = [];
  const github = {
    readFile: async (_ctx: unknown, repo: string, path: string, ref?: string) => {
      reads.push(`${repo}:${path}@${ref}`);
      return path === 'pnpm-lock.yaml' ? cvecatcherLock : null;
    },
  } as unknown as GitHubClient;
  const classified: unknown[] = [];
  const releaseRisk: ReleaseRiskClassifier = {
    classify: async (_ctx, input) => {
      classified.push(input);
      return { breaking: true, areas: [], confidence: 0, source: 'none' };
    },
  } as ReleaseRiskClassifier;
  const http = new PackumentHttp();
  const activities = createWatchActivities({
    findings: { get: async () => finding } as unknown as FindingRepository,
    advisories: { get: async (id: string) => (id === finding.advisoryId ? advisory(id) : null), findByAlias: async () => null, query: async () => [] } as never,
    ecosystems: [npmAdapter()],
    releaseRisk,
    context: async (t) => ({ ...tenantContext(t), logger: log }),
    manifests: { targets: { get: async () => target } as unknown as TargetRepository, github },
    ...(opts.remediation === false ? {} : { remediation: { schemes: [npmScheme], metadata: () => createNpmParentMetadata(http) } }),
  });
  return { activities, log, reads, classified };
}

const tinypoolFinding = (): Finding => ({
  ...sampleFinding(sampleAsset('tinypool', '1.1.1', 'npm', { location: { targetId: 'tgt-self', manifestPath: 'pnpm-lock.yaml', direct: false } })),
  advisoryId: 'GHSA-85c8-ppgw-ccpr',
});

describe('Watch activities with parent-bump planning', () => {
  it('records the parent on the FixCandidate and logs no file content', async () => {
    const finding = tinypoolFinding();
    const { activities, log, reads } = setup(finding);
    const fix = await activities.checkFixAvailability(finding.tenantId, finding.id, NOW);
    expect(fix?.parent).toEqual({ name: 'vitest', currentVersion: '2.1.9', targetVersion: '4.0.0', bump: 'major' });
    expect(reads).toEqual(['acme/cvecatcher:pnpm-lock.yaml@main']); // read once, at the target's branch
    expect(JSON.stringify(log.lines)).not.toContain('lockfileVersion');
    expect(log.lines.find((l) => l.msg === 'fix available')?.fields).toMatchObject({ parent: 'vitest', parent_target_version: '4.0.0' });
  });

  it('classifies the PARENT upgrade (that is what can break the build)', async () => {
    const finding = tinypoolFinding();
    const { activities, classified } = setup(finding);
    const fix = (await activities.checkFixAvailability(finding.tenantId, finding.id, NOW))!;
    await activities.classifyReleaseRisk(finding.tenantId, finding.id, fix);
    expect(classified[0]).toMatchObject({ packageName: 'vitest', from: '2.1.9', to: '4.0.0', bump: 'major' });
  });

  it('without remediation deps: plain fix, no parent (pre-WP-40)', async () => {
    const finding = tinypoolFinding();
    const { activities } = setup(finding, { remediation: false });
    const fix = await activities.checkFixAvailability(finding.tenantId, finding.id, NOW);
    expect(fix?.targetVersion).toBe('2.1.2');
    expect(fix?.parent).toBeUndefined();
  });
});
