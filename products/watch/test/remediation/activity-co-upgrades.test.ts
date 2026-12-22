/** CheckFixAvailability carries the parent bump's co-upgrades (PR #51) to its caller unchanged. Hermetic. */
import { describe, expect, it } from 'vitest';
import type { Finding, FindingRepository, GitHubClient, ReleaseRiskClassifier, TargetRepository } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import { createNpmParentMetadata, createWatchActivities, type PlannedFix } from '../../src/index.js';
import { advisory, cvecatcherLock, memoryLogger, npmAdapter, npmScheme, osvAdvisories, PackumentHttp, pr51Packuments } from './helpers.js';

const NOW = '2026-11-28T00:00:00.000Z';

describe('checkFixAvailability with a runtime peer conflict', () => {
  it('returns the vitest bump with the vite co-upgrade note', async () => {
    const finding: Finding = {
      ...sampleFinding(sampleAsset('@vitest/mocker', '2.1.9', 'npm', { location: { targetId: 'tgt-self', manifestPath: 'pnpm-lock.yaml', direct: false } })),
      advisoryId: 'GHSA-qxg6-89mg-rqv8',
    };
    const log = memoryLogger();
    const activities = createWatchActivities({
      findings: { get: async () => finding } as unknown as FindingRepository,
      advisories: {
        get: async (id: string) => (id === finding.advisoryId ? advisory(id) : null),
        findByAlias: async () => null,
        query: async (q: { packageName?: string }) => osvAdvisories.filter((a) => a.affected.some((r) => r.packageName === q.packageName)),
      } as never,
      ecosystems: [npmAdapter(pr51Packuments)],
      releaseRisk: { classify: async () => ({ breaking: true, areas: [], confidence: 0, source: 'none' }) } as unknown as ReleaseRiskClassifier,
      context: async (t) => ({ ...tenantContext(t), logger: log }),
      manifests: {
        targets: { get: async () => sampleTarget({ id: 'tgt-self', ref: 'acme/cvecatcher', defaultBranch: 'main' }) } as unknown as TargetRepository,
        github: { readFile: async (_c: unknown, _r: string, path: string) => (path === 'pnpm-lock.yaml' ? cvecatcherLock : null) } as unknown as GitHubClient,
      },
      remediation: { schemes: [npmScheme], metadata: () => createNpmParentMetadata(new PackumentHttp(pr51Packuments)) },
    });
    const fix = (await activities.checkFixAvailability(finding.tenantId, finding.id, NOW)) as PlannedFix | null;
    expect(fix?.parent).toMatchObject({ name: 'vitest', targetVersion: '4.1.12' });
    expect(fix?.coUpgrades?.map((c) => c.note)).toEqual([
      'needs co-upgrade of vite to ^6.0.0 || ^7.0.0 || ^8.0.0: vitest@4.1.12 requires it as a peer and the installed vite@5.4.21 does not satisfy it (vite is not declared in the workspace, so the bump alone cannot move it)',
    ]);
    // Survives a JSON round trip (Temporal payloads).
    expect((JSON.parse(JSON.stringify(fix)) as PlannedFix).coUpgrades).toEqual(fix?.coUpgrades);
    expect(JSON.stringify(log.lines)).not.toContain('lockfileVersion');
  });
});
