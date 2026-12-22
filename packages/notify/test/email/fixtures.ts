import type { EmailTemplateKey, Finding } from '@cvecatcher/contracts';
import { sampleFinding } from '@cvecatcher/contracts/fakes';
import { buildDigest, type DigestModel } from '../../src/email/index.js';

export function finding(id: string, over: Partial<Finding> & { name?: string; version?: string; tier?: Finding['priority']['tier']; score?: number; kev?: boolean } = {}): Finding {
  const base = sampleFinding();
  const { name, version, tier, score, kev, ...rest } = over;
  return {
    ...base,
    id,
    asset: { ...base.asset, name: name ?? base.asset.name, version: version ?? base.asset.version },
    priority: { ...base.priority, tier: tier ?? 'medium', score: score ?? 50, factors: { ...base.priority.factors, kev: kev ?? false, malicious: false } },
    state: 'AFFECTED',
    createdAt: '2026-11-25T09:00:00.000Z',
    updatedAt: '2026-11-25T09:00:00.000Z',
    ...rest,
  };
}

const fix = (target: string) => ({
  currentVersion: '0', targetVersion: target, bump: 'patch' as const, fixedVersions: [target], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-25T00:00:00Z',
});

export const PERIOD = { start: '2026-11-23T00:00:00.000Z', end: '2026-11-30T00:00:00.000Z' };

export function sampleDigest(): DigestModel {
  return buildDigest({
    period: PERIOD,
    findings: [
      finding('f-1', { advisoryId: 'GHSA-aaaa-bbbb-cccc', name: 'lodash', version: '4.17.20', tier: 'high', score: 82, state: 'FIX_AVAILABLE', fix: fix('4.17.21') }),
      finding('f-2', { advisoryId: 'GHSA-dddd-eeee-ffff', name: 'lodash', version: '4.17.20', tier: 'medium', score: 61, state: 'FIX_AVAILABLE', fix: fix('4.17.21') }),
      finding('f-3', { advisoryId: 'CVE-2026-1234', name: 'log4j-core', version: '2.14.1', tier: 'critical', score: 97, kev: true, state: 'AWAITING_REVIEW', fix: fix('2.17.1'), targetRef: 'acme/billing' }),
      finding('f-4', { advisoryId: 'GHSA-gggg-hhhh-iiii', name: 'minimist', version: '1.2.5', tier: 'low', score: 20, state: 'NEEDS_HUMAN' }),
      finding('f-5', { advisoryId: 'GHSA-jjjj-kkkk-llll', name: 'tar', version: '6.1.0', tier: 'medium', score: 40, state: 'AFFECTED' }),
      finding('f-6', { advisoryId: 'GHSA-mmmm-nnnn-oooo', name: 'qs', version: '6.5.2', state: 'FIXED', fixedAt: '2026-11-26T10:00:00.000Z' }),
      finding('f-7', { advisoryId: 'GHSA-pppp-qqqq-rrrr', name: 'semver', version: '5.7.1', state: 'AFFECTED' }),
    ],
    suppressions: { 'f-7': { kind: 'snooze', until: '2026-12-15T00:00:00Z', reason: 'dev tool only', by: 'u-dana', at: '2026-11-24T00:00:00Z' } },
    fixes: [{ advisoryId: 'GHSA-jjjj-kkkk-llll', ecosystem: 'npm', packageName: 'tar', fixedVersion: '6.1.9', releasedAt: '2026-11-27T08:00:00.000Z', findingIds: ['f-5'] }],
    coverage: { before: { targets: ['acme/payments'], ecosystems: ['npm'] }, after: { targets: ['acme/payments', 'acme/billing'], ecosystems: ['npm', 'maven'] } },
  });
}

export const LINK = 'https://app.cvecatcher.example';

export const SAMPLE_DATA: Record<EmailTemplateKey, Record<string, unknown>> = {
  'magic-link': { url: `${LINK}/auth/magic?token=abc123`, expiresInMinutes: 15 },
  invite: { workspaceName: 'Acme', inviterName: 'Dana Ruiz', role: 'member', url: `${LINK}/invites/inv_1?token=xyz`, expiresAt: '2026-12-06T12:00:00.000Z' },
  'finding-alert': {
    teamName: 'Payments', findingId: 'f-3', advisoryId: 'CVE-2026-1234', packageName: 'log4j-core', packageVersion: '2.14.1', ecosystem: 'maven',
    targetRef: 'acme/billing', tier: 'critical', score: 97, exploited: true, fixVersion: '2.17.1', url: `${LINK}/findings/f-3`,
  },
  'weekly-digest': { teamName: 'Payments', workspaceName: 'Acme', digest: sampleDigest(), url: `${LINK}/findings?team=payments` },
  'fix-released': {
    teamName: 'Payments', findingId: 'f-5', advisoryId: 'GHSA-jjjj-kkkk-llll', packageName: 'tar', currentVersion: '6.1.0', fixVersion: '6.1.9',
    targetRef: 'acme/payments', url: `${LINK}/findings/f-5`,
  },
  'scan-done': { repo: 'acme/web', problems: 3, withFix: 2, packages: 120, url: `${LINK}/repos/repo-0000000000a1` },
  'fix-available': {
    repo: 'acme/web',
    findings: [
      { advisoryId: 'GHSA-aaaa-bbbb-cccc', packageName: 'lodash', currentVersion: '4.17.20', fixVersion: '4.17.21' },
      { advisoryId: 'CVE-2026-1234', packageName: 'express', currentVersion: '4.18.1', fixVersion: '4.21.2' },
    ],
    url: `${LINK}/repos/repo-0000000000a1`,
  },
  'deletion-scheduled': { scope: 'account', executeAfter: '2026-12-11T12:00:00.000Z', undoUrl: `${LINK}/settings/data` },
  'deletion-completed': { scope: 'account', receiptId: 'rcpt_1', receiptUrl: 'https://api.cvecatcher.example/v1/data/receipts/rcpt_1?token=t' },
  'source-data-expiring': { tenantId: 'ten_1', provider: 'github', deleteAfter: '2026-12-31T00:00:00.000Z', repos: 3, reconnectUrl: `${LINK}/settings/connections` },
};
