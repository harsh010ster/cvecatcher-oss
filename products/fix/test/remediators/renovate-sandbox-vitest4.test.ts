/**
 * The real PR scenario from scanning this repository: vitest 2 -> 4 on the
 * dogfood/sandbox checkout of this repository, group PR #34 on branch cvecatcher/vitest-4.1.12.
 *
 * The Renovate log (renovate-sandbox-vitest4.jsonl) is reconstructed from that run's shape: Renovate 45.3.2 exits 1
 * because it logged an error ("Unsupported node environment"), the repository result is "done", the PR already
 * exists (no "PR created" record, only the branch summary), and the branch moves vitest to ^4.1.12 in every workspace
 * package.json together with the declared lockstep peer @vitest/coverage-v8.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { FixCandidate, RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { buildPackageConfig } from '../../src/remediators/renovate-config.js';
import { findPullRequest, isTargetOrNewer, noPendingUpgrade, parseRenovateLog, upgradeReachesTarget } from '../../src/remediators/renovate-log.js';
import { RenovateRemediator } from '../../src/remediators/renovate.js';
import { RecordingRunner, VERSION_OK } from './helpers.js';

const LOG = readFileSync(new URL('./renovate-sandbox-vitest4.jsonl', import.meta.url), 'utf8');
const REPO = 'acme/cvecatcher';
const SANDBOX = sampleTarget({ id: 'tgt-sandbox', ref: REPO, defaultBranch: 'dogfood/sandbox' });

/** A transitive finding fixed by bumping vitest (WP-40 parent), with the parent target Watch chose for it. */
function viaVitest(name: string, version: string, vitestTarget: string, fixed: string): RemediationRequest {
  const asset = sampleAsset(name, version, 'npm', { location: { targetId: 'tgt-sandbox', manifestPath: 'pnpm-lock.yaml', direct: false } });
  const fix: FixCandidate = sampleFix({
    currentVersion: version,
    targetVersion: fixed,
    bump: 'major',
    fixedVersions: [fixed],
    parent: { name: 'vitest', currentVersion: '2.1.9', targetVersion: vitestTarget, bump: 'major' },
  });
  return { ctx: tenantContext(), finding: sampleFinding(asset), target: SANDBOX, fix, context: '' };
}

async function propose(r: RemediationRequest) {
  const runner = new RecordingRunner({ ...VERSION_OK, [`renovate ${REPO}`]: { stdout: LOG, exitCode: 1 } });
  const secrets = new InMemorySecretStore();
  await secrets.put(T, 'github.token', 'ghs_sandbox');
  return { out: await new RenovateRemediator({ runner, secrets }).propose(r), runner };
}

describe('dogfood/sandbox: vitest 2 -> 4 group PR (#34)', () => {
  it('keeps the PR although Renovate exited 1 and only the branch summary names it', async () => {
    const { out, runner } = await propose(viaVitest('@vitest/mocker', '2.1.9', '4.1.12', '4.1.12'));
    expect(out).toEqual({ kind: 'pr', provider: 'github', id: '34', url: `https://github.com/${REPO}/pull/34`, branch: 'cvecatcher/vitest-4.1.12', aiAuthored: false, remediator: 'renovate' });
    // The config pins the parent exactly, floors the range at the target, and targets the sandbox branch.
    const cfg = runner.config() as unknown as ReturnType<typeof buildPackageConfig>;
    expect(cfg.baseBranchPatterns).toEqual(['dogfood/sandbox']);
    expect(cfg.packageRules[1]).toMatchObject({ matchPackageNames: ['vitest'], allowedVersions: '/^4\\.1\\.12$/', rangeStrategy: 'bump' });
  });

  it('accepts the group PR for a member whose own target is lower in the same major (target or newer)', async () => {
    // @vitest/mocker's minimal parent target was 4.1.11; the group (with 4.1.12) raised the PR to 4.1.12.
    const { out } = await propose(viaVitest('@vitest/mocker', '2.1.9', '4.1.11', '4.1.11'));
    expect(out).toMatchObject({ kind: 'pr', id: '34', branch: 'cvecatcher/vitest-4.1.12' });
    // tinypool: any vitest >= 4.0.0 (vite becomes a plain dependency there, so pnpm re-resolves it).
    const { out: tinypool } = await propose(viaVitest('tinypool', '1.1.1', '4.0.0', '2.1.2'));
    expect(tinypool).toMatchObject({ kind: 'pr', id: '34' });
  });

  it('co-upgraded peers in the same branch do not make the PR ambiguous', () => {
    const lines = parseRenovateLog(LOG);
    const info = lines.find((l) => l.msg === 'branches info extended')!['branchesInformation'] as { upgrades: { depName: string }[] }[];
    expect(new Set(info[0]!.upgrades.map((u) => u.depName))).toEqual(new Set(['vitest', '@vitest/coverage-v8']));
    const pr = findPullRequest(lines, { repo: REPO, depNames: ['vitest'], targetVersion: '4.1.11', webBaseUrl: 'https://github.com' });
    expect(pr).toEqual({ number: 34, url: `https://github.com/${REPO}/pull/34`, branch: 'cvecatcher/vitest-4.1.12', via: 'branches-info' });
    // The branch still upgrades vitest, so this is never a no-op (which would close the findings as FIXED).
    expect(noPendingUpgrade(lines, { repo: REPO, depNames: ['vitest'] })).toBe(false);
  });

  it('never accepts an older release or another major as the target', async () => {
    const lines = parseRenovateLog(LOG);
    for (const targetVersion of ['4.1.13', '5.0.0', '3.2.4']) {
      expect(() => findPullRequest(lines, { repo: REPO, depNames: ['vitest'], targetVersion, webBaseUrl: 'https://github.com' })).toThrow(/no pull request/);
    }
    await expect(propose(viaVitest('vite', '5.4.21', '5.0.0', '6.4.5'))).rejects.toThrow(/exited with code 1/);
  });
});

describe('isTargetOrNewer / upgradeReachesTarget', () => {
  it('compares the numeric core within one major', () => {
    expect(isTargetOrNewer('4.1.12', '4.1.11')).toBe(true);
    expect(isTargetOrNewer('4.1.12', '4.1.12')).toBe(true);
    expect(isTargetOrNewer('v4.2.0', '4.1.12')).toBe(true);
    expect(isTargetOrNewer('4.1.10', '4.1.11')).toBe(false);
    expect(isTargetOrNewer('5.0.0', '4.1.11')).toBe(false);
    expect(isTargetOrNewer('4.1', '4.1.0')).toBe(true);
  });
  it('accepts pre-releases and qualified versions only when exactly equal', () => {
    expect(isTargetOrNewer('4.2.0-beta.1', '4.1.12')).toBe(false);
    expect(isTargetOrNewer('2.3.25.Final', '2.3.25.Final')).toBe(true);
    expect(isTargetOrNewer('2.3.26.Final', '2.3.25.Final')).toBe(false);
  });
  it('reads the floor of a bumped range when newVersion is missing', () => {
    expect(upgradeReachesTarget({ newValue: '^4.1.12' }, '4.1.11')).toBe(true);
    expect(upgradeReachesTarget({ newValue: '~4.1.12' }, '4.1.12')).toBe(true);
    expect(upgradeReachesTarget({ newValue: '^4.0.0' }, '4.1.11')).toBe(false);
    expect(upgradeReachesTarget({ newValue: '>=4.1.12 <5' }, '4.1.11')).toBe(false);
    expect(upgradeReachesTarget({ newVersion: 4 }, '4.0.0')).toBe(false);
  });
});

// A REAL capture (2026-11-28, Renovate 45.3.2 on Node 25, the user's machine; hostname and home path redacted):
// re-run of the PR #34 scenario with the Wave 4-6 config. Exit 1 only for the node-version warning; PR #51 created.
describe('dogfood/sandbox re-run: real Renovate log (PR #51)', () => {
  const REAL = readFileSync(new URL('./fixtures/real-rerun-vitest4.jsonl', import.meta.url), 'utf8');
  it('the remediator keeps the PR Renovate created despite exit 1', async () => {
    const runner = new RecordingRunner({ ...VERSION_OK, [`renovate ${REPO}`]: { stdout: REAL, exitCode: 1 } });
    const secrets = new InMemorySecretStore();
    await secrets.put(T, 'github.token', 'ghs_sandbox');
    const out = await new RenovateRemediator({ runner, secrets }).propose(viaVitest('@vitest/mocker', '2.1.9', '4.1.12', '4.1.12'));
    expect(out).toEqual({ kind: 'pr', provider: 'github', id: '51', url: `https://github.com/${REPO}/pull/51`, branch: 'cvecatcher/vitest-4.1.12', aiAuthored: false, remediator: 'renovate' });
  });
});
