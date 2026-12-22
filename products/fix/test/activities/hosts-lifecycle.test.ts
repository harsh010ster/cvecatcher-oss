/**
 * Open -> CI -> merge on every Git host with the real RenovateRemediator (scripted Renovate) and fake hosts.
 * The auto-merge policy is unchanged: the same inputs give the same decision whatever the host.
 */
import { describe, expect, it } from 'vitest';
import type { CommitStatus, GitHostClient, GitProviderKey, RemediationRef, TenantContext } from '@cvecatcher/contracts';
import { FakeGitHostRegistry, InMemorySecretStore, sampleFix, sampleTarget, T } from '@cvecatcher/contracts/fakes';
import { createFixActivities } from '../../src/activities/index.js';
import { RenovateRemediator } from '../../src/remediators/index.js';
import { RecordingRunner, VERSION_OK } from '../remediators/helpers.js';
import { fixture } from './helpers.js';

type Host = Exclude<GitProviderKey, 'generic'>;

const HOSTS: { provider: Host; ref: string; host?: string; renovateRepo: string; url: string }[] = [
  { provider: 'github', ref: 'acme/payments', renovateRepo: 'acme/payments', url: 'https://github.com/acme/payments/pull/31' },
  { provider: 'gitlab', ref: 'acme/payments', host: 'https://gitlab.example.com', renovateRepo: 'acme/payments', url: 'https://gitlab.example.com/acme/payments/-/merge_requests/31' },
  { provider: 'bitbucket', ref: 'acme/payments', renovateRepo: 'acme/payments', url: 'https://bitbucket.org/acme/payments/pull-requests/31' },
  { provider: 'azure-devops', ref: 'acme/proj/payments', renovateRepo: 'proj/payments', url: 'https://dev.azure.com/acme/proj/_git/payments/pullrequest/31' },
  { provider: 'gitea', ref: 'acme/payments', renovateRepo: 'acme/payments', url: 'https://gitea.com/acme/payments/pulls/31' },
];

const SAFE_FIX = sampleFix({ risk: { breaking: false, areas: [], confidence: 0.99, source: 'deterministic' } });

class FakeHost {
  readonly merged: { repo: string; n: number }[] = [];
  readonly statusAsked: string[] = [];
  status: CommitStatus = { state: 'success', checks: [{ name: 'build', state: 'success' }] };
  constructor(readonly key: Host) {}
  client(): GitHostClient {
    return {
      key: this.key, readFile: async () => null, checkout: async () => { throw new Error('no'); }, listRepos: async () => [], listRepoTeams: async () => [],
      mergePullRequest: async (_c: TenantContext, repo: string, n: number) => { this.merged.push({ repo, n }); },
      getPullRequest: async (_c: TenantContext, _r: string, n: number) => ({ number: n, body: '', headRef: 'x', merged: this.merged.some((m) => m.n === n) }),
      commitStatus: async (_c: TenantContext, repo: string, ref: string) => { this.statusAsked.push(`${repo}@${ref}`); return this.status; },
    };
  }
}

async function setup(h: (typeof HOSTS)[number]) {
  const log = [
    { level: 30, msg: 'PR created', repository: h.renovateRepo, pr: 31, branch: 'cvecatcher/lodash-4.17.21' },
    { level: 30, msg: 'Repository finished', repository: h.renovateRepo, result: 'done' },
  ].map((l) => JSON.stringify(l)).join('\n');
  const runner = new RecordingRunner({ ...VERSION_OK, [`renovate ${h.renovateRepo}`]: { stdout: log } });
  const secrets = new InMemorySecretStore();
  await secrets.put(T, 'github.token', 'ghs_x');
  const renovate = new RenovateRemediator({ runner, secrets, access: async () => ({ token: 'host-token' }) });
  const f = await fixture({ remediators: [renovate] });
  await f.targets.upsert(f.ctx, sampleTarget({ ref: h.ref, ...(h.provider === 'github' ? {} : { provider: h.provider }), ...(h.host ? { host: h.host } : {}) }));
  const host = new FakeHost(h.provider);
  const activities = createFixActivities({ ...f.deps, git: new FakeGitHostRegistry({ [h.provider]: host.client() }) });
  return { f, host, activities, runner };
}

describe('open -> CI -> merge on every Git host', () => {
  for (const h of HOSTS) {
    it(`${h.provider}: the PR is linked on the host, auto-merge decides as before, and the merge goes to the host`, async () => {
      const { f, host, activities } = await setup(h);
      const outcome = await activities.proposeRemediation(T, f.findingId, SAFE_FIX);
      expect(outcome).toMatchObject({ kind: 'pr', provider: h.provider, id: '31', url: h.url });
      const pr = outcome as RemediationRef;
      await f.findings.transition(f.ctx, f.findingId, 'PR_OPEN', { remediation: pr });

      // CI green: the policy merges a confident patch bump; red: it does not. Same reasons on every host.
      expect(await activities.evaluateAutoMerge(T, SAFE_FIX, pr, { status: 'success' })).toEqual({ merge: true, reasons: ['all policy checks passed'] });
      expect(await activities.evaluateAutoMerge(T, SAFE_FIX, pr, { status: 'failure' })).toEqual({ merge: false, reasons: ['ci failure'] });
      expect(await activities.evaluateAutoMerge(T, SAFE_FIX, { ...pr, aiAuthored: true }, { status: 'success' })).toEqual({ merge: false, reasons: ['ai-authored change requires human review'] });

      await activities.mergeRemediation(T, pr);
      // Idempotent retry on hosts (FakeGitHubClient has no getPullRequest, so GitHub's retry check is not exercised here).
      if (h.provider !== 'github') await activities.mergeRemediation(T, pr);
      if (h.provider === 'github') {
        expect(f.github.merges).toEqual([{ repo: 'acme/payments', pr: 31 }]);
        expect(host.merged).toEqual([]);
      } else {
        expect(host.merged).toEqual([{ repo: h.ref, n: 31 }]);
        expect(f.github.merges).toEqual([]);
      }
    });
  }

  for (const h of HOSTS.filter((x) => x.provider !== 'github')) {
    it(`${h.provider}: a CI timeout reads the host's commit status for the PR branch`, async () => {
      const { f, host, activities } = await setup(h);
      const pr = (await activities.proposeRemediation(T, f.findingId, SAFE_FIX)) as RemediationRef;
      await f.findings.transition(f.ctx, f.findingId, 'PR_OPEN', { remediation: pr });
      expect(await activities.evaluateAutoMerge(T, SAFE_FIX, pr, { status: 'timeout' })).toEqual({ merge: true, reasons: ['all policy checks passed'] });
      expect(host.statusAsked).toEqual([`${h.ref}@cvecatcher/lodash-4.17.21`]);
    });
  }
});
