import { describe, expect, it } from 'vitest';
import type { AutoMergePolicy, RemediationRef, Remediator, TenantContext } from '@cvecatcher/contracts';
import { FakeGitHubClient, sampleFix } from '@cvecatcher/contracts/fakes';
import { createFixActivities, MergeRefusedError, NoRemediatorError } from '../../src/activities/index.js';
import { fixture } from './helpers.js';

const pr = (over: Partial<RemediationRef> = {}): RemediationRef => ({
  kind: 'pr', provider: 'github', id: '1', url: 'https://github.example/acme/payments/pull/1', branch: 'cvecatcher/lodash-4.17.21',
  aiAuthored: false, remediator: 'renovate', ...over,
});
const cleanFix = sampleFix();

describe('proposeRemediation', () => {
  it('runs the first supporting remediator with the rendered PR body', async () => {
    const f = await fixture();
    const out = await f.activities.proposeRemediation(f.ctx.tenantId, f.findingId, cleanFix);
    expect(out).toMatchObject({ kind: 'pr', id: '1', remediator: 'renovate', aiAuthored: false });
    expect(f.renovate.proposals).toHaveLength(1);
    expect(f.renovate.proposals[0]!.context).toContain('CVE-2021-23337');
    expect(f.renovate.proposals[0]!.target.ref).toBe('acme/payments');
  });

  it('passes a noop outcome through', async () => {
    const noop: Remediator = { key: 'renovate', supports: () => true, propose: async () => ({ kind: 'noop', reason: 'already at 4.17.21' }) };
    const f = await fixture({ remediators: [noop] });
    expect(await f.activities.proposeRemediation(f.ctx.tenantId, f.findingId, cleanFix)).toEqual({ kind: 'noop', reason: 'already at 4.17.21' });
  });

  it('never picks ai-patch to open a PR; with no other remediator it throws NoRemediatorError', async () => {
    const f = await fixture({ remediators: [] });
    await expect(f.activities.proposeRemediation(f.ctx.tenantId, f.findingId, cleanFix)).rejects.toBeInstanceOf(NoRemediatorError);
    expect(f.dispatcher.dispatches).toHaveLength(0);
  });

  it('throws FindingNotFoundError for an unknown finding', async () => {
    const f = await fixture();
    await expect(f.activities.proposeRemediation(f.ctx.tenantId, 'nope', cleanFix)).rejects.toMatchObject({ name: 'FindingNotFoundError' });
  });
});

describe('attemptAiPatch', () => {
  const failure = { status: 'failure' as const, summary: 'TypeError: template is not a function (src/mail.js:12)' };

  it('dispatches the Claude Code workflow on the PR branch and marks the ref AI-authored', async () => {
    const f = await fixture();
    const out = await f.activities.attemptAiPatch(f.ctx.tenantId, f.findingId, pr(), failure);
    expect(out).toEqual({ ...pr(), aiAuthored: true });
    expect(f.dispatcher.dispatches).toHaveLength(1);
    const d = f.dispatcher.dispatches[0]!;
    expect(d).toMatchObject({ repo: 'acme/payments', workflow: 'cvecatcher-ai-patch.yml', ref: 'cvecatcher/lodash-4.17.21' });
    expect(d.inputs['pull_request']).toBe('1');
    expect(d.inputs['branch']).toBe('cvecatcher/lodash-4.17.21');
    const prompt = d.inputs['prompt']!;
    expect(prompt).toContain('TypeError: template is not a function');
    expect(prompt).toContain('BREAKING: template() now escapes by default.');
    expect(prompt).toContain('from `4.17.20` to `4.17.21`');
    expect(f.aiCallLog.records).toEqual([expect.objectContaining({ purpose: 'patch', findingId: f.findingId, promptVersion: 'ai-patch-v1', provider: 'anthropic-api' })]);
  });

  it('redacts secrets from the CI summary and never logs the prompt', async () => {
    const f = await fixture();
    const token = `ghp_${'a'.repeat(36)}`;
    await f.activities.attemptAiPatch(f.ctx.tenantId, f.findingId, pr(), { status: 'failure', summary: `auth failed with ${token} for ops@acme.example` });
    const prompt = f.dispatcher.dispatches[0]!.inputs['prompt']!;
    expect(prompt).not.toContain(token);
    expect(prompt).not.toContain('ops@acme.example');
    expect(prompt).toContain('[REDACTED:secret]');
    const logged = JSON.stringify(f.logger.lines);
    expect(logged).not.toContain(token);
    expect(logged).not.toContain('auth failed');
    expect(logged).toContain('ai-patch dispatched');
  });

  it('does not run when the tenant AI provider is disabled', async () => {
    const f = await fixture({ aiProvider: 'disabled' });
    expect(await f.activities.attemptAiPatch(f.ctx.tenantId, f.findingId, pr(), failure)).toBeNull();
    expect(f.dispatcher.dispatches).toHaveLength(0);
    expect(f.aiCallLog.records).toHaveLength(0);
  });

  it('returns null when the deployment has no ai-patch remediator', async () => {
    const f = await fixture();
    const { aiPatch: _omit, ...deps } = f.deps;
    expect(await createFixActivities(deps).attemptAiPatch(f.ctx.tenantId, f.findingId, pr(), failure)).toBeNull();
    expect(f.dispatcher.dispatches).toHaveLength(0);
  });

  it('does not patch a PR twice or a PR whose CI passed', async () => {
    const f = await fixture();
    expect(await f.activities.attemptAiPatch(f.ctx.tenantId, f.findingId, pr({ aiAuthored: true }), failure)).toBeNull();
    expect(await f.activities.attemptAiPatch(f.ctx.tenantId, f.findingId, pr(), { status: 'success' })).toBeNull();
    expect(f.dispatcher.dispatches).toHaveLength(0);
  });
});

describe('evaluateAutoMerge', () => {
  it('merges a clean patch bump with green CI (Wave 1 default policy)', async () => {
    const f = await fixture();
    expect(await f.activities.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr(), { status: 'success' })).toEqual({ merge: true, reasons: ['all policy checks passed'] });
  });

  it('refuses red CI, CI timeout and AI-authored changes', async () => {
    const f = await fixture();
    expect((await f.activities.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr(), { status: 'failure' })).merge).toBe(false);
    expect((await f.activities.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr(), { status: 'timeout' })).reasons).toContain('ci timeout');
    const ai = await f.activities.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr({ aiAuthored: true }), { status: 'success' });
    expect(ai.merge).toBe(false);
    expect(ai.reasons).toContain('ai-authored change requires human review');
  });

  it('refuses AI-authored changes even with an injected policy that would merge anything', async () => {
    const f = await fixture();
    const yes: AutoMergePolicy = () => ({ merge: true, reasons: ['yes'] });
    const acts = createFixActivities({ ...f.deps, policy: yes });
    expect(await acts.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr({ aiAuthored: true }), { status: 'success' })).toEqual({ merge: false, reasons: ['ai-authored change requires human review'] });
    expect((await acts.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr({ remediator: 'ai-patch' }), { status: 'success' })).merge).toBe(false);
  });

  it('uses the per-tenant policy config', async () => {
    const f = await fixture();
    const acts = createFixActivities({ ...f.deps, policyConfig: async () => ({ allowedBumps: [], minRiskConfidence: 0.8, requireRiskAssessment: true, allowAiAuthored: false }) });
    expect(await acts.evaluateAutoMerge(f.ctx.tenantId, cleanFix, pr(), { status: 'success' })).toEqual({ merge: false, reasons: ['patch bump not allowed by policy'] });
  });
});

describe('mergeRemediation', () => {
  it('squash-merges the PR named by the ref url', async () => {
    const f = await fixture();
    await f.activities.mergeRemediation(f.ctx.tenantId, pr());
    expect(f.github.merges).toEqual([{ repo: 'acme/payments', pr: 1 }]);
  });

  it('refuses AI-authored changes, tickets and unknown urls', async () => {
    const f = await fixture();
    await expect(f.activities.mergeRemediation(f.ctx.tenantId, pr({ aiAuthored: true }))).rejects.toBeInstanceOf(MergeRefusedError);
    await expect(f.activities.mergeRemediation(f.ctx.tenantId, pr({ remediator: 'ai-patch' }))).rejects.toBeInstanceOf(MergeRefusedError);
    await expect(f.activities.mergeRemediation(f.ctx.tenantId, pr({ kind: 'ticket', provider: 'jira' }))).rejects.toBeInstanceOf(MergeRefusedError);
    await expect(f.activities.mergeRemediation(f.ctx.tenantId, pr({ url: 'https://github.example/acme' }))).rejects.toBeInstanceOf(MergeRefusedError);
    expect(f.github.merges).toEqual([]);
  });

  it('is idempotent when the PR is already merged', async () => {
    const f = await fixture();
    class MergedGitHub extends FakeGitHubClient {
      async getPullRequest(_c: TenantContext, _repo: string, n: number) { return { number: n, body: '', headRef: 'x', merged: true }; }
    }
    const github = new MergedGitHub();
    await createFixActivities({ ...f.deps, github }).mergeRemediation(f.ctx.tenantId, pr());
    expect(github.merges).toEqual([]);
  });
});
