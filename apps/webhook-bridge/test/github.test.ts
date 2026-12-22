import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { ciStatus, findingIdFromBody } from '../src/github.js';
import { RecordingTemporalGateway } from '../src/temporal.js';
import { FINDING, githubRequest, installation, MARKER, OTHER_TENANT_FINDING, repo, setup } from './helpers.js';

const SHA = 'a'.repeat(40);

describe('POST /webhooks/github: authentication and tenancy', () => {
  it('rejects an invalid signature with 401 and sends nothing', async () => {
    const { bridge, gateway } = await setup();
    const req = githubRequest('pull_request', { action: 'closed', installation: installation(), repository: repo, pull_request: { number: 7, merged: true, body: MARKER } }, { secret: 'wrong' });
    expect((await bridge.dispatch(req)).status).toBe(401);
    const missing = { ...req, headers: { ...req.headers, 'x-hub-signature-256': undefined } };
    expect((await bridge.dispatch(missing)).status).toBe(401);
    expect(gateway.signals).toHaveLength(0);
  });

  it('returns 404 and sends no signal for an unknown installation', async () => {
    const { bridge, gateway } = await setup();
    const res = await bridge.dispatch(githubRequest('pull_request', { action: 'closed', installation: installation(999), repository: repo, pull_request: { number: 7, merged: true, body: MARKER } }));
    expect(res.status).toBe(404);
    const push = await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(999), repository: repo }));
    expect(push.status).toBe(404);
    expect(gateway.signals).toHaveLength(0);
    expect(gateway.starts).toHaveLength(0);
  });

  it('answers ping and ignores unrelated events with 202', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(githubRequest('ping', { zen: 'x' }))).status).toBe(200);
    expect((await bridge.dispatch(githubRequest('issues', { action: 'opened', installation: installation(), repository: repo }))).status).toBe(202);
    expect(gateway.signals).toHaveLength(0);
  });

  it('rejects malformed JSON with 400', async () => {
    const { bridge } = await setup();
    const req = githubRequest('push', {});
    const raw = Buffer.from('{not json');
    const { signGitHub } = await import('../src/signatures.js');
    expect((await bridge.dispatch({ ...req, rawBody: raw, headers: { ...req.headers, 'x-hub-signature-256': signGitHub('gh-webhook-secret', raw) } })).status).toBe(400);
  });
});

describe('POST /webhooks/github: CI results', () => {
  it('check_suite completed -> ciResult on the remediation workflow, routed by the PR body marker', async () => {
    const { bridge, gateway, prReads } = await setup({ prBodies: { 'acme/payments#7': MARKER } });
    const res = await bridge.dispatch(githubRequest('check_suite', {
      action: 'completed', installation: installation(), repository: repo,
      check_suite: { conclusion: 'success', head_branch: 'cvecatcher/lodash-4.17.21', pull_requests: [{ number: 7, head: { ref: 'cvecatcher/lodash-4.17.21' } }] },
    }));
    expect(res).toEqual({ status: 200, body: { ok: true, signals: 1, notRunning: 0, started: 0 } });
    expect(prReads).toEqual([`${T} acme/payments#7`]);
    expect(gateway.signals).toEqual([{ tenantId: T, workflowId: `remediation:${FINDING.id}`, signalName: 'ciResult', arg: { prId: '7', status: 'success', summary: 'check suite success' } }]);
  });

  it('workflow_run completed with failure -> ciResult failure with the run URL', async () => {
    const { bridge, gateway } = await setup({ prBodies: { 'acme/payments#7': MARKER } });
    await bridge.dispatch(githubRequest('workflow_run', {
      action: 'completed', installation: installation(), repository: repo,
      workflow_run: { name: 'CI', conclusion: 'failure', html_url: 'https://github.com/acme/payments/actions/runs/1', head_branch: 'cvecatcher/lodash-4.17.21', pull_requests: [{ number: 7, head: { ref: 'cvecatcher/lodash-4.17.21' } }] },
    }));
    expect(gateway.signals[0]?.arg).toEqual({ prId: '7', status: 'failure', url: 'https://github.com/acme/payments/actions/runs/1', summary: 'CI failure' });
  });

  it('routes by the vulnerabilities/ branch when the PR has no marker', async () => {
    const { bridge, gateway } = await setup({
      extra: { branchLocator: { findingForBranch: async (_t, _r, b) => (b === 'vulnerabilities/lodash' ? FINDING.id : null) } },
    });
    await bridge.dispatch(githubRequest('check_suite', {
      action: 'completed', installation: installation(), repository: repo,
      check_suite: { conclusion: 'timed_out', pull_requests: [{ number: 9, head: { ref: 'vulnerabilities/lodash' } }] },
    }));
    expect(gateway.signals).toEqual([{ tenantId: T, workflowId: `remediation:${FINDING.id}`, signalName: 'ciResult', arg: { prId: '9', status: 'timeout', summary: 'check suite timed_out' } }]);
  });

  it('falls back to the remediation branch stored on the finding (default locator)', async () => {
    const { bridge, gateway } = await setup(); // PR body has no marker
    await bridge.dispatch(githubRequest('check_suite', {
      action: 'completed', installation: installation(), repository: repo,
      check_suite: { conclusion: 'success', pull_requests: [{ number: 7, head: { ref: 'cvecatcher/lodash-4.17.21' } }] },
    }));
    expect(gateway.signals.map((s) => s.workflowId)).toEqual([`remediation:${FINDING.id}`]);
  });

  it('does not read PR bodies or signal for ordinary (non-remediation) branches', async () => {
    const { bridge, gateway, prReads } = await setup({ prBodies: { 'acme/payments#3': MARKER } });
    const res = await bridge.dispatch(githubRequest('check_suite', {
      action: 'completed', installation: installation(), repository: repo,
      check_suite: { conclusion: 'success', head_branch: 'feature/x', pull_requests: [{ number: 3, head: { ref: 'feature/x' } }] },
    }));
    expect(res.status).toBe(200);
    expect(prReads).toEqual([]);
    expect(gateway.signals).toHaveLength(0);
  });

  it('ignores check suites that are not completed or have no conclusion', async () => {
    const { bridge, gateway } = await setup({ prBodies: { 'acme/payments#7': MARKER } });
    const pr = [{ number: 7, head: { ref: 'cvecatcher/lodash-4.17.21' } }];
    expect((await bridge.dispatch(githubRequest('check_suite', { action: 'requested', installation: installation(), repository: repo, check_suite: { conclusion: null, pull_requests: pr } }))).status).toBe(202);
    expect((await bridge.dispatch(githubRequest('check_suite', { action: 'completed', installation: installation(), repository: repo, check_suite: { conclusion: null, pull_requests: pr } }))).status).toBe(202);
    expect(gateway.signals).toHaveLength(0);
  });

  it('can be limited to one CI event type', async () => {
    const { bridge, gateway } = await setup({ prBodies: { 'acme/payments#7': MARKER }, extra: { ciEvents: ['workflow_run'] } });
    const res = await bridge.dispatch(githubRequest('check_suite', { action: 'completed', installation: installation(), repository: repo, check_suite: { conclusion: 'success', pull_requests: [{ number: 7, head: { ref: 'cvecatcher/x' } }] } }));
    expect(res.status).toBe(202);
    expect(gateway.signals).toHaveLength(0);
  });

  it('maps conclusions', () => {
    expect(['success', 'neutral', 'skipped'].map(ciStatus)).toEqual(['success', 'success', 'success']);
    expect(['failure', 'cancelled', 'action_required', 'stale', 'startup_failure'].map(ciStatus)).toEqual(Array(5).fill('failure'));
    expect(ciStatus('timed_out')).toBe('timeout');
    expect(ciStatus(null)).toBeNull();
  });
});

describe('POST /webhooks/github: merged PRs', () => {
  it('pull_request closed+merged -> merged signal with a pseudonymous actorRef', async () => {
    const { bridge, gateway, personalRefs, logger } = await setup();
    const res = await bridge.dispatch(githubRequest('pull_request', {
      action: 'closed', installation: installation(), repository: repo,
      pull_request: { number: 7, merged: true, body: MARKER, head: { ref: 'cvecatcher/lodash-4.17.21' }, merged_by: { login: 'octo-dev' } },
    }));
    expect(res.status).toBe(200);
    const ref = await personalRefs.ref(T, 'github', 'octo-dev');
    expect(gateway.signals).toEqual([{ tenantId: T, workflowId: `remediation:${FINDING.id}`, signalName: 'merged', arg: { prId: '7', actorRef: ref } }]);
    expect(JSON.stringify(gateway.signals)).not.toContain('octo-dev');
    expect(JSON.stringify(logger.lines)).not.toContain('octo-dev');
  });

  it('ignores PRs closed without merging', async () => {
    const { bridge, gateway } = await setup();
    const res = await bridge.dispatch(githubRequest('pull_request', { action: 'closed', installation: installation(), repository: repo, pull_request: { number: 7, merged: false, body: MARKER } }));
    expect(res.status).toBe(202);
    expect(gateway.signals).toHaveLength(0);
  });

  it('never signals a finding of another tenant named in a PR marker', async () => {
    const { bridge, gateway } = await setup();
    await bridge.dispatch(githubRequest('pull_request', {
      action: 'closed', installation: installation(), repository: repo,
      pull_request: { number: 7, merged: true, body: `<!-- cvecatcher:finding=${OTHER_TENANT_FINDING} -->` },
    }));
    expect(gateway.signals).toHaveLength(0);
  });

  it('reports a not-running workflow as a no-op', async () => {
    const gateway = new RecordingTemporalGateway({ missingWorkflows: new Set([`remediation:${FINDING.id}`]) });
    const { bridge } = await setup({ gateway });
    const res = await bridge.dispatch(githubRequest('pull_request', { action: 'closed', installation: installation(), repository: repo, pull_request: { number: 7, merged: true, body: MARKER } }));
    expect(res.body).toEqual({ ok: true, signals: 0, notRunning: 1, started: 0 });
  });

  it('extracts the marker', () => {
    expect(findingIdFromBody(MARKER)).toBe(FINDING.id);
    expect(findingIdFromBody('<!--cvecatcher:finding=finding:t|a|b|c-->')).toBe('finding:t|a|b|c');
    expect(findingIdFromBody('no marker')).toBeNull();
    expect(findingIdFromBody(null)).toBeNull();
  });
});

describe('POST /webhooks/github: push', () => {
  it('push to the default branch starts inventoryWorkflow for that target', async () => {
    const { bridge, gateway } = await setup();
    const res = await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(), repository: repo }));
    expect(res.body).toEqual({ ok: true, signals: 0, notRunning: 0, started: 1 });
    expect(gateway.starts).toEqual([{
      tenantId: T, workflowType: 'inventoryWorkflow', workflowId: `inventory:${T}:push:acme/payments@${SHA}`, taskQueue: 'vc-detect',
      args: [{ tenantId: T, targetIds: ['tgt-payments'] }],
    }]);
    // A redelivery of the same push does not start a second run.
    const again = await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(), repository: repo }));
    expect(again.body).toMatchObject({ started: 0 });
    expect(gateway.starts).toHaveLength(1);
  });

  it('ignores pushes to other branches, branch deletions and unknown repositories', async () => {
    const { bridge, gateway } = await setup();
    expect((await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/feature', after: SHA, installation: installation(), repository: repo }))).status).toBe(202);
    expect((await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: '0'.repeat(40), deleted: true, installation: installation(), repository: repo }))).status).toBe(202);
    expect((await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(), repository: { full_name: 'acme/unknown', default_branch: 'main' } }))).status).toBe(202);
    expect(gateway.starts).toHaveLength(0);
  });

  it('returns 500 (so the delivery can be retried) when Temporal is unavailable', async () => {
    const { bridge } = await setup({ gateway: new RecordingTemporalGateway({ fail: true }) });
    const res = await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(), repository: repo }));
    expect(res).toEqual({ status: 500, body: { error: 'internal error' } });
  });
});

describe('POST /webhooks/github: repository visibility (contracts v0.13)', () => {
  it('repository.publicized / privatized update the stored visibility; no workflow starts', async () => {
    const { bridge, gateway, targets } = await setup();
    const ctx = { tenantId: T, region: 'eu' as const, logger: { debug() {}, info() {}, warn() {}, error() {}, child() { return this; } } };
    const pub = await bridge.dispatch(githubRequest('repository', { action: 'publicized', installation: installation(), repository: repo }));
    expect(pub).toMatchObject({ status: 200, body: { visibilityChanged: 1 } });
    expect((await targets.get(ctx, 'tgt-payments'))?.private).toBe(false);
    const priv = await bridge.dispatch(githubRequest('repository', { action: 'privatized', installation: installation(), repository: repo }));
    expect(priv).toMatchObject({ status: 200, body: { visibilityChanged: 1 } });
    expect((await targets.get(ctx, 'tgt-payments'))?.private).toBe(true);
    // Repeated: nothing to change.
    expect(await bridge.dispatch(githubRequest('repository', { action: 'privatized', installation: installation(), repository: repo }))).toMatchObject({ body: { visibilityChanged: 0 } });
    expect(gateway.starts).toHaveLength(0);
    // Other repository actions stay ignored.
    expect((await bridge.dispatch(githubRequest('repository', { action: 'renamed', installation: installation(), repository: repo }))).status).toBe(202);
  });

  it("a push records the payload's visibility and still starts the inventory", async () => {
    const { bridge, gateway, targets } = await setup();
    const ctx = { tenantId: T, region: 'eu' as const, logger: { debug() {}, info() {}, warn() {}, error() {}, child() { return this; } } };
    const res = await bridge.dispatch(githubRequest('push', { ref: 'refs/heads/main', after: SHA, installation: installation(), repository: { ...repo, private: false } }));
    expect(res.status).toBe(200);
    expect((await targets.get(ctx, 'tgt-payments'))?.private).toBe(false);
    expect(gateway.starts).toHaveLength(1);
  });
});
