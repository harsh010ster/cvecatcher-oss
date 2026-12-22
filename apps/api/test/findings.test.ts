import { afterEach, describe, expect, it } from 'vitest';
import { workflowIds } from '@cvecatcher/contracts';
import { T } from '@cvecatcher/contracts/fakes';
import { countFixable } from '../src/products.js';
import { InMemoryWorkflowSignaler } from '../src/temporal.js';
import { asRole, finding, startWorld, tokenFor, type World } from './helpers.js';

let w: World;
afterEach(() => w?.close());

const ids = (r: { json: { items: { id: string }[] } }) => r.json.items.map((i) => i.id);
const enc = encodeURIComponent;

describe('GET /v1/findings', () => {
  it('lists all findings tenant-wide for a viewer, sorted by id, with the AI label', async () => {
    w = await startWorld();
    const r = await w.call('GET', '/v1/findings', { token: asRole('viewer') });
    expect(r.status).toBe(200);
    expect(ids(r)).toEqual(Object.values(w.seeded).map((f) => f.id).sort());
    expect(r.json.items.every((i: { aiDerived: boolean }) => i.aiDerived === false)).toBe(true);
    expect(r.json.scope).toEqual({ kind: 'tenant' });
  });

  it('filters by state, team and priority', async () => {
    w = await startWorld();
    const s = w.seeded;
    expect(ids(await w.call('GET', '/v1/findings?state=NEEDS_HUMAN,AFFECTED'))).toEqual([s['payHuman']!.id, s['payAffected']!.id].sort());
    expect(ids(await w.call('GET', '/v1/findings?team=platform'))).toEqual([s['platFix']!.id, s['platFixed']!.id].sort());
    expect(ids(await w.call('GET', '/v1/findings?priority=critical&priority=medium'))).toEqual([s['payAffected']!.id, s['platFix']!.id].sort());
    expect((await w.call('GET', '/v1/findings?state=BOGUS')).status).toBe(400);
    expect((await w.call('GET', '/v1/findings?priority=urgent')).status).toBe(400);
    expect((await w.call('GET', '/v1/findings?limit=0')).status).toBe(400);
  });

  it('paginates with an opaque cursor', async () => {
    w = await startWorld();
    const all = Object.values(w.seeded).map((f) => f.id).sort();
    const seen: string[] = [];
    let cursor: string | null = null;
    let pages = 0;
    do {
      const r = await w.call('GET', `/v1/findings?limit=2${cursor ? `&cursor=${cursor}` : ''}`);
      seen.push(...ids(r));
      cursor = r.json.nextCursor;
      pages++;
    } while (cursor);
    expect(seen).toEqual(all);
    expect(pages).toBe(3);
    expect((await w.call('GET', '/v1/findings?cursor=!!')).status).toBe(400);
  });

  it('team-owners only see their own teams, even when filtering for another team', async () => {
    w = await startWorld();
    const tok = asRole('team-owner', ['platform']);
    const r = await w.call('GET', '/v1/findings', { token: tok });
    expect(ids(r)).toEqual([w.seeded['platFix']!.id, w.seeded['platFixed']!.id].sort());
    expect(r.json.scope).toEqual({ kind: 'teams', teamIds: ['platform'] });
    expect(ids(await w.call('GET', '/v1/findings?team=payments', { token: tok }))).toEqual([]);
    expect(ids(await w.call('GET', '/v1/findings', { token: asRole('team-owner', []) }))).toEqual([]);
    // Single finding of another team: 404, not 403 (no existence oracle).
    expect((await w.call('GET', `/v1/findings/${enc(w.seeded['payNew']!.id)}`, { token: tok })).status).toBe(404);
    expect((await w.call('GET', `/v1/findings/${enc(w.seeded['platFix']!.id)}`, { token: tok })).status).toBe(200);
  });

  it('counts by state, priority and team, KEV included, within scope', async () => {
    w = await startWorld();
    const r = await w.call('GET', '/v1/findings/counts', { token: asRole('viewer') });
    expect(r.json).toMatchObject({ total: 5, kev: 1, byTeam: { payments: 3, platform: 2 } });
    expect(r.json.byState).toMatchObject({ NEW: 1, NEEDS_HUMAN: 1, AFFECTED: 1, FIX_AVAILABLE: 1, FIXED: 1, PR_OPEN: 0 });
    expect(r.json.byPriority).toEqual({ critical: 1, high: 2, medium: 1, low: 1 });
    const scoped = await w.call('GET', '/v1/findings/counts?state=FIXED', { token: asRole('team-owner', ['payments']) });
    expect(scoped.json.total).toBe(0);
  });

  it('labels AI-derived verdicts', async () => {
    w = await startWorld();
    const f = finding('ai', { state: 'NOT_AFFECTED', verdict: { verdict: 'not_affected', confidence: 0.9, evidence: [], source: 'ai', analyzer: 'ai-reachability', inputHash: 'h' } });
    await w.findings.upsert({ tenantId: T, region: 'eu', logger: w.logger }, f);
    const r = await w.call('GET', `/v1/findings/${enc(f.id)}`);
    expect(r.json.aiDerived).toBe(true);
  });
});

describe('entitlement gating: fix advice free on every plan, fix advice and PR link on every plan', () => {
  const recipe = {
    kind: 'direct' as const, file: 'services/payments/package.json', line: 23, commands: ['npm install lodash@4.17.21'], workingDir: 'services/payments',
    changes: ['services/payments/package.json', 'services/payments/package-lock.json'], withinRange: true,
  };
  const withBoth = (id: string) => finding(id, {
    state: 'PR_OPEN', tier: 'high',
    fix: { currentVersion: '4.17.15', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, foundAt: '2026-11-30T00:00:00.000Z', recipe },
    remediation: { kind: 'pr', provider: 'github', id: '7', url: 'https://github.com/acme/api/pull/7', aiAuthored: false, remediator: 'renovate' },
  });

  it('a Free workspace (detect only) gets fix, recipe and remediation in the list and the detail', async () => {
    w = await startWorld({ entitlements: ['detect'] });
    const f = withBoth('free1');
    await w.findings.upsert({ tenantId: T, region: 'eu', logger: w.logger }, f);
    const list = await w.call('GET', '/v1/findings');
    const item = list.json.items.find((x: { id: string }) => x.id === f.id);
    expect(item.fix).toMatchObject({ targetVersion: '4.17.21', recipe });
    expect(item.remediation).toMatchObject({ kind: 'pr', id: '7' });
    const one = (await w.call('GET', `/v1/findings/${enc(f.id)}`)).json;
    expect(one.fix.recipe).toEqual(recipe);
    expect(one.remediation).toMatchObject({ kind: 'pr', id: '7' });
    // The seeded upgrade too: no Watch needed.
    expect((await w.call('GET', `/v1/findings/${enc(w.seeded['payAffected']!.id)}`)).json.fix).toMatchObject({ targetVersion: '1.0.1' });
  });

  it('Watch alone and Fix both get fix and remediation', async () => {
    w = await startWorld({ entitlements: ['detect', 'watch'] });
    const f = withBoth('watch1');
    await w.findings.upsert({ tenantId: T, region: 'eu', logger: w.logger }, f);
    let one = (await w.call('GET', `/v1/findings/${enc(f.id)}`)).json;
    expect(one.fix.recipe).toEqual(recipe);
    expect(one.remediation).toMatchObject({ kind: 'pr', id: '7' });
    await w.close();
    w = await startWorld({ entitlements: ['detect', 'watch', 'fix'] });
    await w.findings.upsert({ tenantId: T, region: 'eu', logger: w.logger }, f);
    one = (await w.call('GET', `/v1/findings/${enc(f.id)}`)).json;
    expect(one.fix.recipe).toEqual(recipe);
    expect(one.remediation).toMatchObject({ kind: 'pr', id: '7' });
  });
});

describe('POST /v1/findings/:id/verdict', () => {
  it('signals the lifecycle workflow with a pseudonymous actor and audits the request', async () => {
    w = await startWorld();
    const f = w.seeded['payHuman']!;
    const r = await w.call('POST', `/v1/findings/${enc(f.id)}/verdict`, {
      token: tokenFor({ roles: ['team-owner'], teams: ['payments'], email: 'alice@acme.example' }),
      body: { verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', note: 'template() is never called' },
    });
    expect(r.status).toBe(202);
    expect(r.json).toMatchObject({ accepted: true, workflowId: workflowIds.lifecycle(f.id), verdict: 'not_affected' });
    expect(w.workflows.signals).toHaveLength(1);
    const sig = w.workflows.signals[0]!;
    expect(sig).toMatchObject({ workflowId: workflowIds.lifecycle(f.id), signal: 'humanVerdict', arg: { verdict: 'not_affected', justification: 'vulnerable_code_not_in_execute_path', note: 'template() is never called' } });
    const actorRef = (sig.arg as { actorRef: string }).actorRef;
    expect(actorRef).toMatch(/^pr_/);
    expect(await w.personalRefs.resolve(T, actorRef)).toBe('alice@acme.example');

    const [ev] = await w.audit.list(T);
    expect(ev).toMatchObject({ action: 'finding.verdict.requested', actor: { type: 'human', ref: actorRef }, subject: { type: 'finding', id: f.id } });
    expect(ev!.data).toMatchObject({ verdict: 'not_affected', fromState: 'NEEDS_HUMAN', hasNote: true });
    expect(JSON.stringify(ev)).not.toContain('alice');
    expect(JSON.stringify(ev)).not.toContain('never called'); // free text stays out of the audit trail
  });

  it('validates the body', async () => {
    w = await startWorld();
    const path = `/v1/findings/${enc(w.seeded['payHuman']!.id)}/verdict`;
    const tok = asRole('security-admin');
    expect((await w.call('POST', path, { token: tok, body: { verdict: 'maybe' } })).status).toBe(400);
    expect((await w.call('POST', path, { token: tok, body: { verdict: 'not_affected' } })).status).toBe(400);
    expect((await w.call('POST', path, { token: tok, body: { verdict: 'not_affected', justification: 'because' } })).status).toBe(400);
    expect((await w.call('POST', path, { token: tok, body: { verdict: 'affected', justification: 'component_not_present' } })).status).toBe(400);
    expect((await w.call('POST', path, { token: tok, body: { verdict: 'affected', note: 'x'.repeat(2001) } })).status).toBe(400);
    expect((await w.call('POST', path, { token: tok, raw: '{"verdict":"affected"}', headers: { 'content-type': 'text/plain' } })).status).toBe(415);
    expect((await w.call('POST', path, { token: tok, raw: '{', headers: { 'content-type': 'application/json' } })).status).toBe(400);
    expect(w.workflows.signals).toEqual([]);
    expect(await w.audit.list(T)).toEqual([]);
  });

  it('rejects transitions the state machine does not allow (409)', async () => {
    w = await startWorld();
    const r = await w.call('POST', `/v1/findings/${enc(w.seeded['platFixed']!.id)}/verdict`, { token: asRole('security-admin'), body: { verdict: 'affected' } });
    expect(r.status).toBe(409);
    expect(r.json.details).toEqual({ from: 'FIXED', to: 'AFFECTED' });
  });

  it('team-owners cannot act on other teams, even with an extra viewer role', async () => {
    w = await startWorld();
    const tok = tokenFor({ roles: ['team-owner', 'viewer'], teams: ['platform'] });
    const r = await w.call('POST', `/v1/findings/${enc(w.seeded['payHuman']!.id)}/verdict`, { token: tok, body: { verdict: 'affected' } });
    expect(r.status).toBe(403);
    const r2 = await w.call('POST', `/v1/findings/${enc(w.seeded['payHuman']!.id)}/verdict`, { token: asRole('team-owner', ['platform']), body: { verdict: 'affected' } });
    expect(r2.status).toBe(404);
    expect(w.workflows.signals).toEqual([]);
  });

  it('reports 409 when the lifecycle workflow is not running, and audits nothing', async () => {
    w = await startWorld({ startWorkflows: false });
    const r = await w.call('POST', `/v1/findings/${enc(w.seeded['payHuman']!.id)}/verdict`, { token: asRole('security-admin'), body: { verdict: 'affected' } });
    expect(r.status).toBe(409);
    expect(await w.audit.list(T)).toEqual([]);
  });

  it('returns 500 without details when Temporal fails', async () => {
    w = await startWorld({ deps: { workflows: new InMemoryWorkflowSignaler({ failWith: new Error('connection refused to temporal:7233') }) } });
    const r = await w.call('POST', `/v1/findings/${enc(w.seeded['payHuman']!.id)}/verdict`, { token: asRole('security-admin'), body: { verdict: 'affected' } });
    expect(r.status).toBe(500);
    expect(r.json).toEqual({ error: 'internal error' });
    expect(JSON.stringify(w.logger.lines)).not.toContain('temporal:7233');
  });

  it('404 for unknown findings', async () => {
    w = await startWorld();
    expect((await w.call('POST', '/v1/findings/nope/verdict', { token: asRole('security-admin'), body: { verdict: 'affected' } })).status).toBe(404);
  });
});

describe('POST /v1/findings/:id/assign', () => {
  it('self-assigns through the assign signal', async () => {
    w = await startWorld();
    const f = w.seeded['payAffected']!;
    const r = await w.call('POST', `/v1/findings/${enc(f.id)}/assign`, { token: asRole('team-owner', ['payments']) });
    expect(r.status).toBe(202);
    expect(w.workflows.signals).toEqual([{ workflowId: workflowIds.lifecycle(f.id), signal: 'assign', arg: { actorRef: r.json.assigneeRef } }]);
    expect((await w.audit.list(T)).map((e) => e.action)).toEqual(['finding.assign.requested']);
  });

  it('refuses closed findings', async () => {
    w = await startWorld();
    expect((await w.call('POST', `/v1/findings/${enc(w.seeded['platFixed']!.id)}/assign`, { token: asRole('security-admin') })).status).toBe(409);
  });
});

describe('countFixable (local stand-in for @cvecatcher/watch)', () => {
  it('counts open findings with a known fix', () => {
    expect(countFixable([finding('x', { state: 'FIX_AVAILABLE' }), finding('y', { state: 'AFFECTED' }), finding('z', { state: 'FIXED' })])).toBe(1);
  });
});
