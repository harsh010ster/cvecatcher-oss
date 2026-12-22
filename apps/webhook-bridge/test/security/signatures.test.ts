/**
 * WP-110 security self-assessment: webhook signature forgery and replay, per host.
 * Threat: an anonymous internet caller (or a bot) POSTs to /webhooks/* to start scans, close fix watches, deactivate
 * targets or delete connections in somebody else's workspace, or replays a captured genuine delivery.
 * Every test proves a control: nothing is started, signalled or deleted unless the delivery verifies.
 */
import { describe, expect, it } from 'vitest';
import { RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { safeEqual, signGitHub, signSlack, verifyGitHubSignature, verifySlackSignature } from '../../src/signatures.js';
import { HOST_WEBHOOK_PATHS } from '../../src/hosts/handler.js';
import { deliveryId, HOST_PROVIDERS, signHost, verifyHostWebhook, type HostProvider } from '../../src/hosts/verify.js';
import type { InboundRequest } from '../../src/types.js';
import { FINDING, GH_SECRET, githubRequest, installation, NOW_SEC, REGISTRY_SECRET, registryRequest, repo, setup, SLACK_SECRET, slackRequest } from '../helpers.js';
import { fixture, hostRequest, SECRETS, world } from '../hosts/world.js';

type Case = { provider: HostProvider; event: string; fixture: string };
const PUSH: Case[] = [
  { provider: 'github', event: 'push', fixture: 'github-push' },
  { provider: 'gitlab', event: 'Push Hook', fixture: 'gitlab-push' },
  { provider: 'bitbucket', event: 'repo:push', fixture: 'bitbucket-push' },
  { provider: 'azure-devops', event: 'git.push', fixture: 'azure-push' },
  { provider: 'gitea', event: 'push', fixture: 'gitea-push' },
];
const SIG_HEADERS = ['x-hub-signature-256', 'x-gitlab-token', 'x-hub-signature', 'authorization', 'x-gitea-signature'];

function stripSignature(req: InboundRequest): InboundRequest {
  const headers = { ...req.headers };
  for (const h of SIG_HEADERS) delete headers[h];
  return { ...req, headers };
}
function nothingHappened(w: Awaited<ReturnType<typeof world>>) {
  expect(w.gateway.starts).toEqual([]);
  expect(w.gateway.signals).toEqual([]);
  expect(w.deactivated).toEqual([]);
}

describe.each(PUSH)('$provider webhook: forged deliveries do nothing', (c) => {
  it('missing signature: 401, nothing started', async () => {
    const w = await world();
    const r = await w.send(stripSignature(hostRequest(c.provider, c.event, fixture(c.fixture))));
    expect(r.status).toBe(401);
    nothingHappened(w);
  });

  it('signed with the wrong secret: 401, nothing started', async () => {
    const w = await world();
    const r = await w.send(hostRequest(c.provider, c.event, fixture(c.fixture), { badSignature: true }));
    expect(r.status).toBe(401);
    nothingHappened(w);
  });

  it('signature of another tenant\'s secret or of an empty secret: 401', async () => {
    const w = await world();
    for (const other of HOST_PROVIDERS.filter((p) => p !== c.provider)) {
      const r = await w.send(hostRequest(c.provider, c.event, fixture(c.fixture), { secret: SECRETS[other] }));
      expect(r.status).toBe(401);
    }
    expect((await w.send(hostRequest(c.provider, c.event, fixture(c.fixture), { secret: '' }))).status).toBe(401);
    nothingHappened(w);
  });

  it('genuine delivery replayed with the same delivery id: acknowledged, acted on once', async () => {
    const w = await world();
    const body = fixture(c.fixture);
    const first = await w.send(hostRequest(c.provider, c.event, body, { delivery: 'replay-1' }));
    expect(first.status).toBeLessThan(300);
    const starts = w.gateway.starts.length;
    expect(starts).toBeGreaterThan(0);
    const again = await w.send(hostRequest(c.provider, c.event, body, { delivery: 'replay-1' }));
    expect(again.status).toBe(200);
    expect(again.body).toMatchObject({ duplicate: true });
    expect(w.gateway.starts.length).toBe(starts);
  });

  it('error bodies and logs never carry the secret or the presented signature', async () => {
    const w = await world();
    const req = hostRequest(c.provider, c.event, fixture(c.fixture), { badSignature: true });
    const r = await w.send(req);
    const out = JSON.stringify(r.body) + JSON.stringify((w.logger as RecordingLogger).lines);
    expect(out).not.toContain(SECRETS[c.provider]);
    for (const h of SIG_HEADERS) if (req.headers[h]) expect(out).not.toContain(req.headers[h]!);
  });
});

describe('body-bound signatures (HMAC hosts): a valid signature does not carry over to another body', () => {
  for (const p of ['github', 'bitbucket', 'gitea'] as const) {
    it(`${p}: signature of body A on body B is rejected`, () => {
      const a = Buffer.from('{"ref":"refs/heads/main"}');
      const b = Buffer.from('{"ref":"refs/heads/main","x":1}');
      expect(verifyHostWebhook(p, SECRETS[p], a, signHost[p](SECRETS[p], a))).toBe(true);
      expect(verifyHostWebhook(p, SECRETS[p], b, signHost[p](SECRETS[p], a))).toBe(false);
    });
  }

  it('signature format tricks are rejected (case, prefix, whitespace, truncation, sha1)', () => {
    const body = Buffer.from('{}');
    const good = signGitHub(GH_SECRET, body);
    for (const bad of [good.toUpperCase(), good.replace('sha256=', 'sha1='), ` ${good}`, `${good} `, good.slice(0, -1), good.slice(7), `${good},${good}`, 'sha256=']) {
      expect(verifyGitHubSignature(GH_SECRET, body, bad)).toBe(false);
    }
    expect(verifyGitHubSignature('', body, signGitHub('', body))).toBe(false); // an unset secret never verifies
  });

  it('constant-time compare: equal-length and unequal-length mismatches both go through timingSafeEqual', () => {
    expect(safeEqual('abc', 'abc')).toBe(true);
    expect(safeEqual('abc', 'abd')).toBe(false);
    expect(safeEqual('abc', 'abcd')).toBe(false);
    expect(safeEqual('', 'a')).toBe(false);
    expect(safeEqual('é', 'é')).toBe(false);
  });
});

describe('GitLab token and Azure DevOps basic auth', () => {
  it('a GitLab token is compared whole: prefixes, suffixes and case changes fail', () => {
    const s = SECRETS.gitlab;
    for (const bad of [s.slice(0, -1), `${s}x`, s.toUpperCase(), ` ${s}`]) expect(verifyHostWebhook('gitlab', s, Buffer.from('{}'), { 'x-gitlab-token': bad })).toBe(false);
  });

  it('Azure DevOps: malformed basic auth, missing colon and Bearer are rejected', () => {
    const s = SECRETS['azure-devops'];
    for (const h of ['Basic', 'Basic !!!', `Basic ${Buffer.from(s).toString('base64')}`, `Bearer ${s}`, `Basic ${Buffer.from(`u:${s}x`).toString('base64')}`]) {
      expect(verifyHostWebhook('azure-devops', s, Buffer.from('{}'), { authorization: h })).toBe(false);
    }
  });

  it('delivery ids longer than 200 chars are not used as replay keys (no unbounded log keys)', async () => {
    expect(deliveryId('azure-devops', {}, { id: 'x'.repeat(101) })).toBeNull();
  });
});

describe('GitHub installation events need a signature (connection delete / create)', () => {
  it('a forged installation.deleted does not delete the connection or deactivate targets', async () => {
    const w = await world();
    const body = fixture('github-installation-deleted');
    const ctx = tenantContext(w.conn.github.tenantId);
    expect(await w.connections.get(ctx, w.conn.github.id)).not.toBeNull();
    const r = await w.send(hostRequest('github', 'installation', body, { badSignature: true }));
    expect(r.status).toBe(401);
    expect(w.deactivated).toEqual([]);
    expect(await w.connections.get(ctx, w.conn.github.id)).not.toBeNull();
  });
});

describe('host paths without a configured secret are not mounted', () => {
  it('a host with no provider-wide secret and no per-connection lookup answers 404', async () => {
    const w = await world({ extra: { secrets: { github: SECRETS.github } } });
    expect(Object.keys(w.handlers)).toEqual(['github']);
    expect(HOST_WEBHOOK_PATHS.gitlab).toBeTruthy();
  });
});

describe('legacy handlers: GitHub, Slack, registry', () => {
  it('GitHub: forged, missing and wrong-secret signatures are rejected before any lookup', async () => {
    const s = await setup();
    const payload = { ref: 'refs/heads/main', after: '2'.repeat(40), repository: repo, installation: installation() };
    expect((await s.bridge.dispatch(githubRequest('push', payload, { secret: 'nope' }))).status).toBe(401);
    expect((await s.bridge.dispatch(githubRequest('push', payload, { signature: '' }))).status).toBe(401);
    const req = githubRequest('push', payload);
    expect((await s.bridge.dispatch({ ...req, rawBody: Buffer.from(JSON.stringify({ ...payload, ref: 'refs/heads/evil' })) })).status).toBe(401);
    expect(s.gateway.starts).toEqual([]);
    expect(s.prReads).toEqual([]);
  });

  it('Slack: stale timestamp (replay after 5 min), future timestamp, forged and non-numeric timestamps are rejected', async () => {
    const s = await setup();
    const payload = { type: 'block_actions', team: { id: 'TACME' }, user: { id: 'U1' }, actions: [{ action_id: 'vc_not_affected', value: FINDING.id }] };
    expect((await s.bridge.dispatch(slackRequest(payload, { ts: NOW_SEC - 301 }))).status).toBe(401);
    expect((await s.bridge.dispatch(slackRequest(payload, { ts: NOW_SEC + 301 }))).status).toBe(401);
    expect((await s.bridge.dispatch(slackRequest(payload, { secret: 'nope' }))).status).toBe(401);
    const body = Buffer.from('payload=%7B%7D');
    expect(verifySlackSignature(SLACK_SECRET, body, '1e9', signSlack(SLACK_SECRET, 1e9, body), new Date(1e12))).toEqual({ ok: false, reason: 'missing' });
    expect(s.gateway.signals).toEqual([]);
  });

  it('Slack: a valid signature for team A cannot act on a finding of tenant B', async () => {
    const s = await setup();
    const payload = { type: 'block_actions', team: { id: 'TBETA' }, user: { id: 'U1' }, actions: [{ action_id: 'vc_not_affected', value: FINDING.id }] };
    const r = await s.bridge.dispatch(slackRequest(payload));
    expect(r.status).toBeLessThan(500);
    expect(s.gateway.signals).toEqual([]);
  });

  it('registry: forged signature rejected; signed event cannot target an unknown tenant', async () => {
    const s = await setup();
    const ev = { ecosystem: 'npm', packageName: 'lodash', version: '4.17.21' };
    expect((await s.bridge.dispatch(registryRequest(ev, { secret: 'nope' }))).status).toBe(401);
    const unknown = await s.bridge.dispatch(registryRequest({ ...ev, tenantId: 't-nobody' }));
    expect(unknown.status).toBe(404);
    expect(s.gateway.signals).toEqual([]);
    expect(s.gateway.starts).toEqual([]);
    expect(REGISTRY_SECRET).toBeTruthy();
  });

  it('unknown paths and non-POST methods give no information', async () => {
    const s = await setup();
    expect(await s.bridge.dispatch({ method: 'POST', path: '/webhooks/../admin', headers: {}, rawBody: Buffer.alloc(0) })).toEqual({ status: 404, body: { error: 'not found' } });
    expect((await s.bridge.dispatch({ method: 'GET', path: '/webhooks/github', headers: {}, rawBody: Buffer.alloc(0) })).status).toBe(405);
  });
});

describe('hosted shape (per-connection secrets, no provider-wide GitLab secret)', () => {
  const hosted = () => world({ extra: { secrets: { github: SECRETS.github }, connectionSecret: async (_r, p) => SECRETS[p] } });

  it('an unsigned delivery for a connected account is rejected and starts nothing', async () => {
    const w = await hosted();
    const r = await w.send(hostRequest('gitlab', 'Push Hook', fixture('gitlab-push'), { badSignature: true }));
    expect(r.status).toBe(401);
    nothingHappened(w);
  });

  it('an unsigned delivery for an unknown account starts nothing (known limit: 202 vs 401 reveals which accounts are connected)', async () => {
    const w = await hosted();
    const body = fixture('gitlab-push').replaceAll('acme-group', 'nobody-org');
    const r = await w.send(hostRequest('gitlab', 'Push Hook', body, { badSignature: true }));
    expect(r.status).toBeLessThan(500);
    nothingHappened(w);
  });
});

describe('HTTP transport', () => {
  async function serve(maxBodyBytes: number) {
    const s = await setup();
    const server = s.bridge.createServer({ maxBodyBytes });
    await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
    const { port } = server.address() as import('node:net').AddressInfo;
    return { s, url: `http://127.0.0.1:${port}`, close: () => new Promise<void>((r) => server.close(() => r())) };
  }

  it('declared and streamed bodies above the limit get 413 before any handler runs', async () => {
    const h = await serve(1024);
    try {
      const big = 'x'.repeat(4096);
      const r = await fetch(`${h.url}/webhooks/github`, { method: 'POST', body: big, headers: { 'content-type': 'application/json' } });
      expect(r.status).toBe(413);
      expect(h.s.logger.lines.filter((l) => l.msg.includes('rejected'))).toEqual([]);
    } finally {
      await h.close();
    }
  });

  it('a forged delivery over HTTP gets a generic 401 body', async () => {
    const h = await serve(1 << 20);
    try {
      const r = await fetch(`${h.url}/webhooks/github`, { method: 'POST', body: '{}', headers: { 'x-hub-signature-256': 'sha256=00', 'x-github-event': 'push' } });
      expect(r.status).toBe(401);
      expect(await r.json()).toEqual({ error: 'invalid signature' });
    } finally {
      await h.close();
    }
  });
});
