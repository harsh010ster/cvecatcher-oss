/**
 * WP-106 POST /v1/feedback through the real router/RBAC/audit pipeline. The store is an in-memory stand-in with the
 * same contract as @cvecatcher/telemetry's PgTelemetryStore (rejects invalid entries with `invalid: true`).
 */
import { createHmac } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FeedbackEntry } from '@cvecatcher/contracts';
import { FakeEventSink, T } from '@cvecatcher/contracts/fakes';
import { Router } from '../src/router.js';
import { feedbackRoutes, type FeedbackRouteOptions, type FeedbackStore } from '../src/routes/feedback.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { asRole, startWorld, tokenFor, type World } from './helpers.js';

const actor = (id: string) => createHmac('sha256', 'pepper-pepper-pepper-pepper-pepper-00').update(id).digest('hex').slice(0, 32);

class MemoryFeedbackStore implements FeedbackStore {
  readonly rows: FeedbackEntry[] = [];
  async insertFeedback(e: FeedbackEntry) {
    if (e.text && e.text.includes('<invalid>')) throw Object.assign(new Error('invalid feedback: text'), { invalid: true });
    this.rows.push(e);
    return e;
  }
}

let world: World;
const servers: Server[] = [];
beforeAll(async () => { world = await startWorld(); });
afterAll(async () => {
  for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
  await world.close();
});

async function serve(opts: Partial<FeedbackRouteOptions> = {}) {
  const store = new MemoryFeedbackStore();
  const sink = new FakeEventSink();
  const router = new Router([...ROUTES, ...feedbackRoutes({ store, sink, actor, ...opts })]);
  const server = createApiServer(world.deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const post = async (body: unknown, token: string | null = tokenFor()) => {
    const res = await fetch(`${base}/v1/feedback`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  return { store, sink, post };
}
const flush = () => new Promise((r) => setImmediate(r));

describe('POST /v1/feedback', () => {
  it('stores "this finding is wrong" with the advisory id, ecosystem and reason under a pseudonymous actor', async () => {
    const { store, sink, post } = await serve();
    const r = await post({ kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', reason: 'already-fixed', surface: 'finding' });
    expect(r).toEqual({ status: 201, json: { ok: true, kind: 'finding-wrong' } });
    expect(store.rows).toHaveLength(1);
    const row = store.rows[0]!;
    expect(row).toMatchObject({ tenantId: T, kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9', ecosystem: 'npm', reason: 'already-fixed' });
    expect(row.actor).toMatch(/^[a-f0-9]{32}$/);
    expect(JSON.stringify(row)).not.toContain('user-123');
    await flush();
    expect(sink.events).toEqual([{ name: 'finding_reported_wrong', tenantId: T, actor: row.actor, at: row.at, props: { kind: 'finding-wrong', reason: 'already-fixed', ecosystem: 'npm', surface: 'finding' } }]);
  });

  it('writes an audit event without the text or advisory id', async () => {
    const { post } = await serve();
    const before = (await world.audit.list(T)).length;
    expect((await post({ kind: 'comment', text: 'love it, but GHSA-xxxx confused me' })).status).toBe(201);
    const ev = (await world.audit.list(T)).slice(before);
    expect(ev.map((e) => e.action)).toEqual(['feedback.given']);
    expect(JSON.stringify(ev)).not.toMatch(/love it|GHSA/);
  });

  it('accepts a thumbs up/down with an optional comment', async () => {
    const { store, sink, post } = await serve();
    expect((await post({ kind: 'thumbs', rating: -1, text: 'too many alerts', surface: 'report' })).status).toBe(201);
    expect(store.rows[0]).toMatchObject({ kind: 'thumbs', rating: -1, text: 'too many alerts' });
    await flush();
    expect(sink.events[0]).toMatchObject({ name: 'feedback_given', props: { kind: 'thumbs', rating: 'down', surface: 'report' } });
  });

  it('rejects malformed feedback with 400 and stores nothing', async () => {
    const { store, post } = await serve();
    const bad: unknown[] = [
      { kind: 'finding-wrong', advisoryId: 'GHSA-29mw-wpgm-hmr9' },
      { kind: 'finding-wrong', advisoryId: 'node_modules/lodash/index.js', reason: 'other' },
      { kind: 'finding-wrong', advisoryId: 'CVE-2021-44228', reason: 'other', ecosystem: 'javascript' },
      { kind: 'finding-wrong', advisoryId: 'CVE-2021-44228', reason: 'other', repo: 'acme/secret' },
      { kind: 'thumbs', rating: 5 },
      { kind: 'comment', text: '   ' },
      { kind: 'comment', text: 'x'.repeat(5000) },
      { kind: 'comment', text: 'has <invalid>' },
      { kind: 'nps', rating: 9 },
      [],
    ];
    for (const b of bad) expect((await post(b)).status, JSON.stringify(b).slice(0, 80)).toBe(400);
    expect(store.rows).toEqual([]);
  });

  it('is open to every role that reads findings, closed to anonymous callers and platform admins', async () => {
    const { post } = await serve();
    for (const role of ['viewer', 'team-owner', 'security-admin', 'tenant-admin'] as const) {
      expect((await post({ kind: 'thumbs', rating: 1 }, asRole(role, ['payments']))).status, role).toBe(201);
    }
    expect((await post({ kind: 'thumbs', rating: 1 }, null)).status).toBe(401);
    expect((await post({ kind: 'thumbs', rating: 1 }, asRole('platform-admin'))).status).toBe(403);
  });

  it('rate-limits per person', async () => {
    const { post } = await serve({ rateLimit: { max: 2, windowMs: 60_000 } });
    expect((await post({ kind: 'thumbs', rating: 1 })).status).toBe(201);
    expect((await post({ kind: 'thumbs', rating: 1 })).status).toBe(201);
    expect((await post({ kind: 'thumbs', rating: 1 })).status).toBe(429);
    expect((await post({ kind: 'thumbs', rating: 1 }, tokenFor({ sub: 'someone-else' }))).status).toBe(201);
  });

  it('keeps answering when the event sink fails', async () => {
    const { post } = await serve({ sink: { record: () => Promise.reject(new Error('down')) } });
    expect((await post({ kind: 'thumbs', rating: 1 })).status).toBe(201);
  });
});
