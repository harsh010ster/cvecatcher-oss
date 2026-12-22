/**
 * WP-116 POST /v1/feedback with kind "suggestion" (a feature request or a problem report), through the real
 * router/RBAC/audit pipeline and @cvecatcher/telemetry's own validation and redaction (InMemoryTelemetryStore runs the
 * same validateFeedback as PgTelemetryStore).
 */
import { createHmac } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FakeEventSink, T } from '@cvecatcher/contracts/fakes';
import { InMemoryTelemetryStore } from '@cvecatcher/telemetry';
import { Router } from '../src/router.js';
import { feedbackRoutes } from '../src/routes/feedback.js';
import { createApiServer, ROUTES } from '../src/server.js';
import { startWorld, tokenFor, type World } from './helpers.js';

const actor = (id: string) => createHmac('sha256', 'pepper-pepper-pepper-pepper-pepper-00').update(id).digest('hex').slice(0, 32);

let world: World;
const servers: Server[] = [];
beforeAll(async () => { world = await startWorld(); });
afterAll(async () => {
  for (const s of servers) await new Promise<void>((r) => s.close(() => r()));
  await world.close();
});

async function serve() {
  const store = new InMemoryTelemetryStore();
  const sink = new FakeEventSink();
  const router = new Router([...ROUTES, ...feedbackRoutes({ store, sink, actor })]);
  const server = createApiServer(world.deps, router);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  servers.push(server);
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const post = async (body: unknown) => {
    const res = await fetch(`${base}/v1/feedback`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${tokenFor()}` },
      body: JSON.stringify(body),
    });
    return { status: res.status, json: (await res.json()) as Record<string, unknown> };
  };
  return { store, sink, post };
}
const flush = () => new Promise((r) => setImmediate(r));

describe('POST /v1/feedback: suggestions', () => {
  it('stores a feature request with its topic and redacted text; the event carries enumerations only', async () => {
    const { store, sink, post } = await serve();
    const r = await post({ kind: 'suggestion', topic: 'feature', text: 'GitLab support, ping jane@acme.io\nor ghp_abcdefghijklmnopqrstuv', surface: 'settings' });
    expect(r).toEqual({ status: 201, json: { ok: true, kind: 'suggestion', topic: 'feature' } });
    expect(store.feedback).toHaveLength(1);
    const row = store.feedback[0]!;
    expect(row).toMatchObject({ tenantId: T, kind: 'suggestion', topic: 'feature', text: 'GitLab support, ping [email] or [secret]' });
    expect(row.actor).toMatch(/^[a-f0-9]{32}$/);
    await flush();
    expect(sink.events).toEqual([{ name: 'feedback_given', tenantId: T, actor: row.actor, at: row.at, props: { kind: 'suggestion', topic: 'feature', surface: 'settings' } }]);
    expect(JSON.stringify(sink.events)).not.toMatch(/GitLab|jane|ghp_/);
  });

  it('stores a problem report; the audit event names kind and topic, never the text', async () => {
    const { store, post } = await serve();
    const before = (await world.audit.list(T)).length;
    expect((await post({ kind: 'suggestion', topic: 'problem', text: 'the scan of /srv/zebracorp/app never finishes' })).status).toBe(201);
    expect(store.feedback[0]).toMatchObject({ kind: 'suggestion', topic: 'problem', text: 'the scan of [path] never finishes' });
    const ev = (await world.audit.list(T)).slice(before);
    expect(ev.map((e) => e.action)).toEqual(['feedback.given']);
    expect(ev[0]!.data).toMatchObject({ kind: 'suggestion', topic: 'problem' });
    expect(JSON.stringify(ev)).not.toMatch(/never finishes|zebracorp/);
  });

  it('rejects malformed suggestions with 400 and stores nothing', async () => {
    const { store, post } = await serve();
    const bad: unknown[] = [
      { kind: 'suggestion', text: 'no topic' },
      { kind: 'suggestion', topic: 'idea', text: 'x' },
      { kind: 'suggestion', topic: 'feature' },
      { kind: 'suggestion', topic: 'feature', text: '   ' },
      { kind: 'suggestion', topic: 'feature', text: 'x'.repeat(5000) },
      { kind: 'suggestion', topic: 'feature', text: 'x', rating: 1 },
      { kind: 'suggestion', topic: 'feature', text: 'x', advisoryId: 'CVE-2021-44228' },
      { kind: 'suggestion', topic: 'feature', text: 'x', ecosystem: 'npm' },
      { kind: 'suggestion', topic: 'feature', text: 'x', repo: 'acme/secret' },
      { kind: 'suggestion', topic: 'feature', text: 'x', surface: 'homepage' },
      { kind: 'comment', topic: 'feature', text: 'x' },
      { kind: 'suggestion', topic: 'feature', text: 42 },
    ];
    for (const b of bad) expect((await post(b)).status, JSON.stringify(b).slice(0, 80)).toBe(400);
    expect(store.feedback).toEqual([]);
  });

  it('caps a long suggestion at 280 characters after redaction', async () => {
    const { store, post } = await serve();
    expect((await post({ kind: 'suggestion', topic: 'feature', text: 'a'.repeat(900) })).status).toBe(201);
    expect(store.feedback[0]!.text).toHaveLength(280);
  });
});
