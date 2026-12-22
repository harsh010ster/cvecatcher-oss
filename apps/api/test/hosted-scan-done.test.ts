/**
 * The "scan done" e-mail in the composed hosted API. The add routes (by link, which the free scan's
 * "keep watching" uses, and through a connection) and "Try again" record who asked; the hosted job sends one mail to that
 * person when the scan finishes, only after the e-mail opt-in; scheduled scans and failed scans send nothing.
 */
import { afterEach, describe, expect, it } from 'vitest';
import type { TenantContext, TenantId } from '@cvecatcher/contracts';
import { sampleAsset, sampleFinding, sampleFix, sampleTarget } from '@cvecatcher/contracts/fakes';
import { PgScanDoneRequestStore } from '@cvecatcher/notify';
import type { ApiDeps } from '../src/deps.js';
import { ALL_FLAGS_ON, hostedEnv, startHostedWorld, NOW, type HostedWorld } from './hosted-world.js';

let w: HostedWorld | undefined;
afterEach(async () => {
  await w?.close();
  w = undefined;
});

const at = (s: number) => new Date(Date.parse(NOW) + s * 1000).toISOString();

async function world(opts: { optIn?: boolean; env?: Record<string, string> } = {}) {
  w = await startHostedWorld(opts.env ? hostedEnv(opts.env) : undefined);
  // github.com answers the Git probe of an added link (the hosted world only fakes OAuth there).
  const inner = w.external.request.bind(w.external);
  w.external.request = async (req) => {
    const u = new URL(req.url);
    if (u.host === 'github.com' && u.pathname.endsWith('/info/refs')) return { status: 200, headers: { 'content-type': 'application/x-git-upload-pack-advertisement' }, body: new Uint8Array() };
    return inner(req);
  };
  const s = await w.signIn('github');
  if (opts.optIn !== false) expect((await w.call('PUT', '/v1/email-consent', { cookie: s.cookie, headers: s.csrf, body: { optedIn: true } })).status).toBe(200);
  const ctx: TenantContext = { tenantId: String(s.me.json.tenantId) as TenantId, region: 'eu', logger: w.logger };
  const userId = String(s.me.json.user.id);
  const requests = new PgScanDoneRequestStore(w.db);
  const deps = w.api.deps as ApiDeps;
  const finish = async (targetId: string, stage: 'done' | 'failed', secs: number) =>
    deps.scanProgress!.put(ctx, { targetId, stage, updatedAt: at(secs), ...(stage === 'done' ? { packages: 42 } : { reason: 'The scan stopped before it finished.' }) });
  const scanMails = () => w!.external.emails.filter((m) => m.subject.startsWith('Scan of '));
  return { w, s, ctx, userId, requests, finish, scanMails };
}

describe('scan-done e-mail (hosted)', () => {
  it('adding by link records the person; the finished first scan sends them one mail; later scheduled scans send nothing', async () => {
    const { w, s, userId, requests, finish, scanMails } = await world();
    const r = await w.call('POST', '/v1/repos/url', { cookie: s.cookie, headers: s.csrf, body: { gitUrl: 'https://github.com/acme/webshop' } });
    expect(r.status, r.text).toBe(201);
    const id = String(r.json.added[0].id);
    expect(await requests.pending(10)).toMatchObject([{ targetId: id, userId, reason: 'added', requestedAt: NOW }]);

    expect(await w.api.jobs.scanDoneSweep()).toMatchObject({ checked: 1, sent: 0 }); // still scanning
    await finish(id, 'done', 120);
    w.clock.set(at(300));
    expect(await w.api.jobs.scanDoneSweep()).toMatchObject({ checked: 1, sent: 1 });
    const mails = scanMails();
    expect(mails.map((m) => m.subject)).toEqual(['Scan of acme/webshop done: no known vulnerabilities in 42 packages']);
    expect(mails[0]!.text).toContain(`https://app.cvecatcher.example/repos/${id}`);
    expect(mails[0]!.text).toMatch(/Unsubscribe: https:\/\//);

    // A scheduled re-scan later: no request, no mail.
    await finish(id, 'done', 90_000);
    w.clock.set(at(90_300));
    await w.api.jobs.scanDoneSweep();
    expect(scanMails()).toHaveLength(1);
  });

  it('"Try again" records the person who pressed it; a failed scan sends nothing', async () => {
    const { w, s, ctx, userId, requests, finish, scanMails } = await world();
    const T1 = 'repo-0000000000b1';
    await w.api.modules.repoTargets.upsert(ctx, { ...sampleTarget({ tenantId: ctx.tenantId }), id: T1, ref: 'acme/api' });
    await finish(T1, 'failed', -3600);
    expect((await w.call('POST', `/v1/scans/${T1}/retry`, { cookie: s.cookie, headers: s.csrf })).status).toBe(202);
    expect(await requests.pending(10)).toMatchObject([{ targetId: T1, userId, reason: 'retry' }]);

    // The retry fails too: nothing is sent and the request closes.
    await finish(T1, 'failed', 60);
    w.clock.set(at(60 + 31 * 60));
    expect(await w.api.jobs.scanDoneSweep()).toMatchObject({ sent: 0, dropped: 1 });
    expect(await requests.pending(10)).toEqual([]);

    // Pressed again, and this time it finishes.
    expect((await w.call('POST', `/v1/scans/${T1}/retry`, { cookie: s.cookie, headers: s.csrf })).status).toBe(202);
    await finish(T1, 'done', 60 + 33 * 60);
    w.clock.set(at(60 + 40 * 60));
    await w.api.jobs.scanDoneSweep();
    expect(scanMails().map((m) => m.subject)).toEqual(['Scan of acme/api done: no known vulnerabilities in 42 packages']);
  });

  it('without the e-mail opt-in nothing is sent', async () => {
    const { w, s, finish, scanMails } = await world({ optIn: false });
    const r = await w.call('POST', '/v1/repos/url', { cookie: s.cookie, headers: s.csrf, body: { gitUrl: 'https://github.com/acme/webshop' } });
    expect(r.status, r.text).toBe(201);
    await finish(String(r.json.added[0].id), 'done', 120);
    w.clock.set(at(300));
    expect(await w.api.jobs.scanDoneSweep()).toMatchObject({ sent: 0, dropped: 1 });
    expect(scanMails()).toEqual([]);
  });

  it('adding through a connection (POST /v1/repos) records the person; problems and fixes are counted like the report tiles', async () => {
    const { w, s, ctx, userId, requests, finish, scanMails } = await world({ env: ALL_FLAGS_ON });
    const c = await w.call('POST', '/v1/connections', { cookie: s.cookie, headers: s.csrf, body: { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001' } });
    expect(c.status, c.text).toBe(201);
    const add = await w.call('POST', '/v1/repos', { cookie: s.cookie, headers: s.csrf, body: { connectionId: c.json.connection.id, fullName: 'acme-group/payments' } });
    expect(add.status, add.text).toBe(201);
    const id = String(add.json.added[0].id);
    expect(await requests.pending(10)).toMatchObject([{ targetId: id, userId, reason: 'added' }]);

    // Three open problems in this repository (two with a fix), one already fixed, one in another repository.
    const deps = w.api.deps as ApiDeps;
    const finding = (name: string, targetId: string, over: Parameters<typeof sampleFinding>[2] = {}) => {
      const f = sampleFinding(sampleAsset(name, '1.0.0', 'npm', { location: { targetId, manifestPath: 'package.json', direct: true } }), undefined, over);
      return { ...f, tenantId: ctx.tenantId, asset: { ...f.asset, tenantId: ctx.tenantId } };
    };
    await deps.findings.upsert(ctx, finding('a', id, { fix: sampleFix() }));
    await deps.findings.upsert(ctx, finding('b', id, { fix: sampleFix() }));
    await deps.findings.upsert(ctx, finding('c', id));
    await deps.findings.upsert(ctx, finding('d', id, { state: 'FIXED' }));
    await deps.findings.upsert(ctx, finding('e', 'repo-0000000000ff', { fix: sampleFix() }));

    await finish(id, 'done', 120);
    w.clock.set(at(300));
    await w.api.jobs.scanDoneSweep();
    expect(scanMails().map((m) => m.subject)).toEqual(['Scan of acme-group/payments done: 3 problems, 2 with a fix']);
  });
});
