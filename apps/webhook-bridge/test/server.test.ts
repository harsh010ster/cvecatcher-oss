import { afterEach, describe, expect, it } from 'vitest';
import type { AddressInfo } from 'node:net';
import { request, type Server } from 'node:http';
import { T } from '@cvecatcher/contracts/fakes';
import { ConfigTenantRouting, findingBelongsTo } from '../src/routing.js';
import { TemporalClientGateway } from '../src/temporal.js';
import { FINDING, githubRequest, installation, MARKER, repo, setup } from './helpers.js';

let server: Server | undefined;
afterEach(async () => {
  await new Promise<void>((r) => (server ? server.close(() => r()) : r()));
  server = undefined;
});

async function listen(s: Server): Promise<number> {
  server = s;
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
  return (s.address() as AddressInfo).port;
}

function post(port: number, path: string, headers: Record<string, string | undefined>, body: Buffer, method = 'POST'): Promise<{ status: number; body: unknown }> {
  return new Promise((resolve, reject) => {
    const clean = Object.fromEntries(Object.entries(headers).filter(([, v]) => v !== undefined)) as Record<string, string>;
    const req = request({ host: '127.0.0.1', port, path, method, headers: { ...clean, 'content-length': String(body.length) } }, (res) => {
      const chunks: Buffer[] = [];
      res.on('data', (c: Buffer) => chunks.push(c));
      res.on('end', () => resolve({ status: res.statusCode ?? 0, body: JSON.parse(Buffer.concat(chunks).toString() || '{}') }));
    });
    req.on('error', reject);
    req.end(body);
  });
}

describe('node:http server (loopback only)', () => {
  it('delivers a signed GitHub webhook end to end', async () => {
    const { bridge, gateway } = await setup();
    const port = await listen(bridge.createServer());
    const r = githubRequest('pull_request', { action: 'closed', installation: installation(), repository: repo, pull_request: { number: 7, merged: true, body: MARKER } });
    const res = await post(port, '/webhooks/github?x=1', r.headers, r.rawBody);
    expect(res).toEqual({ status: 200, body: { ok: true, signals: 1, notRunning: 0, started: 0 } });
    expect(gateway.signals[0]?.workflowId).toBe(`remediation:${FINDING.id}`);
  });

  it('answers 404 for unknown paths, 405 for wrong methods, 413 for oversized bodies and serves /healthz', async () => {
    const { bridge } = await setup();
    const port = await listen(bridge.createServer({ maxBodyBytes: 1024 }));
    expect((await post(port, '/nope', {}, Buffer.from('{}'))).status).toBe(404);
    expect((await post(port, '/webhooks/github', {}, Buffer.alloc(0), 'GET')).status).toBe(405);
    expect((await post(port, '/webhooks/github', {}, Buffer.alloc(2048, 'a'))).status).toBe(413);
    expect((await post(port, '/healthz', {}, Buffer.alloc(0), 'GET')).status).toBe(200);
  });

  it('does not mount sources whose secret is missing', async () => {
    const { bridge } = await setup({ extra: { secrets: { githubWebhookSecret: 'x' } } });
    expect((await bridge.dispatch({ method: 'POST', path: '/webhooks/slack/interactions', headers: {}, rawBody: Buffer.alloc(0) })).status).toBe(404);
  });
});

describe('ConfigTenantRouting', () => {
  it('maps installations and Slack teams to tenants', async () => {
    const r = new ConfigTenantRouting({ tenants: { [T]: { region: 'eu', githubInstallations: ['1'], slackTeams: ['TA'] } } });
    expect(await r.tenantForGitHubInstallation('1')).toBe(T);
    expect(await r.tenantForGitHubInstallation('2')).toBeNull();
    expect(await r.tenantForSlackTeam('TA')).toBe(T);
    expect(await r.tenantForSlackTeam('constructor')).toBeNull();
    expect(await r.region(T)).toBe('eu');
    expect(await r.region('toString')).toBeNull();
    expect(await r.installationId(T)).toBe('1');
  });
  it('refuses an id mapped to two tenants', () => {
    expect(() => new ConfigTenantRouting({ tenants: { a: { region: 'eu', slackTeams: ['X'] }, b: { region: 'us', slackTeams: ['X'] } } })).toThrow(/two tenants/);
  });
  it('checks finding ownership by prefix', () => {
    expect(findingBelongsTo(FINDING.id, T)).toBe(true);
    expect(findingBelongsTo(FINDING.id, 't-acm')).toBe(false);
    expect(findingBelongsTo(`finding:${T}|`, T)).toBe(false);
  });
});

describe('TemporalClientGateway', () => {
  const named = (name: string) => Object.assign(new Error(name), { name });
  it('signals and starts through the tenant client and maps not-found / already-started', async () => {
    const calls: string[] = [];
    const gw = new TemporalClientGateway(async (tenantId) => ({
      workflow: {
        getHandle: (id: string) => ({
          signal: async (name: string) => {
            calls.push(`${tenantId} signal ${id} ${name}`);
            if (id === 'gone') throw named('WorkflowNotFoundError');
            if (id === 'boom') throw new Error('unavailable');
          },
        }),
        start: async (type: string, o: { workflowId: string }) => {
          calls.push(`${tenantId} start ${type} ${o.workflowId}`);
          if (o.workflowId === 'dup') throw named('WorkflowExecutionAlreadyStartedError');
        },
      },
    }));
    expect(await gw.signal(T, { workflowId: 'w', signalName: 's', arg: {} })).toBe('delivered');
    expect(await gw.signal(T, { workflowId: 'gone', signalName: 's', arg: {} })).toBe('not_found');
    await expect(gw.signal(T, { workflowId: 'boom', signalName: 's', arg: {} })).rejects.toThrow('unavailable');
    expect(await gw.start(T, { workflowType: 'inventoryWorkflow', workflowId: 'i', taskQueue: 'q', args: [] })).toBe('started');
    expect(await gw.start(T, { workflowType: 'inventoryWorkflow', workflowId: 'dup', taskQueue: 'q', args: [] })).toBe('already_started');
    expect(calls[0]).toBe(`${T} signal w s`);
  });
});
