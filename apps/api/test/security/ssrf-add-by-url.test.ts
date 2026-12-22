/**
 * WP-110 attack tests: SSRF through "add a repository by URL" (POST /v1/repos/url) and "connect a self-managed host"
 * (POST /v1/connections {host}) in the real hosted composition.
 *
 * Threat: a signed-in user of any workspace (trial accounts are free) makes the API server, and later the worker,
 * send requests to loopback, private networks or the cloud metadata service (169.254.169.254 on Hetzner answers plain
 * GETs) by adding a Git URL whose host is an IP literal, an internal name, or a public-looking name that resolves inside.
 *
 * The world mirrors ../hosted-world.ts but with a scripted resolver (DNS) and an outbound HttpClient that records every
 * request, so a test can prove that a refused URL caused no outbound request at all. No network, no Docker.
 *
 * Known limit: the probe and the worker resolve the name again later (DNS rebinding), and the probe follows redirects
 * without checking the next address. See docs/security/README.md.
 */
import { randomBytes } from 'node:crypto';
import type { AddressInfo } from 'node:net';
import type { Server } from 'node:http';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { HttpClient } from '@cvecatcher/contracts';
import { FakeGitHostClient, FakeGitHostRegistry, fixedClock, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, LocalKms, migrate, parseMasterKey, PgPersonalRefStore, PgSecretStore, ScriptedCommandRunner, type Db } from '@cvecatcher/platform-core';
import { CSRF_HEADER, SESSION_COOKIE } from '../../src/auth/cookies.js';
import { parseHostedConfig } from '../../src/config.js';
import { composeHostedApi, type HostedApi } from '../../src/hosted/compose.js';
import { createHostedServer } from '../../src/hosted/http.js';
import { classifyIp } from '../../src/routes/repos.js';
import { ALL_FLAGS_ON, ExternalServices, hostedEnv, MIGRATIONS, NOW, RecordingTemporal } from '../hosted-world.js';

const PUBLIC = '93.184.216.34';
/** DNS for the test: host -> addresses. Unknown names do not resolve. */
const DNS: Record<string, string[]> = {
  'git.example.org': [PUBLIC],
  'inside.example.org': ['10.0.0.5'],
  'meta.example.org': ['169.254.169.254'],
  'meta6.example.org': ['fd00:ec2::254'],
  'mapped.example.org': ['::ffff:127.0.0.1'],
  'nat64.example.org': ['64:ff9b::a9fe:a9fe'],
  'mixed.example.org': [PUBLIC, '192.168.1.10'],
  'loop6.example.org': ['::1'],
  'gitlab.acme-corp.example': ['10.20.30.40'],
};

/** Records every outbound request; answers the smart-HTTP probe for public test hosts like a Git server. */
class RecordingExternal extends ExternalServices implements HttpClient {
  readonly outbound: string[] = [];
  override async request(req: Parameters<HttpClient['request']>[0]): ReturnType<HttpClient['request']> {
    const u = new URL(req.url);
    this.outbound.push(`${req.method} ${u.host}${u.pathname}`);
    if (u.pathname.endsWith('/info/refs') && u.searchParams.get('service') === 'git-upload-pack') {
      return { status: 200, headers: { 'content-type': 'application/x-git-upload-pack-advertisement' }, body: new TextEncoder().encode('001e# service=git-upload-pack\n') };
    }
    if (u.pathname === '/api/v4/user') return { status: 200, headers: { 'content-type': 'application/json' }, body: new TextEncoder().encode('{"id":1}') };
    return super.request(req);
  }
}

let db: Db;
let api: HostedApi;
let server: Server;
let origin = '';
let external: RecordingExternal;
const lookups: string[] = [];
let cookie = '';
let csrf: Record<string, string> = {};

async function call(method: string, path: string, body?: unknown) {
  const headers: Record<string, string> = { cookie, ...csrf };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(origin + path, { method, headers, redirect: 'manual', ...(body !== undefined ? { body: JSON.stringify(body) } : {}) });
  const text = await res.text();
  let json: any = null; // eslint-disable-line @typescript-eslint/no-explicit-any
  try { json = text ? JSON.parse(text) : null; } catch { json = null; }
  return { status: res.status, json, text };
}

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, MIGRATIONS);
  const logger = new RecordingLogger();
  const kms = new LocalKms(db, parseMasterKey(randomBytes(32).toString('base64')), { logger });
  const env = hostedEnv(ALL_FLAGS_ON);
  external = new RecordingExternal();
  api = await composeHostedApi({
    hosted: parseHostedConfig(env), env, tenantId: 't-operator', tenantName: 'operator', db, kms,
    secrets: new PgSecretStore(db, kms),
    personalRefs: new PgPersonalRefStore(db, { kms, pepper: randomBytes(32).toString('base64'), logger }),
    logger, clock: fixedClock(NOW), readinessChecks: { database: async () => true },
    external: {
      http: external, commands: new ScriptedCommandRunner({}), temporal: new RecordingTemporal().temporal,
      overrides: {
        gitHosts: new FakeGitHostRegistry({ gitlab: new FakeGitHostClient('gitlab') }),
        resolveHost: async (h) => { lookups.push(h); return DNS[h] ?? []; },
      },
    },
  });
  server = createHostedServer(api.handler);
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  // sign in through the fake GitHub
  const start = await fetch(`${origin}/v1/auth/github/start?returnTo=/onboarding`, { redirect: 'manual' });
  const login = start.headers.getSetCookie().map((c) => c.split(';')[0]!).find((c) => c.startsWith('__Secure-vc_login='))!;
  const { code, state } = external.oauth.approve(start.headers.get('location')!);
  const cb = await fetch(`${origin}/v1/auth/github/callback?code=${code}&state=${state}`, { headers: { cookie: login }, redirect: 'manual' });
  cookie = cb.headers.getSetCookie().map((c) => c.split(';')[0]!).find((c) => c.startsWith(`${SESSION_COOKIE}=`))!;
  const me = await (await fetch(`${origin}/v1/me`, { headers: { cookie } })).json() as { csrfToken: string };
  csrf = { [CSRF_HEADER]: me.csrfToken };
}, 60_000);

afterAll(async () => {
  await new Promise<void>((r) => server?.close(() => r()));
  await db?.close();
});

const repoCount = async () => ((await call('GET', '/v1/repos')).json?.items ?? []).length as number;

describe('POST /v1/repos/url refuses internal destinations before any outbound request', () => {
  it.each([
    ['https://127.0.0.1/a/b'], ['https://2130706433/a/b'], ['https://0x7f.1/a/b'], ['https://0177.0.0.1/a/b'], ['https://0/a/b'],
    ['https://10.1.2.3/a/b'], ['https://192.168.0.1/a/b'], ['https://100.64.0.1/a/b'], ['https://169.254.169.254/latest/meta-data'], ['https://169.254.170.2/v2/creds'],
    ['https://[::1]/a/b'], ['https://[::ffff:127.0.0.1]/a/b'], ['https://[::ffff:a9fe:a9fe]/a/b'], ['https://[64:ff9b::7f00:1]/a/b'], ['https://[fd00:ec2::254]/a/b'],
    ['https://[fe80::1]/a/b'], ['https://[::]/a/b'], ['https://localhost/a/b'], ['https://git.localhost/a/b'], ['https://metadata.google.internal/a/b'],
    ['https://gitea.local/a/b'], ['https://gitserver/a/b'], ['https://intranet.corp/a/b'],
  ])('%s -> private_network_url', async (gitUrl) => {
    const before = external.outbound.length;
    const r = await call('POST', '/v1/repos/url', { gitUrl });
    expect(r.status, r.text).toBe(400);
    expect(r.json.details?.code ?? r.json.code ?? r.json.error).toMatch(/private_network_url|private or local/);
    expect(external.outbound.length).toBe(before);
  });

  it.each([
    ['inside.example.org'], ['meta.example.org'], ['meta6.example.org'], ['mapped.example.org'], ['nat64.example.org'], ['mixed.example.org'], ['loop6.example.org'],
  ])('a public-looking name resolving inside (%s) is refused; nothing is contacted or stored', async (host) => {
    const before = external.outbound.length;
    const n = await repoCount();
    const r = await call('POST', '/v1/repos/url', { gitUrl: `https://${host}/team/app` });
    expect(r.status, r.text).toBe(400);
    expect(r.text).toMatch(/private_network_url|private or local/);
    expect(lookups).toContain(host);
    expect(external.outbound.length).toBe(before);
    expect(await repoCount()).toBe(n);
  });

  it('a name that does not resolve is refused without contacting anything', async () => {
    const before = external.outbound.length;
    const r = await call('POST', '/v1/repos/url', { gitUrl: 'https://nx.example.org/team/app' });
    expect(r.status).toBe(400);
    expect(external.outbound.length).toBe(before);
  });

  it.each([
    ['file:///etc/passwd'], ['ext::sh -c id'], ['git://git.example.org/a/b'], ['http://git.example.org/a/b'], ['ftp://git.example.org/a/b'],
    ['https://user:ghp_secret@git.example.org/a/b'], ['https://git.example.org/a/b?x=1'], ['https://git.example.org/a/../../etc'], ['https://git.example.org/a/b%00'],
    ['git@git.example.org:team/app.git'] /* ssh needs a deploy key */, ['https://git.example.org/index.html/x.html'], ['  '], [`https://git.example.org/${'a/'.repeat(300)}b`],
  ])('%j is refused as an invalid Git URL', async (gitUrl) => {
    const before = external.outbound.length;
    const r = await call('POST', '/v1/repos/url', { gitUrl });
    expect(r.status, r.text).toBe(400);
    expect(r.text).not.toContain('ghp_secret');
    expect(external.outbound.length).toBe(before);
  });

  it('a public host is probed once at exactly that host and added', async () => {
    const before = external.outbound.length;
    const r = await call('POST', '/v1/repos/url', { gitUrl: 'https://git.example.org/team/app' });
    expect(r.status, r.text).toBe(201);
    expect(external.outbound.slice(before)).toEqual(['GET git.example.org/team/app.git/info/refs']);
  });
});

describe('POST /v1/connections with a self-managed host', () => {
  it.each([['https://127.0.0.1'], ['https://169.254.169.254'], ['https://[::1]'], ['https://localhost'], ['https://gitlab.internal'], ['https://10.0.0.8'], ['http://gitlab.acme.example']])(
    'host %s is refused before the token is sent anywhere',
    async (host) => {
      const before = external.outbound.length;
      const r = await call('POST', '/v1/connections', { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001', host });
      expect(r.status, r.text).toBe(400);
      expect(external.outbound.length).toBe(before);
      expect(r.text).not.toContain('glpat-hostedworld-0001');
    },
  );
});

describe('POST /v1/connections with a public-looking name that resolves inside', () => {
  it.each([['https://inside.example.org'], ['https://meta.example.org'], ['https://meta6.example.org'], ['https://mixed.example.org'], ['https://unknown.example.org']])(
    'host %s is refused before the token is sent anywhere',
    async (host) => {
      const before = external.outbound.length;
      const r = await call('POST', '/v1/connections', { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0002', host });
      expect(r.status, r.text).toBe(400);
      expect(external.outbound.length).toBe(before);
      expect(r.text).not.toContain('glpat-hostedworld-0002');
    },
  );
});

describe('the address classifier used by the add-time check', () => {
  it.each([['::ffff:7f00:1'], ['::ffff:169.254.169.254'], ['64:ff9b::a00:1'], ['::127.0.0.1'], ['fc00::1'], ['fe80::abcd'], ['ff02::1'], ['0.1.2.3'], ['255.255.255.255'], ['198.18.0.1']])(
    '%s is not public',
    (ip) => {
      expect(classifyIp(ip)).not.toBe('public');
    },
  );
});
