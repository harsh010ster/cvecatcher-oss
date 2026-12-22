/**
 * Feature flags end to end on the real hosted composition: every flagged route answers 404 feature_disabled while off
 * and works once switched on (globally or for one workspace), the /v1/me snapshot, and the operator routes with their
 * audit trail.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FEATURE_FLAGS, type TenantId } from '@cvecatcher/contracts';
import { OPERATOR_TENANT, startFlagsWorld, type FlagsWorld } from './flags-world.js';
import type { Res } from './hosted-world.js';

let w: FlagsWorld;
beforeAll(async () => { w = await startFlagsWorld(); }, 60_000);
afterAll(async () => { await w?.close(); });

const disabled = (r: Res, flag: string) => {
  expect(r.status, r.text).toBe(404);
  expect(r.json.details).toEqual({ code: 'feature_disabled', flag });
};
const notDisabled = (r: Res) => {
  expect(r.json?.details?.code, r.text).not.toBe('feature_disabled');
};

async function setWorkspace(flag: string, tenantId: TenantId, enabled: boolean | null) {
  const r = await w.call('PUT', `/v1/admin/flags/${flag}/workspaces/${tenantId}`, { operator: 'admin', body: { enabled } });
  expect(r.status, r.text).toBe(200);
  return r;
}
async function setGlobal(flags: Record<string, boolean>) {
  const r = await w.call('PUT', '/v1/admin/flags', { operator: 'admin', body: { flags } });
  expect(r.status, r.text).toBe(200);
  return r;
}

describe('sign-in methods', () => {
  it('lists only GitHub although Google, GitLab, Microsoft and email are configured', async () => {
    const r = await w.call('GET', '/v1/auth/providers');
    expect(r.json.providers.map((p: { key: string }) => p.key).sort()).toEqual(['github']);
  });

  it('other sign-in methods answer feature_disabled at start, callback, email start and verify', async () => {
    disabled(await w.call('GET', '/v1/auth/microsoft/start'), 'login-microsoft');
    disabled(await w.call('GET', '/v1/auth/google/start'), 'login-google');
    disabled(await w.call('GET', '/v1/auth/google/callback?code=x&state=y'), 'login-google');
    disabled(await w.call('GET', '/v1/auth/gitlab/start?mode=json'), 'login-gitlab');
    disabled(await w.call('GET', '/v1/auth/microsoft/callback?code=x&state=y'), 'login-microsoft');
    disabled(await w.call('POST', '/v1/auth/email/start', { body: { email: 'ada@example.test' } }), 'login-email');
    disabled(await w.call('GET', '/v1/auth/email/verify?token=abc'), 'login-email');
    expect(w.external.emails).toHaveLength(0);
    expect((await w.call('GET', '/v1/auth/github/start')).status).toBe(302);
  });

  it('a login-* flag switched on globally makes the method available', async () => {
    await setGlobal({ 'login-microsoft': true, 'login-email': true, 'login-google': true });
    expect((await w.call('GET', '/v1/auth/providers')).json.providers.map((p: { key: string }) => p.key).sort()).toEqual(['email', 'github', 'google', 'microsoft']);
    expect((await w.call('GET', '/v1/auth/microsoft/start')).status).toBe(302);
    expect((await w.call('GET', '/v1/auth/google/start')).status).toBe(302);
    expect((await w.call('POST', '/v1/auth/email/start', { body: { email: 'ada@example.test' } })).status).toBe(202);
    await setGlobal({ 'login-microsoft': false, 'login-email': false, 'login-google': false });
    disabled(await w.call('GET', '/v1/auth/microsoft/start'), 'login-microsoft');
  });
});

describe('a workspace with the flags off', () => {
  let s: Awaited<ReturnType<FlagsWorld['signIn']>>;
  beforeAll(async () => { s = await w.signIn('github'); });

  it('/v1/me carries the flag snapshot', async () => {
    expect(s.me.json.flags).toEqual(w.config.flagDefaults);
    expect(Object.keys(s.me.json.flags).sort()).toEqual([...FEATURE_FLAGS].sort());
  });

  it('every flagged route answers feature_disabled while off and works once switched on for the workspace', async () => {
    const o = { cookie: s.cookie, headers: s.csrf };
    const cases: { flag: string; call: () => Promise<Res> }[] = [
      { flag: 'comply', call: () => w.call('GET', '/v1/comply/vex', o) },
      { flag: 'comply', call: () => w.call('GET', '/v1/comply/sbom-attestation', o) },
      { flag: 'comply', call: () => w.call('GET', '/v1/comply/cra', o) },
      { flag: 'comply', call: () => w.call('GET', '/v1/comply/audit-export', o) },
      { flag: 'host-gitlab', call: () => w.call('POST', '/v1/connections', { ...o, body: { provider: 'gitlab', auth: 'token', token: 'glpat-rejected-00000' } }) },
      { flag: 'host-bitbucket', call: () => w.call('POST', '/v1/connections', { ...o, body: { provider: 'bitbucket' } }) },
      { flag: 'host-azure-devops', call: () => w.call('POST', '/v1/connections', { ...o, body: { provider: 'azure-devops' } }) },
      { flag: 'host-gitea', call: () => w.call('POST', '/v1/connections', { ...o, body: { provider: 'gitea', host: 'https://gitea.example.test' } }) },
      { flag: 'host-generic', call: () => w.call('POST', '/v1/connections', { ...o, body: { provider: 'generic' } }) },
      { flag: 'host-generic', call: () => w.call('POST', '/v1/repos/url', { ...o, body: { url: 'https://git.example.test/acme/app.git' } }) },
      { flag: 'repo-upload', call: () => w.call('POST', '/v1/repos/upload', { ...o, body: { name: 'app', files: [] } }) },
      { flag: 'auto-fix', call: () => w.call('PUT', '/v1/entitlements', { ...o, body: { entitlements: [{ product: 'detect' }, { product: 'fix' }] } }) },
      { flag: 'comply', call: () => w.call('PUT', '/v1/entitlements', { ...o, body: { entitlements: [{ product: 'detect' }, { product: 'comply' }] } }) },
    ];
    for (const c of cases) disabled(await c.call(), c.flag);
    for (const flag of new Set(cases.map((c) => c.flag))) await setWorkspace(flag, s.tenantId, true);
    for (const c of cases) notDisabled(await c.call());
    for (const flag of new Set(cases.map((c) => c.flag))) await setWorkspace(flag, s.tenantId, null);
    for (const c of cases) disabled(await c.call(), c.flag);
  });

  it('GitHub needs no flag; unflagged routes are untouched', async () => {
    const o = { cookie: s.cookie, headers: s.csrf };
    notDisabled(await w.call('POST', '/v1/connections', { ...o, body: { provider: 'github' } }));
    expect((await w.call('GET', '/v1/findings', o)).status).toBe(200);
    expect((await w.call('PUT', '/v1/entitlements', { ...o, body: { entitlements: [{ product: 'detect' }] } })).status).toBe(200);
  });

  it('a public github.com repository can always be added by link; other links and deploy keys stay gated', async () => {
    const o = { cookie: s.cookie, headers: s.csrf };
    notDisabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'https://github.com/acme/webshop' } }));
    notDisabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'https://github.com/acme/webshop.git' } }));
    disabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'https://github.com.evil.test/acme/webshop' } }), 'host-generic');
    disabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'https://github.com/acme/webshop/../x' } }), 'host-generic');
    disabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'http://github.com/acme/webshop' } }), 'host-generic');
    disabled(await w.call('POST', '/v1/repos/url', { ...o, body: { gitUrl: 'https://github.com/acme/webshop', deployKey: 'k' } }), 'host-generic');
  });

  it('POST /v1/repos is gated by the host of the connection it names', async () => {
    const o = { cookie: s.cookie, headers: s.csrf };
    await setWorkspace('host-gitlab', s.tenantId, true);
    const c = await w.call('POST', '/v1/connections', { ...o, body: { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001' } });
    expect(c.status, c.text).toBe(201);
    const connectionId = c.json.connection.id as string;
    await setWorkspace('host-gitlab', s.tenantId, null);
    disabled(await w.call('POST', '/v1/repos', { ...o, body: { connectionId, fullName: 'acme-group/payments' } }), 'host-gitlab');
    disabled(await w.call('POST', '/v1/repos', { ...o, body: { repos: [{ connectionId, fullName: 'acme-group/payments' }] } }), 'host-gitlab');
    await setWorkspace('host-gitlab', s.tenantId, true);
    const add = await w.call('POST', '/v1/repos', { ...o, body: { connectionId, fullName: 'acme-group/payments' } });
    expect(add.status, add.text).toBeLessThan(300); // the body read by the gate reached the handler intact
    await setWorkspace('host-gitlab', s.tenantId, null);
  });

  it('precedence through the API: a workspace override beats the global value', async () => {
    const o = { cookie: s.cookie, headers: s.csrf };
    await setGlobal({ comply: true });
    notDisabled(await w.call('GET', '/v1/comply/vex', o));
    await setWorkspace('comply', s.tenantId, false);
    disabled(await w.call('GET', '/v1/comply/vex', o), 'comply');
    expect((await w.call('GET', '/v1/me', { cookie: s.cookie })).json.flags.comply).toBe(false);
    await setWorkspace('comply', s.tenantId, null);
    expect((await w.call('GET', '/v1/me', { cookie: s.cookie })).json.flags.comply).toBe(true);
    await setGlobal({ comply: false });
  });
});

describe('operator routes', () => {
  it('are platform-admin only', async () => {
    const s = await w.signIn('github');
    expect((await w.call('GET', '/v1/admin/flags', { cookie: s.cookie })).status).toBe(403);
    expect((await w.call('GET', '/v1/admin/flags', { operator: 'viewer' })).status).toBe(403);
    expect((await w.call('PUT', '/v1/admin/flags', { cookie: s.cookie, headers: s.csrf, body: { flags: { comply: true } } })).status).toBe(403);
    expect((await w.call('PUT', `/v1/admin/flags/comply/workspaces/${s.tenantId}`, { operator: 'viewer', body: { enabled: true } })).status).toBe(403);
    expect((await w.call('GET', '/v1/admin/flags')).status).toBe(401);
  });

  it('GET lists every flag and the change history (pseudonymous actor refs)', async () => {
    const r = await w.call('GET', '/v1/admin/flags', { operator: 'admin' });
    expect(r.status).toBe(200);
    expect(r.json.flags.map((f: { flag: string }) => f.flag)).toEqual([...FEATURE_FLAGS]);
    const comply = r.json.flags.find((f: { flag: string }) => f.flag === 'comply');
    expect(comply).toMatchObject({ default: false, global: false, effective: false }); // switched on and off again above
    expect(r.json.changes.length).toBeGreaterThan(0);
    const actors = new Set(r.json.changes.map((c: { by: string }) => c.by));
    expect(actors.size).toBe(1); // one operator, one pseudonymous ref
    expect(JSON.stringify(r.json)).not.toContain('@ops.example.test'); // never the email
  });

  it('validates bodies, flags and workspaces', async () => {
    const s = await w.signIn('github');
    const bad = async (method: string, path: string, body: unknown, status = 400) => {
      const r = await w.call(method, path, { operator: 'admin', body });
      expect(r.status, r.text).toBe(status);
    };
    await bad('PUT', '/v1/admin/flags', { flags: { nope: true } });
    await bad('PUT', '/v1/admin/flags', { flags: { comply: 'yes' } });
    await bad('PUT', '/v1/admin/flags', { flags: {} });
    await bad('PUT', '/v1/admin/flags', { flags: { comply: true }, extra: 1 });
    await bad('PUT', `/v1/admin/flags/nope/workspaces/${s.tenantId}`, { enabled: true }, 404);
    await bad('PUT', `/v1/admin/flags/comply/workspaces/${s.tenantId}`, { enabled: 'on' });
    await bad('PUT', '/v1/admin/flags/comply/workspaces/t-does-not-exist', { enabled: true }, 404);
  });

  it('every change is audited in the operator log and kept in the flag history', async () => {
    const s = await w.signIn('github');
    await setGlobal({ slack: true });
    const r = await setWorkspace('slack', s.tenantId, false);
    expect(r.json).toMatchObject({ flag: 'slack', tenantId: s.tenantId, override: false, effective: false });
    const events = await w.audit.list(OPERATOR_TENANT);
    const actions = events.map((e) => [e.action, e.subject.id]);
    expect(actions).toContainEqual(['feature_flag.global_set', 'slack']);
    expect(actions).toContainEqual(['feature_flag.workspace_set', 'slack']);
    const history = await w.api.modules.flags.changes({ flag: 'slack' });
    expect(history.slice(0, 2).map((c) => [c.tenantId ?? 'global', c.from, c.to])).toEqual([[s.tenantId, null, false], ['global', null, true]]);
    expect((await w.api.modules.flags.overview()).find((f) => f.flag === 'slack')!.overrides).toEqual([expect.objectContaining({ tenantId: s.tenantId, enabled: false })]);
    await setGlobal({ slack: false });
  });

  it('logs no secrets', () => {
    const logged = JSON.stringify(w.logger.lines ?? w.logger);
    for (const v of ['secret-xyz-do-not-log', 'google-secret-test', 'ms-secret-test', 'glpat-hostedworld-0001', 'pm-server-token-test']) expect(logged).not.toContain(v);
  });
});
