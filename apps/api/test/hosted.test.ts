/**
 * Hosted start-up smoke test. The real composition (VC_HOSTED=1) on PGlite, fakes for every external service:
 * sign in with a fake provider, connect a fake host, add a repo (first scan started in the tenant's Temporal client),
 * see an empty findings list; plus the email endpoints and the periodic jobs.
 * One world (one PGlite) for the file, closed in afterAll (lesson 14).
 *
 * This scenario runs with EVERY feature flag on. Flagged routes while off: flags-routes.test.ts.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WORKFLOWS } from '@cvecatcher/contracts/temporal';
import { addressHash, UnsubscribeTokens } from '../../../packages/notify/src/email/index.js';
import { DEACTIVATED_TARGETS_SECRET } from '../src/hosted/adapters.js';
import { PLATFORM_TENANT } from '../src/hosted/secrets.js';
import { FEATURE_FLAGS } from '@cvecatcher/contracts';
import { flagEnvName } from '../../../packages/platform-core/src/flags/index.js';
import { hostedEnv, NOW, POSTMARK_WEBHOOK_AUTH, startHostedWorld, type HostedWorld } from './hosted-world.js';

/** VC_FLAG_<KEY>=on for every flag. */
const ALL_FLAGS_ON: Record<string, string> = Object.fromEntries(FEATURE_FLAGS.map((f) => [flagEnvName(f), 'on']));

let w: HostedWorld;
beforeAll(async () => {
  w = await startHostedWorld(hostedEnv(ALL_FLAGS_ON));
}, 60_000);
afterAll(async () => {
  await w?.close();
});

describe('hosted start-up (VC_HOSTED=1)', () => {
  let cookie = '';
  let csrf: Record<string, string> = {};
  let tenantId = '';
  let connectionId = '';
  let bobCookie = '';

  it('serves health and lists the configured sign-in methods', async () => {
    expect((await w.call('GET', '/healthz')).status).toBe(200);
    const ready = await w.call('GET', '/readyz');
    expect(ready.status).toBe(200);
    expect(ready.json.checks).toEqual({ database: true, temporal: true });
    const p = await w.call('GET', '/v1/auth/providers');
    expect(p.status).toBe(200);
    expect(JSON.stringify(p.json)).toContain('github');
    expect(JSON.stringify(p.json)).toContain('email');
  });

  it('signs in with a fake GitHub: workspace created with the products of this installation', async () => {
    const s = await w.signIn('github');
    cookie = s.cookie;
    csrf = s.csrf;
    expect(s.me.status).toBe(200);
    tenantId = s.me.json.tenantId;
    expect(tenantId).toMatch(/^t-/);
    expect(tenantId).not.toBe('t-operator');
    const e = await w.call('GET', '/v1/entitlements', { cookie });
    expect(e.status, e.text).toBe(200);
    expect(e.json.entitlements.map((x: { product: string }) => x.product).sort()).toEqual((await w.api.modules.limits.limits(tenantId)).entitlements.sort());
  });

  it('created the platform secrets once and never logged a secret value', async () => {
    expect(await w.secrets.get(PLATFORM_TENANT, 'accounts.session_signing_key')).toBeTruthy();
    expect(await w.secrets.get(PLATFORM_TENANT, 'connections.state_secret')).toBeTruthy();
    expect(await w.secrets.get(PLATFORM_TENANT, 'email.unsubscribe_secret')).toBeTruthy();
    const logged = JSON.stringify(w.logger.lines ?? w.logger);
    for (const v of ['secret-xyz-do-not-log', 'pm-server-token-test', 'gl-connect-secret-test']) expect(logged).not.toContain(v);
  });

  it('connects a fake GitLab with a token and lists its repos', async () => {
    const c = await w.call('POST', '/v1/connections', { cookie, headers: csrf, body: { provider: 'gitlab', auth: 'token', token: 'glpat-hostedworld-0001' } });
    expect(c.status, c.text).toBe(201);
    connectionId = c.json.connection.id;
    expect(c.json.connection.provider).toBe('gitlab');
    const bad = await w.call('POST', '/v1/connections', { cookie, headers: csrf, body: { provider: 'gitlab', auth: 'token', token: 'glpat-rejected-00000' } });
    expect(bad.status).toBe(400);
    expect(bad.json.details.code).toBe('host_rejected');
    const repos = await w.call('GET', `/v1/connections/${connectionId}/repos`, { cookie });
    expect(repos.status, repos.text).toBe(200);
    expect(JSON.stringify(repos.json)).toContain('acme-group/payments');
  });

  it('adds a repo: the first scan starts in the tenant\'s Temporal client', async () => {
    const add = await w.call('POST', '/v1/repos', { cookie, headers: csrf, body: { connectionId, fullName: 'acme-group/payments' } });
    expect(add.status, add.text).toBeLessThan(300);
    const start = w.temporal.starts.find((s) => s.workflowType === WORKFLOWS.inventory);
    expect(start?.tenantId).toBe(tenantId);
    const list = await w.call('GET', '/v1/repos', { cookie });
    expect(list.status).toBe(200);
    expect(JSON.stringify(list.json)).toContain('acme-group/payments');
  });

  it('removing the repo deactivates its target (Target.active, read by the worker) and re-adding brings it back', async () => {
    const list = await w.call('GET', '/v1/repos', { cookie });
    const id = (list.json.items ?? list.json.repos ?? list.json)[0].id as string;
    const del = await w.call('DELETE', `/v1/repos/${id}`, { cookie, headers: csrf });
    expect(del.status, del.text).toBeLessThan(300);
    // Wave 15: the target store's active flag, not the old SecretStore list the worker never read.
    expect(await w.secrets.get(tenantId, DEACTIVATED_TARGETS_SECRET)).toBeNull();
    expect(JSON.stringify((await w.call('GET', '/v1/repos', { cookie })).json)).not.toContain('acme-group/payments');
    const again = await w.call('POST', '/v1/repos', { cookie, headers: csrf, body: { connectionId, fullName: 'acme-group/payments' } });
    expect(again.status, again.text).toBeLessThan(300);
    expect(JSON.stringify((await w.call('GET', '/v1/repos', { cookie })).json)).toContain('acme-group/payments');
  });

  it('sees an empty findings list for the new workspace', async () => {
    const f = await w.call('GET', '/v1/findings', { cookie });
    expect(f.status, f.text).toBe(200);
    expect(f.json.items).toEqual([]);
  });

  it('signs in by magic link through the real mailer (Postmark fake)', async () => {
    const n = w.external.emails.length;
    const s = await w.call('POST', '/v1/auth/email/start', { body: { email: 'bob@customer.example' } });
    expect(s.status).toBe(202);
    const mail = w.external.emails[n]!;
    expect(mail.to).toContain('bob@customer.example');
    expect(mail.text).toContain('Cvecatcher Ltd');
    // The link opens the web app's scanner-safe landing page, never the API; the web server then spends the
    // token with POST /v1/auth/email/verify (server-side, WP-120) once the person clicks.
    const token = /https:\/\/app\.cvecatcher\.example\/sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(mail.text)?.[1];
    expect(token).toBeTruthy();
    expect(mail.text).not.toContain('api.cvecatcher.example/v1/auth');
    const v = await w.call('POST', '/v1/auth/email/verify', { body: { token: decodeURIComponent(token!) } });
    expect(v.status).toBe(302);
    expect(v.location).toMatch(/^https:\/\/app\.cvecatcher\.example\//);
    bobCookie = v.setCookie('__Host-vc_session') ?? '';
    expect(bobCookie).toBeTruthy();
    expect(w.external.unexpected).toEqual([]);
  });

  it('unsubscribe: GET shows a form, POST records the opt-out; bad tokens are refused', async () => {
    const secret = (await w.secrets.get(PLATFORM_TENANT, 'email.unsubscribe_secret'))!;
    const token = new UnsubscribeTokens([secret]).sign('user:u-1', 'weekly-digest', Date.parse(NOW) / 1000);
    const page = await w.call('GET', `/email/unsubscribe?token=${encodeURIComponent(token)}`);
    expect(page.status).toBe(200);
    expect(page.headers.get('content-type')).toContain('text/html');
    expect(page.headers.get('content-security-policy')).toContain("default-src 'none'");
    const post = await w.call('POST', `/email/unsubscribe?token=${encodeURIComponent(token)}`, { raw: 'List-Unsubscribe=One-Click', headers: { 'content-type': 'application/x-www-form-urlencoded' } });
    expect(post.status).toBe(200);
    const { rows } = await w.db.admin((sql) => sql.query('SELECT category FROM email_unsubscribes WHERE recipient_key = $1', ['user:u-1']));
    expect(rows).toEqual([{ category: 'weekly-digest' }]);
    expect((await w.call('GET', '/email/unsubscribe?token=forged.token')).status).toBe(400);
    expect((await w.call('PUT', `/email/unsubscribe?token=${encodeURIComponent(token)}`, { raw: '' })).status).toBe(405);
  });

  it('bounce webhook: verified by the provider credential, marks the address undeliverable', async () => {
    const body = JSON.stringify({ RecordType: 'Bounce', Type: 'HardBounce', Email: 'gone@customer.example' });
    const unauth = await w.call('POST', '/email/webhooks/postmark', { raw: body, headers: { 'content-type': 'application/json' } });
    expect(unauth.status).toBe(401);
    const ok = await w.call('POST', '/email/webhooks/postmark', {
      raw: body,
      headers: { 'content-type': 'application/json', authorization: `Basic ${Buffer.from(POSTMARK_WEBHOOK_AUTH).toString('base64')}` },
    });
    expect(ok.status, ok.text).toBe(200);
    const { rows } = await w.db.admin((sql) => sql.query('SELECT reason FROM email_undeliverable WHERE address_hash = $1', [addressHash('gone@customer.example')]));
    expect(rows).toEqual([{ reason: 'hard-bounce' }]);
    expect((await w.call('POST', '/email/webhooks/unknown', { raw: '{}' })).status).toBe(404);
    expect((await w.call('POST', '/email/webhooks/resend', { raw: '{}' })).status).toBe(404); // not configured
  });

  it('each workspace sees only its own repos and connections', async () => {
    expect((await w.call('GET', '/v1/repos', {})).status).toBe(401);
    const bobMe = await w.call('GET', '/v1/me', { cookie: bobCookie });
    expect(bobMe.json.tenantId).toMatch(/^t-/);
    expect(bobMe.json.tenantId).not.toBe(tenantId);
    const repos = await w.call('GET', '/v1/repos', { cookie: bobCookie });
    expect(repos.status).toBe(200);
    expect(JSON.stringify(repos.json)).not.toContain('acme-group/payments');
    expect((await w.call('GET', `/v1/connections/${connectionId}/repos`, { cookie: bobCookie })).status).toBe(404);
    const again = await w.signIn('github'); // same person: same workspace
    expect(again.me.json.tenantId).toBe(tenantId);
  });

  it('the codec server is off in the hosted product', async () => {
    expect((await w.call('POST', '/codec/decode', { cookie, raw: '{}' })).status).toBe(404);
  });

  it('jobs: the sessions purge runs against the real stores', async () => {
    w.clock.set('2027-03-01T00:00:00.000Z'); // past the session refresh TTL
    const purged = await w.api.jobs.purgeSessions();
    expect(purged.sessions).toBeGreaterThan(0);
    const stop = w.api.jobs.start();
    stop();
    w.clock.set(NOW);
  });
});
