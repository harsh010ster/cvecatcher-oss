import { afterEach, describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
import { generateDeployKey, githubInstallUrl, oauthAuthorizeUrl, signState, verifyState } from '../src/routes/connections.js';
import { ADMIN, ctxA, ctxOther, startRepoWorld, STATE_SECRET, VIEWER, type RepoWorld } from './repos-world.js';
import { tokenFor } from './helpers.js';

let w: RepoWorld;
afterEach(async () => w?.close());

const stateOf = (url: string) => new URL(url).searchParams.get('state')!;

describe('POST /v1/connections: start', () => {
  it('github -> GitHub App installation URL with a signed state bound to the workspace', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'github' } });
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ flow: 'redirect', provider: 'github', expiresAt: '2026-11-28T12:15:00.000Z' });
    expect(r.json.url).toMatch(/^https:\/\/github\.com\/apps\/cvecatcher\/installations\/new\?state=/);
    const s = verifyState(STATE_SECRET, stateOf(r.json.url));
    expect(s).toMatchObject({ t: T, p: 'github' });
  });

  it.each([
    ['gitlab', /^https:\/\/gitlab\.com\/oauth\/authorize\?/, 'read_api read_repository'],
    ['gitea', /^https:\/\/gitea\.com\/login\/oauth\/authorize\?/, 'read:repository read:organization'],
    ['azure-devops', /^https:\/\/login\.microsoftonline\.com\/common\/oauth2\/v2\.0\/authorize\?/, '499b84ac-1321-427f-aa17-267ca6975798/.default offline_access'],
    ['bitbucket', /^https:\/\/bitbucket\.org\/site\/oauth2\/authorize\?/, null],
  ])('%s -> OAuth authorization URL', async (provider, re, scope) => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections', { body: { provider } });
    expect(r.status).toBe(200);
    expect(r.json.url).toMatch(re);
    const u = new URL(r.json.url);
    expect(u.searchParams.get('response_type')).toBe('code');
    expect(u.searchParams.get('redirect_uri')).toBe('https://app.cvecatcher.example/connect/callback');
    expect(u.searchParams.get('scope')).toBe(scope);
  });

  it('self-managed GitLab uses its own host; private hosts are refused in hosted mode', async () => {
    w = await startRepoWorld();
    const ok = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', host: 'https://gitlab.example.com/' } });
    expect(ok.json.url).toMatch(/^https:\/\/gitlab\.example\.com\/oauth\/authorize\?/);
    expect(verifyState(STATE_SECRET, stateOf(ok.json.url))?.h).toBe('https://gitlab.example.com');
    for (const host of ['https://10.0.0.5', 'https://localhost', 'https://[::1]', 'https://169.254.169.254', 'https://gitlab.internal']) {
      const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', host } });
      expect(r.status, host).toBe(400);
      expect(r.json.details.code).toBe('private_network_url');
    }
    for (const host of ['http://gitlab.example.com', 'https://user:pw@gitlab.example.com', 'https://gitlab.example.com/sub', 'nonsense']) {
      expect((await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', host } })).json.details.code, host).toBe('invalid_request');
    }
  });

  it('token form: asks for the fields, then stores the token as a secret only', async () => {
    w = await startRepoWorld();
    const form = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token' } });
    expect(form.json).toMatchObject({ flow: 'form', fields: [{ name: 'token', secret: true, required: true }, { name: 'host' }] });
    const token = 'glpat-SECRET-TOKEN-1234';
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token } });
    expect(r.status).toBe(201);
    expect(r.json).toMatchObject({ flow: 'created', connection: { provider: 'gitlab', auth: 'token', account: 'acme-group', host: null } });
    expect(r.text).not.toContain(token);
    expect(r.text).not.toContain('secretRef');
    const row = w.connections.rows[0]!;
    expect(await w.secrets.get(T, row.secretRef)).toBe(token);
    expect(JSON.stringify([...w.audit.events.values()])).not.toContain(token);
    expect(JSON.stringify(w.logger.lines)).not.toContain(token);
  });

  it('token form: a token the host refuses is a typed error', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'rejected-token' } });
    expect(r).toMatchObject({ status: 400, json: { details: { code: 'host_rejected' } } });
    expect(w.connections.rows).toHaveLength(0);
  });

  it('generic -> a deploy key; only the public half is returned', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections', { body: { provider: 'generic' } });
    expect(r.status).toBe(201);
    expect(r.json.deployKey.publicKey).toMatch(/^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]+=* cvecatcher-t-acme$/);
    expect(r.json.connection).toMatchObject({ provider: 'generic', auth: 'deploy-key', account: r.json.deployKey.fingerprint });
    expect(r.text).not.toContain('PRIVATE KEY');
    expect(await w.secrets.get(T, w.connections.rows[0]!.secretRef)).toMatch(/^-----BEGIN PRIVATE KEY-----/);
  });

  it('rejects unknown providers and wrong auth, and needs write permission', async () => {
    w = await startRepoWorld();
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'svn' } })).json.details.code).toBe('unsupported_provider');
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'github', auth: 'token', token: 'x'.repeat(20) } })).json.details.code).toBe('unsupported_auth');
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'generic', auth: 'oauth' } })).json.details.code).toBe('unsupported_auth');
    expect((await w.api('POST', '/v1/connections', { body: { provider: 'bitbucket', host: 'https://bb.example.com' } })).json.details.code).toBe('unsupported_auth');
    expect((await w.api('POST', '/v1/connections', { token: VIEWER(), body: { provider: 'github' } })).status).toBe(403);
  });
});

describe('POST /v1/connections/callback', () => {
  async function start(provider: string, token = ADMIN()) {
    return stateOf((await w.api('POST', '/v1/connections', { token, body: { provider } })).json.url);
  }

  it('github: verified installation becomes a connection; the exchanger sees code + installation id', async () => {
    w = await startRepoWorld();
    const state = await start('github');
    const r = await w.api('POST', '/v1/connections/callback', { body: { state, installationId: '4242', code: 'c0de' } });
    expect(r.status).toBe(201);
    expect(r.json.connection).toMatchObject({ provider: 'github', auth: 'app', account: '4242' });
    expect(w.exchanged).toEqual([{ provider: 'github', code: 'c0de', installationId: '4242', redirectUri: 'https://app.cvecatcher.example/connect/callback' }]);
    expect(await w.connections.routeByAccount('github', '4242')).toMatchObject({ tenantId: T });
    const ev = w.audit.events.get(T)!.map((e) => e.action);
    expect(ev).toContain('connection.create');
  });

  it('github: an installation the user cannot access is refused', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '4242', code: 'other-user' } });
    expect(r).toMatchObject({ status: 400, json: { details: { code: 'host_rejected' } } });
    expect(w.connections.rows).toHaveLength(0);
  });

  it('github: an installation that came back without our state (signed out, kept through sign-in) is linked when GitHub\'s code proves access', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections/callback', { body: { installation_id: '4242', setup_action: 'install', code: 'c0de' } });
    expect(r.status).toBe(201);
    expect(r.json.connection).toMatchObject({ provider: 'github', auth: 'app', account: '4242' });
    expect(w.exchanged).toEqual([{ provider: 'github', code: 'c0de', installationId: '4242', redirectUri: 'https://app.cvecatcher.example/connect/callback' }]);
    expect(await w.connections.routeByAccount('github', '4242')).toMatchObject({ tenantId: T });
  });

  it('github without state: the code is required, and an installation the person cannot access is refused', async () => {
    w = await startRepoWorld();
    const noCode = await w.api('POST', '/v1/connections/callback', { body: { installation_id: '4242', setup_action: 'install' } });
    expect(noCode).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'no_code' } } });
    const noInst = await w.api('POST', '/v1/connections/callback', { body: { code: 'abc' } });
    expect(noInst).toMatchObject({ status: 400, json: { details: { code: 'invalid_state' } } });
    const other = await w.api('POST', '/v1/connections/callback', { body: { installation_id: '4242', code: 'other-user' } });
    expect(other).toMatchObject({ status: 400, json: { details: { code: 'host_rejected' } } });
    expect(w.connections.rows).toHaveLength(0);
  });

  it('WP-140 live bug: going through GitHub again for an installation this workspace already has links it (no code needed, no error)', async () => {
    w = await startRepoWorld();
    const first = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '4242', code: 'c0de' } });
    expect(first.status).toBe(201);
    const again = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installation_id: '4242', setup_action: 'update' } });
    expect(again.status).toBe(200);
    expect(again.json.connection.id).toBe(first.json.connection.id);
    expect(w.exchanged).toHaveLength(1);
    expect(w.connections.rows).toHaveLength(1);
    // The same with a fresh code (install re-run) and without our state (installed from github.com).
    expect((await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '4242', code: 'c2' } })).status).toBe(200);
    expect((await w.api('POST', '/v1/connections/callback', { body: { installation_id: '4242', code: 'c3' } })).status).toBe(200);
    expect(w.connections.rows).toHaveLength(1);
  });

  it('each rejection says its own reason (setup_action=update without a code, host error, not confirmed, exchange failed)', async () => {
    w = await startRepoWorld();
    const noCode = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installation_id: '777', setup_action: 'update' } });
    expect(noCode).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'no_code' } } });
    const hostError = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), error: 'access_denied' } });
    expect(hostError).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'host_error', hostError: 'access_denied' } } });
    const other = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '777', code: 'other-user' } });
    expect(other).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'not_confirmed' } } });
    const failed = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '777', code: 'bad' } });
    expect(failed).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'exchange_failed' } } });
    expect(w.connections.rows).toHaveLength(0);
    const logged = JSON.stringify(w.logger.lines);
    expect(logged).toContain('connection not confirmed');
    expect(logged).not.toContain('other-user');
  });

  it('oauth: the access token goes to the secret store', async () => {
    w = await startRepoWorld();
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: await start('gitlab'), code: 'abc' } });
    expect(r.status).toBe(201);
    expect(r.text).not.toContain('oauth-access-token-SECRET');
    expect(await w.secrets.get(T, w.connections.rows[0]!.secretRef)).toBe('oauth-access-token-SECRET');
  });

  it('refuses a tampered, foreign, other-user or expired state', async () => {
    w = await startRepoWorld();
    const state = await start('gitlab');
    const tampered = state.replace(/^./, (c) => (c === 'e' ? 'f' : 'e'));
    expect((await w.api('POST', '/v1/connections/callback', { body: { state: tampered, code: 'abc' } })).json.details.code).toBe('invalid_state');
    const foreign = signState(STATE_SECRET, { t: 't-evil', a: 'x', p: 'gitlab', e: 2e9, n: 'n' });
    expect((await w.api('POST', '/v1/connections/callback', { body: { state: foreign, code: 'abc' } })).json.details.code).toBe('invalid_state');
    const otherUser = tokenFor({ roles: ['tenant-admin'], email: 'other@acme.example', sub: 'user-999' });
    expect((await w.api('POST', '/v1/connections/callback', { token: otherUser, body: { state, code: 'abc' } })).json.details.code).toBe('invalid_state');
    const s = verifyState(STATE_SECRET, state)!;
    const expired = signState(STATE_SECRET, { ...s, e: Math.floor(Date.parse('2026-11-28T11:00:00Z') / 1000) });
    expect((await w.api('POST', '/v1/connections/callback', { body: { state: expired, code: 'abc' } })).json.details.code).toBe('state_expired');
    expect((await w.api('POST', '/v1/connections/callback', { body: { state, code: 'bad' } })).json.details.code).toBe('host_rejected');
    expect((await w.api('POST', '/v1/connections/callback', { body: { state, error: 'access_denied' } })).json.details.code).toBe('host_rejected');
    expect(w.connections.rows).toHaveLength(0);
  });

  it('an account connected to another workspace, or twice, is a conflict', async () => {
    w = await startRepoWorld();
    await w.connections.create(ctxOther(), { provider: 'github', auth: 'app', account: '4242', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: await start('github'), installationId: '4242', code: 'c' } });
    expect(r).toMatchObject({ status: 409, json: { details: { code: 'connection_exists' } } });
    await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-123456789' } });
    const dup = await w.api('POST', '/v1/connections', { body: { provider: 'gitlab', auth: 'token', token: 'glpat-123456789' } });
    expect(dup).toMatchObject({ status: 409, json: { details: { code: 'connection_exists' } } });
  });
});

describe('GitHub sign-in first (an App already installed never redirected back)', () => {
  const REDIRECT = 'https://app.cvecatcher.example/connect/callback';
  // code -> the installation ids GitHub lists for that person
  const INSTALLS: Record<string, string[]> = { mine: ['4242'], two: ['4242', '5151'], none: [] };
  async function signInWorld() {
    const seen: { code: string; redirectUri: string }[] = [];
    w = await startRepoWorld({
      deps: {
        connectFlows: { redirectUri: REDIRECT, githubAppSlug: 'cvecatcher', githubClientId: 'Iv1.client', oauth: {}, stateSecret: STATE_SECRET },
        connectExchanger: {
          async complete(input) {
            return { account: input.installationId!, auth: 'app' };
          },
          async githubInstallations({ code, redirectUri }) {
            seen.push({ code, redirectUri });
            if (code === 'bad') throw new Error('exchange refused');
            return INSTALLS[code] ?? [];
          },
        },
      },
    });
    return seen;
  }
  const startUrl = async () => (await w.api('POST', '/v1/connections', { body: { provider: 'github' } })).json.url as string;

  it('a workspace with no GitHub link starts on GitHub\'s sign-in page; one with a link on the installation page', async () => {
    await signInWorld();
    const u = new URL(await startUrl());
    expect(`${u.origin}${u.pathname}`).toBe('https://github.com/login/oauth/authorize');
    expect(u.searchParams.get('client_id')).toBe('Iv1.client');
    expect(u.searchParams.get('redirect_uri')).toBe(REDIRECT);
    expect(verifyState(STATE_SECRET, u.searchParams.get('state')!)).toMatchObject({ t: T, p: 'github' });
    await w.connections.create(ctxA(), { provider: 'github', auth: 'app', account: '4242', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    expect(await startUrl()).toMatch(/^https:\/\/github\.com\/apps\/cvecatcher\/installations\/new\?state=/);
  });

  it('the code alone links every installation the person can access (an App installed before this workspace existed)', async () => {
    const seen = await signInWorld();
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'two' } });
    expect(r.status).toBe(201);
    expect(r.json.connection).toMatchObject({ provider: 'github', auth: 'app', account: '4242' });
    expect(w.connections.rows.map((c) => c.account).sort()).toEqual(['4242', '5151']);
    expect(seen).toEqual([{ code: 'two', redirectUri: REDIRECT }]);
    expect(await w.connections.routeByAccount('github', '5151')).toMatchObject({ tenantId: T });
    // Again: nothing new, the existing link is returned.
    const again = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'two' } });
    expect(again.status).toBe(200);
    expect(w.connections.rows).toHaveLength(2);
  });

  it('an installation that belongs to another workspace is not linked; when nothing is left it is connection_exists / other_workspace', async () => {
    await signInWorld();
    await w.connections.create(ctxOther(), { provider: 'github', auth: 'app', account: '4242', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'mine' } });
    expect(r).toMatchObject({ status: 409, json: { details: { code: 'connection_exists', reason: 'other_workspace' } } });
    expect(w.connections.rows).toHaveLength(1);
    // With a second, free installation, that one is linked.
    const two = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'two' } });
    expect(two.status).toBe(201);
    expect(two.json.connection.account).toBe('5151');
  });

  it('a person with no installation is sent on to install the App (fresh state), and an exchange failure keeps its reason', async () => {
    await signInWorld();
    const r = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'none' } });
    expect(r).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'no_installation' } } });
    const install = r.json.details.installUrl as string;
    expect(install).toMatch(/^https:\/\/github\.com\/apps\/cvecatcher\/installations\/new\?state=/);
    expect(verifyState(STATE_SECRET, stateOf(install))).toMatchObject({ t: T, p: 'github' });
    const bad = await w.api('POST', '/v1/connections/callback', { body: { state: stateOf(await startUrl()), code: 'bad' } });
    expect(bad).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'exchange_failed' } } });
    expect(w.connections.rows).toHaveLength(0);
    expect(JSON.stringify(w.logger.lines)).not.toContain('"bad"');
  });

  it('GitHub back with only installation_id (redirect on update, no install-time sign-in): re-links one this workspace has, sends anyone else to GitHub\'s sign-in page', async () => {
    const seen = await signInWorld();
    await w.connections.create(ctxA(), { provider: 'github', auth: 'app', account: '4242', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    const relink = await w.api('POST', '/v1/connections/callback', { body: { installation_id: '4242', setup_action: 'update' } });
    expect(relink.status).toBe(200);
    expect(relink.json.connection).toMatchObject({ account: '4242' });
    const other = await w.api('POST', '/v1/connections/callback', { body: { installation_id: '5151', setup_action: 'install' } });
    expect(other).toMatchObject({ status: 400, json: { details: { code: 'host_rejected', reason: 'confirm_identity' } } });
    const u = new URL(other.json.details.authorizeUrl as string);
    expect(`${u.origin}${u.pathname}`).toBe('https://github.com/login/oauth/authorize');
    expect(verifyState(STATE_SECRET, u.searchParams.get('state')!)).toMatchObject({ t: T, p: 'github' });
    expect(w.connections.rows.map((c) => c.account)).toEqual(['4242']);
    expect(seen).toHaveLength(0);
    // GitHub's sign-in page comes back with a code and the state: 5151 is linked once GitHub lists it for this person.
    const back = await w.api('POST', '/v1/connections/callback', { body: { state: u.searchParams.get('state'), code: 'two' } });
    expect(back.status).toBe(201);
    expect(w.connections.rows.map((c) => c.account).sort()).toEqual(['4242', '5151']);
  });
});

describe('GET /v1/connections, DELETE, repo picker', () => {
  async function seed() {
    const a = ctxA();
    const gh = await w.connections.create(a, { provider: 'github', auth: 'app', account: '1', secretRef: 'ref-gh', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    const gl = await w.connections.create(a, { provider: 'gitlab', auth: 'oauth', account: 'acme-group', secretRef: 'ref-gl', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    const other = await w.connections.create(ctxOther(), { provider: 'github', auth: 'app', account: '2', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
    return { gh, gl, other };
  }

  it('lists only this workspace, paginated, without secret refs', async () => {
    w = await startRepoWorld();
    const { gh, gl } = await seed();
    const p1 = await w.api('GET', '/v1/connections?limit=1', { token: VIEWER() });
    expect(p1.json.items.map((c: { id: string }) => c.id)).toEqual([gh.id]);
    expect(p1.json.nextCursor).toBeTruthy();
    const p2 = await w.api('GET', `/v1/connections?limit=1&cursor=${p1.json.nextCursor}`, { token: VIEWER() });
    expect(p2.json).toEqual({ items: [{ id: gl.id, provider: 'gitlab', host: null, auth: 'oauth', account: 'acme-group', createdAt: '2026-01-01T00:00:00Z' }], nextCursor: null });
    expect(p1.text + p2.text).not.toContain('ref-g');
    expect((await w.api('GET', '/v1/connections?cursor=***')).json.details.code).toBe('invalid_request');
  });

  it('repo picker: listRepos with already-added flags, filter and pages', async () => {
    w = await startRepoWorld();
    const { gh, other } = await seed();
    await w.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/payments', environment: 'prod', internetFacing: true } });
    const r = await w.api('GET', `/v1/connections/${gh.id}/repos`, { token: VIEWER() });
    expect(r.status).toBe(200);
    expect(r.json.items.map((x: { fullName: string; alreadyAdded: boolean }) => [x.fullName, x.alreadyAdded])).toEqual([['acme/old', false], ['acme/payments', true], ['acme/web', false]]);
    expect(r.json.items[1].targetId).toMatch(/^repo-[0-9a-f]{12}$/);
    const q = await w.api('GET', `/v1/connections/${gh.id}/repos?q=WEB&limit=1`);
    expect(q.json).toMatchObject({ items: [{ fullName: 'acme/web' }], nextCursor: null });
    expect((await w.api('GET', `/v1/connections/${other.id}/repos`)).json.details.code).toBe('connection_not_found');
  });

  it('repo picker: a failing host is a 502 provider_error', async () => {
    w = await startRepoWorld();
    const { gh } = await seed();
    w.github.listRepos = async () => { throw new Error('boom'); };
    expect(await w.api('GET', `/v1/connections/${gh.id}/repos`)).toMatchObject({ status: 502, json: { details: { code: 'provider_error' } } });
  });

  it('DELETE removes the connection, its secret, and deactivates its targets only', async () => {
    w = await startRepoWorld();
    const { gh, gl } = await seed();
    await w.api('POST', '/v1/repos', { body: { repos: [{ connectionId: gh.id, fullName: 'acme/payments' }, { connectionId: gl.id, fullName: 'acme-group/backend/api' }] } });
    const r = await w.api('DELETE', `/v1/connections/${gh.id}`);
    expect(r.status).toBe(200);
    expect(r.json.deactivatedTargets).toHaveLength(1);
    expect(await w.connections.get(ctxA(), gh.id)).toBeNull();
    expect(w.secrets.deleted).toEqual([`${T}/ref-gh`]);
    const left = await w.api('GET', '/v1/repos');
    expect(left.json.items.map((x: { ref: string }) => x.ref)).toEqual(['acme-group/backend/api']);
    expect((await w.api('DELETE', `/v1/connections/${gh.id}`)).status).toBe(404);
    expect((await w.api('DELETE', '/v1/connections/bad%20id')).json.details.code).toBe('invalid_request');
  });

  it('answers 503 not_configured when the deployment has no connection store', async () => {
    w = await startRepoWorld({ deps: { gitConnections: undefined } });
    expect(await w.api('GET', '/v1/connections')).toMatchObject({ status: 503, json: { details: { code: 'not_configured' } } });
  });
});

describe('helpers', () => {
  it('builds install and authorize URLs', () => {
    expect(githubInstallUrl('app', 'https://ghe.example.com', 's')).toBe('https://ghe.example.com/github-apps/app/installations/new?state=s');
    expect(oauthAuthorizeUrl('gitlab', undefined, { clientId: 'c', scopes: ['api'] }, 'https://r', 's')).toBe('https://gitlab.com/oauth/authorize?client_id=c&response_type=code&redirect_uri=https%3A%2F%2Fr&state=s&scope=api');
  });
  it('deploy keys have a stable fingerprint format', () => {
    const k = generateDeployKey('c');
    expect(k.fingerprint).toMatch(/^SHA256:[A-Za-z0-9+/]{43}$/);
    expect(generateDeployKey().publicKey).not.toBe(k.publicKey);
  });
  it('state verification rejects malformed tokens', () => {
    expect(verifyState(STATE_SECRET, 'a.b.c')).toBeNull();
    expect(verifyState(STATE_SECRET, 'nodot')).toBeNull();
    expect(verifyState('other', signState(STATE_SECRET, { t: T, a: 'a', p: 'github', e: 1, n: 'n' }))).toBeNull();
  });
});
