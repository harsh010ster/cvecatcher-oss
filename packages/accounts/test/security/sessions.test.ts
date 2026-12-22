/**
 * WP-110 security self-assessment: sessions and sign-in (packages/accounts).
 * Threats: forging or altering a session token (alg confusion, alg none, unknown kid, tampered claims), using a token
 * after sign-out or expiry, stealing and replaying a refresh token, burning or reusing a magic link, login CSRF and
 * code injection on the OAuth callback (state / PKCE), and account takeover by linking an identity whose email the
 * provider did not verify. One PGlite for the file (lesson 14).
 */
import { createHmac, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { FakeMailer } from '@cvecatcher/contracts/fakes';
import { LoginFlow } from '../../src/login-flow.js';
import { MagicLinkService, MAGIC_LINK_TTL_SEC } from '../../src/magic-link.js';
import { githubProvider, gitlabProvider, googleProvider, LoginProviderRegistry } from '../../src/providers/catalog.js';
import { JwtSessionIssuer, SESSION_TTL_SEC } from '../../src/session-issuer.js';
import { CLIENT, FakeOAuthServer } from '../fake-oauth.js';
import { accountsWorld, NOW, NOW_SEC, profile } from '../helpers.js';

type W = Awaited<ReturnType<typeof accountsWorld>>;
let w: W;
beforeAll(async () => {
  w = await accountsWorld();
});
afterAll(async () => {
  await w?.db.close();
});

const b64 = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url');
const claims = (sub = 'usr_1', tenantId = 't-acme') => ({ sub, tenantId, role: 'member' as const });
function decode(token: string) {
  const [h, p] = token.split('.') as [string, string];
  return { header: JSON.parse(Buffer.from(h, 'base64url').toString()), payload: JSON.parse(Buffer.from(p, 'base64url').toString()) };
}

describe('access tokens cannot be forged or altered', () => {
  it('alg "none", empty signature and unsigned tokens are rejected', async () => {
    const t = await w.issuer.issue(claims(), NOW_SEC);
    const { payload } = decode(t);
    for (const alg of ['none', 'None', 'NONE', '']) {
      expect(await w.issuer.verify(`${b64({ alg, typ: 'JWT', kid: 'k1' })}.${b64(payload)}.`, NOW_SEC)).toBeNull();
    }
    const [h, p] = t.split('.');
    expect(await w.issuer.verify(`${h}.${p}.`, NOW_SEC)).toBeNull();
    expect(await w.issuer.verify(`${h}.${p}`, NOW_SEC)).toBeNull();
  });

  it('alg confusion (RS256/HS512 headers) and crit headers are rejected even with a matching HMAC', async () => {
    const key = { kid: 'k1', secret: randomBytes(32) };
    const issuer = new JwtSessionIssuer({ keys: [key] });
    const { payload } = decode(await issuer.issue(claims(), NOW_SEC));
    for (const header of [{ alg: 'RS256', kid: 'k1' }, { alg: 'HS512', kid: 'k1' }, { alg: 'HS256', kid: 'k1', crit: ['exp'] }]) {
      const input = `${b64(header)}.${b64(payload)}`;
      const sig = createHmac('sha256', key.secret).update(input).digest('base64url');
      expect(await issuer.verify(`${input}.${sig}`, NOW_SEC)).toBeNull();
    }
  });

  it('privilege escalation by editing claims (role, tenant, sub, exp) breaks the signature', async () => {
    const t = await w.issuer.issue(claims(), NOW_SEC);
    const [h, , s] = t.split('.') as [string, string, string];
    const { payload } = decode(t);
    for (const over of [{ role: 'owner' }, { tenantId: 't-victim' }, { sub: 'usr_admin' }, { exp: payload.exp + 10 * 365 * 86400 }]) {
      expect(await w.issuer.verify(`${h}.${b64({ ...payload, ...over })}.${s}`, NOW_SEC)).toBeNull();
    }
  });

  it('a token signed with another deployment\'s key, an unknown kid, or a kid of a short key is rejected', async () => {
    const other = new JwtSessionIssuer({ keys: [{ kid: 'k1', secret: randomBytes(32) }] });
    expect(await w.issuer.verify(await other.issue(claims(), NOW_SEC), NOW_SEC)).toBeNull();
    const unknownKid = new JwtSessionIssuer({ keys: [{ kid: 'k9', secret: randomBytes(32) }] });
    expect(await w.issuer.verify(await unknownKid.issue(claims(), NOW_SEC), NOW_SEC)).toBeNull();
    expect(() => new JwtSessionIssuer({ keys: [{ kid: 'weak', secret: randomBytes(16) }] })).toThrow();
  });

  it('wrong issuer or audience (a token minted for another service) is rejected', async () => {
    const key = { kid: 'k1', secret: randomBytes(32) };
    const ours = new JwtSessionIssuer({ keys: [key] });
    const theirs = new JwtSessionIssuer({ keys: [key], audience: 'other-service' });
    const iss = new JwtSessionIssuer({ keys: [key], issuer: 'someone-else' });
    expect(await ours.verify(await theirs.issue(claims(), NOW_SEC), NOW_SEC)).toBeNull();
    expect(await ours.verify(await iss.issue(claims(), NOW_SEC), NOW_SEC)).toBeNull();
  });

  it('expired tokens and tokens issued in the future (beyond 30 s skew) are rejected', async () => {
    const t = await w.issuer.issue(claims(), NOW_SEC);
    expect(await w.issuer.verify(t, NOW_SEC + SESSION_TTL_SEC)).toBeNull();
    expect(await w.issuer.verify(t, NOW_SEC + SESSION_TTL_SEC - 1)).not.toBeNull();
    const future = await w.issuer.issue(claims(), NOW_SEC + 120);
    expect(await w.issuer.verify(future, NOW_SEC)).toBeNull();
  });

  it('oversized and malformed tokens are rejected without throwing', async () => {
    for (const t of ['', 'a.b.c', 'x'.repeat(5000), `${'a'.repeat(10)}.${'b'.repeat(10)}.${'c'.repeat(10)}.d`, '..']) {
      await expect(w.issuer.verify(t, NOW_SEC)).resolves.toBeNull();
    }
    await expect(w.issuer.verify(undefined as unknown as string, NOW_SEC)).resolves.toBeNull();
  });
});

describe('sign-out, refresh rotation and theft detection', () => {
  it('a token is dead immediately after sign-out (replay after logout)', async () => {
    const s = await w.issuer.start(claims('usr_logout'), NOW_SEC);
    expect(await w.issuer.verify(s.token, NOW_SEC)).not.toBeNull();
    await w.issuer.revoke(s.sessionId, NOW_SEC);
    expect(await w.issuer.verify(s.token, NOW_SEC + 1)).toBeNull();
    expect(await w.issuer.refresh(s.refreshToken, NOW_SEC + 1, async () => 'member')).toBeNull();
  });

  it('a refresh token works once; replaying the old one revokes the thief\'s and the victim\'s sessions', async () => {
    const s = await w.issuer.start(claims('usr_theft'), NOW_SEC);
    const next = await w.issuer.refresh(s.refreshToken, NOW_SEC + 10, async () => 'member');
    expect(next).not.toBeNull();
    expect(await w.issuer.refresh(s.refreshToken, NOW_SEC + 20, async () => 'member')).toBeNull();
    expect(await w.issuer.verify(next!.token, NOW_SEC + 21)).toBeNull();
    expect(await w.issuer.refresh(next!.refreshToken, NOW_SEC + 22, async () => 'member')).toBeNull();
  });

  it('refresh re-reads the membership: a demoted member gets the new role, a removed one gets nothing', async () => {
    const s = await w.issuer.start({ ...claims('usr_role'), role: 'admin' }, NOW_SEC);
    const demoted = await w.issuer.refresh(s.refreshToken, NOW_SEC + 1, async () => 'viewer');
    expect((await w.issuer.verify(demoted!.token, NOW_SEC + 2))?.role).toBe('viewer');
    expect(await w.issuer.refresh(demoted!.refreshToken, NOW_SEC + 3, async () => null)).toBeNull();
  });

  it('a refresh token with a guessed secret, a swapped session id, or garbage is rejected', async () => {
    const a = await w.issuer.start(claims('usr_a'), NOW_SEC);
    const b = await w.issuer.start(claims('usr_b'), NOW_SEC);
    const secretA = a.refreshToken.split('.')[1]!;
    const sidB = b.sessionId;
    for (const t of [`${sidB}.${secretA}`, `${a.sessionId}.${'A'.repeat(secretA.length)}`, a.sessionId, `.${secretA}`, 'x'.repeat(600)]) {
      expect(await w.issuer.refresh(t, NOW_SEC + 1, async () => 'member')).toBeNull();
    }
    expect(await w.issuer.verify(b.token, NOW_SEC + 2)).not.toBeNull(); // a failed guess does not hurt the owner
  });

  it('CSRF tokens are per session and cannot be reused across sessions', async () => {
    const a = await w.issuer.start(claims('usr_csrf_a'), NOW_SEC);
    const b = await w.issuer.start(claims('usr_csrf_b'), NOW_SEC);
    expect(w.issuer.verifyCsrf(a.sessionId, w.issuer.csrfToken(a.sessionId))).toBe(true);
    expect(w.issuer.verifyCsrf(b.sessionId, w.issuer.csrfToken(a.sessionId))).toBe(false);
    expect(w.issuer.verifyCsrf(a.sessionId, '')).toBe(false);
    expect(w.issuer.verifyCsrf(a.sessionId, undefined)).toBe(false);
  });
});

describe('magic links', () => {
  function links() {
    const mailer = new FakeMailer();
    const svc = new MagicLinkService({ store: w.sessions, mailer, verifyUrl: 'https://api.cvecatcher.example/v1/auth/email/verify' });
    const tokenOf = (i: number) => new URL(String(mailer.sent[i]!.data['url'])).searchParams.get('token')!;
    return { mailer, svc, tokenOf };
  }

  it('single use: the second click (or a link scanner after the person) fails', async () => {
    const { svc, tokenOf } = links();
    await svc.start('single@example.com', {}, NOW);
    const t = tokenOf(0);
    await expect(svc.verify(t, NOW)).resolves.toMatchObject({ profile: { emailVerified: true } });
    await expect(svc.verify(t, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
  });

  it('expires after 15 minutes', async () => {
    const { svc, tokenOf } = links();
    await svc.start('late@example.com', {}, NOW);
    const late = new Date(Date.parse(NOW) + MAGIC_LINK_TTL_SEC * 1000).toISOString();
    await expect(svc.verify(tokenOf(0), late)).rejects.toMatchObject({ code: 'link_invalid' });
  });

  it('a link id with another link\'s secret, or a secret with another id, does not sign in', async () => {
    const { svc, tokenOf } = links();
    await svc.start('a@example.com', {}, NOW);
    await svc.start('b@example.com', {}, NOW);
    const [idA, secA] = tokenOf(0).split('.') as [string, string];
    const [idB, secB] = tokenOf(1).split('.') as [string, string];
    await expect(svc.verify(`${idA}.${secB}`, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
    await expect(svc.verify(`${idB}.${secA}`, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
    // The failed attempts did not burn the genuine links.
    await expect(svc.verify(`${idA}.${secA}`, NOW)).resolves.toBeTruthy();
  });

  it('answers the same for any address and refuses header-injection addresses', async () => {
    const { svc, mailer } = links();
    await expect(svc.start('victim@example.com\r\nBcc: x@evil.example', {}, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
    const a = await svc.start('known@example.com', {}, NOW);
    const b = await svc.start('nobody-has-this@example.com', {}, NOW);
    expect(Object.keys(a)).toEqual(Object.keys(b));
    expect(mailer.sent.every((m) => !JSON.stringify(m).includes('\r\n'))).toBe(true);
  });
});

describe('OAuth login: state, PKCE and provider host', () => {
  const SELF = 'https://gitlab.acme.example';
  function flow() {
    const http = new FakeOAuthServer();
    const registry = new LoginProviderRegistry([githubProvider(CLIENT, http), googleProvider(CLIENT, http), gitlabProvider(CLIENT, http, SELF)]);
    return { http, flow: new LoginFlow({ providers: registry, secret: randomBytes(32), callbackUrl: (p) => `https://api.cvecatcher.example/v1/auth/${p}/callback` }), registry };
  }

  it('login CSRF: an attacker\'s code and state cannot complete in the victim\'s browser (cookie bound)', async () => {
    const { http, flow: f } = flow();
    const attacker = f.begin({ provider: 'github' }, NOW_SEC);
    const victim = f.begin({ provider: 'github' }, NOW_SEC);
    const { code, state } = http.approve(attacker.authorizationUrl);
    await expect(f.complete({ provider: 'github', stateCookie: victim.stateCookie, query: { code, state } }, NOW_SEC)).rejects.toMatchObject({ code: 'state_mismatch' });
    await expect(f.complete({ provider: 'github', stateCookie: undefined, query: { code, state } }, NOW_SEC)).rejects.toMatchObject({ code: 'state_mismatch' });
  });

  it('code injection: a code issued for another PKCE verifier fails at the token exchange', async () => {
    const { http, flow: f } = flow();
    const a = f.begin({ provider: 'github' }, NOW_SEC);
    const b = f.begin({ provider: 'github' }, NOW_SEC);
    const stolen = http.approve(a.authorizationUrl);
    const bState = new URL(b.authorizationUrl).searchParams.get('state')!;
    await expect(f.complete({ provider: 'github', stateCookie: b.stateCookie, query: { code: stolen.code, state: bState } }, NOW_SEC)).rejects.toBeTruthy();
  });

  it('a tampered, truncated or cross-provider state cookie is rejected; an expired one too', async () => {
    const { http, flow: f } = flow();
    const g = f.begin({ provider: 'github' }, NOW_SEC);
    const { code, state } = http.approve(g.authorizationUrl);
    const flipped = g.stateCookie.slice(0, -2) + (g.stateCookie.endsWith('A') ? 'BB' : 'AA');
    for (const cookie of [flipped, g.stateCookie.slice(0, 20), 'not!base64']) {
      await expect(f.complete({ provider: 'github', stateCookie: cookie, query: { code, state } }, NOW_SEC)).rejects.toMatchObject({ code: 'state_mismatch' });
    }
    await expect(f.complete({ provider: 'google', stateCookie: g.stateCookie, query: { code, state } }, NOW_SEC)).rejects.toMatchObject({ code: 'state_mismatch' });
    await expect(f.complete({ provider: 'github', stateCookie: g.stateCookie, query: { code, state } }, NOW_SEC + 601)).rejects.toMatchObject({ code: 'state_expired' });
  });

  it('the authorization URL uses S256 PKCE and the state cookie hides the verifier', () => {
    const { flow: f } = flow();
    const g = f.begin({ provider: 'github' }, NOW_SEC);
    const u = new URL(g.authorizationUrl);
    expect(u.searchParams.get('code_challenge_method')).toBe('S256');
    expect(u.searchParams.get('code_verifier')).toBeNull();
    expect(Buffer.from(g.stateCookie, 'base64url').toString('latin1')).not.toContain(u.searchParams.get('state')!);
  });

  it('only configured provider hosts resolve: an attacker-run GitLab cannot be used as an identity provider', () => {
    const { registry } = flow();
    for (const host of ['https://gitlab.evil.example', 'http://gitlab.acme.example', 'https://gitlab.acme.example.evil.example', 'javascript:alert(1)']) {
      expect(() => registry.get('gitlab', host)).toThrow();
    }
    expect(registry.get('gitlab', SELF).host).toBe(SELF);
    expect(() => registry.get('email')).toThrow();
  });
});

describe('account linking by email', () => {
  it('an identity with an UNVERIFIED email never joins the existing user with that email', async () => {
    const victim = await w.store.signIn(profile({ provider: 'github', subject: 'gh-victim', email: 'victim@corp.example', emailVerified: true }), NOW);
    const attacker = await w.store.signIn(profile({ provider: 'google', subject: 'g-attacker', email: 'victim@corp.example', emailVerified: false }), NOW);
    expect(attacker.created).toBe(true);
    expect(attacker.user.id).not.toBe(victim.user.id);
  });

  it('a verified identity does not attach to an existing UNVERIFIED account with that email', async () => {
    const squatter = await w.store.signIn(profile({ provider: 'microsoft', subject: 'ms-squat', email: 'owner@corp.example', emailVerified: false }), NOW);
    const owner = await w.store.signIn(profile({ provider: 'github', subject: 'gh-owner', email: 'owner@corp.example', emailVerified: true }), NOW);
    expect(owner.user.id).not.toBe(squatter.user.id);
  });

  it('email case and whitespace tricks do not bypass the verified check', async () => {
    const victim = await w.store.signIn(profile({ provider: 'github', subject: 'gh-case', email: 'case@corp.example', emailVerified: true }), NOW);
    const attacker = await w.store.signIn(profile({ provider: 'google', subject: 'g-case', email: '  CASE@corp.example ', emailVerified: false }), NOW);
    expect(attacker.user.id).not.toBe(victim.user.id);
  });
});
