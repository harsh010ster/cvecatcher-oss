import { randomBytes } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import { FakeMailer, InMemorySecretStore, RecordingLogger } from '@cvecatcher/contracts/fakes';
import { MagicLinkService } from '../src/magic-link.js';
import { JwtSessionIssuer, loadOrCreateSessionKey, PLATFORM_SECRET_TENANT, SESSION_KEY_SECRET } from '../src/session-issuer.js';
import { InMemorySessionStore } from '../src/session-store.js';
import { accountsWorld, NOW, NOW_SEC } from './helpers.js';

type W = Awaited<ReturnType<typeof accountsWorld>>;
let w: W | undefined;
afterEach(async () => {
  await w?.db.close();
  w = undefined;
});

const claims = { sub: 'usr_1', tenantId: 't-1', role: 'member' as const };
const key = () => ({ kid: 'k1', secret: randomBytes(32) });

describe('JwtSessionIssuer', () => {
  it('issues a 12 h HS256 token that verifies, and rejects tampering, other keys and expiry', async () => {
    const k = key();
    const issuer = new JwtSessionIssuer({ keys: [k], store: new InMemorySessionStore() });
    const token = await issuer.issue(claims, NOW_SEC);
    const header = JSON.parse(Buffer.from(token.split('.')[0]!, 'base64url').toString());
    expect(header).toEqual({ alg: 'HS256', typ: 'JWT', kid: 'k1' });
    const v = await issuer.verify(token, NOW_SEC + 60);
    expect(v).toMatchObject({ ...claims, iat: NOW_SEC, exp: NOW_SEC + 12 * 3600 });
    expect(await issuer.verify(token, NOW_SEC + 12 * 3600)).toBeNull();

    const [h, p, s] = token.split('.') as [string, string, string];
    const forged = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(p, 'base64url').toString()), role: 'owner' })).toString('base64url');
    expect(await issuer.verify(`${h}.${forged}.${s}`, NOW_SEC)).toBeNull();
    const none = Buffer.from(JSON.stringify({ alg: 'none', kid: 'k1' })).toString('base64url');
    expect(await issuer.verify(`${none}.${p}.`, NOW_SEC)).toBeNull();
    expect(await new JwtSessionIssuer({ keys: [key()] }).verify(token, NOW_SEC)).toBeNull();
    expect(await issuer.verify('garbage', NOW_SEC)).toBeNull();
  });

  it('verifies tokens signed with a previous key during rotation', async () => {
    const old = key();
    const fresh = { kid: 'k2', secret: randomBytes(32) };
    const token = await new JwtSessionIssuer({ keys: [old] }).issue(claims, NOW_SEC);
    expect(await new JwtSessionIssuer({ keys: [fresh, old] }).verify(token, NOW_SEC)).not.toBeNull();
  });

  it('sign-out revokes the session immediately (revocation list in Postgres)', async () => {
    w = await accountsWorld();
    const s = await w.issuer.start(claims, NOW_SEC);
    expect(await w.issuer.verify(s.token, NOW_SEC + 1)).not.toBeNull();
    await w.issuer.revoke(s.sessionId, NOW_SEC + 2);
    expect(await w.issuer.verify(s.token, NOW_SEC + 3)).toBeNull();
    const row = (await w.db.admin((sql) => sql.query<Record<string, unknown>>(`SELECT * FROM sessions`))).rows[0]!;
    expect(JSON.stringify(row)).not.toContain(s.refreshToken.split('.')[1]!);
  });

  it('rotates refresh tokens; a reused refresh token revokes every session of that person in the workspace', async () => {
    w = await accountsWorld();
    const role = async () => 'admin' as const;
    const first = await w.issuer.start(claims, NOW_SEC);
    const second = await w.issuer.refresh(first.refreshToken, NOW_SEC + 3600, role);
    expect(second).not.toBeNull();
    expect((await w.issuer.verify(second!.token, NOW_SEC + 3601))?.role).toBe('admin'); // current role, not the old one
    expect(await w.issuer.verify(first.token, NOW_SEC + 3601)).toBeNull(); // the old access token died with rotation

    // An attacker replays the first refresh token: both the stolen chain and the legitimate one end.
    expect(await w.issuer.refresh(first.refreshToken, NOW_SEC + 3700, role)).toBeNull();
    expect(await w.issuer.verify(second!.token, NOW_SEC + 3701)).toBeNull();
    expect(await w.issuer.refresh(second!.refreshToken, NOW_SEC + 3702, role)).toBeNull();
  });

  it('refresh fails for removed members, bad secrets and after 30 days', async () => {
    w = await accountsWorld();
    const s = await w.issuer.start(claims, NOW_SEC);
    expect(await w.issuer.refresh(`${s.sessionId}.wrong`, NOW_SEC, async () => 'member')).toBeNull();
    expect(await w.issuer.refresh(s.refreshToken, NOW_SEC + 31 * 86400, async () => 'member')).toBeNull();
    expect(await w.issuer.refresh(s.refreshToken, NOW_SEC + 10, async () => null)).toBeNull();
    expect(await w.issuer.verify(s.token, NOW_SEC + 11)).toBeNull();
  });

  it('CSRF tokens are bound to the session', async () => {
    const issuer = new JwtSessionIssuer({ keys: [key()] });
    const t = issuer.csrfToken('ses_a');
    expect(issuer.verifyCsrf('ses_a', t)).toBe(true);
    expect(issuer.verifyCsrf('ses_b', t)).toBe(false);
    expect(issuer.verifyCsrf('ses_a', undefined)).toBe(false);
  });

  it('loads the signing key from the SecretStore, creating it once', async () => {
    const secrets = new InMemorySecretStore();
    const logger = new RecordingLogger();
    const a = await loadOrCreateSessionKey(secrets, logger);
    const b = await loadOrCreateSessionKey(secrets, logger);
    expect(Buffer.from(a.secret).equals(Buffer.from(b.secret))).toBe(true);
    expect(a.secret.length).toBe(32);
    expect(await secrets.get(PLATFORM_SECRET_TENANT, SESSION_KEY_SECRET)).toBeTruthy();
    expect(JSON.stringify(logger.lines)).not.toContain(Buffer.from(a.secret).toString('base64url'));
  });
});

describe('MagicLinkService', () => {
  async function setup() {
    w = await accountsWorld();
    const mailer = new FakeMailer();
    const links = new MagicLinkService({ store: w.sessions, mailer, verifyUrl: 'https://api.cvecatcher.example/v1/auth/email/verify' });
    const tokenOf = (i: number) => new URL(String(mailer.sent[i]!.data['url'])).searchParams.get('token')!;
    return { w, mailer, links, tokenOf };
  }

  it('sends a single-use link through the Mailer, hashed at rest', async () => {
    const { w, mailer, links, tokenOf } = await setup();
    await links.start(' Erin@Example.com ', { returnTo: '/findings' }, NOW);
    expect(mailer.sent).toHaveLength(1);
    expect(mailer.sent[0]).toMatchObject({ to: { email: 'erin@example.com' }, template: 'magic-link', data: { expiresInMinutes: 15, expiresAt: '2026-11-29T10:15:00.000Z' } });
    const token = tokenOf(0);
    const dump = JSON.stringify((await w.db.admin((sql) => sql.query(`SELECT * FROM sessions`))).rows);
    expect(dump).not.toContain(token.split('.')[1]!);

    const v = await links.verify(token, '2026-11-29T10:05:00.000Z');
    expect(v).toEqual({ profile: { provider: 'email', subject: expect.stringMatching(/^[0-9a-f]{64}$/), email: 'erin@example.com', emailVerified: true, displayName: 'erin' }, returnTo: '/findings' });
    await expect(links.verify(token, '2026-11-29T10:06:00.000Z')).rejects.toMatchObject({ code: 'link_invalid' });
    // The address is gone from the row once used.
    expect(JSON.stringify((await w.db.admin((sql) => sql.query(`SELECT * FROM sessions`))).rows)).not.toContain('erin@');
  });

  it('expires after 15 minutes and rejects malformed or forged tokens', async () => {
    const { links, tokenOf } = await setup();
    await links.start('erin@example.com', {}, NOW);
    const token = tokenOf(0);
    await expect(links.verify(token, '2026-11-29T10:15:00.000Z')).rejects.toMatchObject({ code: 'link_invalid' });
    await expect(links.verify(`${token.split('.')[0]}.${'A'.repeat(43)}`, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
    await expect(links.verify('nonsense', NOW)).rejects.toMatchObject({ code: 'link_invalid' });
    await expect(links.start('not an email', {}, NOW)).rejects.toMatchObject({ code: 'link_invalid' });
  });

  it('purge removes expired links', async () => {
    const { w, links } = await setup();
    await links.start('erin@example.com', {}, NOW);
    expect(await w.sessions.purge('2026-11-29T11:00:00.000Z')).toBe(1);
  });
});
