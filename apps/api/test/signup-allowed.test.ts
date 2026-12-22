/** VC_SIGNUP_ALLOWED on the composed API: strangers get no account; listed people, admins and invited people do. */
import { afterEach, describe, expect, it } from 'vitest';
import { hostedEnv, startHostedWorld, type HostedWorld } from './hosted-world.js';

let w: HostedWorld | undefined;
afterEach(async () => { await w?.close(); w = undefined; });

async function emailSignIn(world: HostedWorld, email: string) {
  const n = world.external.emails.length;
  const s = await world.call('POST', '/v1/auth/email/start', { body: { email } });
  const token = /sign-in\/email\?token=([A-Za-z0-9_.~%-]+)/.exec(world.external.emails[n]?.text ?? '')?.[1];
  if (!token) return { start: s, cookie: undefined };
  const v = await world.call('POST', '/v1/auth/email/verify', { body: { token: decodeURIComponent(token) } });
  return { start: s, verify: v, cookie: v.setCookie('__Host-vc_session') };
}
const users = async (world: HostedWorld) => Number((await world.db.admin((sql) => sql.query<{ n: string }>('SELECT count(*)::text AS n FROM users'))).rows[0]!.n);

describe('VC_SIGNUP_ALLOWED', () => {
  it('a stranger gets no session and no account, by e-mail or through a provider', async () => {
    w = await startHostedWorld(hostedEnv({ VC_SIGNUP_ALLOWED: '@acme.example', VC_FLAG_LOGIN_EMAIL: 'on' }));
    expect((await emailSignIn(w, 'stranger@evil.example')).cookie).toBeUndefined();
    await expect(w.signIn('github')).rejects.toThrow(/signup_not_allowed/);
    expect(await users(w)).toBe(0);
  });

  it('a listed domain and a platform admin may sign up', async () => {
    w = await startHostedWorld(hostedEnv({ VC_SIGNUP_ALLOWED: '@acme.example', VC_PLATFORM_ADMIN_EMAILS: 'root@ops.example', VC_FLAG_LOGIN_EMAIL: 'on' }));
    expect((await emailSignIn(w, 'bob@acme.example')).cookie).toBeTruthy();
    expect((await emailSignIn(w, 'root@ops.example')).cookie).toBeTruthy();
    expect(await users(w)).toBe(2);
  });
});
