/** GET/PUT /v1/email-consent: optional e-mail is off until the person says yes, and each choice is audited. */
import { afterEach, describe, expect, it } from 'vitest';
import { startAuthWorld, type AuthWorld } from './auth-world.js';
import { NOW } from './helpers.js';

let w: AuthWorld | undefined;
afterEach(async () => { await w?.close(); w = undefined; });

describe('e-mail consent', () => {
  it('starts off and unasked; yes and no are both remembered', async () => {
    w = await startAuthWorld();
    const { cookie } = await w.signIn('github');
    const { csrf } = await w.me(cookie);
    const put = (optedIn: unknown) => w!.call('PUT', '/v1/email-consent', { cookie, headers: csrf, body: { optedIn } });
    expect((await w.call('GET', '/v1/email-consent', { cookie })).json).toEqual({ optedIn: false, asked: false });
    expect((await put(true)).json).toEqual({ optedIn: true, optedInAt: NOW, asked: true });
    expect((await put(false)).json).toMatchObject({ optedIn: false, asked: true });
    expect((await w.call('GET', '/v1/email-consent', { cookie })).json).toMatchObject({ optedIn: false, asked: true });
  });

  it('needs a session and the CSRF header, and rejects anything but a boolean', async () => {
    w = await startAuthWorld();
    expect((await w.call('GET', '/v1/email-consent')).status).toBe(401);
    const { cookie } = await w.signIn('github');
    const { csrf } = await w.me(cookie);
    expect((await w.call('PUT', '/v1/email-consent', { cookie, body: { optedIn: true } })).status).toBe(403);
    for (const body of [{ optedIn: 'yes' }, {}, { optedIn: true, extra: 1 }]) {
      expect((await w.call('PUT', '/v1/email-consent', { cookie, headers: csrf, body })).status).toBe(400);
    }
    expect((await w.call('GET', '/v1/email-consent', { cookie })).json).toEqual({ optedIn: false, asked: false });
  });
});
