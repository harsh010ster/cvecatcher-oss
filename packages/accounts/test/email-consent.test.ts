import { afterEach, describe, expect, it } from 'vitest';
import { PgEmailConsentStore } from '../src/index.js';
import { accountsWorld, NOW, profile } from './helpers.js';

const LATER = '2026-12-03T10:00:00.000Z';
let w: Awaited<ReturnType<typeof accountsWorld>> | undefined;
afterEach(async () => {
  await w?.db.close();
  w = undefined;
});

describe('e-mail consent', () => {
  it('is unanswered by default, keeps the first opt-out time, and is cleared with the account', async () => {
    w = await accountsWorld();
    const consent = new PgEmailConsentStore(w.db);
    const u = (await w.store.signIn(profile(), NOW)).user;
    expect(await consent.get(u.id)).toEqual({});
    await consent.optIn(u.id, NOW);
    expect(await consent.get(u.id)).toEqual({ optedInAt: NOW });
    await consent.optOut(u.id, NOW);
    await consent.optOut(u.id, LATER);
    expect(await consent.get(u.id)).toEqual({ optedOutAt: NOW });
    await w.store.eraseUser(u.id);
    expect(await consent.get(u.id)).toBeNull();
    expect(await consent.get('u-nobody')).toBeNull();
  });
});
