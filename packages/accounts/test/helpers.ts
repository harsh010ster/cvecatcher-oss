import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';
import type { ProviderProfile } from '@cvecatcher/contracts';
import { fixedClock } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, PgTenantRepository, type Db } from '@cvecatcher/platform-core';
import { ACCOUNTS_MIGRATIONS } from '../src/index.js';
import { PgAccountsStore } from '../src/pg-accounts-store.js';
import { JwtSessionIssuer } from '../src/session-issuer.js';
import { PgSessionStore } from '../src/session-store.js';

export const PLATFORM_MIGRATIONS = fileURLToPath(new URL('../../platform-core/migrations', import.meta.url));
export const NOW = '2026-11-29T10:00:00.000Z';
export const NOW_SEC = Date.parse(NOW) / 1000;

export async function accountsWorld() {
  const db: Db = await createPgliteDb();
  await migrate(db, [PLATFORM_MIGRATIONS, ACCOUNTS_MIGRATIONS]);
  const clock = fixedClock(NOW);
  const tenants = new PgTenantRepository(db);
  const sessions = new PgSessionStore(db);
  const store = new PgAccountsStore({ db, tenants, sessions, clock });
  const issuer = new JwtSessionIssuer({ keys: [{ kid: 'k1', secret: randomBytes(32) }], store: sessions });
  return { db, clock, tenants, sessions, store, issuer };
}

export function profile(over: Partial<ProviderProfile> = {}): ProviderProfile {
  return { provider: 'github', subject: '583231', email: 'ada@example.com', emailVerified: true, displayName: 'Ada', ...over };
}
