import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { tenantContext } from '@cvecatcher/contracts/fakes';
import { PgNotificationRefRepository } from '../../src/store/index.js';
import type { Db } from '../../src/runtime/db.js';
import { freshDb } from '../tenancy/db-fixture.js';

let db: Db;
beforeEach(async () => { db = await freshDb(); });
afterEach(async () => { await db.close(); });

describe('PgNotificationRefRepository', () => {
  it('stores one ref per (finding, provider) and overwrites on put', async () => {
    const repo = new PgNotificationRefRepository(db);
    const ctx = tenantContext('t-acme');
    await repo.put(ctx, 'f-1', { provider: 'slack', channel: 'C1', id: '111.1' });
    await repo.put(ctx, 'f-1', { provider: 'jira', channel: 'SEC', id: 'SEC-1', url: 'https://jira.example/SEC-1' });
    await repo.put(ctx, 'f-1', { provider: 'slack', channel: 'C1', id: '222.2' });
    expect(await repo.get(ctx, 'f-1', 'slack')).toEqual({ provider: 'slack', channel: 'C1', id: '222.2' });
    expect(await repo.get(ctx, 'f-1', 'jira')).toEqual({ provider: 'jira', channel: 'SEC', id: 'SEC-1', url: 'https://jira.example/SEC-1' });
    expect(await repo.get(ctx, 'f-1', 'linear')).toBeNull();
    expect(await repo.get(tenantContext('t-other'), 'f-1', 'slack')).toBeNull();
  });
});
