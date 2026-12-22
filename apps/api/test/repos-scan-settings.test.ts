/** Per-repository includeTestFixtures (PUT/GET /v1/repos), the skipped-fixture note, and "queued" on first scan. */
import { afterEach, describe, expect, it } from 'vitest';
import { InMemoryRepoScanSettingsStore, InMemoryScanProgressStore, type RepoScanSettingsStore } from '@cvecatcher/inventory';
import { repoTargetId } from '../src/routes/repos.js';
import { ctxA, ctxOther, startRepoWorld, VIEWER, type RepoWorld } from './repos-world.js';

let w: RepoWorld;
afterEach(async () => w?.close());

async function addWeb(world: RepoWorld) {
  const gh = await world.connections.create(ctxA(), { provider: 'github', auth: 'app', account: '1', secretRef: 's', createdBy: 'u' }, '2026-01-01T00:00:00Z');
  const r = await world.api('POST', '/v1/repos', { body: { connectionId: gh.id, fullName: 'acme/web', environment: 'prod' } });
  expect(r.status).toBe(201);
  return repoTargetId('github', undefined, 'acme/web');
}

describe('includeTestFixtures', () => {
  it('defaults to false, is set per repository with PUT, listed by GET, audited, tenant-scoped', async () => {
    const scanSettings = new InMemoryRepoScanSettingsStore();
    w = await startRepoWorld({ deps: { scanSettings } });
    const id = await addWeb(w);
    expect((await w.api('GET', '/v1/repos')).json.items[0]).toMatchObject({ id, includeTestFixtures: false });

    const up = await w.api('PUT', `/v1/repos/${id}`, { body: { includeTestFixtures: true } });
    expect(up.status).toBe(200);
    expect(up.json).toMatchObject({ repo: { id, includeTestFixtures: true }, changed: ['includeTestFixtures'] });
    expect(await scanSettings.get(ctxA(), id)).toEqual({ includeTestFixtures: true });
    expect(await scanSettings.get(ctxOther(), id)).toEqual({ includeTestFixtures: false });
    expect((await w.api('GET', '/v1/repos')).json.items[0]).toMatchObject({ includeTestFixtures: true });
    // Same value again: nothing changed. Together with other fields: both listed.
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { includeTestFixtures: true } })).json.changed).toEqual([]);
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { includeTestFixtures: false, environment: 'dev' } })).json.changed).toEqual(['environment', 'includeTestFixtures']);
    const audit = w.audit.events.get('t-acme' as never)!.filter((e) => e.action === 'repo.update');
    expect(audit.map((e) => e.data['changed'])).toContainEqual(['includeTestFixtures']);
  });

  it('rejects a non-boolean, needs write permission, and is not offered without a settings store', async () => {
    w = await startRepoWorld({ deps: { scanSettings: new InMemoryRepoScanSettingsStore() } });
    const id = await addWeb(w);
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { includeTestFixtures: 'yes' } })).json.details.code).toBe('invalid_request');
    expect((await w.api('PUT', `/v1/repos/${id}`, { token: VIEWER(), body: { includeTestFixtures: true } })).status).toBe(403);
    await w.close();

    w = await startRepoWorld();
    const id2 = await addWeb(w);
    const r = await w.api('PUT', `/v1/repos/${id2}`, { body: { includeTestFixtures: true } });
    expect(r.status).toBe(503);
    expect((await w.api('GET', '/v1/repos')).json.items[0]).not.toHaveProperty('includeTestFixtures');
  });

  it('GET /v1/repos names the fixture files the last scan skipped; a started first scan is queued', async () => {
    const scanProgress = new InMemoryScanProgressStore();
    w = await startRepoWorld({ deps: { scanProgress } });
    const id = await addWeb(w);
    expect(w.scans.started.flat()).toContain(id);
    expect(await scanProgress.list(ctxA(), [id])).toEqual([{ targetId: id, stage: 'queued', updatedAt: expect.any(String) }]);
    expect((await w.api('GET', '/v1/repos')).json.items[0]).toMatchObject({ id, skippedTestFixtures: null });
    await scanProgress.put(ctxA(), { targetId: id, stage: 'done', packages: 1050, skippedFixtures: 880, updatedAt: '2026-12-02T10:00:00.000Z' });
    expect((await w.api('GET', '/v1/repos')).json.items[0]).toMatchObject({ id, skippedTestFixtures: 880 });
  });

  it('a settings store that fails on write answers an error (nothing half-changed is reported)', async () => {
    const broken: RepoScanSettingsStore = { get: async () => ({ includeTestFixtures: false }), set: async () => { throw new Error('db down'); } };
    w = await startRepoWorld({ deps: { scanSettings: broken } });
    const id = await addWeb(w);
    expect((await w.api('PUT', `/v1/repos/${id}`, { body: { includeTestFixtures: true } })).status).toBe(500);
  });
});
