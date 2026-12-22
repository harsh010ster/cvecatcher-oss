/**
 * Targets.ref_route is HMAC-SHA256(routing key, lower(ref)) under a deployment-wide routing key wrapped by the
 * KMS master key. A database dump alone confirms no guessed repository name; routing, rotation and the rehash of rows
 * written before WP-121 keep webhook routing working throughout.
 */
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { T, sampleTarget, tenantContext } from '@cvecatcher/contracts/fakes';
import {
  FieldCipher, KmsKeyError, LocalKms, PgGitConnectionStore, REPO_ROUTE_KEY_SCOPE, RepoRouteKey, RepoRouteRotationError, createPgliteDb, migrate,
  repoRoutesPending, type Db,
} from '@cvecatcher/platform-core';
import { INVENTORY_MIGRATIONS_DIR, PgTargetRepository, backfillInventoryFields, rehashRepoRoutes, repoRoutesRemaining } from '../src/store.js';

const PLATFORM_CORE_MIGRATIONS = fileURLToPath(new URL('../../platform-core/migrations', import.meta.url));
const MASTER = new Uint8Array(32).fill(21);
const acme = tenantContext(T);
const other = tenantContext('t-other');
const sha256 = (s: string) => createHash('sha256').update(s, 'utf8').digest();

let db: Db;
let kms: LocalKms;
beforeEach(async () => {
  db = await createPgliteDb();
  await migrate(db, [PLATFORM_CORE_MIGRATIONS, INVENTORY_MIGRATIONS_DIR]);
  kms = new LocalKms(db, MASTER);
});
afterEach(async () => { await db.close(); });

/** What someone with a copy of the database sees. */
async function dumpRoutes(): Promise<{ id: string; route: string | null; version: number | null }[]> {
  return (await db.admin((sql) => sql.query<{ id: string; route: string | null; version: number | null }>(
    `SELECT id, encode(ref_route, 'hex') AS route, ref_route_version AS version FROM targets ORDER BY tenant_id, id`))).rows;
}

/** git_repo_route_hashed called directly with chosen digests (what an attacker with SQL access could try). */
async function hashed(routes: Buffer[], provider = 'github'): Promise<{ tenant_id: string; target_id: string }[]> {
  return (await db.withPublic((sql) => sql.query<{ tenant_id: string; target_id: string }>(
    `SELECT tenant_id, target_id FROM git_repo_route_hashed($1, '', ARRAY(SELECT decode(x, 'hex') FROM unnest($2::text[]) x))`,
    [provider, routes.map((r) => r.toString('hex'))]))).rows;
}

/** A target as a release before WP-121 wrote it: route = sha256(lower(ref)), no routing-key version. */
async function preWp121(ctx: typeof acme, id: string, ref: string, opts: { encrypted: boolean }) {
  await new PgTargetRepository(db, { fieldCipher: opts.encrypted ? undefined : null, routeKey: null }).upsert(ctx, sampleTarget({ tenantId: ctx.tenantId, id, ref }));
  await db.admin((sql) => sql.query(`UPDATE targets SET ref_route = $3, ref_route_version = NULL WHERE tenant_id = $1 AND id = $2`, [ctx.tenantId, id, sha256(ref.toLowerCase())]));
}

describe('keyed repository routing hash', () => {
  it('dump and guess: sha256 of a guessed name matches nothing; only HMAC under the routing key matches', async () => {
    const targets = new PgTargetRepository(db);
    await targets.upsert(acme, sampleTarget({ id: 'tgt-a', ref: 'Acme/Payments' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-b', ref: 'acme/payments' }));
    const rows = await dumpRoutes();
    expect(rows.map((r) => r.version)).toEqual([1, 1]);

    // The unkeyed digest of the right guess (any casing) is nowhere in the dump.
    for (const guess of ['acme/payments', 'Acme/Payments']) {
      expect(rows.map((r) => r.route)).not.toContain(sha256(guess).toString('hex'));
      expect(rows.map((r) => r.route)).not.toContain(sha256(guess.toLowerCase()).toString('hex'));
    }
    expect(await hashed([sha256('acme/payments')])).toEqual([]);
    // Neither is the routing key: tenant_keys holds it wrapped only.
    const keyRows = (await db.admin((sql) => sql.query<{ w: string }>(`SELECT encode(wrapped_key, 'hex') AS w FROM tenant_keys WHERE tenant_id = $1`, [REPO_ROUTE_KEY_SCOPE]))).rows;
    expect(keyRows).toHaveLength(1);
    const [digest] = await RepoRouteKey.of(kms).lookupDigests('acme/payments');
    expect(digest!.version).toBe(1);
    // Only HMAC with the key matches; both workspaces' rows carry the same digest (that is what routes them).
    expect(rows.map((r) => r.route)).toEqual([digest!.route.toString('hex'), digest!.route.toString('hex')]);
    expect(await hashed([digest!.route])).toEqual([{ tenant_id: T, target_id: 'tgt-a' }, { tenant_id: 't-other', target_id: 'tgt-b' }]);
    // A random key (a guessed or wrong routing key) finds nothing.
    expect(await hashed([createHmac('sha256', randomBytes(32)).update('acme/payments').digest()])).toEqual([]);
    // Malformed inputs return nothing instead of an error.
    expect(await hashed([])).toEqual([]);
    expect(await hashed([Buffer.from('short')])).toEqual([]);
    expect(await hashed([digest!.route, digest!.route, digest!.route, digest!.route, digest!.route])).toEqual([]);
  });

  it('routing finds the repository across two workspaces, case-insensitive, by provider and host; ids only', async () => {
    const targets = new PgTargetRepository(db);
    await targets.upsert(acme, sampleTarget({ id: 'tgt-a', ref: 'Acme/API', provider: 'gitlab' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-b', ref: 'acme/api', provider: 'gitlab' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-c', ref: 'acme/api', provider: 'gitlab', host: 'https://gitlab.example.com' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-d', ref: 'acme/api', provider: 'gitlab', active: false }));
    const store = new PgGitConnectionStore(db);
    const both = [{ tenantId: T, targetId: 'tgt-a' }, { tenantId: 't-other', targetId: 'tgt-b' }];
    expect(await store.routeByRepository('gitlab', 'ACME/api')).toEqual(both);
    expect(await store.routeByRepository('gitlab', 'acme/API')).toEqual(both);
    expect(await store.routeByRepository('gitlab', 'acme/api', 'https://GitLab.example.com/')).toEqual([{ tenantId: 't-other', targetId: 'tgt-c' }]);
    expect(await store.routeByRepository('gitea', 'acme/api')).toEqual([]);
    expect(await store.routeByRepository('gitlab', 'acme/other')).toEqual([]);
    const fn = await db.withPublic((sql) => sql.query(`SELECT * FROM git_repo_route_hashed('gitlab', '', ARRAY[sha256('x')])`));
    expect(fn.rows).toEqual([]);
  });

  it('a wrong routing key finds nothing; a wrong master key cannot unwrap the routing key', async () => {
    await new PgTargetRepository(db).upsert(acme, sampleTarget({ id: 'tgt-a', ref: 'acme/payments' }));
    // Another deployment's routing key (its own database, its own master key) computes digests that match nothing here.
    const elsewhere = await createPgliteDb();
    try {
      await migrate(elsewhere, [PLATFORM_CORE_MIGRATIONS]);
      const foreign = RepoRouteKey.of(new LocalKms(elsewhere, MASTER));
      await foreign.current({ create: true });
      expect(await hashed((await foreign.lookupDigests('acme/payments')).map((d) => d.route))).toEqual([]);
    } finally {
      await elsewhere.close();
    }
    // A process configured with the wrong master key fails loudly instead of routing by anything else.
    const otherDb = { ...db } as Db; // a distinct Db object over the same database (EnvelopeKms registers per Db)
    const wrong = new LocalKms(otherDb, new Uint8Array(32).fill(99));
    await expect(new PgGitConnectionStore(otherDb, { routeKey: RepoRouteKey.of(wrong) }).routeByRepository('github', 'acme/payments')).rejects.toThrow(KmsKeyError);
  });

  it('rotation keeps routing working throughout; a second rotation waits for the rehash', async () => {
    const targets = new PgTargetRepository(db);
    const store = new PgGitConnectionStore(db);
    const key = RepoRouteKey.of(kms);
    await targets.upsert(acme, sampleTarget({ id: 'tgt-v1', ref: 'acme/one' }));
    await targets.upsert(other, sampleTarget({ tenantId: other.tenantId, id: 'tgt-v1', ref: 'acme/one' }));
    const pending = (v: number) => repoRoutesPending(db, v);
    expect(await key.rotate(pending)).toBe(2);

    // Another process (its own EnvelopeKms, same master key) sees the new version at once.
    const otherDb = { ...db } as Db;
    const peer = new PgGitConnectionStore(otherDb, { routeKey: RepoRouteKey.of(new LocalKms(otherDb, MASTER)) });
    await targets.upsert(acme, sampleTarget({ id: 'tgt-v2', ref: 'acme/two' }));
    expect((await dumpRoutes()).map((r) => [r.id, r.version])).toEqual([['tgt-v1', 1], ['tgt-v2', 2], ['tgt-v1', 1]]);
    for (const s of [store, peer]) {
      expect(await s.routeByRepository('github', 'acme/one')).toEqual([{ tenantId: T, targetId: 'tgt-v1' }, { tenantId: 't-other', targetId: 'tgt-v1' }]);
      expect(await s.routeByRepository('github', 'acme/two')).toEqual([{ tenantId: T, targetId: 'tgt-v2' }]);
    }
    // Rotating again now would leave the version-1 rows outside "current and previous".
    expect(await pending(2)).toBe(2);
    await expect(key.rotate(pending)).rejects.toThrow(RepoRouteRotationError);

    expect(await rehashRepoRoutes(db, key, T)).toEqual({ version: 2, rows: 1, remaining: 0 });
    expect(await store.routeByRepository('github', 'acme/one')).toHaveLength(2); // half moved: still found
    expect(await rehashRepoRoutes(db, key, 't-other')).toEqual({ version: 2, rows: 1, remaining: 0 });
    expect(await pending(2)).toBe(0);
    expect(await key.rotate(pending)).toBe(3);
    expect(await store.routeByRepository('github', 'acme/one')).toHaveLength(2);
    expect(await peer.routeByRepository('github', 'acme/two')).toEqual([{ tenantId: T, targetId: 'tgt-v2' }]);
  });

  it('rehash of rows written before WP-121: routed by the old function until then, resumable after a crash, idempotent', async () => {
    for (let i = 0; i < 5; i++) await preWp121(acme, `tgt-${i}`, `Acme/Repo-${i}`, { encrypted: i % 2 === 0 });
    await preWp121(other, 'tgt-x', 'acme/repo-1', { encrypted: false });
    await new PgTargetRepository(db, { routeKey: null }).upsert(acme, sampleTarget({ id: 'tgt-img', kind: 'image', ref: 'ghcr.io/acme/x:1' }));
    const store = new PgGitConnectionStore(db);
    const key = RepoRouteKey.of(kms);
    expect(await repoRoutesPending(db, null)).toBe(6);
    // Before the rehash: the plain-name git_repo_route still routes them (sha256 or plaintext ref).
    expect(await store.routeByRepository('github', 'acme/repo-1')).toEqual([{ tenantId: T, targetId: 'tgt-1' }, { tenantId: 't-other', targetId: 'tgt-x' }]);
    expect(await store.routeByRepository('github', 'ACME/REPO-4')).toEqual([{ tenantId: T, targetId: 'tgt-4' }]);

    let n = 0;
    await expect(rehashRepoRoutes(db, key, T, { batchSize: 2, beforeRow: () => { if (++n === 4) throw new Error('crash'); } })).rejects.toThrow('crash');
    expect(await repoRoutesRemaining(db, T, null)).toBe(3); // batch 1 committed, batch 2 rolled back
    // Mid-rehash: keyed rows through the new function, the rest through the old one.
    for (let i = 0; i < 5; i++) expect(await store.routeByRepository('github', `acme/repo-${i}`)).toContainEqual({ tenantId: T, targetId: `tgt-${i}` });

    expect(await rehashRepoRoutes(db, key, T, { batchSize: 2 })).toEqual({ version: 1, rows: 3, remaining: 0 });
    expect(await rehashRepoRoutes(db, key, T)).toEqual({ version: 1, rows: 0, remaining: 0 }); // idempotent
    expect(await repoRoutesPending(db, null)).toBe(1); // t-other not yet
    expect(await rehashRepoRoutes(db, key, 't-other')).toEqual({ version: 1, rows: 1, remaining: 0 });
    expect(await repoRoutesPending(db, null)).toBe(0);

    const routes = (await dumpRoutes()).map((r) => r.route);
    for (let i = 0; i < 5; i++) expect(routes).not.toContain(sha256(`acme/repo-${i}`).toString('hex'));
    // Images are never routed and never get a digest.
    expect((await dumpRoutes()).find((r) => r.id === 'tgt-img')).toEqual({ id: 'tgt-img', route: null, version: null });
    // Encrypted refs were read with the workspace key; the field-encryption backfill (run after the rehash) keeps the digest.
    await backfillInventoryFields(db, FieldCipher.of(kms), T);
    for (let i = 0; i < 5; i++) {
      expect(await store.routeByRepository('github', `acme/repo-${i}`)).toContainEqual({ tenantId: T, targetId: `tgt-${i}` });
      expect(await hashed((await key.lookupDigests(`acme/repo-${i}`)).map((d) => d.route))).toContainEqual({ tenant_id: T, target_id: `tgt-${i}` });
    }
  });

  it('without a KMS nothing is keyed: no digest is written and the plaintext ref routes the row', async () => {
    const bare = await createPgliteDb();
    try {
      await migrate(bare, [PLATFORM_CORE_MIGRATIONS, INVENTORY_MIGRATIONS_DIR]);
      await new PgTargetRepository(bare).upsert(acme, sampleTarget({ id: 'tgt-a', ref: 'acme/payments' }));
      const r = (await bare.admin((sql) => sql.query(`SELECT ref_route, ref_route_version FROM targets`))).rows;
      expect(r).toEqual([{ ref_route: null, ref_route_version: null }]);
      expect(await new PgGitConnectionStore(bare).routeByRepository('github', 'acme/payments')).toEqual([{ tenantId: T, targetId: 'tgt-a' }]);
    } finally {
      await bare.close();
    }
  });
});
