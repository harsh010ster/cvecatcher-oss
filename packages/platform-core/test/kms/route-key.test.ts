// The deployment-wide routing key (reserved KMS scope), its derivation, versions and rotation gate.
import { createHmac, hkdfSync } from 'node:crypto';
import { afterEach, describe, expect, it } from 'vitest';
import {
  AwsKms, FieldCipher, LocalKms, REPO_ROUTE_KEY_SCOPE, RepoRouteKey, RepoRouteRotationError, repoRouteDigest, resolveRepoRouteKey,
} from '../../src/kms/index.js';
import type { Db } from '../../src/runtime/index.js';
import { JsonLogger } from '../../src/runtime/index.js';
import { KEY_ARNS, MockAwsKms, keysDb, masterKey } from './helpers.js';

let db: Db | undefined;
afterEach(async () => { await db?.close(); db = undefined; });

describe('RepoRouteKey', () => {
  it('is wrapped in tenant_keys under the reserved scope; digest = HMAC(HKDF(data key, "vc-route|v1"), lower(repo))', async () => {
    db = await keysDb();
    const kms = new LocalKms(db, masterKey());
    const key = RepoRouteKey.for(db)!;
    expect(key).toBe(RepoRouteKey.of(kms));
    expect(resolveRepoRouteKey(db, undefined)).toBe(key);
    expect(resolveRepoRouteKey(db, null)).toBeNull();

    expect(await key.lookup()).toEqual([]); // lookups never create the key
    expect(await key.current({ create: false })).toBeNull();
    const h = (await key.current())!;
    expect(h.version).toBe(1);
    expect(h.digest('Acme/API')).toEqual(h.digest('acme/api'));
    expect(h.digest('acme/api')).not.toEqual(h.digest('acme/web'));

    // Reproduce the derivation from the unwrapped data key: the digest is keyed, not a plain hash.
    const dk = await (await import('../../src/kms/envelope.js')).dataKeyAccess(kms).dataKey(REPO_ROUTE_KEY_SCOPE, 1);
    const routing = Buffer.from(hkdfSync('sha256', dk, Buffer.alloc(0), Buffer.from('vc-route|v1'), 32));
    expect(h.digest('acme/api')).toEqual(createHmac('sha256', routing).update('acme/api').digest());
    expect(repoRouteDigest(routing, 'ACME/api')).toEqual(h.digest('acme/api'));

    const rows = (await db.withTenant(REPO_ROUTE_KEY_SCOPE, (sql) => sql.query<{ provider: string; n: number }>(
      `SELECT provider, length(wrapped_key) AS n FROM tenant_keys WHERE tenant_id = $1`, [REPO_ROUTE_KEY_SCOPE]))).rows;
    expect(rows).toEqual([{ provider: 'local', n: 60 }]); // wrapped: iv | tag | key, never the key itself
  });

  it('is independent of workspace keys: a workspace data key or blind-index key never equals the routing key', async () => {
    db = await keysDb();
    const kms = new LocalKms(db, masterKey());
    const h = (await RepoRouteKey.of(kms).current())!;
    const c = (await FieldCipher.of(kms).forTenant(REPO_ROUTE_KEY_SCOPE, { create: false }))!;
    // Same scope, different HKDF info: the field cipher's blind index of the same input differs from the route digest.
    expect(c.blindIndex('', 'acme/api')).not.toEqual(h.digest('acme/api'));
  });

  it('rotation: lookups try current and previous (newest first); rotate() refuses while older rows are pending', async () => {
    db = await keysDb();
    const kms = new LocalKms(db, masterKey());
    const key = RepoRouteKey.of(kms);
    const v1 = (await key.current())!;
    expect(await key.rotate(async () => 0)).toBe(2);
    const v2 = (await key.current())!;
    expect(v2.version).toBe(2);
    expect(v2.digest('acme/api')).not.toEqual(v1.digest('acme/api'));
    expect((await key.lookupDigests('acme/api'))).toEqual([{ version: 2, route: v2.digest('acme/api') }, { version: 1, route: v1.digest('acme/api') }]);
    const asked: number[] = [];
    await expect(key.rotate(async (v) => { asked.push(v); return 3; })).rejects.toThrow(RepoRouteRotationError);
    expect(asked).toEqual([2]);
    expect(await key.rotate(async () => 0)).toBe(3);
    expect((await key.lookup()).map((x) => x.version)).toEqual([3, 2]);
    // Another process (fresh EnvelopeKms, same master key) derives the same keys.
    const peer = RepoRouteKey.of(new LocalKms({ ...db } as Db, masterKey()));
    expect(await peer.lookupDigests('acme/api')).toEqual(await key.lookupDigests('acme/api'));
  });

  it('works with AWS KMS (encryption context names the reserved scope) and never logs key material', async () => {
    db = await keysDb();
    const lines: string[] = [];
    const logger = new JsonLogger({ service: 't' }, undefined, (l) => lines.push(l));
    const api = new MockAwsKms();
    const kms = new AwsKms(db, { region: 'eu', keyArns: KEY_ARNS, api, logger });
    const h = (await RepoRouteKey.of(kms).current())!;
    expect(api.calls.map((c) => [c.op, c.context.vc_tenant])).toEqual([['generateDataKey', REPO_ROUTE_KEY_SCOPE]]);
    kms.clearCache();
    expect((await RepoRouteKey.of(kms).current())!.digest('x')).toEqual(h.digest('x'));
    expect(api.calls.at(-1)?.op).toBe('decrypt');
    const dk = await (await import('../../src/kms/envelope.js')).dataKeyAccess(kms).dataKey(REPO_ROUTE_KEY_SCOPE, 1);
    expect(lines.length).toBeGreaterThan(0);
    for (const l of lines) {
      expect(l).not.toContain(Buffer.from(dk).toString('hex'));
      expect(l).not.toContain(Buffer.from(dk).toString('base64'));
    }
  });
});
