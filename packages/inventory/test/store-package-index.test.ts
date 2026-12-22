/**
 * Package -> targets index on PgSbomRepository (package_keys + GIN, targetsUsing over the LATEST SBOM only),
 * checked against the contracts fake (InMemorySbomRepository.targetsUsing / sbomPackageKeys) on PGlite.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { cpePackageKey, packageKeyString, type Asset, type Sbom } from '@cvecatcher/contracts';
import { InMemorySbomRepository, T, sampleAsset, sampleSbom, sampleTarget, sbomPackageKeys, tenantContext } from '@cvecatcher/contracts/fakes';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { indexPackageKeys, INVENTORY_MIGRATIONS_DIR, PgSbomRepository, PgTargetRepository } from '../src/store.js';

let db: Db;
let targets: PgTargetRepository;
let sboms: PgSbomRepository;
const acme = tenantContext(T);
const other = tenantContext('t-other');

const at = (minute: number) => `2026-01-01T00:${String(minute).padStart(2, '0')}:00.000Z`;
const lodash = (v: string, targetId: string) => sampleAsset('lodash', v, 'npm', { location: { targetId, manifestPath: 'package.json', direct: true } });
const django = (targetId: string) => sampleAsset('Django', '4.2.0', 'pypi', { location: { targetId, manifestPath: 'requirements.txt', direct: true } });
const sbomFor = (targetId: string, id: string, minute: number, components: Asset[], tenantId = T): Sbom =>
  sampleSbom(components.map((c) => ({ ...c, tenantId })), { id, targetId, tenantId, generatedAt: at(minute) });

beforeAll(async () => {
  db = await createPgliteDb();
  await migrate(db, [INVENTORY_MIGRATIONS_DIR]);
  targets = new PgTargetRepository(db);
  sboms = new PgSbomRepository(db);
  for (const id of ['tgt-a', 'tgt-b', 'tgt-c', 'tgt-d']) await targets.upsert(acme, sampleTarget({ id, ref: `acme/${id}` }));
  await targets.upsert(other, sampleTarget({ id: 'tgt-a', tenantId: 't-other', ref: 'other/a' }));
});
afterAll(async () => { await db.close(); });

describe('inventory_0300_package_keys', () => {
  it('adds package_keys with a GIN index and keeps FORCE RLS on sboms', async () => {
    const { rows } = await db.admin((sql) => sql.query<{ indexdef: string }>(`SELECT indexdef FROM pg_indexes WHERE tablename = 'sboms' AND indexname = 'sboms_package_keys_idx'`));
    expect(rows[0]?.indexdef).toMatch(/USING gin \(package_keys\)/);
    const rls = await db.admin((sql) => sql.query<{ relforcerowsecurity: boolean }>(`SELECT relforcerowsecurity FROM pg_class WHERE relname = 'sboms'`));
    expect(rls.rows[0]?.relforcerowsecurity).toBe(true);
  });
});

describe('indexPackageKeys', () => {
  it('is a superset of the fake sbomPackageKeys, sorted and distinct', () => {
    const comps = [
      lodash('4.17.20', 'tgt-a'), django('tgt-a'),
      sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven'),
      { ...sampleAsset('openssl', '3.0.0', 'npm'), ecosystem: undefined, purl: undefined, kind: 'appliance' as const, cpe: 'cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*' },
    ];
    const keys = indexPackageKeys(comps);
    expect(keys).toEqual([...new Set(keys)].sort());
    for (const k of sbomPackageKeys(sampleSbom(comps))) expect(keys).toContain(k);
    expect(keys).toContain(packageKeyString('pypi', 'django'));
    expect(keys).toContain(cpePackageKey('openssl', 'openssl'));
  });

  it('indexes an OS package under its source package, and the purl ecosystem when the asset has none', () => {
    const libssl: Asset = {
      ...sampleAsset('libssl3', '3.0.11-1~deb12u2', 'npm'), ecosystem: 'deb',
      purl: 'pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&upstream=openssl%403.0.11-1~deb12u2&distro=debian-12',
    };
    const rpm: Asset = { ...sampleAsset('openssl-libs', '3.0.7-27.el9', 'npm'), ecosystem: 'rpm', purl: 'pkg:rpm/redhat/openssl-libs@3.0.7-27.el9?upstream=openssl-3.0.7-27.el9.src.rpm' };
    const noEco: Asset = { ...sampleAsset('@scope/x', '1.0.0', 'npm'), ecosystem: undefined, purl: 'pkg:npm/%40scope/x@1.0.0' };
    const keys = indexPackageKeys([libssl, rpm, noEco]);
    expect(keys).toEqual(expect.arrayContaining(['deb:libssl3', 'deb:openssl', 'rpm:openssl', 'rpm:openssl-libs', 'npm:@scope/x']));
  });

  it('indexes CPE vendor/product unescaped, CPE 2.2 URIs and Asset.vendor/product', () => {
    const base = { ...sampleAsset('x', '1', 'npm'), ecosystem: undefined, purl: undefined, kind: 'appliance' as const };
    const keys = indexPackageKeys([
      { ...base, cpe: 'cpe:2.3:a:c-ares_project:c\\-ares:1.0:*:*:*:*:*:*:*' },
      { ...base, cpe: 'cpe:/a:haxx:libcurl:8.0.0' },
      { ...base, vendor: 'Apache', product: 'HTTP_Server' },
    ]);
    expect(keys).toEqual(expect.arrayContaining(['cpe:c-ares_project:c-ares', 'cpe:haxx:libcurl', 'cpe:apache:http_server']));
  });
});

describe('PgSbomRepository.targetsUsing', () => {
  it('returns the targets whose LATEST SBOM uses a package, sorted, like the fake', async () => {
    const fake = new InMemorySbomRepository();
    const all = [
      sbomFor('tgt-a', 'a1', 1, [lodash('4.17.20', 'tgt-a')]),
      sbomFor('tgt-a', 'a2', 2, [django('tgt-a')]), // lodash removed in the latest SBOM
      sbomFor('tgt-b', 'b1', 1, [lodash('4.17.21', 'tgt-b'), django('tgt-b')]),
      sbomFor('tgt-c', 'c1', 1, [django('tgt-c')]),
      sbomFor('tgt-c', 'c2', 3, [lodash('4.17.4', 'tgt-c')]), // lodash added in the latest SBOM
      sbomFor('tgt-a', 'oa1', 1, [lodash('4.17.20', 'tgt-a')], 't-other'),
    ];
    for (const s of all) {
      const ctx = s.tenantId === T ? acme : other;
      await sboms.put(ctx, s);
      await fake.put(ctx, s);
    }
    for (const keys of [['npm:lodash'], ['pypi:django'], ['npm:lodash', 'pypi:django'], ['npm:nothing'], []]) {
      expect(await sboms.targetsUsing(acme, keys)).toEqual(await fake.targetsUsing(acme, keys));
    }
    expect(await sboms.targetsUsing(acme, ['npm:lodash'])).toEqual(['tgt-b', 'tgt-c']);
    // RLS: the other tenant only sees its own target.
    expect(await sboms.targetsUsing(other, ['npm:lodash', 'pypi:django'])).toEqual(['tgt-a']);
  });

  it('breaks generated_at ties by id like latest()', async () => {
    await sboms.put(acme, sbomFor('tgt-d', 'd1', 5, [lodash('1.0.0', 'tgt-d')]));
    await sboms.put(acme, sbomFor('tgt-d', 'd2', 5, [django('tgt-d')]));
    expect((await sboms.latest(acme, 'tgt-d'))?.id).toBe('d2');
    expect(await sboms.targetsUsing(acme, ['pypi:django'])).toContain('tgt-d');
    expect(await sboms.targetsUsing(acme, ['npm:lodash'])).not.toContain('tgt-d');
  });

  it('lazily backfills SBOMs stored before the index (package_keys NULL)', async () => {
    await db.admin((sql) => sql.query(`UPDATE sboms SET package_keys = NULL WHERE tenant_id = $1`, [T]));
    expect(await sboms.targetsUsing(acme, ['npm:lodash'])).toEqual(['tgt-b', 'tgt-c']);
    const { rows } = await db.admin((sql) => sql.query<{ n: number }>(`SELECT count(*)::int AS n FROM sboms WHERE package_keys IS NULL`));
    expect(rows[0]?.n).toBe(0);
    expect(await sboms.backfillPackageKeys(acme)).toBe(0);
  });

  it('backfills in batches and only the caller tenant', async () => {
    await db.admin((sql) => sql.query(`UPDATE sboms SET package_keys = NULL`));
    expect(await sboms.backfillPackageKeys(acme, 2)).toBe(7);
    const { rows } = await db.admin((sql) => sql.query<{ tenant_id: string }>(`SELECT tenant_id FROM sboms WHERE package_keys IS NULL`));
    expect(rows.map((r) => r.tenant_id)).toEqual(['t-other']);
  });

  it('uses the GIN index for the overlap lookup', async () => {
    const plan = await db.admin(async (sql) => {
      await sql.query('SET enable_seqscan = off');
      const r = await sql.query<Record<string, string>>(`EXPLAIN SELECT id FROM sboms WHERE package_keys && ARRAY['npm:lodash']::text[]`);
      await sql.query('SET enable_seqscan = on');
      return r.rows.map((x) => Object.values(x)[0]).join('\n');
    });
    expect(plan).toMatch(/sboms_package_keys_idx/);
  });
});
