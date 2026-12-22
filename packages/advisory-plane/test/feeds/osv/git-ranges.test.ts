/** WP-130 gap (c): OSV GIT-ecosystem records (CVE-2025-66442, mbedtls) are kept with their repository and indexed by it. */
import { readFileSync } from 'node:fs';
import { afterEach, describe, expect, it } from 'vitest';
import { createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { mapOsvRecord, type OsvRecord } from '../../../src/feeds/osv/index.js';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore, affectedIndexRows, canonicalRepoKey } from '../../../src/store/index.js';

const rec = JSON.parse(readFileSync(new URL('./fixtures/GIT/CVE-2025-66442.json', import.meta.url), 'utf8')) as OsvRecord;

const dbs: Db[] = [];
afterEach(async () => { await Promise.all(dbs.splice(0).map((d) => d.close())); });

describe('OSV GIT ranges', () => {
  it('maps a package-less GIT record (dropped before WP-130) with repo on each range and the tag list', () => {
    const adv = mapOsvRecord(rec)!;
    expect(adv.id).toBe('CVE-2025-66442');
    expect(adv.affected).toHaveLength(1);
    const a = adv.affected[0]!;
    expect(a.ecosystem).toBeUndefined();
    expect(a.ranges.map((r) => [(r as { repo?: string }).repo, r.events])).toEqual([
      ['https://github.com/mbed-tls/mbedtls', [{ introduced: '0' }, { last_affected: 'ec4044008d2d069da38288bc76b0fee34ec78646' }]],
      ['https://github.com/mbed-tls/tf-psa-crypto', [{ introduced: '0' }, { last_affected: '76920edddcad00ac41b248e12d937b845df7bedb' }]],
    ]);
    expect(a.versions).toContain('mbedtls-2.26.0');
    expect(a.origin).toBe('CVE-2025-66442');
  });

  it('keeps package entries unchanged and ignores GIT ranges without a repository', () => {
    const noRepo: OsvRecord = { ...rec, affected: [{ ranges: [{ type: 'GIT', events: [{ introduced: '0' }] }] }] };
    expect(mapOsvRecord(noRepo)).toBeNull();
  });

  it('indexes GIT ranges by canonical repository and finds them for any URL spelling', async () => {
    expect(affectedIndexRows(mapOsvRecord(rec)!).map((r) => r.git_repo)).toEqual(['https://github.com/mbed-tls/mbedtls', 'https://github.com/mbed-tls/tf-psa-crypto']);
    expect(canonicalRepoKey('git@github.com:Mbed-TLS/mbedtls.git')).toBe('https://github.com/mbed-tls/mbedtls');
    const db = await createPgliteDb();
    dbs.push(db);
    await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
    const store = new PgAdvisoryStore(db);
    await store.upsert([mapOsvRecord(rec)!]);
    expect((await store.queryGitRepo('git+https://github.com/Mbed-TLS/mbedtls.git')).map((a) => a.id)).toEqual(['CVE-2025-66442']);
    expect(await store.queryGitRepo('https://github.com/madler/zlib')).toEqual([]);
    expect(await store.queryGitRepo('not a url')).toEqual([]);
  });
});
