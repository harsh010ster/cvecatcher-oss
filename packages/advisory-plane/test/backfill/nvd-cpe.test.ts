/**
 * WP-130 sources: NVD CPE lookups usable by the CLI (D8 nodejs: vendored zlib/OpenSSL matched only in the worker).
 * Fixture: real NVD API 2.0 answer for virtualMatchString=cpe:2.3:a:zlib:zlib (2026-12-02), trimmed to three CVEs and
 * split into two pages.
 */
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient, createPgliteDb, migrate, type Db } from '@cvecatcher/platform-core';
import { importNvdByCpe, nvdCpeProductsFor } from '../../src/backfill/index.js';
import { ADVISORY_PLANE_MIGRATIONS_DIR, PgAdvisoryStore } from '../../src/store/index.js';

const NVD = 'https://services.nvd.nist.gov/rest/json/cves/2.0';
const page = (i: number) => readFileSync(new URL(`./fixtures/nvd-cpe/zlib-zlib-page${i}.json`, import.meta.url), 'utf8');
const url = (start: number) => `GET ${NVD}?virtualMatchString=${encodeURIComponent('cpe:2.3:a:zlib:zlib')}&resultsPerPage=2&startIndex=${start}`;
const ok = () => new RecordedHttpClient({ [url(0)]: { body: page(0) }, [url(2)]: { body: page(1) } });
const down = () => new RecordedHttpClient({ [url(0)]: { status: 503, body: 'unavailable' } });
const ZLIB = { vendor: 'zlib', product: 'zlib' };
const NOW = new Date('2026-12-02T12:00:00Z');
const base = { pageSize: 2, delayMs: 0, now: () => NOW };

const dirs: string[] = [];
const dbs: Db[] = [];
afterEach(async () => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
  await Promise.all(dbs.splice(0).map((d) => d.close()));
});
const cacheDir = () => { const d = mkdtempSync(join(tmpdir(), 'nvd-cpe-')); dirs.push(d); return d; };

describe('importNvdByCpe', () => {
  it('derives products from component CPEs (vendored zlib, dogfood nodejs) and ignores non-CPE components', () => {
    expect(nvdCpeProductsFor([{ cpe: 'cpe:2.3:a:zlib:zlib:1.3.1:-:*:*:*:*:*:*' }, { cpe: 'cpe:2.3:a:zlib:zlib:1.4:*:*:*:*:*:*:*' }, {}, { cpe: 'cpe:2.3:a:openssl:openssl:3.5.0:*:*:*:*:*:*:*' }]))
      .toEqual([{ vendor: 'openssl', product: 'openssl' }, ZLIB]);
  });

  it('pages through NVD, upserts the CVEs, and the store answers the CPE query the matcher makes', async () => {
    const db = await createPgliteDb();
    dbs.push(db);
    await migrate(db, [ADVISORY_PLANE_MIGRATIONS_DIR]);
    const store = new PgAdvisoryStore(db);
    const http = ok();
    const r = await importNvdByCpe({ ...base, store, http, products: [ZLIB] });
    expect(http.requests).toEqual([url(0), url(2)]);
    expect(r.failed).toEqual([]);
    expect(r.gaps).toEqual([]);
    expect(r.products).toEqual([{ ...ZLIB, cves: 3, freshness: { fetchedAt: NOW.toISOString(), ageHours: 0, stale: false, origin: 'downloaded' } }]);
    expect((await store.query({ cpeVendor: 'zlib', cpeProduct: 'zlib' })).map((a) => a.id)).toEqual(['CVE-2018-25032', 'CVE-2022-37434', 'CVE-2023-45853']);
  });

  it('reuses a fresh cached answer without a request, and marks a stale one whose refresh fails', async () => {
    const dir = cacheDir();
    await importNvdByCpe({ ...base, store: new InMemoryAdvisoryStore(), http: ok(), products: [ZLIB], cacheDir: dir });
    const again = new RecordedHttpClient({});
    const warm = await importNvdByCpe({ ...base, store: new InMemoryAdvisoryStore(), http: again, products: [ZLIB], cacheDir: dir, maxAgeMs: 86_400_000 });
    expect(again.requests).toEqual([]);
    expect(warm.products[0]!.freshness.origin).toBe('cached');
    const later = new Date(NOW.getTime() + 3 * 86_400_000);
    const stale = await importNvdByCpe({ ...base, now: () => later, store: new InMemoryAdvisoryStore(), http: down(), products: [ZLIB], cacheDir: dir, maxAgeMs: 86_400_000 });
    expect(stale.failed).toEqual([]);
    expect(stale.products[0]).toMatchObject({ cves: 3, freshness: { stale: true, refreshError: 'HTTP 503', ageHours: 72, origin: 'cached' } });
  });

  it('a product NVD cannot answer and no cache holds is a named gap, never "no CVEs"', async () => {
    const r = await importNvdByCpe({ ...base, store: new InMemoryAdvisoryStore(), http: down(), products: [ZLIB] });
    expect(r.products).toEqual([]);
    expect(r.failed).toEqual([{ ...ZLIB, errorClass: 'HTTP 503' }]);
    expect(r.gaps).toEqual([{ kind: 'advisory-source-unavailable', purlType: 'cpe', count: 1, detail: 'NVD CPE: 1 product(s) could not be checked against NVD: zlib:zlib (HTTP 503)' }]);
    const offline = await importNvdByCpe({ ...base, store: new InMemoryAdvisoryStore(), products: [ZLIB], offline: true, cacheDir: cacheDir() });
    expect(offline.failed).toEqual([{ ...ZLIB, errorClass: 'offline, not cached' }]);
  });
});
