// The match cache in front of the matcher (packages/matching/src/match-cache.ts).
import { describe, expect, it } from 'vitest';
import { canonicalJson, type Advisory, type AdvisoryStore, type Asset, type Sbom } from '@cvecatcher/contracts';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import { collectCandidateAdvisories, DefaultMatcher } from '../src/index.js';
import { InMemoryMatchCacheStore, matchCacheKey, matchThroughCache, type MatchCacheStore } from '../src/match-cache.js';

const loc = (targetId: string) => ({ targetId, manifestPath: 'package-lock.json', direct: true });
const asset = (tenantId: string, id: string, over: Partial<Asset>): Asset => ({ id, tenantId, kind: 'package', name: 'x', version: '1.0.0', location: loc(`tg-${tenantId}`), ...over });
const sbom = (tenantId: string, components: Asset[]): Sbom => ({
  id: `sbom-${tenantId}`, tenantId, targetId: `tg-${tenantId}`, format: 'cyclonedx-1.6', generatedAt: '2026-11-01T00:00:00.000Z',
  generator: { name: 't', version: '0' }, sourceRevision: 'r', components,
});
const adv = (id: string, affected: Advisory['affected'], over: Partial<Advisory> = {}): Advisory => ({
  id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [], ...over,
});
const npm = (name: string, introduced: string, fixed: string) => ({ ecosystem: 'npm' as const, packageName: name, ranges: [{ type: 'SEMVER' as const, events: [{ introduced }, { fixed }] }] });

const ADVISORIES: Advisory[] = [
  adv('CVE-1', [npm('lodash', '0', '4.17.21')]),
  // Two overlapping entries: the first matching one is reported (affectedIndex).
  adv('CVE-2', [npm('lodash', '5.0.0', '6.0.0'), npm('lodash', '4.0.0', '4.17.22')]),
  adv('CVE-3', [npm('left-pad', '0', '2.0.0')], { withdrawn: '2026-02-01T00:00:00Z' }),
  adv('CVE-4', [{ cpe: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.0.0' }, { fixed: '3.0.14' }] }] }]),
  adv('DSA-1', [{ ecosystem: 'deb', packageName: 'openssl', distro: { name: 'debian', version: '12' }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.0.14-1~deb12u1' }] }] }]),
  adv('CVE-5', [{ ecosystem: 'pypi', packageName: 'requests', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.32.0' }] }] }]),
  adv('CVE-6', [{ ecosystem: 'npm', packageName: 'bad-range', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: 'not-a-version' }] }] }]),
];

/** A tenant's components: npm (affected / not), duplicates, CPE, Debian with source package, PyPI, a bound version. */
function components(tenantId: string): Asset[] {
  const a = (id: string, over: Partial<Asset>) => asset(tenantId, `${tenantId}-${id}`, over);
  return [
    a('lodash-old', { ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }),
    a('lodash-new', { ecosystem: 'npm', name: 'lodash', version: '4.17.21', purl: 'pkg:npm/lodash@4.17.21' }),
    // Same package@version in another manifest: same key, its own candidate.
    a('lodash-old-2', { ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20', location: { targetId: `tg-${tenantId}`, manifestPath: 'web/package-lock.json', direct: false } }),
    a('left-pad', { ecosystem: 'npm', name: 'left-pad', version: '1.0.0', purl: 'pkg:npm/left-pad@1.0.0' }),
    a('bad', { ecosystem: 'npm', name: 'bad-range', version: '1.0.0', purl: 'pkg:npm/bad-range@1.0.0' }),
    a('openssl-vendored', { name: 'openssl', version: '3.0.13', cpe: 'cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*' }),
    a('libssl3', { ecosystem: 'deb', name: 'libssl3', version: '3.0.13-1~deb12u1', purl: 'pkg:deb/debian/libssl3@3.0.13-1~deb12u1?upstream=openssl&distro=debian-12' }),
    a('requests', { ecosystem: 'pypi', name: 'requests', version: '2.31.0', purl: 'pkg:pypi/requests@2.31.0' }),
    a('requests-range', { ecosystem: 'pypi', name: 'requests', version: '>=2', versionStatus: 'range', purl: 'pkg:pypi/requests' }),
    // Duplicate asset id with other content: the matcher keeps one candidate per (asset id, advisory).
    a('lodash-old', { ecosystem: 'npm', name: 'lodash', version: '4.0.1', purl: 'pkg:npm/lodash@4.0.1' }),
  ];
}

async function uncached(store: Pick<AdvisoryStore, 'query'>, s: Sbom) {
  return new DefaultMatcher().match(s, await collectCandidateAdvisories(store, s.components));
}

function countingStore(inner: AdvisoryStore): Pick<AdvisoryStore, 'query'> & { queries: number } {
  const s = { queries: 0, async query(q: Parameters<AdvisoryStore['query']>[0]) { s.queries++; return inner.query(q); } };
  return s;
}

async function storeWith(advisories: Advisory[]) {
  const s = new InMemoryAdvisoryStore();
  await s.upsert(advisories);
  return s;
}

describe('matchCacheKey', () => {
  it('ignores tenant, asset id and location; keeps everything the matcher reads', () => {
    const base = asset('t1', 'a1', { ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' });
    const k = matchCacheKey(base, 'default');
    expect(k).toMatch(/^[0-9a-f]{64}$/);
    expect(matchCacheKey({ ...base, id: 'other', tenantId: 't2', location: loc('elsewhere') }, 'default')).toBe(k);
    expect(matchCacheKey({ ...base, version: '4.17.21' }, 'default')).not.toBe(k);
    expect(matchCacheKey({ ...base, purl: 'pkg:npm/lodash@4.17.20?distro=x' }, 'default')).not.toBe(k);
    expect(matchCacheKey({ ...base, versionStatus: 'range' }, 'default')).not.toBe(k);
    expect(matchCacheKey({ ...base, distro: { name: 'debian', version: '12' } }, 'default')).not.toBe(k);
    expect(matchCacheKey(base, 'other-matcher')).not.toBe(k);
  });
});

describe('matchThroughCache', () => {
  it('is byte-identical to the uncached path, cold and warm, and across tenants', async () => {
    const store = await storeWith(ADVISORIES);
    const cache = new InMemoryMatchCacheStore();
    for (const tenant of ['t1', 't2', 't3']) {
      const s = sbom(tenant, components(tenant));
      const want = canonicalJson(await uncached(store, s));
      expect(want).toContain('CVE-1');
      const counted = countingStore(store);
      const got = await matchThroughCache({ sbom: s, advisories: counted, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1' });
      expect(canonicalJson(got.candidates), tenant).toBe(want);
      if (tenant === 't1') {
        expect(got.stats.misses).toBe(got.stats.identities);
        expect(got.stats.matcherCalls).toBe(1);
      } else {
        // Every identity was computed for t1: nothing to look up or match.
        expect(got.stats).toMatchObject({ hits: got.stats.identities, misses: 0, candidateQueries: 0, matcherCalls: 0, written: 0 });
        expect(counted.queries).toBe(0);
      }
    }
  });

  it('gives the same candidates whatever the component order', async () => {
    const store = await storeWith(ADVISORIES);
    const comps = components('t1');
    const want = canonicalJson(await uncached(store, sbom('t1', comps)));
    for (const order of [[...comps].reverse(), [...comps.slice(5), ...comps.slice(0, 5)]]) {
      const cache = new InMemoryMatchCacheStore();
      // Cold, then warm with the same order.
      for (let i = 0; i < 2; i++) {
        const got = await matchThroughCache({ sbom: sbom('t1', order), advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1' });
        expect(canonicalJson(got.candidates)).toBe(want);
      }
    }
  });

  it('treats another advisory revision as a miss and finds what changed', async () => {
    const store = await storeWith(ADVISORIES);
    const cache = new InMemoryMatchCacheStore();
    const s = sbom('t1', components('t1'));
    await matchThroughCache({ sbom: s, advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1' });
    await store.upsert([adv('CVE-7', [npm('left-pad', '0', '1.0.1')], { modified: '2026-03-01T00:00:00Z' })]);
    const got = await matchThroughCache({ sbom: s, advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r2' });
    expect(got.stats.hits).toBe(0);
    expect(got.candidates.some((c) => c.advisoryId === 'CVE-7')).toBe(true);
    expect(canonicalJson(got.candidates)).toBe(canonicalJson(await uncached(store, s)));
    expect(await cache.pruneStale('r2')).toBe(0);
    const size = cache.size;
    expect(size).toBeGreaterThan(0);
    expect(await cache.pruneStale('r3')).toBe(size);
    expect(cache.size).toBe(0);
  });

  it('does not write when the advisory revision moved during the match', async () => {
    const store = await storeWith(ADVISORIES);
    const cache = new InMemoryMatchCacheStore();
    const got = await matchThroughCache({
      sbom: sbom('t1', components('t1')), advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1',
      revisionAfter: async () => 'r2',
    });
    expect(got.stats.written).toBe(0);
    expect(cache.size).toBe(0);
    expect(canonicalJson(got.candidates)).toBe(canonicalJson(await uncached(store, sbom('t1', components('t1')))));
  });

  it('stores only public data: hashes and advisory ids, never a tenant, asset id, location or package name', async () => {
    const store = await storeWith(ADVISORIES);
    const written: unknown[] = [];
    const cache: MatchCacheStore = {
      async getMany() { return new Map(); },
      async putMany(entries) { written.push(...entries); },
      async pruneStale() { return 0; },
    };
    const comps = components('tenant-secret');
    await matchThroughCache({ sbom: sbom('tenant-secret', comps), advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1' });
    const text = JSON.stringify(written);
    expect(written.length).toBeGreaterThan(0);
    for (const needle of ['tenant-secret', 'package-lock.json', 'lodash', 'libssl3', 'requests', 'openssl:openssl', ...comps.map((c) => c.id)]) expect(text).not.toContain(needle);
    for (const e of written as { key: string; advisoryIds: string[]; hits: { advisoryId: string }[] }[]) {
      expect(e.key).toMatch(/^[0-9a-f]{64}$/);
      for (const id of [...e.advisoryIds, ...e.hits.map((h) => h.advisoryId)]) expect(ADVISORIES.map((a) => a.id)).toContain(id);
    }
  });

  it('records the candidate advisories and a range hash per identity', async () => {
    const store = await storeWith(ADVISORIES);
    const cache = new InMemoryMatchCacheStore();
    const lodash = asset('t1', 'a', { ecosystem: 'npm', name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' });
    await matchThroughCache({ sbom: sbom('t1', [lodash]), advisories: store, matcher: new DefaultMatcher(), cache, matcherId: 'default', advisoryRevision: 'r1' });
    const e = (await cache.getMany([matchCacheKey(lodash, 'default')], 'r1')).get(matchCacheKey(lodash, 'default'))!;
    expect(e.advisoryIds).toEqual(['CVE-1', 'CVE-2']);
    expect(e.hits).toEqual([{ advisoryId: 'CVE-1', matchedBy: 'name+ecosystem', affectedIndex: 0 }, { advisoryId: 'CVE-2', matchedBy: 'name+ecosystem', affectedIndex: 1 }]);
    expect(e.rangeHash).toMatch(/^[0-9a-f]{64}$/);
  });
});
