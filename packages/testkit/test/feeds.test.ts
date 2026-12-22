import { describe, expect, it } from 'vitest';
import { RecordedHttpClient } from '@cvecatcher/platform-core';
import { InMemoryAdvisoryStore } from '@cvecatcher/contracts/fakes';
import {
  FEED_URLS, feedRecordings, FIXTURE_ADVISORY_IDS, FIXTURE_CVES, fixtureAdvisories, fixtureAdvisoriesFor, fixtureAdvisory,
  fixtureEnrichments, GHSA_FIXTURE_IDS, listFixtureFiles, loadEpssApi, loadEpssCsv, loadGhsa, loadGhsaPage, loadKevCatalog,
  loadNvd, loadOsv, loadOsvModifiedIds, MALICIOUS_FIXTURE_ID, OSV_FIXTURE_IDS, readFixtureText, LenientVersionScheme,
} from '../src/index.js';

const scheme = new LenientVersionScheme();

describe('feed snapshots: raw payloads', () => {
  it('OSV records follow the OSV schema', () => {
    for (const id of OSV_FIXTURE_IDS) {
      const r = loadOsv(id);
      expect(r.id).toBe(id);
      expect(r.schema_version).toMatch(/^1\.\d+\.\d+$/);
      expect(Date.parse(r.modified)).not.toBeNaN();
      expect(r.affected.length).toBeGreaterThan(0);
      for (const a of r.affected) expect(a.package.ecosystem && a.package.name).toBeTruthy();
    }
    expect(loadOsv('GHSA-35jh-r3h4-6jhm').aliases).toContain('CVE-2021-23337');
    expect(loadOsv('GHSA-jfh8-c2jp-5v3q').aliases).toContain('CVE-2021-44228');
    expect(loadOsv('GHSA-j8r2-6x86-q33q').aliases).toContain('CVE-2023-32681');
    expect(loadOsv('GO-2022-1059').affected[0]!.ecosystem_specific?.imports?.[0]?.symbols).toEqual(['MatchStrings', 'ParseAcceptLanguage']);
  });

  it('includes a malicious-package OSV record (MAL-*)', () => {
    const mal = loadOsv(MALICIOUS_FIXTURE_ID);
    expect(mal.id).toMatch(/^MAL-/);
    expect(mal.affected[0]!.package).toMatchObject({ ecosystem: 'npm', name: 'lodahs' });
    expect(mal.affected[0]!.ranges?.[0]?.events).toEqual([{ introduced: '0' }]);
  });

  it('OSV modified_id.csv lists every record of the ecosystem, newest first', () => {
    const lines = loadOsvModifiedIds('npm').trim().split('\n');
    expect(lines.map((l) => l.split(',')[1])).toEqual(['GHSA-35jh-r3h4-6jhm', 'MAL-2025-25502']);
    const times = lines.map((l) => l.split(',')[0]!);
    expect([...times].sort().reverse()).toEqual(times);
  });

  it('GHSA REST advisories carry identifiers, ranges and patched versions', () => {
    for (const id of GHSA_FIXTURE_IDS) {
      const g = loadGhsa(id);
      expect(g.ghsa_id).toBe(id);
      expect(g.identifiers[0]).toEqual({ type: 'GHSA', value: id });
      expect(g.url).toBe(FEED_URLS.ghsa(id));
      expect(g.vulnerabilities.length).toBeGreaterThan(0);
    }
    const lodash = loadGhsa('GHSA-35jh-r3h4-6jhm').vulnerabilities.find((v) => v.package.name === 'lodash')!;
    expect(lodash).toMatchObject({ vulnerable_version_range: '< 4.17.21', first_patched_version: '4.17.21', vulnerable_functions: ['template'] });
    expect(loadGhsa('GHSA-j8r2-6x86-q33q').vulnerabilities[0]!.package.ecosystem).toBe('pip');
    const page = loadGhsaPage();
    expect(page.map((g) => g.updated_at)).toEqual([...page.map((g) => g.updated_at)].sort());
  });

  it('NVD responses are CVE API 2.0 with CVSS 3.1 and CPE configurations', () => {
    for (const cve of FIXTURE_CVES) {
      const r = loadNvd(cve);
      expect(r).toMatchObject({ format: 'NVD_CVE', version: '2.0', totalResults: 1 });
      const v = r.vulnerabilities[0]!.cve;
      expect(v.id).toBe(cve);
      expect(v.metrics.cvssMetricV31?.find((m) => m.type === 'Primary')?.cvssData.baseScore).toBe(fixtureAdvisory(cve).cvss[0]!.score);
      expect(v.configurations?.length).toBeGreaterThan(0);
    }
    expect(loadNvd('CVE-2021-44228').vulnerabilities[0]!.cve.cisaExploitAdd).toBe('2021-12-10');
  });

  it('KEV catalog is consistent and contains Log4Shell only among the fixture CVEs', () => {
    const kev = loadKevCatalog();
    expect(kev.count).toBe(kev.vulnerabilities.length);
    const ids = kev.vulnerabilities.map((v) => v.cveID);
    expect(ids).toContain('CVE-2021-44228');
    expect(ids).not.toContain('CVE-2021-23337');
    expect(ids).not.toContain('CVE-2023-32681');
  });

  it('EPSS API and CSV agree', () => {
    const api = loadEpssApi();
    expect(api.total).toBe(3);
    const csv = loadEpssCsv().trim().split('\n');
    expect(csv[0]).toMatch(/^#model_version:v\d{4}\.\d{2}\.\d{2},score_date:/);
    expect(csv[1]).toBe('cve,epss,percentile');
    for (const row of csv.slice(2)) {
      const [cve, epss] = row.split(',');
      expect(Number(api.data.find((d) => d.cve === cve)!.epss)).toBeCloseTo(Number(epss), 5);
    }
  });

  it('contains no personal contact data or credentials', () => {
    for (const f of listFixtureFiles('feeds')) {
      const text = readFixtureText('feeds', ...f.split('/'));
      const emails = text.replace(/https?:\/\/[^\s"]+/g, '').match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g) ?? [];
      // Only organizational CNA/CVE-source mailboxes (e.g. security@apache.org) are allowed.
      for (const e of emails) expect(e, f).toMatch(/^(security|nvd|report|security-advisories|cve|psirt|secure|cna|vuln|security-alert)[^@]*@/);
      expect(text).not.toMatch(/AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[abprs]-/);
    }
  });
});

describe('feed snapshots: normalized advisories', () => {
  it('cover every fixture CVE plus the Go and malicious records, sorted by id', () => {
    const all = fixtureAdvisories();
    expect(all.map((a) => a.id)).toEqual(['CVE-2021-23337', 'CVE-2021-44228', 'CVE-2022-32149', 'CVE-2023-32681', 'MAL-2025-25502']);
    expect(FIXTURE_ADVISORY_IDS).toHaveLength(5);
    expect(fixtureAdvisory('GO-2022-1059').id).toBe('CVE-2022-32149');
    expect(fixtureAdvisory(MALICIOUS_FIXTURE_ID).malicious).toBe(true);
  });

  it('agree with the raw OSV payloads (aliases and package ranges)', () => {
    const osvFor: Record<string, string> = { 'CVE-2021-23337': 'GHSA-35jh-r3h4-6jhm', 'CVE-2021-44228': 'GHSA-jfh8-c2jp-5v3q', 'CVE-2023-32681': 'GHSA-j8r2-6x86-q33q', 'CVE-2022-32149': 'GO-2022-1059', 'MAL-2025-25502': 'MAL-2025-25502' };
    for (const a of fixtureAdvisories()) {
      const raw = loadOsv(osvFor[a.id] as (typeof OSV_FIXTURE_IDS)[number]);
      const rawIds = new Set([raw.id, ...(raw.aliases ?? [])]);
      expect(new Set([a.id, ...a.aliases])).toEqual(rawIds);
      for (const r of a.affected.filter((x) => x.packageName)) {
        const rawRanges = raw.affected.filter((x) => x.package.name === r.packageName).flatMap((x) => x.ranges ?? []).map((x) => JSON.stringify(x.events));
        for (const range of r.ranges) expect(rawRanges, `${a.id} ${r.packageName}`).toContain(JSON.stringify(range.events));
      }
    }
  });

  it('carry KEV and EPSS consistent with those feeds', () => {
    const kev = loadKevCatalog().vulnerabilities.find((v) => v.cveID === 'CVE-2021-44228')!;
    expect(fixtureAdvisory('CVE-2021-44228').kev).toEqual({ dateAdded: kev.dateAdded, dueDate: kev.dueDate, knownRansomwareUse: true });
    for (const d of loadEpssApi().data) expect(fixtureAdvisory(d.cve).epss).toEqual({ score: Number(d.epss), percentile: Number(d.percentile), date: d.date });
    expect(fixtureEnrichments('kev').every((e) => e.kev && !e.epss)).toBe(true);
    expect(fixtureEnrichments('epss')).toHaveLength(3);
    expect(fixtureEnrichments()).toHaveLength(6);
  });

  it('affect exactly the vulnerable fixture versions', () => {
    const range = (id: string, pkg: string) => fixtureAdvisory(id).affected.find((r) => r.packageName === pkg)!;
    expect(scheme.isAffected('4.17.20', range('CVE-2021-23337', 'lodash'))).toBe(true);
    expect(scheme.isAffected('4.17.21', range('CVE-2021-23337', 'lodash'))).toBe(false);
    expect(scheme.isAffected('2.14.1', range('CVE-2021-44228', 'org.apache.logging.log4j:log4j-core'))).toBe(true);
    expect(scheme.isAffected('2.15.0', range('CVE-2021-44228', 'org.apache.logging.log4j:log4j-core'))).toBe(false);
    expect(scheme.isAffected('2.25.0', range('CVE-2023-32681', 'requests'))).toBe(true);
    expect(scheme.isAffected('2.31.0', range('CVE-2023-32681', 'requests'))).toBe(false);
    expect(scheme.isAffected('0.3.7', range('CVE-2022-32149', 'golang.org/x/text'))).toBe(true);
  });

  it('per-source slices merge back into the canonical records in the fake store', async () => {
    const store = new InMemoryAdvisoryStore();
    await store.upsert(fixtureAdvisoriesFor('nvd'));
    await store.upsert(fixtureAdvisoriesFor('ghsa'));
    await store.upsert(fixtureAdvisoriesFor('osv'));
    await store.applyEnrichments(fixtureEnrichments());
    const log4j = (await store.findByAlias('GHSA-jfh8-c2jp-5v3q'))!;
    expect(log4j.id).toBe('CVE-2021-44228');
    expect(log4j.kev?.knownRansomwareUse).toBe(true);
    expect(log4j.cvss[0]!.score).toBe(10);
    expect(new Set(log4j.sources)).toEqual(new Set(['nvd', 'ghsa', 'osv']));
    expect(fixtureAdvisoriesFor('nvd').every((a) => a.affected.every((r) => r.cpe))).toBe(true);
  });

  it('returns fresh copies', () => {
    const a = fixtureAdvisories();
    a[0]!.aliases.push('X');
    expect(fixtureAdvisories()[0]!.aliases).not.toContain('X');
  });
});

describe('feedRecordings()', () => {
  it('serves the snapshots through RecordedHttpClient at the real URLs', async () => {
    const http = new RecordedHttpClient(feedRecordings());
    const get = async (url: string) => {
      const r = await http.request({ method: 'GET', url });
      return { status: r.status, text: new TextDecoder().decode(r.body) };
    };
    expect(JSON.parse((await get(FEED_URLS.osvApi('GHSA-35jh-r3h4-6jhm'))).text).id).toBe('GHSA-35jh-r3h4-6jhm');
    expect(JSON.parse((await get(FEED_URLS.osvBucket('Go', 'GO-2022-1059'))).text).id).toBe('GO-2022-1059');
    expect((await get(FEED_URLS.osvModifiedIds('PyPI'))).text).toContain('GHSA-j8r2-6x86-q33q');
    expect(JSON.parse((await get(FEED_URLS.nvd('CVE-2021-44228'))).text).totalResults).toBe(1);
    expect(JSON.parse((await get(FEED_URLS.kev)).text).catalogVersion).toBeTruthy();
    expect(JSON.parse((await get(FEED_URLS.epssApi)).text).data).toHaveLength(3);
    expect(JSON.parse((await get(FEED_URLS.ghsaList)).text)).toHaveLength(4);
    await expect(http.request({ method: 'GET', url: 'https://api.osv.dev/v1/vulns/NOPE' })).rejects.toThrow(/no recording/);
  });
});
