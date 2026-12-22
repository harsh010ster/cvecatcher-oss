import { readFileSync } from 'node:fs';
import type { NvdCve, NvdCveResponse } from '../../../src/feeds/nvd/index.js';

/** Real NVD record (trimmed): CVE-2021-44228, recorded 2026-11-28 from the CVE API 2.0. */
export const LOG4J: NvdCve = JSON.parse(readFileSync(new URL('./fixtures/cve-2021-44228.json', import.meta.url), 'utf8')) as NvdCve;

/** Synthetic record covering every version-range edge case. */
export const EDGE: NvdCve = {
  id: 'CVE-2099-0001',
  published: '2099-01-02T03:04:05.678',
  lastModified: '2099-02-03T04:05:06.789',
  vulnStatus: 'Analyzed',
  descriptions: [
    { lang: 'es', value: 'Descripción.' },
    { lang: 'en', value: 'Example product before 1.2.3 allows things. Second sentence.' },
  ],
  metrics: {
    cvssMetricV40: [
      { source: 'cna@example.com', type: 'Secondary', cvssData: { version: '4.0', vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N', baseScore: 9.3 } },
    ],
    cvssMetricV31: [
      { source: 'cna@example.com', type: 'Secondary', cvssData: { version: '3.1', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L', baseScore: 7.3 } },
      { source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', baseScore: 9.8 } },
    ],
    cvssMetricV2: [{ type: 'Primary', cvssData: { version: '2.0', vectorString: 'AV:N/AC:L/Au:N/C:P/I:P/A:P', baseScore: 7.5 } }],
  },
  configurations: [
    {
      operator: 'AND',
      nodes: [
        {
          operator: 'OR',
          negate: false,
          cpeMatch: [
            // only an end bound, excluding
            { vulnerable: true, criteria: 'cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*', versionEndExcluding: '1.2.3' },
            // only an end bound, including
            { vulnerable: true, criteria: 'cpe:2.3:a:example:gadget:*:*:*:*:*:*:*:*', versionEndIncluding: '4.5' },
            // start including + end including
            { vulnerable: true, criteria: 'cpe:2.3:a:example:gizmo:*:*:*:*:*:*:*:*', versionStartIncluding: '2.0', versionEndIncluding: '2.9' },
            // start excluding + end excluding
            { vulnerable: true, criteria: 'cpe:2.3:a:example:doohickey:*:*:*:*:*:*:*:*', versionStartExcluding: '3.0', versionEndExcluding: '3.4' },
            // only a start bound
            { vulnerable: true, criteria: 'cpe:2.3:a:example:thing:*:*:*:*:*:*:*:*', versionStartIncluding: '7.0' },
            // no bounds, every version
            { vulnerable: true, criteria: 'cpe:2.3:a:example:everything:*:*:*:*:*:*:*:*' },
            // no bounds, exact version
            { vulnerable: true, criteria: 'cpe:2.3:a:example:exact:1.0.1:*:*:*:*:*:*:*' },
            // no bounds, version with escaped colon-free punctuation
            { vulnerable: true, criteria: 'cpe:2.3:a:example:escaped:1.0\\:2:*:*:*:*:*:*:*' },
            // duplicate of the first (deduped)
            { vulnerable: true, criteria: 'cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*', versionEndExcluding: '1.2.3' },
          ],
        },
        {
          operator: 'OR',
          negate: false,
          // the platform the app runs on: not vulnerable itself
          cpeMatch: [{ vulnerable: false, criteria: 'cpe:2.3:o:example:os:-:*:*:*:*:*:*:*' }],
        },
      ],
    },
    {
      nodes: [{ operator: 'OR', negate: true, cpeMatch: [{ vulnerable: true, criteria: 'cpe:2.3:a:example:negated:*:*:*:*:*:*:*:*' }] }],
    },
  ],
  references: [
    { url: 'https://example.com/patch', tags: ['Patch', 'Vendor Advisory'] },
    { url: 'https://example.com/advisory', tags: ['Vendor Advisory'] },
    { url: 'https://example.com/exploit', tags: ['Exploit'] },
    { url: 'https://example.com/blog' },
    { url: 'https://example.com/patch', tags: ['Patch'] },
  ],
};

export const REJECTED: NvdCve = {
  id: 'CVE-2099-0002',
  published: '2099-01-01T00:00:00.000',
  lastModified: '2099-03-01T00:00:00.000',
  vulnStatus: 'Rejected',
  descriptions: [{ lang: 'en', value: 'Rejected reason: This candidate was withdrawn by its CNA.' }],
  references: [],
};

export function page(cves: NvdCve[], startIndex: number, totalResults: number, resultsPerPage = cves.length): NvdCveResponse {
  return {
    resultsPerPage,
    startIndex,
    totalResults,
    timestamp: '2026-11-28T00:00:00.000',
    vulnerabilities: cves.map((cve) => ({ cve })),
  };
}

export function nvdUrl(start: string, end: string, perPage: number, startIndex: number): string {
  const p = new URLSearchParams({ lastModStartDate: start, lastModEndDate: end, resultsPerPage: String(perPage), startIndex: String(startIndex) });
  return `GET https://services.nvd.nist.gov/rest/json/cves/2.0?${p.toString()}`;
}
