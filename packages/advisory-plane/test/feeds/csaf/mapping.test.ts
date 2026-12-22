import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import { CsafDocumentError, mapCsafDocument } from '../../../src/feeds/csaf/index.js';
import { parsePurl, parseVers, purlEcosystemPackage } from '../../../src/feeds/csaf/identifiers.js';
import { cpeAnyVersion, cpeVendorProduct, toCpe23 } from '../../../src/store/cpe.js';
import { csafFixture } from './helpers.js';

/** contracts v0.3 adds AffectedRange.origin; these shape assertions predate it and compare without it (origin has its own test). */
const stripOrigin = <T,>(x: T): T => (Array.isArray(x) ? (x.map((r) => stripOrigin(r)) as T) : x && typeof x === 'object' && 'ranges' in (x as object) ? (({ origin: _o, ...r }) => r)(x as { origin?: string }) as T : x);


describe('CSAF mapping: Red Hat VEX (relationships + rpm/pypi purls)', () => {
  const { advisories, unmappedProducts } = mapCsafDocument(csafFixture('cve-2026-0001.json'), { url: 'https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-0001.json' });
  const a = advisories[0]!;

  it('emits one advisory per vulnerability, CVE canonical, GHSA from ids as alias, bugzilla ids ignored', () => {
    expect(advisories).toHaveLength(1);
    expect(a.id).toBe('CVE-2026-0001');
    expect(a.aliases).toEqual(['GHSA-c2h4-p6q8-r9v3']);
    expect(a.sources).toEqual(['vendor-csaf']);
    expect(a.summary).toBe('libexample: heap overflow in parser');
    expect(a.details).toBe('A heap overflow was found in the libexample parser.');
    expect(a.published).toBe('2026-10-31T00:00:00.000Z');
    expect(a.modified).toBe('2026-11-20T10:00:00.000Z');
  });

  it('de-duplicates CVSS scores repeated per product', () => {
    expect(a.cvss).toEqual([{ version: '3.1', score: 7.5, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H' }]);
  });

  it('maps known_affected/fixed through relationships to purl ranges', () => {
    expect(stripOrigin(a.affected)).toEqual([
      { purl: 'pkg:pypi/Example_Lib', ecosystem: 'pypi', packageName: 'example-lib', ranges: [], versions: ['1.2.0'] },
      {
        purl: 'pkg:rpm/redhat/libexample',
        // fixed on RHEL 9 (both arches collapse into one fix) but affected without a version on RHEL 8:
        // the platform cannot be expressed in AffectedRange, so the "all versions" range is kept (over-match).
        ranges: [
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '2.4.1-3.el9_4' }] },
          { type: 'ECOSYSTEM', events: [{ introduced: '0' }] },
        ],
      },
    ]);
    expect(unmappedProducts).toBe(1); // unidentified-component has no helper
  });

  it('keeps references, document URL first-class, de-duplicated', () => {
    expect(a.references).toEqual([
      { type: 'ADVISORY', url: 'https://access.redhat.com/security/cve/CVE-2026-0001' },
      { type: 'ADVISORY', url: 'https://security.access.redhat.com/data/csaf/v2/vex/2026/cve-2026-0001.json' },
      { type: 'WEB', url: 'https://bugzilla.redhat.com/show_bug.cgi?id=2400001' },
    ]);
  });
});

describe('CSAF mapping: synthetic vendor document (cpe + vers, npm/maven purls, ids)', () => {
  const doc = csafFixture('acme-synthetic.json');
  const { advisories, unmappedProducts } = mapCsafDocument(doc);

  it('maps a CPE product with product_version_range (vers) and an exact CPE version', () => {
    const gw = advisories.find((x) => x.id === 'CVE-2026-1111')!;
    expect(stripOrigin(gw.affected)).toEqual([{
      cpe: 'cpe:2.3:h:acme:gateway:*:*:*:*:*:*:*:*',
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0' }, { fixed: '2.4.1' }] }],
      versions: ['1.9.9'],
    }]);
    // CVSS 3.0 is carried as '3.1' with its original vector (contract has no '3.0'); sorted by score.
    expect(gw.cvss.map((c) => c.vector)).toEqual(['CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N']);
  });

  it('uses a GHSA from ids as canonical id when there is no CVE and maps npm/maven purls', () => {
    const lib = advisories.find((x) => x.id === 'GHSA-qqqq-rrrr-vvvv')!;
    expect(lib.aliases).toEqual([]);
    expect(lib.details).toBe('Document-level summary used when a vulnerability has no description.');
    expect(stripOrigin(lib.affected)).toEqual([
      { purl: 'pkg:maven/com.acme/acme-core', ecosystem: 'maven', packageName: 'com.acme:acme-core', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.5.0' }] }], versions: ['1.4.0'] },
      { purl: 'pkg:npm/%40acme/sdk', ecosystem: 'npm', packageName: '@acme/sdk', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '3.1.1' }] }], versions: ['3.1.0'] },
    ]);
  });

  it('falls back to "<tracking id>#<n>" ids and never aliases the document id', () => {
    expect(advisories.map((x) => x.id)).toEqual(['CVE-2026-1111', 'GHSA-qqqq-rrrr-vvvv', 'ACME-SA-2026-001#3']);
    for (const x of advisories) expect(x.aliases).not.toContain('ACME-SA-2026-001');
    expect(stripOrigin(advisories[2]!.affected)).toEqual([]);
    expect(unmappedProducts).toBe(2); // ACC-OLD has no helper (in two vulnerabilities)
  });

  it('can synthesize CPEs from vendor/product branches when asked', () => {
    const { advisories: syn, unmappedProducts: un } = mapCsafDocument(doc, { synthesizeCpe: true });
    expect(un).toBe(0);
    expect(stripOrigin(syn[2]!.affected)).toEqual([{
      cpe: 'cpe:2.3:a:acme:acme_control_center:*:*:*:*:*:*:*:*',
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.2' }] }],
    }]);
  });

  it('is deterministic regardless of product_status order', () => {
    const shuffled = structuredClone(doc);
    for (const v of shuffled.vulnerabilities ?? []) {
      v.product_status!.known_affected?.reverse();
      v.product_status!.fixed?.reverse();
    }
    shuffled.product_tree!.full_product_names!.reverse();
    expect(canonicalJson(mapCsafDocument(shuffled))).toBe(canonicalJson(mapCsafDocument(doc)));
  });
});

describe('CSAF mapping: real vendor documents', () => {
  it('Siemens: vers ranges without helpers yield no ranges; title falls back from the bare CVE id', () => {
    const { advisories, unmappedProducts } = mapCsafDocument(csafFixture('ssa-443410.json'));
    expect(advisories.map((a) => a.id)).toEqual(['CVE-2026-111497']);
    expect(advisories[0]!.summary).toBe('SSA-443410: Node2Shell Vulnerability in Industrial Edge Management Applications');
    expect(stripOrigin(advisories[0]!.affected)).toEqual([]);
    expect(advisories[0]!.cvss[0]?.score).toBe(9.8);
    expect(unmappedProducts).toBe(10);
  });

  it('Siemens with synthesizeCpe maps vers:intdot ranges', () => {
    const { advisories } = mapCsafDocument(csafFixture('ssa-443410.json'), { synthesizeCpe: true });
    const ccc = advisories[0]!.affected.find((r) => r.cpe?.includes(':cloud_connector_configurator:'));
    expect(stripOrigin(ccc)).toEqual({ cpe: 'cpe:2.3:a:siemens:cloud_connector_configurator:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.24.3' }] }] });
  });

  it('Cisco: five CVEs from one document, none collapsed into the document id', () => {
    const { advisories } = mapCsafDocument(csafFixture('cisco-sa-nginx-nov-2026-e8jska2s.json'));
    expect(advisories.map((a) => a.id)).toEqual(['CVE-2026-113425', 'CVE-2026-121810', 'CVE-2026-123007', 'CVE-2026-123633', 'CVE-2026-123634']);
    for (const a of advisories) {
      expect(a.aliases).toEqual([]);
      expect(a.modified).toBe('2026-11-27T20:04:26.000Z');
      expect(a.references.some((r) => r.url.includes('cisco-sa-nginx-nov-2026-e8jska2s'))).toBe(true);
    }
  });
});

describe('CSAF mapping: governance and validation', () => {
  it('drops non-public (TLP:AMBER) documents', () => {
    expect(mapCsafDocument(csafFixture('amber.json')).advisories).toEqual([]);
  });
  it('rejects documents that are not CSAF 2.x', () => {
    expect(() => mapCsafDocument({ document: { csaf_version: '1.2', tracking: { id: 'x' } } })).toThrow(CsafDocumentError);
    expect(() => mapCsafDocument({ document: { csaf_version: '2.0' } })).toThrow(/tracking.id/);
    expect(() => mapCsafDocument({} as never)).toThrow(CsafDocumentError);
  });
});

describe('identifier helpers', () => {
  it('parses purls into the contract package naming', () => {
    const cases: [string, string, string | null][] = [
      ['pkg:npm/%40babel/core@7.0.0', 'pkg:npm/%40babel/core', 'npm|@babel/core'],
      ['pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar', 'pkg:maven/org.apache.logging.log4j/log4j-core', 'maven|org.apache.logging.log4j:log4j-core'],
      ['pkg:golang/github.com/gin-gonic/gin@v1.9.0', 'pkg:golang/github.com/gin-gonic/gin', 'go|github.com/gin-gonic/gin'],
      ['pkg:gem/rails@7.0.0', 'pkg:gem/rails', 'rubygems|rails'],
      ['pkg:rpm/redhat/openssl@3.0.7-1.el9?arch=x86_64', 'pkg:rpm/redhat/openssl', null],
    ];
    for (const [purl, base, eco] of cases) {
      const p = parsePurl(purl)!;
      expect(p.base).toBe(base);
      const e = purlEcosystemPackage(p);
      expect(e ? `${e.ecosystem}|${e.packageName}` : null).toBe(eco);
    }
    expect(parsePurl('pkg:oci/vllm@sha256%3Aabc?repository_url=x')?.version).toBe('sha256:abc');
    expect(parsePurl('not-a-purl')).toBeNull();
  });

  it('parses vers ranges', () => {
    expect(parseVers('vers:all/*')).toEqual({ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }], versions: [] });
    expect(parseVers('vers:intdot/<1.24.3')).toEqual({ ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.24.3' }] }], versions: [] });
    expect(parseVers('vers:semver/>=1.0.0|<=1.2.0|>=2.0.0|<2.1.0|2.5.0')).toEqual({
      ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.0.0' }, { last_affected: '1.2.0' }, { introduced: '2.0.0' }, { fixed: '2.1.0' }] }],
      versions: ['2.5.0'],
    });
    expect(parseVers('V1.0 and later')).toBeNull();
  });

  it('normalises CPE 2.2 URIs and 2.3 strings', () => {
    expect(toCpe23('cpe:/a:redhat:enterprise_linux:9::appstream')).toBe('cpe:2.3:a:redhat:enterprise_linux:9:*:appstream:*:*:*:*:*');
    expect(toCpe23('cpe:/o:redhat:enterprise_linux:8')).toBe('cpe:2.3:o:redhat:enterprise_linux:8:*:*:*:*:*:*:*');
    expect(toCpe23('cpe:/a:vendor:prod%2b%2b:1.0')).toBe('cpe:2.3:a:vendor:prod\\+\\+:1.0:*:*:*:*:*:*:*');
    expect(toCpe23('cpe:2.3:a:Nodejs:node.js:18.0.0')).toBe('cpe:2.3:a:nodejs:node.js:18.0.0:*:*:*:*:*:*:*');
    expect(toCpe23('nope')).toBeNull();
    expect(cpeVendorProduct('cpe:2.3:a:foo\\:bar:baz:1:*:*:*:*:*:*:*')).toEqual({ vendor: 'foo\\:bar', product: 'baz' });
    expect(cpeAnyVersion('cpe:2.3:h:acme:gateway:1.9.9:sp1:*:*:*:*:*:*')).toBe('cpe:2.3:h:acme:gateway:*:*:*:*:*:*:*:*');
  });
});
