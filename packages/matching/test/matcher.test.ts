import { describe, expect, it } from 'vitest';
import { canonicalJson } from '@cvecatcher/contracts';
import type { Advisory, Asset } from '@cvecatcher/contracts';
import { ADV_LODASH, ADV_LOG4J, ADV_REQUESTS, FakeMatcher, RecordingLogger, sampleAsset, sampleSbom, T } from '@cvecatcher/contracts/fakes';
import { createSchemeRegistry, DefaultMatcher } from '../src/index.js';

function adv(id: string, affected: Advisory['affected'], over: Partial<Advisory> = {}): Advisory {
  return { id, aliases: [], sources: ['osv'], summary: id, published: '2026-01-01T00:00:00Z', modified: '2026-01-01T00:00:00Z', cvss: [], affected, references: [], ...over };
}

function appliance(name: string, version: string, cpe: string): Asset {
  return { id: `asset-${name}-${version}`, tenantId: T, kind: 'appliance', cpe, name, version, location: { targetId: 'cmdb-1', direct: true } };
}

describe('DefaultMatcher: package identity', () => {
  const m = new DefaultMatcher();

  it('matches by name+ecosystem with OSV ranges', () => {
    const out = m.match(sampleSbom([sampleAsset('lodash', '4.17.20'), sampleAsset('lodash', '4.17.21', 'npm', { id: 'fixed' })]), [ADV_LODASH]);
    expect(out.map((c) => [c.asset.version, c.advisoryId, c.matchedBy, c.affectedIndex])).toEqual([['4.17.20', 'CVE-2021-23337', 'name+ecosystem', 0]]);
    expect(out[0]!.tenantId).toBe(T);
  });

  it('prefers purl over name+ecosystem', () => {
    const a = adv('GHSA-1', [{ ecosystem: 'npm', packageName: 'lodash', purl: 'pkg:npm/lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }] }]);
    expect(m.match(sampleSbom([sampleAsset('lodash', '4.17.20')]), [a])[0]?.matchedBy).toBe('purl');
  });

  it('matches by purl alone, ignoring version/qualifiers/subpath and decoding the scope', () => {
    const asset = sampleAsset('@angular/core', '11.0.0', 'npm', { purl: 'pkg:npm/%40angular/core@11.0.0?foo=bar#sub', name: 'whatever' });
    const a = adv('GHSA-2', [{ purl: 'pkg:npm/@angular/core', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '11.0.5' }] }] }]);
    expect(m.match(sampleSbom([asset]), [a]).map((c) => c.matchedBy)).toEqual(['purl']);
  });

  it('does not confuse scoped and unscoped npm packages', () => {
    const a = adv('GHSA-3', [{ ecosystem: 'npm', packageName: 'core', purl: 'pkg:npm/core', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] }]);
    const asset = sampleAsset('@angular/core', '11.0.0', 'npm', { purl: 'pkg:npm/%40angular/core@11.0.0' });
    expect(m.match(sampleSbom([asset]), [a])).toEqual([]);
  });

  it('normalizes PyPI names (PEP 503)', () => {
    const a = adv('PYSEC-1', [{ ecosystem: 'pypi', packageName: 'PyYAML', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '5.4' }] }] }]);
    const assets = [
      sampleAsset('pyyaml', '5.3.1', 'pypi', { id: 'a1' }),
      sampleAsset('py_yaml', '5.3.1', 'pypi', { id: 'a2', purl: 'pkg:pypi/py-yaml@5.3.1' }),
      sampleAsset('PyYAML', '5.4', 'pypi', { id: 'a3' }),
    ];
    expect(m.match(sampleSbom(assets), [a]).map((c) => c.asset.id)).toEqual(['a1']);
  });

  it('matches PyPI with purl normalization differences', () => {
    const a = adv('PYSEC-2', [{ purl: 'pkg:pypi/Django', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '3.2' }, { fixed: '3.2.19' }] }] }]);
    const asset = sampleAsset('Django', '3.2.18', 'pypi', { purl: 'pkg:pypi/django@3.2.18' });
    expect(m.match(sampleSbom([asset]), [a]).map((c) => c.matchedBy)).toEqual(['purl']);
  });

  it('matches Maven by group:artifact (Log4Shell)', () => {
    const assets = ['2.14.1', '2.15.0', '2.0', '2.0.1', '2.0-rc1'].map((v) => sampleAsset('org.apache.logging.log4j:log4j-core', v, 'maven', { id: `log4j-${v}` }));
    expect(m.match(sampleSbom(assets), [ADV_LOG4J]).map((c) => c.asset.version)).toEqual(['2.0.1', '2.14.1']);
  });

  it('derives the Maven name from the purl when the asset name is the bare artifact', () => {
    const asset = sampleAsset('log4j-core', '2.14.1', 'maven', { purl: 'pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1' });
    expect(m.match(sampleSbom([asset]), [ADV_LOG4J]).length).toBe(1);
  });

  it('matches PyPI ECOSYSTEM ranges (requests)', () => {
    const assets = ['2.30.0', '2.31.0', '2.2.1'].map((v) => sampleAsset('requests', v, 'pypi', { id: `req-${v}` }));
    expect(m.match(sampleSbom(assets), [ADV_REQUESTS]).map((c) => c.asset.version)).toEqual(['2.30.0']);
  });

  it('matches Go modules with v-prefixed versions against OSV ranges without the prefix', () => {
    const a = adv('GO-2022-0001', [{ ecosystem: 'go', packageName: 'golang.org/x/text', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '0.3.8' }] }] }]);
    const assets = [
      sampleAsset('golang.org/x/text', 'v0.3.7', 'go', { id: 'g1' }),
      sampleAsset('golang.org/x/text', 'v0.0.0-20211105175000-abcdefabcdef', 'go', { id: 'g2' }),
      sampleAsset('golang.org/x/text', 'v0.3.8', 'go', { id: 'g3' }),
    ];
    expect(m.match(sampleSbom(assets), [a]).map((c) => c.asset.id)).toEqual(['g1', 'g2']);
  });

  it('requires the same ecosystem for name matches', () => {
    const a = adv('X-1', [{ ecosystem: 'pypi', packageName: 'lodash', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }] }] }]);
    expect(m.match(sampleSbom([sampleAsset('lodash', '1.0.0')]), [a])).toEqual([]);
  });

  it('emits one candidate per (asset, advisory): the first matching affected entry (contracts v0.3)', () => {
    const a = adv('X-2', [
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.0.0' }] }] },
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '4.17.0' }, { fixed: '4.17.21' }] }] },
      { ecosystem: 'npm', packageName: 'lodash', versions: ['4.17.20'], ranges: [] },
      { ecosystem: 'npm', packageName: 'underscore', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }] },
    ]);
    expect(m.match(sampleSbom([sampleAsset('lodash', '4.17.20')]), [a]).map((c) => c.affectedIndex)).toEqual([1]);
  });

  it('skips withdrawn advisories', () => {
    expect(m.match(sampleSbom([sampleAsset('lodash', '4.17.20')]), [{ ...ADV_LODASH, withdrawn: '2026-01-01T00:00:00Z' }])).toEqual([]);
  });
});

describe('DefaultMatcher: CPE', () => {
  const m = new DefaultMatcher();

  it('matches a CPE-identified appliance against a version range (generic scheme)', () => {
    const a = adv('CVE-2021-41773', [{ cpe: 'cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.4.49' }, { fixed: '2.4.51' }] }] }]);
    const assets = ['2.4.48', '2.4.49', '2.4.50', '2.4.51'].map((v) => appliance('httpd', v, `cpe:2.3:a:apache:http_server:${v}:*:*:*:*:*:*:*`));
    const out = m.match(sampleSbom(assets), [a]);
    expect(out.map((c) => [c.asset.version, c.matchedBy])).toEqual([['2.4.49', 'cpe'], ['2.4.50', 'cpe']]);
  });

  it('matches a concrete-version CPE pattern without ranges', () => {
    const a = adv('CVE-X', [{ cpe: 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*', ranges: [] }]);
    const assets = ['2.4.49', '2.4.50'].map((v) => appliance('httpd', v, `cpe:2.3:a:apache:http_server:${v}:*:*:*:*:*:*:*`));
    expect(m.match(sampleSbom(assets), [a]).map((c) => c.asset.version)).toEqual(['2.4.49']);
  });

  it('treats an ANY-version pattern without ranges as "all versions"', () => {
    const a = adv('CVE-Y', [{ cpe: 'cpe:2.3:o:acme:router_firmware:*:*:*:*:*:*:*:*', ranges: [] }]);
    expect(m.match(sampleSbom([appliance('fw', '1.0', 'cpe:2.3:o:acme:router_firmware:1.0:*:*:*:*:*:*:*')]), [a]).length).toBe(1);
  });

  it('uses asset.version when the asset CPE has version ANY', () => {
    const a = adv('CVE-Z', [{ cpe: 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '1.1.1' }, { fixed: '1.1.1l' }] }] }]);
    const assets = [appliance('openssl', '1.1.1k', 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*'), appliance('openssl', '1.1.1l', 'cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*')];
    expect(m.match(sampleSbom(assets), [a]).map((c) => c.asset.version)).toEqual(['1.1.1k']);
    const exact = adv('CVE-Z2', [{ cpe: 'cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*', ranges: [] }]);
    expect(m.match(sampleSbom(assets), [exact]).map((c) => c.asset.version)).toEqual(['1.1.1k']);
  });

  it('does not match other vendors/products', () => {
    const a = adv('CVE-W', [{ cpe: 'cpe:2.3:a:apache:tomcat:*:*:*:*:*:*:*:*', ranges: [] }]);
    expect(m.match(sampleSbom([appliance('httpd', '2.4.49', 'cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*')]), [a])).toEqual([]);
  });
});

describe('DefaultMatcher: invalid input is logged, never matched', () => {
  it('logs invalid asset versions once per asset and does not match', () => {
    const logger = new RecordingLogger();
    const m = new DefaultMatcher({ logger });
    const two = { ...ADV_LODASH, id: 'CVE-2', aliases: [] };
    const out = m.match(sampleSbom([sampleAsset('lodash', 'latest')]), [ADV_LODASH, two]);
    expect(out).toEqual([]);
    const warns = logger.lines.filter((l) => l.msg === 'matching: invalid asset version');
    expect(warns).toHaveLength(1);
    expect(warns[0]!.level).toBe('warn');
    expect(warns[0]!.fields).toMatchObject({ name: 'lodash', version: 'latest', scheme: 'npm' });
  });

  it('an unreadable range bound is never silently "not affected": matched and reported as undecided', () => {
    const logger = new RecordingLogger();
    const a = adv('X-3', [
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: 'not-semver' }] }] },
      { ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '5.0.0' }] }] },
    ]);
    const sbom = sampleSbom([sampleAsset('lodash', '4.17.20')]);
    const res = new DefaultMatcher({ logger }).matchWithReport(sbom, [a]);
    expect(res.candidates.map((c) => c.affectedIndex)).toEqual([0]);
    expect(res.report.undecided).toEqual([{ assetId: sbom.components[0]!.id, advisoryId: 'X-3', affectedIndex: 0, values: ['not-semver'], matched: true }]);
    expect(res.report.counts).toMatchObject({ unparseable: 1, undecided: 1 });
    expect(logger.lines.map((l) => l.msg)).toContain('matching: advisory range undecided for asset version');
    expect(logger.lines.map((l) => l.msg)).toContain('matching: advisory range unparseable');
    // report-only mode: the undecided entry is skipped, the next one still matches, and it stays in the report
    const strict = new DefaultMatcher({ undecided: 'report' }).matchWithReport(sbom, [a]);
    expect(strict.candidates.map((c) => c.affectedIndex)).toEqual([1]);
    expect(strict.report.undecided[0]).toMatchObject({ advisoryId: 'X-3', matched: false });
  });

  it('logs ecosystems without a scheme; the generic fallback is opt-in', () => {
    // 'generic' has no dedicated scheme (every package ecosystem in use has one since Wave 4).
    const a = adv('GEN-1', [{ ecosystem: 'generic', packageName: 'example-lib', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.6.1' }] }] }]);
    const asset = sampleAsset('example-lib', '1.6.0', 'generic', { purl: 'pkg:generic/example-lib@1.6.0' });
    const logger = new RecordingLogger();
    expect(new DefaultMatcher({ logger }).match(sampleSbom([asset]), [a])).toEqual([]);
    expect(logger.lines.map((l) => l.msg)).toContain('matching: no version scheme for ecosystem');
    const withFallback = new DefaultMatcher({ schemes: createSchemeRegistry({ genericFallback: true }) });
    expect(withFallback.match(sampleSbom([asset]), [a]).length).toBe(1);
  });

  it('never logs advisory text or asset location', () => {
    const logger = new RecordingLogger();
    new DefaultMatcher({ logger }).match(sampleSbom([sampleAsset('lodash', 'bad version')]), [ADV_LODASH]);
    const json = JSON.stringify(logger.lines);
    expect(json).not.toContain(ADV_LODASH.summary);
    expect(json).not.toContain('package.json');
  });
});

describe('DefaultMatcher: determinism', () => {
  const assets = [
    sampleAsset('lodash', '4.17.20'), sampleAsset('lodash', '4.17.15', 'npm', { id: 'zzz' }), sampleAsset('lodash', '4.17.21', 'npm', { id: 'aaa' }),
    sampleAsset('requests', '2.30.0', 'pypi'), sampleAsset('org.apache.logging.log4j:log4j-core', '2.14.1', 'maven'),
  ];
  const advisories = [ADV_REQUESTS, ADV_LOG4J, ADV_LODASH, adv('CVE-0000-0001', [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '4.17.0' }] }] }])];

  function seeded(seed: number) {
    let x = seed;
    return () => { x = (x * 1103515245 + 12345) % 2 ** 31; return x / 2 ** 31; };
  }
  function shuffle<X>(xs: X[], rnd: () => number): X[] {
    const a = [...xs];
    for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [a[i], a[j]] = [a[j]!, a[i]!]; }
    return a;
  }

  it('gives byte-identical output for any input order', () => {
    const m = new DefaultMatcher();
    const ref = canonicalJson(m.match(sampleSbom(assets), advisories));
    const rnd = seeded(42);
    for (let i = 0; i < 25; i++) {
      expect(canonicalJson(m.match(sampleSbom(shuffle(assets, rnd)), shuffle(advisories, rnd)))).toBe(ref);
    }
  });

  it('sorts by (asset.id, advisoryId, affectedIndex) and deduplicates repeated assets/advisories', () => {
    const out = new DefaultMatcher().match(sampleSbom([...assets, ...assets]), [...advisories, ...advisories]);
    const keys = out.map((c) => `${c.asset.id}|${c.advisoryId}|${c.affectedIndex}`);
    expect(new Set(keys).size).toBe(keys.length);
    const sorted = [...out].sort((a, b) => (a.asset.id < b.asset.id ? -1 : a.asset.id > b.asset.id ? 1 : a.advisoryId < b.advisoryId ? -1 : a.advisoryId > b.advisoryId ? 1 : a.affectedIndex - b.affectedIndex));
    expect(out).toEqual(sorted);
    expect(out.length).toBe(new DefaultMatcher().match(sampleSbom(assets), advisories).length);
  });

  it('agrees with the contracts FakeMatcher on simple dotted-numeric fixtures', () => {
    const simple = [sampleAsset('lodash', '4.17.20'), sampleAsset('lodash', '4.17.21', 'npm', { id: 'x' })];
    const ours = new DefaultMatcher().match(sampleSbom(simple), [ADV_LODASH]);
    const fake = new FakeMatcher().match(sampleSbom(simple), [ADV_LODASH]);
    expect(ours.map((c) => [c.asset.id, c.advisoryId, c.affectedIndex])).toEqual(fake.map((c) => [c.asset.id, c.advisoryId, c.affectedIndex]));
  });
});
