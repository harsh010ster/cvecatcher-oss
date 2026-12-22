/** The Markdown report a customer reads. Summary first, one row per (advisory, package@version), gaps in plain words. */
import { describe, expect, it } from 'vitest';
import { groupFindings, renderMarkdown } from '../src/report.js';
import type { ScanFinding, ScanResult } from '../src/scan.js';

type Tier = 'critical' | 'high' | 'medium' | 'low';
function finding(o: { id: string; name: string; version: string; manifest?: string; score: number; tier: Tier; kev?: boolean; direct?: boolean; devOnly?: boolean; fix?: string; notReleased?: boolean; cve?: string }): ScanFinding {
  return {
    advisoryId: o.id, aliases: o.cve ? [o.cve] : [], summary: `${o.name} is vulnerable`, malicious: false, kev: !!o.kev,
    priority: { score: o.score, tier: o.tier, factors: { cvss: 7, kev: !!o.kev, internetFacing: true, devOnly: !!o.devOnly, reachable: 'unknown', environment: 'prod' } } as unknown as ScanFinding['priority'],
    asset: { name: o.name, version: o.version, ecosystem: 'npm', ...(o.manifest ? { manifestPath: o.manifest } : {}), direct: o.direct ?? true },
    owner: { teamId: 'security-triage', resolvedBy: 'default', confidence: 0 } as unknown as ScanFinding['owner'],
    fix: o.fix ? { targetVersion: o.fix, bump: 'patch', withinConstraint: true, remainingAdvisories: [], foundAt: '2026-11-28T00:00:00.000Z' } as unknown as ScanFinding['fix'] : null,
    ...(o.fix ? { fixStatus: 'released' as const } : o.notReleased ? { fixStatus: 'not-released' as const } : {}),
  };
}

// The vitest case from the brief: one CVE, installed through many manifests (21 rows on this repo before WP-86).
const vitestManifests = Array.from({ length: 8 }, (_, i) => `packages/p${i}/package.json`);
const findings: ScanFinding[] = [
  ...vitestManifests.map((m) => finding({ id: 'GHSA-vite-0001', cve: 'CVE-2026-1000', name: 'vitest', version: '2.1.9', manifest: m, score: 55, tier: 'medium', devOnly: true, fix: '2.1.10' })),
  finding({ id: 'GHSA-lodash-01', cve: 'CVE-2021-23337', name: 'lodash', version: '4.17.20', manifest: 'web/package-lock.json', score: 70, tier: 'high', direct: false, fix: '4.17.21' }),
  finding({ id: 'GHSA-lodash-01', cve: 'CVE-2021-23337', name: 'lodash', version: '4.17.20', manifest: 'package-lock.json', score: 90, tier: 'critical', kev: true, fix: '4.17.21' }),
  finding({ id: 'GHSA-lodash-01', name: 'lodash', version: '4.17.15', manifest: 'old/package-lock.json', score: 40, tier: 'low', notReleased: true }),
];
const result = (over: Partial<ScanResult> = {}): ScanResult => ({
  target: 'acme/shop', sourceRevision: '0123456789abcdef0123', generatedAt: '2026-11-28T12:34:56.000Z', components: 40,
  componentsByEcosystem: { npm: 38, unknown: 2 }, unknownByPurlType: { conan: 2 },
  coverageGaps: ['2 pkg:conan components (C/C++, Conan) were not checked: no advisory source for this package type yet'],
  coverage: { checked: 38, total: 40, byEcosystem: [{ key: 'npm', checked: 38, total: 38 }, { key: 'pkg:conan', checked: 0, total: 2 }] },
  gaps: [], findings, timingsMs: { total: 12_345 }, advisoryData: [], ...over,
});

describe('groupFindings', () => {
  it('one row per (advisory, package@version), manifests together, sorted by priority', () => {
    const rows = groupFindings(findings);
    expect(rows.map((r) => `${r.advisoryId} ${r.name}@${r.version} ${r.top.priority.score}`)).toEqual([
      'GHSA-lodash-01 lodash@4.17.20 90',
      'GHSA-vite-0001 vitest@2.1.9 55',
      'GHSA-lodash-01 lodash@4.17.15 40',
    ]);
    expect(rows[0]!.manifests).toEqual(['package-lock.json', 'web/package-lock.json']);
    expect(rows[0]).toMatchObject({ kev: true, direct: true, fixed: true });
    expect(rows[1]!.manifests).toEqual(vitestManifests);
    expect(rows[1]!.devOnly).toBe(true);
    expect(rows[2]).toMatchObject({ fixed: false, noFixReleased: true });
  });

  it('does not depend on input order', () => {
    expect(groupFindings([...findings].reverse())).toEqual(groupFindings(findings));
    expect(renderMarkdown(result({ findings: [...findings].reverse() }))).toBe(renderMarkdown(result()));
  });
});

describe('renderMarkdown (customer report)', () => {
  const md = renderMarkdown(result());

  it('summary first: what was scanned, coverage, findings by priority, fixes; then what to do, gaps, and every finding', () => {
    const order = ['## Summary', '**Scanned**', '**Coverage**', '**Findings**', '## What to do', '## What was not checked', '## Findings'].map((h) => md.indexOf(h));
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(md).toContain('**Scanned**: acme/shop at revision `0123456789ab` on 2026-11-28 12:34 UTC in 12.3 s: 40 components found (npm 38, unknown 2).');
    expect(md).toContain('**Coverage**: checked 38 of 40 components (95.0%). npm 38/38, pkg:conan 0/2. 1 part of the project could not be checked');
    expect(md).toContain('**Findings**: 3 vulnerabilities in 3 package versions: 1 critical, 0 high, 1 medium, 1 low. (11 findings in the JSON report, which lists each manifest separately.)');
    expect(md).toContain('- 2 of 3 have a fix available; 1 has no fix released yet');
    expect(md).toContain('- 1 actively exploited (in CISA KEV)');
  });

  it('a vulnerability installed through many manifests is one row, manifests listed together', () => {
    const tableRows = md.slice(md.indexOf('## Findings')).split('\n').filter((l) => l.startsWith('| ') && !l.startsWith('| Priority'));
    expect(tableRows).toHaveLength(3);
    const vitest = tableRows.filter((l) => l.includes('vitest@2.1.9'));
    expect(vitest).toHaveLength(1);
    expect(vitest[0]).toContain('packages/p0/package.json<br>packages/p1/package.json');
    expect(vitest[0]).toContain('and 2 more (see the JSON report)');
    expect(vitest[0]).toContain('GHSA-vite-0001 (CVE-2026-1000)');
    expect(vitest[0]).toContain('medium (55) dev-only');
    expect(tableRows[0]).toContain('critical (90) **KEV**');
    expect(tableRows[0]).toContain('package-lock.json<br>web/package-lock.json');
    expect(tableRows[2]).toContain('no fix released yet');
  });

  it('different fixes per manifest are each named with their manifests', () => {
    const a = finding({ id: 'A-1', name: 'x', version: '1.0.0', manifest: 'a/package.json', score: 50, tier: 'medium', fix: '1.0.1' });
    const b = finding({ id: 'A-1', name: 'x', version: '1.0.0', manifest: 'b/package.json', score: 50, tier: 'medium' });
    const row = renderMarkdown(result({ findings: [a, b] })).split('\n').find((l) => l.includes('x@1.0.0'))!;
    expect(row).toContain('- in b/package.json; 1.0.1 (patch) in a/package.json');
  });

  it('gaps in plain words; a clean scan says nothing was skipped', () => {
    expect(md).toContain('No finding here does not mean safe');
    expect(md).toContain('- 2 pkg:conan components (C/C++, Conan) were not checked');
    const clean = renderMarkdown(result({ findings: [], coverageGaps: [], coverage: { checked: 40, total: 40, byEcosystem: [{ key: 'npm', checked: 40, total: 40 }] } }));
    expect(clean).toContain('**Findings**: no known vulnerabilities in the components that were checked.');
    expect(clean).toContain('Nothing was skipped');
    expect(clean).not.toContain('## Findings');
  });

  it('says when fixes were not looked up', () => {
    const noFix = findings.map((f) => { const { fixStatus: _s, ...rest } = f; return { ...rest, fix: null }; });
    expect(renderMarkdown(result({ findings: noFix }))).toContain('- fixes were not looked up (--no-fixes)');
  });

  it('shows "Advisory data as of" when the result carries advisoryData, nothing otherwise', () => {
    expect(md).not.toContain('Advisory data as of');
    const withData = { ...result(), advisoryData: [
      { source: 'osv:npm', fetchedAt: '2026-11-28T08:00:00.000Z', ageHours: 4.5, stale: false },
      { source: 'kev', fetchedAt: '2026-11-20T08:00:00.000Z', ageHours: 196, stale: true },
      { source: 'epss', fetchedAt: null, ageHours: null, stale: true },
    ] } as ScanResult;
    expect(renderMarkdown(withData)).toContain('**Advisory data as of**: osv:npm 2026-11-28 08:00 UTC, 5 h old; kev 2026-11-20 08:00 UTC, 8 days old (**stale**: run with --refresh); epss never loaded (**stale**: run with --refresh).');
  });

  it('escapes table cells and leaves the result unchanged (JSON output is the same object)', () => {
    const f = finding({ id: 'A|1', name: 'a|b', version: '1', manifest: 'x|y/package.json', score: 10, tier: 'low' });
    const r = result({ findings: [f] });
    const before = JSON.stringify(r);
    const out = renderMarkdown(r);
    expect(JSON.stringify(r)).toBe(before);
    expect(out).toContain('a\\|b@1');
    expect(out).toContain('x\\|y/package.json');
  });
});
