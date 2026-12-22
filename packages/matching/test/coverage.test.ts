import { describe, expect, it } from 'vitest';
import type { Asset } from '@cvecatcher/contracts';
import { assessCoverage, createSchemeRegistry, formatCoverage } from '../src/index.js';

const a = (over: Partial<Asset>): Asset => ({
  id: over.purl ?? over.cpe ?? over.name ?? 'x', tenantId: 't', kind: 'package', name: 'x', version: '1.0.0',
  location: { targetId: 'tg', direct: true }, ...over,
});

describe('assessCoverage (Wave 6 D: one definition of "checked" for CLI and worker)', () => {
  const schemes = createSchemeRegistry();
  const has = (e: Parameters<typeof schemes.has>[0]) => schemes.has(e);
  const comps: Asset[] = [
    a({ ecosystem: 'npm', purl: 'pkg:npm/a@1.0.0' }),
    a({ ecosystem: 'npm', purl: 'pkg:npm/b@1.0.0', versionStatus: 'range' }),
    a({ ecosystem: 'oci', purl: 'pkg:oci/img@sha256:1' }),
    a({ purl: 'pkg:github/actions/checkout@v4' }),
    a({ purl: 'pkg:github/actions/setup-node@v4' }),
    a({ cpe: 'cpe:2.3:a:openssl:openssl:3.0.13:*:*:*:*:*:*:*' }),
  ];

  it('counts what the matcher can evaluate and names everything else, per ecosystem / purl type', () => {
    const r = assessCoverage(comps, has);
    expect(r.summary).toEqual({
      checked: 1, total: 6,
      byEcosystem: [
        { key: 'cpe', checked: 0, total: 1 },
        { key: 'npm', checked: 1, total: 2 },
        { key: 'oci', checked: 0, total: 1 },
        { key: 'pkg:github', checked: 0, total: 2 },
      ],
    });
    expect(r.gaps.map((g) => [g.kind, g.count])).toEqual([
      ['unsupported-ecosystem', 1], ['unresolved-version', 1], ['unsupported-ecosystem', 1], ['unsupported-ecosystem', 2],
    ]);
    expect(r.lines).toContain('2 pkg:github components (GitHub Actions) were not checked: no advisory source for this package type yet');
    expect(r.lines).toContain('1 npm components have no exact version (a range or an unresolved value) and were not matched');
    expect(formatCoverage(r.summary)).toBe('checked 1 of 6 components (16.6%)');
  });

  it('CPE components count as checked only where CPE advisories are queried (worker), never silently', () => {
    const worker = assessCoverage(comps, has, { cpeMatching: true });
    expect(worker.summary.checked).toBe(2);
    expect(worker.lines.join('\n')).not.toContain('CPE only');
    expect(assessCoverage(comps, has).lines).toContain('1 components identified by CPE only were not checked: no CPE advisory lookup in this mode');
  });

  it('is deterministic regardless of input order', () => {
    expect(assessCoverage([...comps].reverse(), has)).toEqual(assessCoverage(comps, has));
  });
});
