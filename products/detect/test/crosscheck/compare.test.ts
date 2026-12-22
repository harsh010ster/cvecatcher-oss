import { describe, expect, it } from 'vitest';
import {
  compareWithDependabot, countCrosscheck, recallVsDependabot, unconfirmedFindings, UNCONFIRMED_LABEL,
  type CrosscheckFinding, type DependabotAlertLike,
} from '../../src/crosscheck/index.js';

const alert = (n: number, eco: string | null, pkg: string, ids: string[], path = 'package-lock.json', gh = 'npm'): DependabotAlertLike => ({
  number: n, ecosystem: eco, githubEcosystem: gh, package: pkg, manifestPath: path, ghsaId: ids.find((i) => i.startsWith('GHSA-'))!, ids,
});
const finding = (eco: string, pkg: string, version: string, advisoryId: string, aliases: string[] = [], path = 'package-lock.json'): CrosscheckFinding => ({
  ecosystem: eco, package: pkg, version, advisoryId, aliases, manifestPath: path,
});

describe('compareWithDependabot', () => {
  it('agrees across GHSA vs CVE through our aliases; paths do not have to match', () => {
    const rows = compareWithDependabot({
      alerts: [alert(1, 'npm', 'lodash', ['GHSA-35JH-R3H4-6JHM', 'CVE-2021-23337'], 'package-lock.json')],
      findings: [finding('npm', 'lodash', '4.17.20', 'CVE-2021-23337', [], 'web/package-lock.json')],
    });
    expect(rows).toEqual([{ ecosystem: 'npm', package: 'lodash', version: '4.17.20', advisoryId: 'GHSA-35JH-R3H4-6JHM', manifestPath: 'web/package-lock.json', verdict: 'both' }]);
  });

  it('bridges ids neither side lists as aliases through aliasesOf (advisory plane)', () => {
    const alerts = [alert(1, 'pypi', 'Django', ['GHSA-AAAA-BBBB-CCCC'], 'requirements.txt', 'pip')];
    const findings = [finding('pypi', 'django', '4.2.0', 'PYSEC-2024-1', [], 'requirements.txt')];
    expect(compareWithDependabot({ alerts, findings }).map((r) => r.verdict).sort()).toEqual(['only-cvecatcher', 'only-dependabot']);
    const aliasesOf = (id: string) => (id === 'PYSEC-2024-1' ? ['GHSA-aaaa-bbbb-cccc'] : []);
    const rows = compareWithDependabot({ alerts, findings, aliasesOf });
    expect(rows).toEqual([{ ecosystem: 'pypi', package: 'django', version: '4.2.0', advisoryId: 'GHSA-AAAA-BBBB-CCCC', manifestPath: 'requirements.txt', verdict: 'both' }]);
  });

  it('merges our duplicate findings of one vulnerability (GHSA and CVE records) into one row', () => {
    const rows = compareWithDependabot({
      alerts: [],
      findings: [finding('npm', 'a', '1.0.0', 'GHSA-1111-2222-3333', ['CVE-2026-1']), finding('npm', 'a', '1.0.0', 'CVE-2026-1')],
    });
    expect(rows).toEqual([{ ecosystem: 'npm', package: 'a', version: '1.0.0', advisoryId: 'GHSA-1111-2222-3333', manifestPath: 'package-lock.json', verdict: 'only-cvecatcher' }]);
  });

  it('only-Dependabot rows take the version from our inventory (same manifest dir first), else null', () => {
    const rows = compareWithDependabot({
      alerts: [
        alert(1, 'npm', 'minimist', ['GHSA-XVCH-5GV4-984H', 'CVE-2021-44906'], 'api/package-lock.json'),
        alert(2, 'npm', 'ghost', ['GHSA-0000-0000-0001'], 'package-lock.json'),
      ],
      findings: [],
      inventory: [
        { ecosystem: 'npm', package: 'minimist', version: '0.0.8', manifestPath: 'web/package-lock.json' },
        { ecosystem: 'npm', package: 'minimist', version: '1.2.5', manifestPath: 'api/package-lock.json' },
      ],
    });
    expect(rows.map((r) => [r.package, r.version, r.verdict])).toEqual([['ghost', null, 'only-dependabot'], ['minimist', '1.2.5', 'only-dependabot']]);
  });

  it('PyPI names compare by PEP 503; GitHub Actions alerts keep a gh: ecosystem', () => {
    const rows = compareWithDependabot({
      alerts: [
        alert(1, 'pypi', 'Pillow_SIMD', ['GHSA-9999-9999-9999'], 'requirements.txt', 'pip'),
        alert(2, null, 'actions/checkout', ['GHSA-8888-8888-8888'], '.github/workflows/ci.yml', 'actions'),
      ],
      findings: [finding('pypi', 'pillow-simd', '9.0.0', 'GHSA-9999-9999-9999', [], 'requirements.txt')],
    });
    expect(rows.map((r) => [r.ecosystem, r.package, r.verdict])).toEqual([['gh:actions', 'actions/checkout', 'only-dependabot'], ['pypi', 'pillow-simd', 'both']]);
  });

  it('counts, recall and the customer-facing unconfirmed findings', () => {
    const rows = compareWithDependabot({
      alerts: [alert(1, 'npm', 'a', ['GHSA-A']), alert(2, 'npm', 'b', ['GHSA-B']), alert(3, 'npm', 'c', ['GHSA-C'])],
      findings: [finding('npm', 'a', '1', 'GHSA-A'), finding('npm', 'b', '1', 'GHSA-B'), finding('npm', 'd', '1', 'GHSA-D')],
    });
    const { total, byEcosystem } = countCrosscheck(rows);
    expect(total).toEqual({ both: 2, onlyDependabot: 1, onlyCvecatcher: 1 });
    expect(byEcosystem.npm).toEqual(total);
    expect(recallVsDependabot(total)).toBeCloseTo(2 / 3);
    expect(recallVsDependabot({ both: 0, onlyDependabot: 0, onlyCvecatcher: 4 })).toBeNull();
    const extra = unconfirmedFindings(rows);
    expect(extra).toEqual([{ source: 'github-dependabot', label: UNCONFIRMED_LABEL, confidence: 'unconfirmed', ecosystem: 'npm', package: 'c', version: null, advisoryId: 'GHSA-C', manifestPath: 'package-lock.json' }]);
    expect(UNCONFIRMED_LABEL).toBe('reported by GitHub, not yet confirmed by cvecatcher');
  });

  it('is deterministic regardless of input order', () => {
    const alerts = [alert(1, 'npm', 'x', ['GHSA-X']), alert(2, 'npm', 'y', ['GHSA-Y'])];
    const findings = [finding('npm', 'y', '2', 'GHSA-Y'), finding('npm', 'z', '1', 'GHSA-Z')];
    expect(compareWithDependabot({ alerts: [...alerts].reverse(), findings: [...findings].reverse() })).toEqual(compareWithDependabot({ alerts, findings }));
  });
});
