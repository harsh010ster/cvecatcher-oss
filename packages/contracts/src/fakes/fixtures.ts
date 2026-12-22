/** Canonical sample objects. Tests across all packages build on these so fixtures agree. */
import type { Advisory, Asset, Finding, FixCandidate, Sbom, Target, Team, Tenant } from '../domain.js';
import { DEFAULT_RETENTION } from '../domain.js';
import { assetId, findingId } from '../ids.js';

export const T = 't-acme';
const NOW = '2026-01-01T00:00:00.000Z';

export function sampleTenant(over: Partial<Tenant> = {}): Tenant {
  return { id: T, name: 'Acme', region: 'eu', entitlements: [{ product: 'detect' }], aiProvider: 'disabled', aiTokenBudget: 0, retention: DEFAULT_RETENTION, createdAt: NOW, ...over };
}

export function sampleTarget(over: Partial<Target> = {}): Target {
  return { id: 'tgt-payments', tenantId: T, kind: 'repo', ref: 'acme/payments', defaultBranch: 'main', internetFacing: true, environment: 'prod', ...over };
}

export function sampleAsset(name: string, version: string, ecosystem: Asset['ecosystem'] = 'npm', over: Partial<Asset> = {}): Asset {
  const purlType = ecosystem === 'maven' ? 'maven' : ecosystem === 'pypi' ? 'pypi' : ecosystem === 'go' ? 'golang' : 'npm';
  const purl = `pkg:${purlType}/${name.replace(':', '/')}@${version}`;
  const manifestPath = over.location?.manifestPath ?? 'package.json';
  const targetId = over.location?.targetId ?? 'tgt-payments';
  return { id: assetId(T, targetId, manifestPath, purl), tenantId: T, kind: 'package', purl, ecosystem, name, version, location: { targetId, manifestPath, direct: true }, ...over };
}

export function sampleSbom(components: Asset[], over: Partial<Sbom> = {}): Sbom {
  return { id: 'sbom-1', tenantId: T, targetId: 'tgt-payments', format: 'cyclonedx-1.6', generatedAt: NOW, generator: { name: 'fake', version: '0' }, sourceRevision: 'abc123', components, ...over };
}

/** lodash prototype pollution (real CVE id, simplified data). */
export const ADV_LODASH: Advisory = {
  id: 'CVE-2021-23337', aliases: ['GHSA-35jh-r3h4-6jhm'], sources: ['osv'], summary: 'Command injection in lodash template',
  published: '2021-02-15T00:00:00Z', modified: '2021-03-01T00:00:00Z', cvss: [{ version: '3.1', score: 7.2, vector: 'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H' }],
  affected: [{ ecosystem: 'npm', packageName: 'lodash', ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.17.21' }] }], vulnerableSymbols: ['template'] }],
  references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-23337' }],
};

/** Log4Shell (KEV). */
export const ADV_LOG4J: Advisory = {
  id: 'CVE-2021-44228', aliases: ['GHSA-jfh8-c2jp-5v3q'], sources: ['osv', 'kev'], summary: 'Log4Shell RCE in log4j-core',
  published: '2021-12-10T00:00:00Z', modified: '2021-12-20T00:00:00Z', cvss: [{ version: '3.1', score: 10, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H' }],
  affected: [{ ecosystem: 'maven', packageName: 'org.apache.logging.log4j:log4j-core', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.0.1' }, { fixed: '2.15.0' }] }], vulnerableSymbols: ['JndiLookup.lookup'] }],
  references: [{ type: 'ADVISORY', url: 'https://nvd.nist.gov/vuln/detail/CVE-2021-44228' }],
  kev: { dateAdded: '2021-12-10', dueDate: '2021-12-24', knownRansomwareUse: true },
  epss: { score: 0.97, percentile: 0.999, date: '2026-01-01' },
};

/** requests proxy-auth leak. */
export const ADV_REQUESTS: Advisory = {
  id: 'CVE-2023-32681', aliases: ['GHSA-j8r2-6x86-q33q'], sources: ['osv'], summary: 'requests leaks Proxy-Authorization header',
  published: '2023-05-22T00:00:00Z', modified: '2023-06-01T00:00:00Z', cvss: [{ version: '3.1', score: 6.1, vector: 'CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:N/A:N' }],
  affected: [{ ecosystem: 'pypi', packageName: 'requests', ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '2.3.0' }, { fixed: '2.31.0' }] }] }],
  references: [],
};

export function sampleTeam(id = 'payments', over: Partial<Team> = {}): Team {
  return { id, tenantId: T, name: id, channels: { slack: `#${id}-sec` }, notifyThreshold: 'medium', department: 'engineering', ...over };
}

export function sampleFinding(asset = sampleAsset('lodash', '4.17.20'), advisory = ADV_LODASH, over: Partial<Finding> = {}): Finding {
  return {
    id: findingId(T, advisory.id, asset.id, 'payments'), tenantId: T, advisoryId: advisory.id, aliases: advisory.aliases, asset, targetRef: 'acme/payments',
    owner: { teamId: 'payments', resolvedBy: 'codeowners', matchedRule: 'CODEOWNERS:* @acme/payments' }, state: 'NEW',
    priority: { score: 60, tier: 'high', factors: { cvss: 7.2, kev: false, internetFacing: true, environment: 'prod', direct: true, malicious: false } },
    createdAt: NOW, updatedAt: NOW, ...over,
  };
}

export function sampleFix(over: Partial<FixCandidate> = {}): FixCandidate {
  return { currentVersion: '4.17.20', targetVersion: '4.17.21', bump: 'patch', fixedVersions: ['4.17.21'], remainingAdvisories: [], withinConstraint: true, risk: { breaking: false, areas: [], confidence: 0.95, source: 'ai' }, foundAt: NOW, ...over };
}
