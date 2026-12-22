/**
 * Fixture repositories (fixtures/repos/*): realistic manifests, lockfiles, CODEOWNERS and a little source code,
 * plus the metadata tests need (target, resolved components, expected findings).
 */
import type { Asset, Ecosystem, Sbom, Target, TenantId } from '@cvecatcher/contracts';
import { assetId, sha256Hex } from '@cvecatcher/contracts';
import { copyFixtureDir, listFixtureFiles, readFixtureText } from './fs.js';

export type RepoFixtureKey = 'node-lodash' | 'python-requests' | 'java-log4j' | 'monorepo' | 'go-negative';
export const REPO_FIXTURE_KEYS: readonly RepoFixtureKey[] = ['node-lodash', 'python-requests', 'java-log4j', 'monorepo', 'go-negative'];

/** Same tenant as the contracts fakes (`T`). */
export const FIXTURE_TENANT: TenantId = 't-acme';
/** Fixed timestamp used for every generated SBOM/finding so outputs are byte-identical across runs. */
export const FIXTURE_NOW = '2026-01-01T00:00:00.000Z';

export interface FixtureComponent {
  name: string;
  version: string;
  ecosystem: Ecosystem;
  purl: string;
  /** Manifest/lockfile path inside the repo. */
  manifestPath: string;
  /** Constraint as written in the manifest (for direct deps). */
  constraint?: string;
  direct: boolean;
}

export interface ExpectedFinding {
  /** Canonical advisory id (see fixtureAdvisories()). */
  advisoryId: string;
  packageName: string;
  manifestPath: string;
  /** Team id derived from CODEOWNERS ("@acme/payments" -> "payments"). */
  teamId: string;
  /** Whether the fixture's source code calls the advisory's vulnerable symbol. */
  reachable: boolean;
  /** Minimal fixed version available in the fixture registry data. */
  minimalFix: string | null;
}

export interface RepoFixture {
  key: RepoFixtureKey;
  /** Repo-relative path of the CODEOWNERS file. */
  codeownersPath: string;
  target: Target;
  /** Fake commit SHA the SBOM claims to be generated from (deterministic). */
  revision: string;
  components: FixtureComponent[];
  expectedFindings: ExpectedFinding[];
}

const npm = (name: string, version: string, manifestPath: string, constraint?: string, direct = true): FixtureComponent =>
  ({ name, version, ecosystem: 'npm', purl: `pkg:npm/${name}@${version}`, manifestPath, direct, ...(constraint ? { constraint } : {}) });
const pypi = (name: string, version: string, direct: boolean): FixtureComponent =>
  ({ name, version, ecosystem: 'pypi', purl: `pkg:pypi/${name}@${version}`, manifestPath: 'requirements.txt', direct, ...(direct ? { constraint: `==${version}` } : {}) });
const maven = (group: string, artifact: string, version: string): FixtureComponent =>
  ({ name: `${group}:${artifact}`, version, ecosystem: 'maven', purl: `pkg:maven/${group}/${artifact}@${version}`, manifestPath: 'pom.xml', direct: true, constraint: version });

const target = (key: RepoFixtureKey, ref: string, over: Partial<Target> = {}): Target =>
  ({ id: `tgt-${key}`, tenantId: FIXTURE_TENANT, kind: 'repo', ref, defaultBranch: 'main', internetFacing: true, environment: 'prod', ...over });

const revision = (key: string) => sha256Hex(`testkit-revision:${key}`).slice(0, 40);

const FIXTURES: Record<RepoFixtureKey, RepoFixture> = {
  'node-lodash': {
    key: 'node-lodash',
    codeownersPath: 'CODEOWNERS',
    target: target('node-lodash', 'acme/checkout-mailer'),
    revision: revision('node-lodash'),
    components: [npm('lodash', '4.17.20', 'package-lock.json', '^4.17.20'), npm('uuid', '9.0.1', 'package-lock.json', '^9.0.1')],
    expectedFindings: [{ advisoryId: 'CVE-2021-23337', packageName: 'lodash', manifestPath: 'package-lock.json', teamId: 'checkout', reachable: true, minimalFix: '4.17.21' }],
  },
  'python-requests': {
    key: 'python-requests',
    codeownersPath: 'CODEOWNERS',
    target: target('python-requests', 'acme/rates-sync', { internetFacing: false }),
    revision: revision('python-requests'),
    components: [
      pypi('certifi', '2020.11.8', false), pypi('chardet', '3.0.4', false), pypi('idna', '2.10', false),
      pypi('requests', '2.25.0', true), pypi('urllib3', '1.26.2', false),
    ],
    expectedFindings: [{ advisoryId: 'CVE-2023-32681', packageName: 'requests', manifestPath: 'requirements.txt', teamId: 'data', reachable: true, minimalFix: '2.31.0' }],
  },
  'java-log4j': {
    key: 'java-log4j',
    codeownersPath: 'CODEOWNERS',
    target: target('java-log4j', 'acme/billing-service'),
    revision: revision('java-log4j'),
    components: [maven('org.apache.logging.log4j', 'log4j-api', '2.14.1'), maven('org.apache.logging.log4j', 'log4j-core', '2.14.1')],
    expectedFindings: [{ advisoryId: 'CVE-2021-44228', packageName: 'org.apache.logging.log4j:log4j-core', manifestPath: 'pom.xml', teamId: 'billing', reachable: true, minimalFix: '2.15.0' }],
  },
  monorepo: {
    key: 'monorepo',
    codeownersPath: '.github/CODEOWNERS',
    target: target('monorepo', 'acme/monorepo'),
    revision: revision('monorepo'),
    components: [
      npm('lodash', '4.17.20', 'services/payments/package-lock.json', '4.17.20'),
      npm('uuid', '9.0.1', 'services/payments/package-lock.json', '^9.0.1'),
      npm('lodash', '4.17.20', 'services/search/package-lock.json', '4.17.20'),
      npm('ms', '2.1.3', 'services/search/package-lock.json', '^2.1.3'),
    ],
    expectedFindings: [
      { advisoryId: 'CVE-2021-23337', packageName: 'lodash', manifestPath: 'services/payments/package-lock.json', teamId: 'payments', reachable: true, minimalFix: '4.17.21' },
      { advisoryId: 'CVE-2021-23337', packageName: 'lodash', manifestPath: 'services/search/package-lock.json', teamId: 'search', reachable: false, minimalFix: '4.17.21' },
    ],
  },
  'go-negative': {
    key: 'go-negative',
    codeownersPath: 'CODEOWNERS',
    target: target('go-negative', 'acme/greeter', { internetFacing: false, environment: 'staging' }),
    revision: revision('go-negative'),
    components: [{ name: 'golang.org/x/text', version: '0.3.7', ecosystem: 'go', purl: 'pkg:golang/golang.org/x/text@v0.3.7', manifestPath: 'go.mod', constraint: 'v0.3.7', direct: true }],
    expectedFindings: [{ advisoryId: 'CVE-2022-32149', packageName: 'golang.org/x/text', manifestPath: 'go.mod', teamId: 'growth', reachable: false, minimalFix: '0.3.8' }],
  },
};

/** Returns a deep copy, so tests may mutate it freely. */
export function repoFixture(key: RepoFixtureKey): RepoFixture {
  const f = FIXTURES[key];
  if (!f) throw new Error(`testkit: unknown repo fixture ${key}`);
  return structuredClone(f);
}

export function repoFixtures(): RepoFixture[] {
  return REPO_FIXTURE_KEYS.map(repoFixture);
}

export function repoFixtureByTargetId(targetId: string): RepoFixture | undefined {
  const key = REPO_FIXTURE_KEYS.find((k) => FIXTURES[k].target.id === targetId);
  return key ? repoFixture(key) : undefined;
}

/** Sorted repo-relative file paths of a fixture repo. */
export function listRepoFiles(key: RepoFixtureKey): string[] {
  return listFixtureFiles('repos', key);
}

export function readRepoFile(key: RepoFixtureKey, path: string): string {
  return readFixtureText('repos', key, ...path.split('/'));
}

/** All files of a fixture repo, keyed by repo-relative path. */
export function repoFiles(key: RepoFixtureKey): Record<string, string> {
  return Object.fromEntries(listRepoFiles(key).map((p) => [p, readRepoFile(key, p)]));
}

/** Materializes a fixture repo on disk (e.g. under a temp dir) to act as a checkout. */
export function copyRepoFixture(key: RepoFixtureKey, dest: string): void {
  copyFixtureDir(dest, 'repos', key);
}

export function fixtureAssets(key: RepoFixtureKey, tenantId: TenantId = FIXTURE_TENANT): Asset[] {
  const f = FIXTURES[key];
  return f.components.map((c) => ({
    id: assetId(tenantId, f.target.id, c.manifestPath, c.purl),
    tenantId,
    kind: 'package' as const,
    purl: c.purl,
    ecosystem: c.ecosystem,
    name: c.name,
    version: c.version,
    location: { targetId: f.target.id, manifestPath: c.manifestPath, direct: c.direct },
  }));
}

/** Contract-level SBOM for a fixture repo (what an InventorySource would produce). */
export function fixtureSbom(key: RepoFixtureKey, over: Partial<Sbom> = {}): Sbom {
  const f = FIXTURES[key];
  const tenantId = over.tenantId ?? FIXTURE_TENANT;
  return {
    id: `sbom-${key}-${f.revision.slice(0, 7)}`,
    tenantId,
    targetId: f.target.id,
    format: 'cyclonedx-1.6',
    generatedAt: FIXTURE_NOW,
    generator: { name: 'cdxgen', version: '11.0.0' },
    sourceRevision: f.revision,
    components: fixtureAssets(key, tenantId),
    ...over,
  };
}

// ---------------------------------------------------------------- CycloneDX output (what `cdxgen` prints)
export interface CycloneDxComponent {
  type: 'library' | 'application';
  'bom-ref': string;
  group?: string;
  name: string;
  version: string;
  purl: string;
  scope?: 'required' | 'optional';
  properties?: { name: string; value: string }[];
}

export interface CycloneDxBom {
  bomFormat: 'CycloneDX';
  specVersion: '1.6';
  serialNumber: string;
  version: number;
  metadata: {
    timestamp: string;
    tools: { components: { type: 'application'; group?: string; name: string; version: string }[] };
    component: { type: 'application'; 'bom-ref': string; name: string; version: string };
  };
  components: CycloneDxComponent[];
  dependencies: { ref: string; dependsOn: string[] }[];
}

function deterministicUuid(seed: string): string {
  const h = sha256Hex(seed);
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-a${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

/**
 * A CycloneDX 1.6 BOM as `cdxgen -t <type> -o - <dir>` would print for the fixture, with deterministic serial
 * number and timestamp. Feed it to `ScriptedCommandRunner` when testing an InventorySource.
 */
export function fixtureCycloneDx(key: RepoFixtureKey): CycloneDxBom {
  const f = FIXTURES[key];
  const rootRef = `pkg:github/${f.target.ref}@${f.revision}`;
  const components: CycloneDxComponent[] = f.components.map((c) => {
    const [group, name] = c.ecosystem === 'maven' ? (c.name.split(':') as [string, string]) : [undefined, c.name];
    return {
      type: 'library',
      'bom-ref': c.purl,
      ...(group ? { group } : {}),
      name: name ?? c.name,
      version: c.version,
      purl: c.purl,
      scope: 'required',
      properties: [{ name: 'SrcFile', value: c.manifestPath }, ...(c.direct ? [] : [{ name: 'cdx:dependency:transitive', value: 'true' }])],
    };
  });
  const direct = f.components.filter((c) => c.direct).map((c) => c.purl);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${deterministicUuid(`${key}:${f.revision}`)}`,
    version: 1,
    metadata: {
      timestamp: FIXTURE_NOW,
      tools: { components: [{ type: 'application', group: '@cyclonedx', name: 'cdxgen', version: '11.0.0' }] },
      component: { type: 'application', 'bom-ref': rootRef, name: f.target.ref.split('/')[1]!, version: f.revision.slice(0, 7) },
    },
    components,
    dependencies: [
      { ref: rootRef, dependsOn: [...new Set(direct)].sort() },
      ...(key === 'python-requests'
        ? [{ ref: 'pkg:pypi/requests@2.25.0', dependsOn: ['pkg:pypi/certifi@2020.11.8', 'pkg:pypi/chardet@3.0.4', 'pkg:pypi/idna@2.10', 'pkg:pypi/urllib3@1.26.2'] }]
        : []),
    ],
  };
}

// ---------------------------------------------------------------- CODEOWNERS (fixture-grade parser)
export interface CodeownersRule {
  pattern: string;
  owners: string[];
  line: number;
}

export function parseCodeowners(content: string): CodeownersRule[] {
  return content.split('\n').flatMap((raw, i) => {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line) return [];
    const [pattern, ...owners] = line.split(/\s+/);
    return [{ pattern: pattern!, owners, line: i + 1 }];
  });
}

function codeownersMatches(pattern: string, path: string): boolean {
  if (pattern === '*') return true;
  const anchored = pattern.startsWith('/');
  const p = anchored ? pattern.slice(1) : pattern;
  if (p.endsWith('/')) return anchored ? path.startsWith(p) : path.startsWith(p) || path.includes(`/${p}`);
  return anchored ? path === p : path === p || path.endsWith(`/${p}`);
}

/**
 * Last matching rule wins (GitHub semantics). Only supports `*`, directory and exact-path patterns,
 * which is all the fixtures use; the real resolver lives in packages/ownership.
 */
export function codeownersFor(content: string, path: string): CodeownersRule | null {
  let hit: CodeownersRule | null = null;
  for (const r of parseCodeowners(content)) if (codeownersMatches(r.pattern, path)) hit = r;
  return hit;
}

/** "@acme/payments" -> "payments" */
export function teamIdFromOwner(owner: string): string {
  return owner.replace(/^@/, '').split('/').at(-1)!;
}
