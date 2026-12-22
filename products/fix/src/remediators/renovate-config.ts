/**
 * Pure builders for the Renovate configuration cvecatcher generates per remediation.
 * Same input -> byte-identical config (serialised with canonicalJson by the caller).
 */
import { ECOSYSTEM_INFO, ECOSYSTEMS, type Ecosystem, type RemediationRequest } from '@cvecatcher/contracts';
import type { RenovatePlatformName } from './hosts.js';

/** Renovate release pinned for every remediation run. The worker image (deploy/) must ship exactly this version. */
export const RENOVATE_VERSION = '45.3.2';

export const BRANCH_PREFIX = 'cvecatcher/';

/**
 * Renovate managers that read each ecosystem's manifests (all present in RENOVATE_VERSION; an unknown name in
 * enabledManagers fails Renovate's config validation). WP-53 adds the lockfile managers round 2 needed:
 *  - composer, hex (`mix`: mix.exs + mix.lock), pub (pubspec.yaml + pubspec.lock), swift (Package.swift; Renovate
 *    refreshes Package.resolved), oci (`dockerfile`: the FROM line, used by BaseImageBumpRemediator).
 * Ecosystems Renovate cannot remediate are in UNSUPPORTED_ECOSYSTEMS with the reason to report, never a guess.
 */
/** Renovate managers per ecosystem, from the ecosystem table (contracts v0.5 ECOSYSTEM_INFO.renovateManagers). */
export const ECOSYSTEM_MANAGERS: Readonly<Partial<Record<Ecosystem, readonly string[]>>> = Object.fromEntries(
  ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].renovateManagers.length).map((e) => [e, ECOSYSTEM_INFO[e].renovateManagers]),
);

/**
 * Ecosystems with no Renovate manager that can apply a fix, and why. `RenovateRemediator.supports` is false for them
 * (ECOSYSTEM_MANAGERS has no entry); callers report this reason instead of a bare "unsupported".
 */
export const UNSUPPORTED_ECOSYSTEMS: Readonly<Partial<Record<Ecosystem, string>>> = {
  cran: 'Renovate has no CRAN/renv manager: upgrade the package in renv.lock with renv::update() and renv::snapshot()',
  hackage:
    "Renovate's haskell-cabal manager only edits version ranges in *.cabal files; cabal.project.freeze pins are bumped by cvecatcher's lockfile-edit remediator instead, and stack.yaml.lock pins (pantry hashes) need `stack` to regenerate",
  deb: 'OS packages are fixed by rebuilding the image on a patched base image (base-image bump), not by Renovate',
  apk: 'OS packages are fixed by rebuilding the image on a patched base image (base-image bump), not by Renovate',
  rpm: 'OS packages are fixed by rebuilding the image on a patched base image (base-image bump), not by Renovate',
  generic: 'no package manager is known for this component',
};

/**
 * Managers that own a lockfile an ecosystem's default managers cannot update: Renovate's `npm` manager edits
 * package.json but leaves bun.lock/bun.lockb and deno.lock stale (the `bun` and `deno` managers update them, and
 * supersede `npm` for those package files). Added when the finding comes from such a lockfile.
 */
export const LOCKFILE_MANAGERS: readonly { lockfile: RegExp; ecosystem: Ecosystem; managers: readonly string[] }[] = [
  { lockfile: /(^|\/)bun\.lockb?$/, ecosystem: 'npm', managers: ['bun'] },
  { lockfile: /(^|\/)deno\.(lock|jsonc?)$/, ecosystem: 'npm', managers: ['deno'] },
];

/** Renovate managers for a finding: the ecosystem's (ECOSYSTEM_MANAGERS) plus its lockfile's; undefined = unsupported. */
export function managersFor(ecosystem: Ecosystem | undefined, manifestPath: string | undefined): string[] | undefined {
  const base = ecosystem ? ECOSYSTEM_MANAGERS[ecosystem] : undefined;
  if (!base) return undefined;
  const extra = LOCKFILE_MANAGERS.filter((m) => m.ecosystem === ecosystem && !!manifestPath && m.lockfile.test(manifestPath)).flatMap((m) => m.managers);
  return sortedUnique([...base, ...extra]);
}

/**
 * Why Renovate cannot remediate an ecosystem, or null when it can. Used to report a gap ("no Renovate manager for
 * cran: ...") instead of failing or silently doing nothing.
 */
export function renovateUnsupportedReason(ecosystem: Ecosystem | undefined): string | null {
  if (!ecosystem) return 'the component has no ecosystem';
  if (ECOSYSTEM_MANAGERS[ecosystem]) return null;
  return UNSUPPORTED_ECOSYSTEMS[ecosystem] ?? `no Renovate manager is configured for ${ecosystem}`;
}

export interface RenovateRunOptions {
  /** GitHub API endpoint; omit for github.com. WP-103: on other hosts, overrides the derived Renovate endpoint. */
  endpoint?: string;
  /**
   * Globs excluded from inventory (the worker's VC_INVENTORY_EXCLUDE). Renovate must not edit what was never scanned:
   * a lockfile finding scopes to the whole tree, and a real PR edited a test fixture's package.json.
   */
  ignorePaths?: string[];
  /** Extra labels for the PR (sorted and deduplicated). */
  labels?: string[];
}

/** Subset of Renovate's config we emit. Kept explicit so tests can assert on it. */
export interface RenovatePackageRule {
  matchPackageNames: string[];
  matchManagers?: string[];
  matchDatasources?: string[];
  enabled: boolean;
  allowedVersions?: string;
  prBodyNotes?: string[];
  pinDigests?: boolean;
  /**
   * 'bump' for the remediated dependency: the manifest range's floor becomes the target (`^2.1.0` -> `^4.1.12`), so no
   * later install can resolve below it. Real Renovate PR: 'auto' wrote `^4.0.0`, which admits the vulnerable 4.0.x.
   * The lockfile may still resolve a NEWER release of the same major; Watch only picks targets for which every newer
   * release of that major is also safe ("target or newer").
   */
  rangeStrategy?: 'bump';
  /** Relocations: Renovate replaces the dependency's name and version (maven manager). */
  replacementName?: string;
  replacementVersion?: string;
}

export interface RenovateConfig {
  /** The target's host ('github' unless the remediator runs for another Git host). */
  platform: RenovatePlatformName;
  endpoint?: string;
  /** Bitbucket app-password user (the password goes in RENOVATE_PASSWORD, never in the config). */
  username?: string;
  repositories: string[];
  onboarding: false;
  requireConfig: 'optional';
  branchPrefix: string;
  branchTopic: string;
  dependencyDashboard: { enabled: false };
  automerge: false;
  platformAutomerge: false;
  prHourlyLimit: 0;
  prConcurrentLimit: 0;
  separateMajorMinor: true;
  rangeStrategy: 'auto';
  enabledManagers: string[];
  includePaths?: string[];
  ignorePaths: string[];
  /** The target's branch (Renovate >= 41 name; an exact name is a valid pattern). */
  baseBranchPatterns?: string[];
  labels: string[];
  packageRules: RenovatePackageRule[];
  /** Global ignore of vulnerability alerts so Renovate does not open unrelated security PRs. */
  vulnerabilityAlerts: { enabled: false };
  osvVulnerabilityAlerts: false;
  lockFileMaintenance: { enabled: false };
}

/** Escapes a string for use inside a JS-style regex literal. */
export function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

/** Renovate's `allowedVersions` accepts `/regex/`; an anchored literal works for every versioning scheme. */
export function exactVersionPattern(version: string): string {
  return `/^${escapeRegex(version)}$/`;
}

/**
 * Hidden marker that lets the webhook bridge map a PR back to its finding.
 * Ids are emitted verbatim except for the few characters that could break out of an HTML comment
 * (`%`, `-` when doubled, `>`, whitespace), which are percent-encoded so decodeURIComponent restores them.
 */
export function findingMarker(findingId: string): string {
  const safe = findingId
    .replace(/%/g, '%25')
    .replace(/>/g, '%3E')
    .replace(/\s/g, (c) => encodeURIComponent(c))
    .replace(/-(?=-)/g, '%2D');
  return `<!-- cvecatcher:finding=${safe} -->`;
}

const MARKER_RE = /<!-- cvecatcher:finding=(\S+) -->/;

/** Inverse of findingMarker: extracts the finding id from a PR body, or null. */
export function parseFindingMarker(body: string): string | null {
  const m = MARKER_RE.exec(body);
  if (!m) return null;
  try {
    return decodeURIComponent(m[1]!);
  } catch {
    return null;
  }
}

/**
 * Renovate compiles prBodyNotes as Handlebars templates; neutralise braces so advisory text
 * (untrusted public data) can never be interpreted as a template expression.
 */
export function escapeTemplate(s: string): string {
  return s.replace(/\{/g, '&#123;').replace(/\}/g, '&#125;');
}

const MARKER_GLOBAL = /<!-- cvecatcher:finding=(\S+) -->/g;

/** Every finding id marked in a PR body (a group PR fixes several findings), sorted and unique. */
export function parseFindingMarkers(body: string): string[] {
  const out = new Set<string>();
  for (const m of body.matchAll(MARKER_GLOBAL)) {
    try {
      out.add(decodeURIComponent(m[1]!));
    } catch {
      // malformed marker: ignore
    }
  }
  return [...out].sort();
}

/**
 * PR body notes: one marker per finding the PR fixes (the request's own finding plus any group members the caller
 * marked in the context), sorted, then the context without its markers. Every member of a group therefore produces
 * the same body, whichever finding's run updates the PR.
 */
export function prBodyNotes(req: RemediationRequest): string[] {
  const ids = new Set([req.finding.id, ...parseFindingMarkers(req.context)]);
  const notes = [...ids].sort().map(findingMarker);
  const ctx = req.context.replace(MARKER_GLOBAL, '').trim();
  if (ctx) notes.push(escapeTemplate(ctx));
  return notes;
}

// ---------------------------------------------------------------- what to change

/**
 * The manifest change a request asks for:
 *  - 'upgrade':     the vulnerable package itself to fix.targetVersion (direct dependency);
 *  - 'parent':      the dependency that pins it (FixCandidate.parent: the direct dependency pulling a transitive
 *                   package in, or a BOM) to parent.targetVersion;
 *  - 'replacement': a relocated artifact (Watch's local convention until the contract has a field for it:
 *                   `fixedVersions: []` + `parent` = no version of the old artifact fixes it; switch to parent.name).
 * TODO(contracts): FixCandidate.replacement { name, version } instead of the fixedVersions convention.
 */
export type RemediationChange =
  | { kind: 'upgrade'; name: string; version: string }
  | { kind: 'parent'; name: string; version: string; from: string }
  | { kind: 'replacement'; name: string; version: string; replacementName: string };

export function remediationChange(req: Pick<RemediationRequest, 'finding' | 'fix'>): RemediationChange {
  const { fix, finding } = req;
  const p = fix.parent;
  if (!p) return { kind: 'upgrade', name: finding.asset.name, version: fix.targetVersion };
  if (fix.fixedVersions.length === 0 && finding.asset.location.direct && p.name !== finding.asset.name) {
    return { kind: 'replacement', name: finding.asset.name, version: p.targetVersion, replacementName: p.name };
  }
  return { kind: 'parent', name: p.name, version: p.targetVersion, from: p.currentVersion };
}

function sortedUnique(xs: readonly string[]): string[] {
  return [...new Set(xs)].sort();
}

/**
 * Lockfiles: Renovate extracts from the package files next to (or, for workspaces, below) them, never the lockfile.
 * WP-53 adds every lockfile round 2 found: bun.lock(b), deno.lock, mix.lock, composer.lock, pubspec.lock,
 * Package.resolved, renv.lock and Gradle's buildscript-gradle.lockfile.
 */
export const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lockb?|deno\.lock|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|(?:buildscript-)?gradle\.lockfile|go\.sum|Cargo\.lock|Gemfile\.lock|packages\.lock\.json|composer\.lock|mix\.lock|pubspec\.lock|Package\.resolved|renv\.lock)$/;

/** Gradle build scripts: the version may live in gradle.properties, a catalog or another script of the same build. */
const GRADLE_SCRIPT = /(^|\/)(build\.gradle(\.kts)?|settings\.gradle(\.kts)?|gradle\.properties)$/;

/**
 * Lockfiles that live in a tool directory below the project, not beside its manifest:
 *  - Xcode keeps Package.resolved in `App.xcodeproj/project.xcworkspace/xcshareddata/swiftpm/` (or
 *    `App.xcworkspace/xcshareddata/swiftpm/`); the package manifest is next to the .xcodeproj/.xcworkspace;
 *  - Gradle's legacy per-configuration lockfiles: `gradle/dependency-locks/<configuration>.lockfile`.
 * The scope is the project directory that contains the tool directory.
 */
const NESTED_LOCKFILE = /(^|\/)(?:[^/]+\.(?:xcodeproj|xcworkspace)\/.*Package\.resolved|gradle\/dependency-locks\/[^/]+\.lockfile)$/;

/**
 * Restricts Renovate to the finding's manifest. For a lockfile the scope is its directory tree (a pnpm/npm/yarn/bun
 * workspace declares the package in any package.json below the lockfile); packageRules still limit the run to the
 * one package. Dogfood bug: includePaths: ["pnpm-lock.yaml"] made Renovate extract nothing and report "no upgrade",
 * which closed the finding as FIXED. A lockfile at the repository root scopes to the whole repository (no
 * includePaths).
 */
export function includePathsFor(manifestPath: string | undefined): { includePaths?: string[] } {
  if (!manifestPath) return {};
  const scoped = (dir: string) => (dir ? { includePaths: [`${dir}/**`] } : {});
  const g = GRADLE_SCRIPT.exec(manifestPath);
  if (g) return scoped(manifestPath.slice(0, g.index));
  const n = NESTED_LOCKFILE.exec(manifestPath);
  if (n) return scoped(manifestPath.slice(0, n.index));
  const m = LOCKFILE.exec(manifestPath);
  if (!m) return { includePaths: [manifestPath] };
  return scoped(manifestPath.slice(0, m.index));
}

/** Renovate's own default ignorePaths (setting ignorePaths replaces them, so they are restated). */
export const RENOVATE_DEFAULT_IGNORE_PATHS: readonly string[] = ['**/node_modules/**', '**/test/**', '**/tests/**', '**/__fixtures__/**', '**/fixtures/**'];

/** Minimal glob match (`**`, `*`, `?`) for deciding whether the finding's own manifest is ignored. */
export function globMatch(glob: string, path: string): boolean {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === '*' && glob[i + 1] === '*') {
      i++;
      if (glob[i + 1] === '/') { i++; re += '(?:.*/)?'; } else re += '.*';
    } else if (c === '*') re += '[^/]*';
    else if (c === '?') re += '[^/]';
    else re += c.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  }
  return new RegExp(`^${re}$`).test(path);
}

/**
 * Renovate ignorePaths: the inventory excludes plus Renovate's defaults, minus any glob that would ignore the
 * finding's own manifest (a finding there was scanned on purpose and must stay fixable). Sorted and unique.
 */
export function ignorePathsFor(manifestPath: string | undefined, extra: readonly string[] = []): string[] {
  const all = sortedUnique([...RENOVATE_DEFAULT_IGNORE_PATHS, ...extra.map((g) => g.trim()).filter(Boolean)]);
  return manifestPath ? all.filter((g) => !globMatch(g, manifestPath)) : all;
}

function baseConfig(req: RemediationRequest, opts: RenovateRunOptions, managers: readonly string[]): Omit<RenovateConfig, 'packageRules'> {
  const manifestPath = req.finding.asset.location.manifestPath;
  return {
    platform: 'github',
    ...(opts.endpoint ? { endpoint: opts.endpoint } : {}),
    repositories: [req.target.ref],
    onboarding: false,
    requireConfig: 'optional',
    branchPrefix: BRANCH_PREFIX,
    branchTopic: '{{{depNameSanitized}}}-{{{newVersion}}}',
    dependencyDashboard: { enabled: false },
    automerge: false,
    platformAutomerge: false,
    prHourlyLimit: 0,
    prConcurrentLimit: 0,
    separateMajorMinor: true,
    rangeStrategy: 'auto',
    enabledManagers: sortedUnique(managers),
    ...includePathsFor(manifestPath),
    ignorePaths: ignorePathsFor(manifestPath, opts.ignorePaths),
    ...(req.target.defaultBranch ? { baseBranchPatterns: [req.target.defaultBranch] } : {}),
    labels: sortedUnique(['security', 'cvecatcher', ...(opts.labels ?? [])]),
    vulnerabilityAlerts: { enabled: false },
    osvVulnerabilityAlerts: false,
    lockFileMaintenance: { enabled: false },
  };
}

/**
 * Config that changes exactly one dependency and nothing else: the vulnerable package to exactly fix.targetVersion,
 * or (transitive / BOM) its parent to exactly parent.targetVersion, or (relocation) the old artifact to the new one.
 * Findings sharing a parent produce the same config (same dependency, same version, same branch), so they share
 * one PR; the caller groups them (fix-activities) so the version and the body are the group's.
 */
export function buildPackageConfig(req: RemediationRequest, opts: RenovateRunOptions = {}): RenovateConfig {
  const eco = req.finding.asset.ecosystem;
  const managers = managersFor(eco, req.finding.asset.location.manifestPath);
  if (!managers) throw new Error(`renovate: unsupported ecosystem ${eco ?? '(none)'}: ${renovateUnsupportedReason(eco)}`);
  const change = remediationChange(req);
  const rule: RenovatePackageRule =
    change.kind === 'replacement'
      ? {
          matchPackageNames: [change.name],
          matchManagers: sortedUnique(managers),
          enabled: true,
          replacementName: change.replacementName,
          replacementVersion: change.version,
          prBodyNotes: prBodyNotes(req),
        }
      : {
          matchPackageNames: [change.name],
          matchManagers: sortedUnique(managers),
          enabled: true,
          allowedVersions: exactVersionPattern(change.version),
          rangeStrategy: 'bump',
          prBodyNotes: prBodyNotes(req),
        };
  return {
    ...baseConfig(req, opts, managers),
    packageRules: [{ matchPackageNames: ['*'], enabled: false }, rule],
  };
}

/**
 * Docker image names as they may be written in a FROM line: "docker.io/library/node" is also "library/node" and "node".
 * Tag/digest are stripped.
 */
export function imageNameVariants(name: string): string[] {
  let n = name.replace(/@sha256:[a-f0-9]+$/i, '');
  const lastSlash = n.lastIndexOf('/');
  const colon = n.lastIndexOf(':');
  if (colon > lastSlash) n = n.slice(0, colon);
  const out = [n];
  for (const prefix of ['docker.io/', 'index.docker.io/', 'registry-1.docker.io/']) {
    if (n.startsWith(prefix)) out.push(n.slice(prefix.length));
  }
  for (const v of [...out]) if (v.startsWith('library/')) out.push(v.slice('library/'.length));
  if (!n.includes('/')) out.push(`library/${n}`, `docker.io/library/${n}`);
  else if (n.split('/').length === 2 && !isRegistryHost(n.split('/')[0]!)) out.push(`docker.io/${n}`);
  return sortedUnique(out);
}

function isRegistryHost(segment: string): boolean {
  return segment.includes('.') || segment.includes(':') || segment === 'localhost';
}

/** Config that only bumps the FROM image (dockerfile manager, docker datasource) to exactly fix.targetVersion. */
export function buildBaseImageConfig(req: RemediationRequest, opts: RenovateRunOptions = {}): RenovateConfig {
  return {
    ...baseConfig(req, opts, ['dockerfile']),
    packageRules: [
      { matchPackageNames: ['*'], enabled: false },
      {
        matchPackageNames: imageNameVariants(req.finding.asset.name),
        matchManagers: ['dockerfile'],
        matchDatasources: ['docker'],
        enabled: true,
        pinDigests: false,
        allowedVersions: exactVersionPattern(req.fix.targetVersion),
        prBodyNotes: prBodyNotes(req),
      },
    ],
  };
}
