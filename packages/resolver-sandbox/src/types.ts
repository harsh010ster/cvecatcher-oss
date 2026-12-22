/**
 * The resolver-sandbox port and its result types.
 *
 * The brief names a `ResolverSandbox` contract in @cvecatcher/contracts; it does not exist there yet, so it is defined
 * here (Contract-change request in the PR). @cvecatcher/inventory consumes the same shape structurally
 * (resolved-source.ts), so neither package depends on the other.
 */
import type { TenantContext } from '@cvecatcher/contracts';

/** The resolvers the sandbox image ships. */
export type ResolverTool = 'pip' | 'maven' | 'gradle';

/**
 * How certain a version is (docs/security/resolver-sandbox.md "Labels"):
 * 'locked' = committed lockfile or exact pin, 'resolved' = what the real resolver picks today (sandbox),
 * 'estimated' = deps.dev graph of a pinned direct dependency (no code ran).
 */
export type ResolutionLabel = 'locked' | 'resolved' | 'estimated';

/** One repository file, repo-relative path (forward slashes) and its text. */
export interface DependencyFile {
  path: string;
  content: string;
}

/** One thing to resolve: a requirements file / pyproject / setup.py, a Maven reactor, or a Gradle build. */
export interface ResolutionUnit {
  tool: ResolverTool;
  /** Repo-relative directory the resolver runs in ('' = repository root). */
  root: string;
  /** Repo-relative path of the file the unit is about (requirements.txt, pyproject.toml, pom.xml, settings.gradle). */
  manifest: string;
}

export interface ResolvedPackage {
  ecosystem: 'pypi' | 'maven';
  /** PyPI: normalised project name; Maven: "group:artifact". */
  name: string;
  version: string;
  purl: string;
  /** Declared by the unit itself (a root of the graph). */
  direct: boolean;
  scope: 'runtime' | 'development';
  /** Gradle configurations / Maven scopes the package was resolved in, sorted. */
  configurations?: string[];
  /** Repo-relative manifest the package is attributed to (the unit's manifest, or the module's build file). */
  manifestPath: string;
  /** Shortest chains from a direct dependency (AssetLocation.introducedBy), at most 5. */
  introducedBy?: string[][];
}

export type ResolutionFailureReason =
  | 'disabled' // the sandbox tier is off and no estimate applies
  | 'sandbox-unavailable' // Docker / image / network / proxy missing
  | 'input-too-large' // the unit's input files exceed the caps
  | 'timeout'
  | 'output-too-large'
  | 'resource-limit' // OOM kill, pids limit, disk (tmpfs) full
  | 'invalid-output' // the result did not pass validation outside the sandbox
  | 'network-blocked' // the resolver needed a host the egress proxy refuses (private repository, non-registry host)
  | 'resolver-failed' // the build tool failed (missing sources, unsupported build, ...)
  | 'no-pinned-direct' // estimate tier: no direct dependency has an exact version
  | 'estimate-failed'; // estimate tier: deps.dev did not answer

export interface ResolvedOutcome {
  unit: ResolutionUnit;
  status: 'resolved';
  label: 'resolved' | 'estimated';
  /** e.g. "uv 0.5.11", "maven 3.9.9", "gradle 8.11.1", "deps.dev v3". */
  tool: string;
  packages: ResolvedPackage[];
  /** Partial-resolution notes (e.g. one Gradle configuration failed); no secrets, no source. */
  notes: string[];
}

export interface FailedOutcome {
  unit: ResolutionUnit;
  status: 'failed';
  reason: ResolutionFailureReason;
  /** Human detail, no secrets, no source code, no tool output. */
  detail: string;
}

export type UnitOutcome = ResolvedOutcome | FailedOutcome;

/** WP-131 contract: runs one unit's real resolver in an isolated, ephemeral sandbox. */
export interface ResolverSandbox {
  readonly key: string;
  /** `files`: the unit's input files only (selectInputs). Never throws for a failed resolution: returns a FailedOutcome. */
  resolve(ctx: TenantContext, unit: ResolutionUnit, files: readonly DependencyFile[]): Promise<UnitOutcome>;
}

/** Cheap tier that runs no code (deps.dev graphs of pinned direct dependencies). */
export interface DependencyEstimator {
  readonly key: string;
  estimate(ctx: TenantContext, unit: ResolutionUnit, files: readonly DependencyFile[]): Promise<UnitOutcome>;
}

/**
 * WP-131 "resolved inventory source" port: everything the inventory adapter calls. Implemented by
 * createTieredResolver; consumed structurally by @cvecatcher/inventory resolved-source.ts.
 */
export interface DependencyResolutionPort {
  resolveAll(ctx: TenantContext, files: readonly DependencyFile[]): Promise<UnitOutcome[]>;
}
