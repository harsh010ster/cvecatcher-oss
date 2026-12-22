import type { GitProviderKey } from './saas.js';
/**
 * Domain model shared by every package.
 * FROZEN after Wave 0: open an issue before changing them, every package depends on this file.
 * All timestamps are ISO-8601 UTC strings. All IDs are opaque strings.
 */

// ---------- Tenancy & products ----------
export type TenantId = string;
export type Region = 'eu' | 'us';
export type Product = 'detect' | 'watch' | 'fix' | 'comply' | 'vendor';
export const PRODUCTS: readonly Product[] = ['detect', 'watch', 'fix', 'comply', 'vendor'] as const;

export interface Entitlement {
  product: Product;
  /** Absent = perpetual. Trials set an expiry. */
  expiresAt?: string;
  trial?: boolean;
}

export type AiProviderKey = 'anthropic-api' | 'bedrock-eu' | 'vertex-eu' | 'disabled';

export interface Tenant {
  id: TenantId;
  name: string;
  region: Region;
  entitlements: Entitlement[];
  aiProvider: AiProviderKey;
  /** Monthly AI token budget; 0 = AI effectively disabled. */
  aiTokenBudget: number;
  retention: RetentionPolicy;
  createdAt: string;
}

export interface RetentionPolicy {
  findingsDays: number; // default 730
  sbomVersionsKept: number; // default 10
  appLogsDays: number; // default 30
  auditLogDays: number; // default 365 (minimum)
}

export const DEFAULT_RETENTION: RetentionPolicy = {
  findingsDays: 730,
  sbomVersionsKept: 10,
  appLogsDays: 30,
  auditLogDays: 365,
};

// ---------- Data classification (governance) ----------
export type DataClass = 'public' | 'confidential' | 'restricted' | 'personal';

// ---------- Inventory ----------
/** 'generic' = dotted-numeric fallback, used for CPE-identified (vendor/IT) assets. */
/** contracts v0.3: + composer (Packagist), hex (Elixir/Erlang). */
/**
 * contracts v0.4 adds OS package ecosystems ('deb', 'apk', 'rpm': packages inside images, always with Asset.distro)
 * and 'hackage' (Haskell), 'cran' (R), 'pub' (Dart/Flutter), 'swift' (SwiftPM). Dogfood round 2.
 */
export type Ecosystem =
  | 'npm' | 'pypi' | 'maven' | 'go' | 'oci' | 'cargo' | 'nuget' | 'rubygems' | 'composer' | 'hex'
  | 'deb' | 'apk' | 'rpm' | 'hackage' | 'cran' | 'pub' | 'swift'
  | 'generic';

/**
 * contracts v0.4: the OS release an OS package belongs to, e.g. { name: 'debian', version: '12' },
 * { name: 'alpine', version: '3.20' }, { name: 'ubuntu', version: '22.04' }. Name is lower-case os-release ID;
 * version is the release the distro's advisories are keyed by (OSV "Debian:12", "Alpine:v3.20" -> '3.20').
 */
export interface Distro {
  name: string;
  version: string;
}
export type AssetKind = 'package' | 'image' | 'saas' | 'endpoint' | 'appliance';
export type TargetKind = 'repo' | 'image' | 'cmdb';
export type Environment = 'prod' | 'staging' | 'dev';

export interface Target {
  id: string;
  tenantId: TenantId;
  kind: TargetKind;
  /** repo: "owner/name"; image: "ghcr.io/org/img:tag"; cmdb: source id */
  ref: string;
  defaultBranch?: string;
  internetFacing: boolean;
  environment: Environment;
  /** Owning department, for ownership.yaml `department` rules (IT/vendor assets). */
  department?: 'engineering' | 'it' | 'security' | 'other';
  /** kind=image: the repo that builds the image, so base-image bumps can open a PR there. */
  sourceRepo?: string;
  /** kind=image: Dockerfile path inside sourceRepo. */
  dockerfilePath?: string;
  /** contracts v0.10 (WP-103 finding): Git host of sourceRepo (absent = 'github'), its self-managed host and connection. */
  sourceProvider?: GitProviderKey;
  sourceHost?: string;
  sourceConnectionId?: string;
  /**
   * contracts v0.7: vendored C/C++ detection reads source trees, so it needs a full checkout. Off by
   * default: inventory then fetches dependency files only. Opt in per target (e.g. on a weekly schedule).
   */
  vendoredScan?: boolean;
  /** contracts v0.8: Git host of a repo target. Absent = 'github' (every target created before v0.8). */
  provider?: GitProviderKey;
  /** contracts v0.8: base URL of a self-managed host (https://gitlab.example.com), or the clone URL for 'generic'. */
  host?: string;
  /** contracts v0.8: the GitConnection this target is read through (absent for uploads and legacy targets). */
  connectionId?: string;
  /** contracts v0.9: false once the repo or its connection was removed. Absent = active. */
  active?: boolean;
  /**
   * contracts v0.13 (pricing 2026-12-02): the repository's visibility, as its Git host reports it (GitHub App and other
   * connections), false for repos added by public URL, true for deploy-key repos and uploads. Absent = unknown: plan
   * limits count it as private (fail closed) until a lookup succeeds. An upsert without it keeps the stored value.
   */
  private?: boolean;
}

export interface AssetLocation {
  targetId: string;
  /** Path of the manifest/lockfile inside the repo, e.g. "services/payments/package.json". */
  manifestPath?: string;
  /** true = declared directly in the manifest, false = transitive. */
  direct: boolean;
  /**
   * contracts v0.3: how the package is used, when the inventory knows (e.g. cdxgen `cdx:npm:package:development`).
   * 'development' = only needed to build/test; it never ships with the product. Absent = unknown (treated as runtime).
   */
  scope?: 'runtime' | 'development' | 'optional' | 'build';
  /**
   * contracts v0.4: the build-tool configuration the package came from when the inventory knows it
   * (Gradle lock configuration such as "runtimeClasspath", Maven scope, sbt/deps.edn alias). Informational.
   */
  configuration?: string;
  /**
   * contracts v0.11 (actionable reports): 1-based line of this package's
   * declaration in `manifestPath` when it is direct; for a transitive package, absent (the chain below names the
   * direct dependency, whose own asset carries its line).
   */
  line?: number;
  /**
   * contracts v0.11: for a transitive package, the dependency chains that bring it in, each from a direct dependency
   * down to (not including) this package, as "name@version" (e.g. [["express@4.17.1", "body-parser@1.19.0"]]).
   * Shortest chains first, at most 5. Absent = unknown (the reader could not tell).
   */
  introducedBy?: string[][];
  /**
   * contracts v0.12 (WP-122 request): where a direct dependency is declared when that is not `manifestPath` (the
   * reader-first inventory attributes most direct dependencies to the lockfile; this names the manifest and line a
   * person edits). Absent = `manifestPath`/`line` already say it, or unknown.
   */
  declaredIn?: { path: string; line?: number };
}

/**
 * Generic asset: a package in a repo, an image layer package, or (later) a SaaS app / endpoint / appliance.
 * At least one of purl or cpe must be set.
 */
export interface Asset {
  /** Stable id: sha256(tenantId|targetId|manifestPath|purl-or-cpe) hex, see ids.assetId(). */
  id: string;
  tenantId: TenantId;
  kind: AssetKind;
  purl?: string;
  cpe?: string;
  ecosystem?: Ecosystem;
  name: string;
  version: string;
  vendor?: string;
  product?: string;
  location: AssetLocation;
  /**
   * How certain `version` is (contracts v0.3). Absent = 'exact'.
   * 'range': only a constraint is known (e.g. requirements.txt `Django>=4.2`); 'version' holds a bound, not what runs.
   * 'unresolved': unusable (empty, `${property}`, Maven range). Matchers never report findings on non-exact versions;
   * they surface them as "version unknown" instead of guessing (false positives/negatives found while dogfooding).
   */
  versionStatus?: 'exact' | 'range' | 'unresolved';
  /** contracts v0.4: required for ecosystem deb/apk/rpm; advisories match only the same distro release. */
  distro?: Distro;
}

export interface Sbom {
  id: string;
  tenantId: TenantId;
  targetId: string;
  format: 'cyclonedx-1.6';
  generatedAt: string;
  generator: { name: string; version: string };
  /** Commit SHA or image digest the SBOM was generated from. */
  sourceRevision: string;
  components: Asset[];
  /**
   * contracts v0.3: what the inventory knows it could NOT see (e.g. a Gradle build without lockfile and with
   * transitive resolution disabled, an artifact whose dependencies were unavailable). Shown to users so an empty
   * result is never mistaken for "not affected" (seen on a large Gradle project, scanned as 0 packages).
   */
  coverageGaps?: string[];
  /**
   * contracts v0.5 (Wave 6 D): the same facts, typed, so reports, the dashboard and metrics can aggregate them.
   * Producers fill both while consumers migrate; `coverageGaps` stays the rendered text (audit log, CLI).
   */
  gaps?: CoverageGap[];
  /**
   * contracts v0.6 (incremental inventory): sha256 over the sorted "<path>\t<git blob sha>" lines of every dependency
   * file the SBOM was built from. Equal fingerprints = same inputs, so a rescan can reuse the previous SBOM.
   */
  dependencyFingerprint?: string;
}

/** contracts v0.5: one thing the scan knows it did not check. */
export interface CoverageGap {
  kind:
    | 'unread-manifest' // a known manifest/lockfile no component came from (census)
    | 'unsupported-ecosystem' // components of a type without an advisory source
    | 'parse-error' // a manifest our reader could not parse
    | 'unresolved-version' // components whose version is a range or unknown (never matched)
    | 'resolution-failed' // static resolution (Maven/Gradle/sbt/Clojure/deps.dev) failed for a build
    | 'no-version-scheme' // an ecosystem the matcher cannot order versions for
    | 'uncertain-match' // matched, but a bound could not be compared exactly
    | 'advisory-source-unavailable' // the advisory dump for an ecosystem could not be read
    | 'not-inventoried'; // a build type we deliberately do not run or read (e.g. resolution off)
  /** Repo-relative path, when the gap is about one file or build. */
  path?: string;
  ecosystem?: Ecosystem;
  /** purl type, for components without an Ecosystem (e.g. "github", "conan"). */
  purlType?: string;
  /** Components or entries affected; 1 when unknown. */
  count: number;
  /** Human detail, no secrets or source code. */
  detail: string;
}

/** contracts v0.5: how much of the inventory was actually checked, per ecosystem (or purl type). */
export interface CoverageSummary {
  /** Components the matcher could evaluate (supported ecosystem, exact version). */
  checked: number;
  /** All components. */
  total: number;
  byEcosystem: { key: string; checked: number; total: number }[];
}

export interface ManifestDeclaration {
  name: string;
  /** Constraint as written in the manifest, e.g. "^4.17.0", ">=2.25,<3". */
  constraint: string;
  /** Resolved version from the lockfile, when known. */
  resolved?: string;
  direct: boolean;
  manifestPath: string;
  /** OCI: pinned digest from `image:tag@sha256:...`. */
  digest?: string;
  /**
   * contracts v0.3. 'constraint' = pins a version only IF something pulls the package in (Maven
   * <dependencyManagement>, pip constraints files); it does not install anything. Absent = 'dependency'.
   * Inventory may use a constraint to correct a present package's version but never adds one from it
   * (dogfood finding: a managed-only snakeyaml was reported as installed).
   */
  role?: 'dependency' | 'constraint';
  /** PyPI: extras / environment markers as written (e.g. "security", "python_version < '3.11'"). */
  extras?: string[];
  markers?: string;
  /** contracts v0.4: usage scope as declared (dev-packages, devDependencies, test/provided, dependency groups). */
  scope?: 'runtime' | 'development' | 'optional' | 'build';
  /** contracts v0.4: build-tool configuration, see AssetLocation.configuration. */
  configuration?: string;
}

// ---------- Advisories (public data, advisory plane) ----------
export type AdvisorySourceKey = 'osv' | 'ghsa' | 'nvd' | 'kev' | 'epss' | 'vendor-csaf';

export type RangeEvent =
  | { introduced: string }
  /** Exclusive lower bound (NVD versionStartExcluding). Not part of OSV; cvecatcher extension. */
  | { introduced_exclusive: string }
  | { fixed: string }
  | { last_affected: string }
  | { limit: string };

/** OSV-compatible range. */
export interface VersionRange {
  type: 'SEMVER' | 'ECOSYSTEM' | 'GIT';
  events: RangeEvent[];
}

export interface AffectedRange {
  ecosystem?: Ecosystem;
  packageName?: string;
  purl?: string;
  /** CPE 2.3 match string (may contain wildcards). */
  cpe?: string;
  ranges: VersionRange[];
  /** Explicit list of affected versions (OSV `versions`). */
  versions?: string[];
  /** Vulnerable functions/symbols if the advisory names them (used by reachability). */
  vulnerableSymbols?: string[];
  /**
   * Source record this range came from (e.g. "GHSA-…", "PYSEC-…", a CSAF document id). contracts v0.3.
   * Stores merge records that share an alias by keeping the UNION of ranges across origins and replacing ranges only
   * within the same origin. (Dogfood finding: "last record wins" dropped GHSA's wider Django range in favour of
   * PYSEC's narrower one, a silent false negative.)
   */
  origin?: string;
  /** contracts v0.4: for deb/apk/rpm, the distro release these ranges apply to (OSV "Debian:12"). */
  distro?: Distro;
}

export interface CvssScore {
  version: '2.0' | '3.0' | '3.1' | '4.0';
  /** Base score. Optional: some sources (e.g. OSV CVSS v4) publish only the vector. */
  score?: number;
  vector: string;
}

export interface KevInfo {
  dateAdded: string;
  dueDate?: string;
  knownRansomwareUse?: boolean;
}

export interface EpssInfo {
  score: number; // 0..1 probability
  percentile: number; // 0..1
  date: string;
}

export interface Advisory {
  /** Canonical id. Preference order: CVE > GHSA > OSV id > vendor id. */
  id: string;
  aliases: string[];
  sources: AdvisorySourceKey[];
  summary: string;
  details?: string;
  published: string;
  modified: string;
  withdrawn?: string;
  cvss: CvssScore[];
  affected: AffectedRange[];
  references: { type: string; url: string }[];
  kev?: KevInfo;
  epss?: EpssInfo;
  /** Malicious package (OSV MAL-*) rather than a vulnerability. */
  malicious?: boolean;
  /**
   * contracts v0.4: not a vulnerability but a notice (RustSec unmaintained/unsound, informational advisories).
   * Matched and shown, scored separately; never a reason to auto-merge.
   */
  informational?: 'unmaintained' | 'unsound' | 'notice';
}

/** Enrichment-only feeds (KEV, EPSS) return these instead of full advisories. */
export interface AdvisoryEnrichment {
  /** Usually a CVE id. */
  alias: string;
  kev?: KevInfo;
  epss?: EpssInfo;
}

export interface AdvisoryFeedPage {
  advisories: Advisory[];
  enrichments: AdvisoryEnrichment[];
  nextCursor: string | null;
  hasMore: boolean;
}

// ---------- Matching & scoring ----------
export interface MatchCandidate {
  tenantId: TenantId;
  advisoryId: string;
  asset: Asset;
  matchedBy: 'purl' | 'cpe' | 'name+ecosystem';
  /** The affected range that matched (index into advisory.affected). */
  affectedIndex: number;
  /**
   * contracts v0.4: set when the match could not be decided exactly (unparseable bound, version outside the
   * scheme). The reason is shown; uncertain matches are reported, never silently dropped.
   */
  uncertain?: string;
}

export type PriorityTier = 'critical' | 'high' | 'medium' | 'low';

export interface PriorityFactors {
  cvss?: number;
  epss?: number;
  kev: boolean;
  internetFacing: boolean;
  environment: Environment;
  direct: boolean;
  malicious: boolean;
  /** contracts v0.3: only used to build/test (lower exposure). Never lowers KEV or malicious findings. */
  devOnly?: boolean;
}

export interface Priority {
  /** 0..100, deterministic function of factors (see matching package). */
  score: number;
  tier: PriorityTier;
  factors: PriorityFactors;
}

// ---------- Ownership & teams ----------
export type OwnershipSourceKey = 'codeowners' | 'backstage-catalog' | 'ownership-yaml' | 'github-teams' | 'default';

export interface OwnerMatch {
  teamId: string;
  resolvedBy: OwnershipSourceKey;
  /** Human-readable rule, e.g. "CODEOWNERS:/services/payments/ @org/payments". */
  matchedRule: string;
}

export interface TeamChannels {
  slack?: string;
  jira?: string;
  linear?: string;
  msteams?: string;
  servicenow?: string;
  pagerduty?: string;
  /** contracts v0.8: 'members' = the team's members; otherwise a list address. */
  email?: string;
}

export interface Team {
  id: string;
  tenantId: TenantId;
  name: string;
  channels: TeamChannels;
  /** Slack user-group handle to @-mention for critical findings. */
  onCallSlackGroup?: string;
  notifyThreshold: PriorityTier;
  department?: 'engineering' | 'it' | 'security' | 'other';
}

// ---------- Triage ----------
/** OpenVEX justifications. */
export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist';

export interface Evidence {
  kind: 'call_path' | 'symbol_absent' | 'config' | 'version' | 'note';
  file?: string;
  line?: number;
  detail: string;
}

export type VerdictValue = 'affected' | 'not_affected' | 'needs_human';
export type VerdictSource = 'deterministic' | 'ai' | 'human';

export interface Verdict {
  verdict: VerdictValue;
  justification?: VexJustification;
  /** 0..1. Deterministic analyzers use 1. */
  confidence: number;
  evidence: Evidence[];
  source: VerdictSource;
  /** Analyzer key, e.g. "govulncheck", "ai-reachability", "slack-button". */
  analyzer: string;
  modelId?: string;
  promptHash?: string;
  /** sha256 of the canonical analyzer input; used for caching and audit. */
  inputHash: string;
  /** For source=human: personal_refs id of the person (never a raw handle). */
  actorRef?: string;
}

// ---------- Fix watch ----------
export type Bump = 'patch' | 'minor' | 'major';

export interface ReleaseRisk {
  breaking: boolean;
  areas: string[];
  confidence: number;
  source: 'ai' | 'deterministic' | 'none';
  modelId?: string;
  promptHash?: string;
}

/** contracts v0.11: the concrete steps to apply a FixCandidate in one repository. */
export interface FixRecipe {
  /** 'direct' = change this package; 'parent' = upgrade the direct dependency that brings it in; 'override' = pin it. */
  kind: 'direct' | 'parent' | 'override';
  /** File to edit, relative to the repository root, and the 1-based line when known. */
  file: string;
  line?: number;
  /** For 'parent': the direct dependency to upgrade and its target version. */
  parent?: { name: string; fromVersion: string; toVersion: string };
  /** Shell command(s) to run, in `workingDir` (relative to the repository root, "" = root). */
  commands: string[];
  workingDir: string;
  /** For 'override' (or a manifest edit): the snippet to paste, and the file it goes in. */
  snippet?: { file: string; language: string; text: string };
  /** Files the change touches (manifest, lockfile), for the "then commit" line. */
  changes: string[];
  /** true = the target version satisfies the declared range (only the lockfile changes). */
  withinRange: boolean;
}

export interface FixCandidate {
  currentVersion: string;
  targetVersion: string;
  bump: Bump;
  /** All versions that fix the advisory, ascending. */
  fixedVersions: string[];
  /** Other advisories still affecting targetVersion (must be empty for a "safe" upgrade). */
  remainingAdvisories: string[];
  /** Whether targetVersion satisfies the manifest constraint without editing it. */
  withinConstraint: boolean;
  risk?: ReleaseRisk;
  foundAt: string;
  /**
   * contracts v0.11: how to apply this upgrade, ready to show.
   * Absent = not computed (older findings, or an ecosystem without a recipe).
   */
  recipe?: FixRecipe;
  /**
   * contracts v0.3: the vulnerable package is transitive and is fixed by upgrading the DIRECT dependency that pulls it
   * in (dogfood D4: vite/tinypool/@vitest/mocker fixed by vitest 4.1.11). Remediators bump `parent.name` to
   * `parent.targetVersion`; targetVersion above stays the fixed version of the vulnerable package itself.
   */
  parent?: { name: string; currentVersion: string; targetVersion: string; bump: Bump };
}

// ---------- Remediation ----------
/** contracts v0.5 adds 'lockfile-edit': our own pinned-version bump where Renovate has no manager (Hackage freeze files). */
export type RemediatorKey = 'renovate' | 'base-image-bump' | 'ai-patch' | 'it-ticket' | 'lockfile-edit';

export interface RemediationRef {
  kind: 'pr' | 'ticket';
  /** contracts v0.9: any Git host (WP-99 request), plus ticketing providers. */
  provider: GitProviderKey | 'jira' | 'servicenow';
  id: string;
  url: string;
  branch?: string;
  /** true if any code in the change was written by AI (blocks auto-merge). */
  aiAuthored: boolean;
  remediator: RemediatorKey;
}

export interface CiResult {
  status: 'success' | 'failure' | 'timeout';
  url?: string;
  /** Short failure summary (never full logs; logs are restricted data). */
  summary?: string;
}

/** Result of proposing a remediation: a PR/ticket, or nothing to do because the target is already up to date. */
export type RemediationOutcome = RemediationRef | { kind: 'noop'; reason: string };

export interface AutoMergeInput {
  fix: FixCandidate;
  remediation: RemediationRef;
  ci: CiResult;
  policy: AutoMergePolicyConfig;
}

export interface AutoMergePolicyConfig {
  allowedBumps: Bump[]; // default ['patch','minor']
  minRiskConfidence: number; // default 0.8
  requireRiskAssessment: boolean; // default true
  allowAiAuthored: false; // never true; literal type on purpose
}

export interface AutoMergeDecision {
  merge: boolean;
  reasons: string[];
}

// ---------- Findings ----------
export type FindingState =
  | 'NEW'
  | 'NOT_AFFECTED'
  | 'AFFECTED'
  | 'NEEDS_HUMAN'
  | 'FIX_AVAILABLE'
  | 'PR_OPEN'
  | 'AUTO_MERGED'
  | 'AWAITING_REVIEW'
  | 'FIXED';

export interface Finding {
  /** See ids.findingId(): finding:{tenant}|{advisory}|{asset}|{team} */
  id: string;
  tenantId: TenantId;
  advisoryId: string;
  aliases: string[];
  asset: Asset;
  targetRef: string;
  owner: OwnerMatch;
  state: FindingState;
  priority: Priority;
  verdict?: Verdict;
  fix?: FixCandidate;
  /**
   * contracts v0.5: 'not-released' = the advisory names this package but no fix exists yet ("affected, no fix"
   * triage lane; see fix-status.ts). Set by Watch when it finds no fix; absent = not evaluated.
   */
  fixStatus?: 'released' | 'not-released';
  remediation?: RemediationRef;
  /** personal_refs id of the assignee, if someone clicked "Take it". */
  assigneeRef?: string;
  /** Set when the finding first reaches FIXED (used for MTTR). */
  fixedAt?: string;
  createdAt: string;
  updatedAt: string;
}

// ---------- Notifications ----------
export type NotifierKey = 'slack' | 'jira' | 'linear' | 'msteams' | 'servicenow' | 'pagerduty' | 'email'; // email: contracts v0.8
export type NotificationKind = 'affected' | 'needs_human' | 'awaiting_review' | 'state_changed' | 'fixed' | 'digest';
export type NotificationAction = 'not_affected' | 'take_it';

export interface NotificationEvent {
  kind: NotificationKind;
  finding: Finding;
  actions: NotificationAction[];
  /** Label AI-derived content (EU AI Act transparency). */
  aiDerived: boolean;
  /** Mention on-call group (critical/KEV). */
  mentionOnCall: boolean;
  /**
   * contracts v0.13 (pricing 2026-12-02): the workspace plan's alert cadence, set by notifyOwner (callers leave it out).
   * 'instant' (Team and up, absent = instant): urgent findings alert right away and fix releases are mailed;
   * 'exploited-only' (Free): only exploited ("now exploited") findings alert right away, everything else goes into the
   * weekly summary and no fix-released alert is sent.
   */
  alertCadence?: 'instant' | 'exploited-only';
}

export interface MessageRef {
  provider: NotifierKey;
  channel: string;
  id: string;
  url?: string;
}

// ---------- Governance ----------
export interface AuditActor {
  type: 'system' | 'ai' | 'human';
  /** personal_refs id for humans; component name for system/ai. */
  ref: string;
}

export interface AuditEventInput {
  tenantId: TenantId;
  actor: AuditActor;
  action: string; // e.g. "finding.transition", "pr.merged", "policy.changed", "ai.call"
  subject: { type: string; id: string };
  data: Record<string, unknown>;
}

export interface AuditEvent extends AuditEventInput {
  seq: number;
  at: string;
  prevHash: string;
  hash: string;
}

export type PersonalRefProvider = 'github' | 'slack' | 'email';

export interface PersonalRef {
  id: string;
  tenantId: TenantId;
  provider: PersonalRefProvider;
  createdAt: string;
  erasedAt?: string;
}

// ---------- AI ----------
export interface AiCallRecord {
  tenantId: TenantId;
  purpose: 'reachability' | 'release-risk' | 'patch';
  findingId?: string;
  provider: AiProviderKey;
  modelId: string;
  promptVersion: string;
  promptHash: string;
  inputHash: string;
  inputTokens: number;
  outputTokens: number;
  cacheHit: boolean;
  at: string;
}

// ---------- Incremental inventory (contracts v0.6) ----------
/**
 * What changed between two SBOMs of one target (stored per inventory run). Assets are compared by
 * (manifestPath, ecosystem, normalised name): one version on each side = `changed`; anything else = removed + added.
 * Sorted by (manifestPath, ecosystem, name, version) so identical inputs give byte-identical deltas.
 */
export interface InventoryDelta {
  id: string;
  tenantId: TenantId;
  targetId: string;
  fromSbomId: string | null;
  toSbomId: string;
  fromRevision: string | null;
  toRevision: string;
  createdAt: string;
  added: Asset[];
  removed: Asset[];
  changed: { before: Asset; after: Asset }[];
}

