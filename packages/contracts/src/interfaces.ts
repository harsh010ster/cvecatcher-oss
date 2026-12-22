/**
 * Every pluggable component in cvecatcher is one of these interfaces.
 * Concrete implementations live in the package that owns them.
 * Factories are FactoryRegistry<Key, Impl> instances keyed by the `key` field.
 */
import type {
  Advisory,
  AdvisoryEnrichment,
  AdvisoryFeedPage,
  AdvisorySourceKey,
  AffectedRange,
  AiCallRecord,
  AiProviderKey,
  Asset,
  AuditEvent,
  AuditEventInput,
  AutoMergeDecision,
  AutoMergeInput,
  Bump,
  Ecosystem,
  Entitlement,
  Finding,
  FindingState,
  FixCandidate,
  ManifestDeclaration,
  MatchCandidate,
  MessageRef,
  NotificationEvent,
  NotifierKey,
  OwnerMatch,
  OwnershipSourceKey,
  PersonalRef,
  PersonalRefProvider,
  Priority,
  PriorityFactors,
  Product,
  Region,
  ReleaseRisk,
  RemediationOutcome,
  RemediationRef,
  RemediatorKey,
  Sbom,
  Target,
  Team,
  Tenant,
  TenantId,
  Verdict, InventoryDelta,
} from './domain.js';

// ---------------------------------------------------------------- common
export interface Logger {
  debug(msg: string, fields?: Record<string, unknown>): void;
  info(msg: string, fields?: Record<string, unknown>): void;
  warn(msg: string, fields?: Record<string, unknown>): void;
  error(msg: string, fields?: Record<string, unknown>): void;
  child(fields: Record<string, unknown>): Logger;
}

/** Passed to every tenant-scoped call. Never construct with a tenant id taken from untrusted input without auth. */
export interface TenantContext {
  tenantId: TenantId;
  region: Region;
  logger: Logger;
}

/** Builds a TenantContext from a tenant id inside activities (which only receive serializable ids). Wired once in apps/worker. */
export type ActivityContextFactory = (tenantId: TenantId) => Promise<TenantContext>;

export interface Clock {
  now(): Date;
}

/** Minimal HTTP abstraction so implementations are testable with recorded fixtures. */
export interface HttpClient {
  request(req: {
    method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    url: string;
    headers?: Record<string, string>;
    body?: string | Uint8Array;
    timeoutMs?: number;
  }): Promise<{ status: number; headers: Record<string, string>; body: Uint8Array }>;
}

/** Runs an external CLI (syft, cdxgen, govulncheck, renovate). Implementations pin tool versions. */
export interface CommandRunner {
  run(cmd: {
    bin: string;
    args: string[];
    cwd?: string;
    env?: Record<string, string>;
    timeoutMs?: number;
    stdin?: string;
  }): Promise<{ exitCode: number; stdout: string; stderr: string }>;
}

// ---------------------------------------------------------------- factory registry
export interface Keyed<K extends string> {
  readonly key: K;
}

export class UnknownFactoryKeyError extends Error {
  constructor(readonly registry: string, readonly key: string) {
    super(`No implementation registered for "${key}" in ${registry}`);
    this.name = 'UnknownFactoryKeyError';
  }
}

export class FactoryRegistry<K extends string, T extends Keyed<K>> {
  private readonly impls = new Map<K, T>();
  constructor(readonly name: string) {}
  register(impl: T): this {
    if (this.impls.has(impl.key)) throw new Error(`${this.name}: duplicate key "${impl.key}"`);
    this.impls.set(impl.key, impl);
    return this;
  }
  get(key: K): T {
    const impl = this.impls.get(key);
    if (!impl) throw new UnknownFactoryKeyError(this.name, key);
    return impl;
  }
  has(key: K): boolean {
    return this.impls.has(key);
  }
  /** Registration order is preserved; ordered resolvers (ownership, reachability) depend on it. */
  list(): T[] {
    return [...this.impls.values()];
  }
}

// ---------------------------------------------------------------- platform-core
export interface TenantRepository {
  get(tenantId: TenantId): Promise<Tenant | null>;
  upsert(tenant: Tenant): Promise<void>;
  list(): Promise<Tenant[]>;
}

export interface EntitlementService {
  /** Deterministic for a given `at`; workflows pass workflow time, never Date.now(). */
  has(tenantId: TenantId, product: Product, at: string): Promise<boolean>;
  list(tenantId: TenantId): Promise<Entitlement[]>;
  grant(tenantId: TenantId, entitlement: Entitlement): Promise<void>;
  revoke(tenantId: TenantId, product: Product): Promise<void>;
}

/** Envelope encryption per tenant. AAD binds ciphertext to its context (e.g. "temporal-payload"). */
export interface Kms {
  encrypt(tenantId: TenantId, plaintext: Uint8Array, aad: string): Promise<Uint8Array>;
  decrypt(tenantId: TenantId, ciphertext: Uint8Array, aad: string): Promise<Uint8Array>;
  /** Optional: rotate the tenant data key (new writes use the new key; old ciphertext stays decryptable). */
  rotate?(tenantId: TenantId): Promise<number>; // returns the new key version
}

export interface SecretStore {
  get(tenantId: TenantId, name: string): Promise<string | null>;
  put(tenantId: TenantId, name: string, value: string): Promise<void>;
  /** Optional: remove a secret (e.g. when an integration is uninstalled). */
  delete?(tenantId: TenantId, name: string): Promise<boolean>; // true if a secret was removed
}

/** Removes secrets, emails, tokens and source code from structured log fields. */
export interface LogScrubber {
  scrub(fields: Record<string, unknown>): Record<string, unknown>;
}

export interface AuditLog {
  append(event: AuditEventInput): Promise<AuditEvent>;
  list(tenantId: TenantId, opts?: { afterSeq?: number; limit?: number }): Promise<AuditEvent[]>;
  /** Recomputes the hash chain. */
  verify(tenantId: TenantId): Promise<{ ok: true } | { ok: false; brokenAtSeq: number }>;
}

export interface PersonalRefStore {
  /** Returns a stable pseudonymous id for (provider, externalId). Idempotent. */
  ref(tenantId: TenantId, provider: PersonalRefProvider, externalId: string): Promise<string>;
  /** Returns the external id, or null if erased/unknown. Access is audited by the caller. */
  resolve(tenantId: TenantId, refId: string): Promise<string | null>;
  get(tenantId: TenantId, refId: string): Promise<PersonalRef | null>;
  /** GDPR erasure: forget the external id; the ref id stays as a tombstone. */
  erase(tenantId: TenantId, refId: string): Promise<void>;
}

export interface FindingRepository {
  get(ctx: TenantContext, findingId: string): Promise<Finding | null>;
  /** Insert or replace; must not change `state` (use transition). */
  upsert(ctx: TenantContext, finding: Finding): Promise<void>;
  /**
   * Validates via assertTransition, persists, and returns the updated finding.
   * `patch.updatedAt` is honoured when given (workflows pass workflow time for determinism); otherwise the store's clock is used.
   * Implementations set `fixedAt` the first time a finding reaches FIXED, unless the patch sets it.
   */
  transition(ctx: TenantContext, findingId: string, to: FindingState, patch?: Partial<Finding>): Promise<Finding>;
  listByState(ctx: TenantContext, states: FindingState[], opts?: { limit?: number; cursor?: string }): Promise<{ items: Finding[]; cursor: string | null }>;
  countByState(ctx: TenantContext): Promise<Record<FindingState, number>>;
  /** Finding whose remediation PR/branch matches (webhook routing). */
  findByRemediation(ctx: TenantContext, q: { targetRef: string; branch?: string; prId?: string }): Promise<Finding | null>;
  /** Open findings (AFFECTED / FIX_AVAILABLE) on a package, for registry-release events. */
  findWatching(ctx: TenantContext, q: { ecosystem: Ecosystem; packageName: string }): Promise<Finding[]>;
  /**
   * contracts v0.7: distinct (ecosystem, packageName) of AFFECTED findings (waiting for a fix) with their count, sorted.
   * The package-watch daemon checks each package once instead of each finding. Optional while stores migrate.
   */
  watchedPackages?(ctx: TenantContext): Promise<{ ecosystem: Ecosystem; packageName: string; findings: number }[]>;
}

export interface NotificationRefRepository {
  get(ctx: TenantContext, findingId: string, provider: NotifierKey): Promise<MessageRef | null>;
  put(ctx: TenantContext, findingId: string, ref: MessageRef): Promise<void>;
}

// ---------------------------------------------------------------- inventory
/** contracts v0.6 adds 'upload': SBOMs / lockfiles pushed by the customer's CI (no repository access at all). */
export type InventorySourceKey = 'syft-oci' | 'cdxgen-repo' | 'cmdb-csv' | 'jamf' | 'intune' | 'saas-list' | 'upload';

/** Options of InventorySource.generateSbom. A source may ignore any of them. */
export interface GenerateSbomOptions {
  previous?: Sbom | null;
  /** contracts v0.11: the repository's setting; absent = the source's default (test fixtures skipped). */
  includeTestFixtures?: boolean;
  /** contracts v0.11: progress while the source works (fetching, reading N of M files, inventoried P packages). */
  progress?: (event: InventoryProgressEvent) => void;
}

/** contracts v0.11: what an inventory source reports while it works. */
export type InventoryProgressEvent =
  | { phase: 'fetching' }
  | { phase: 'reading'; done: number; total: number; skippedFixtures?: number }
  | { phase: 'inventoried'; packages: number; skippedFixtures?: number };

export interface InventorySource extends Keyed<InventorySourceKey> {
  supports(target: Target): boolean;
  /**
   * contracts v0.6: `previous` is the target's latest stored SBOM. A source that can tell its inputs are unchanged
   * (same Sbom.dependencyFingerprint) returns `previous` itself (same id), and the inventory run records no change.
   */
  generateSbom(ctx: TenantContext, target: Target, opts?: GenerateSbomOptions): Promise<Sbom>;
}

export interface TargetRepository {
  /** Active targets only (contracts v0.9): a deactivated target is never scheduled, scanned or routed to. */
  list(ctx: TenantContext): Promise<Target[]>;
  /** Any target, active or not (`active: false` when deactivated). */
  get(ctx: TenantContext, targetId: string): Promise<Target | null>;
  /** Upsert keeps a target's active flag unless the target carries `active` (re-adding a removed repo reactivates it). */
  upsert(ctx: TenantContext, target: Target): Promise<void>;
  /** contracts v0.9 (WP-91/98 request): a removed repo or connection deactivates its targets; history is kept. */
  deactivate?(ctx: TenantContext, targetId: string): Promise<void>;
}

/**
 * contracts v0.12 (WP-123 request): one record per check of a target,
 * quiet ones included, so a report can show exact "new / fixed / got more urgent since" and a true timeline.
 */
export interface CheckRecord {
  tenantId: string;
  targetId: string;
  checkId: string;
  checkedAt: string;
  /** 'scan' = a new inventory (first scan, push, manual); 'daily-match' = re-matched against new advisories only. */
  kind: 'scan' | 'daily-match';
  /** Scanned revision (commit SHA) for 'scan'; the inventory's revision for 'daily-match'. */
  revision?: string;
  counts: { open: number; exploited: number };
  newFindingIds: string[];
  fixedFindingIds: string[];
  /** Became exploited (KEV) or EPSS rose by more than 0.1 since the previous check. */
  escalatedFindingIds: string[];
}

export interface CheckHistoryRepository {
  record(ctx: TenantContext, check: CheckRecord): Promise<void>;
  /** Newest first. `before` = a checkedAt to page backwards from. */
  list(ctx: TenantContext, targetId: string, opts?: { limit?: number; before?: string }): Promise<CheckRecord[]>;
  /** When the next scheduled check of this target runs, if a schedule knows it. */
  nextCheckAt?(ctx: TenantContext, targetId: string): Promise<string | null>;
}

export interface SbomRepository {
  put(ctx: TenantContext, sbom: Sbom): Promise<void>;
  latest(ctx: TenantContext, targetId: string): Promise<Sbom | null>;
  get(ctx: TenantContext, sbomId: string): Promise<Sbom | null>;
  /** Keeps only the newest `keep` SBOMs per target (retention). Returns number deleted. */
  prune(ctx: TenantContext, keep: number): Promise<number>;
  /**
   * contracts v0.6 (package -> targets index): ids of targets whose LATEST SBOM contains a component with any of
   * these keys (packageKeyString), sorted. Optional while implementations migrate; detect falls back to every target.
   */
  targetsUsing?(ctx: TenantContext, keys: string[]): Promise<string[]>;
}

/** contracts v0.6: stored inventory deltas (what each inventory run changed per target). */
export interface InventoryDeltaRepository {
  put(ctx: TenantContext, delta: InventoryDelta): Promise<void>;
  get(ctx: TenantContext, deltaId: string): Promise<InventoryDelta | null>;
  /** Newest first. */
  listForTarget(ctx: TenantContext, targetId: string, opts?: { limit?: number }): Promise<InventoryDelta[]>;
}

/** contracts v0.6: one file in a repository tree. */
export interface RepoFileEntry {
  path: string;
  /** Git blob SHA (content address). */
  blobSha: string;
  size?: number;
}

export interface DependencyTrackClient {
  uploadSbom(ctx: TenantContext, target: Target, sbom: Sbom): Promise<{ projectUuid: string }>;
  /** `sourceRevision` targets the exact project version (the SBOM's revision); otherwise the latest version. */
  pushVex(ctx: TenantContext, target: Target, openVexJson: string, opts?: { sourceRevision?: string }): Promise<void>;
}

// ---------------------------------------------------------------- advisory plane (public data; no tenant)
export interface AdvisoryFeed extends Keyed<AdvisorySourceKey> {
  /** cursor=null means "from the beginning" (or a bounded bootstrap window, documented per feed). */
  fetchSince(cursor: string | null, opts?: { pageSize?: number }): Promise<AdvisoryFeedPage>;
}

export interface AdvisoryStore {
  /** Merges by alias: advisories sharing any alias collapse into one canonical record. */
  upsert(advisories: Advisory[]): Promise<{ inserted: number; updated: number }>;
  applyEnrichments(enrichments: AdvisoryEnrichment[]): Promise<number>;
  get(id: string): Promise<Advisory | null>;
  findByAlias(alias: string): Promise<Advisory | null>;
  /** Candidate advisories for a package or CPE; matching is done by the matching package. */
  query(q: { ecosystem: Ecosystem; packageName: string } | { cpeVendor: string; cpeProduct: string }): Promise<Advisory[]>;
  /**
   * Advisories ordered by (modified, id), strictly after `since`.
   * `since` is either a keyset cursor from encodeAdvisoryCursor() (no rows skipped when many share a timestamp)
   * or a plain ISO timestamp (exclusive), or '' for "from the beginning".
   */
  listModifiedSince(since: string, limit: number): Promise<Advisory[]>;
  /**
   * contracts v0.3. Keyset cursor (encodeAdvisoryCursor) of the newest record, or null when empty.
   * listModifiedSince(headCursor()) returns only records written after this call. Lets a new detect daemon skip
   * the historical corpus after a full match of every target (dogfood: a null cursor walked 277k advisories).
   */
  headCursor(): Promise<string | null>;
  getCursor(source: AdvisorySourceKey): Promise<string | null>;
  setCursor(source: AdvisorySourceKey, cursor: string | null): Promise<void>;
}

// ---------------------------------------------------------------- matching (pure)
export interface VersionScheme extends Keyed<Ecosystem> {
  /** Same as `key`. */
  readonly ecosystem: Ecosystem;
  isValid(version: string): boolean;
  /** <0, 0, >0 like Array.sort comparators. Throws on invalid input. */
  compare(a: string, b: string): number;
  /** True if `version` falls within the advisory range (OSV semantics: introduced/fixed/last_affected/limit + versions list). */
  isAffected(version: string, affected: AffectedRange): boolean;
  /** True if `version` satisfies a manifest constraint string, e.g. "^1.2.0" or ">=2,<3". */
  satisfies(version: string, constraint: string): boolean;
  bumpType(from: string, to: string): 'patch' | 'minor' | 'major';
}

export interface CpeMatcher {
  /** CPE 2.3 formatted-string match with wildcards. */
  matches(assetCpe: string, pattern: string): boolean;
}

export interface Matcher {
  /** Pure: same inputs -> same outputs in the same order. */
  match(sbom: Sbom, advisories: Advisory[]): MatchCandidate[];
}

export interface Scorer {
  score(factors: PriorityFactors): Priority;
}

// ---------------------------------------------------------------- ecosystems (registry I/O)
export interface PackageVersion {
  version: string;
  publishedAt?: string;
  yanked?: boolean;
  deprecated?: boolean;
}

export interface EcosystemAdapter extends Keyed<Ecosystem> {
  parseManifest(manifestPath: string, content: string, lockfile?: { path: string; content: string }): ManifestDeclaration[];
  listVersions(packageName: string): Promise<PackageVersion[]>;
  /** Release notes / changelog text between two versions, for the release-risk classifier. May be empty. */
  releaseNotes(packageName: string, from: string, to: string): Promise<string>;
  /**
   * Lowest non-yanked version > current that is not affected by `advisory` and (if possible) satisfies the constraint.
   * `otherAdvisories` are used to fill FixCandidate.remainingAdvisories. Returns null if no fix exists yet.
   */
  minimalSafeUpgrade(input: {
    packageName: string;
    currentVersion: string;
    constraint?: string;
    advisory: Advisory;
    otherAdvisories: Advisory[];
    now: string;
  }): Promise<FixCandidate | null>;
}

// ---------------------------------------------------------------- reachability
export type ReachabilityKey = 'govulncheck' | 'osv-callanalysis' | 'ai-reachability';

export interface ReachabilityRequest {
  ctx: TenantContext;
  finding: Finding;
  advisory: Advisory;
  /** Local checkout path of the target at sbom.sourceRevision (prepared by an activity). */
  checkoutPath?: string;
  /** Commit/digest the analysis runs against; part of every cache/input hash. */
  sourceRevision?: string;
}

export interface ReachabilityAnalyzer extends Keyed<ReachabilityKey> {
  supports(req: ReachabilityRequest): boolean;
  /** null = inconclusive; the next analyzer (or NEEDS_HUMAN) takes over. */
  analyze(req: ReachabilityRequest): Promise<Verdict | null>;
}

// ---------------------------------------------------------------- AI
export interface StructuredAiRequest {
  tenantId: TenantId;
  purpose: AiCallRecord['purpose'];
  promptVersion: string;
  system: string;
  /** Already redacted content. Providers MUST refuse unredacted bundles (see RedactedBundle brand). */
  input: RedactedBundle;
  /** JSON schema the tool-call output must satisfy. */
  outputSchema: Record<string, unknown>;
  maxOutputTokens: number;
}

export interface StructuredAiResponse<T> {
  output: T;
  modelId: string;
  promptHash: string;
  inputTokens: number;
  outputTokens: number;
}

export interface AiProvider extends Keyed<AiProviderKey> {
  /**
   * Pinned model id. Current Claude models reject `temperature` and forced `tool_choice`, so determinism comes from:
   * the pinned model + a single schema-validated tool call + the VerdictCache (same input -> same stored answer).
   */
  readonly modelId: string;
  complete<T>(req: StructuredAiRequest): Promise<StructuredAiResponse<T>>;
}

export interface SnippetBundle {
  files: { path: string; content: string; startLine: number }[];
  notes: string[];
}

/** Branded so only the Redactor can produce it. */
export interface RedactedBundle extends SnippetBundle {
  readonly __redacted: true;
  redactions: { kind: 'secret' | 'email' | 'token' | 'pii' | 'other'; count: number }[];
}

export type RedactionResult = { ok: true; bundle: RedactedBundle } | { ok: false; reason: string };

export interface Redactor {
  redact(bundle: SnippetBundle, limits: { maxFiles: number; maxBytes: number }): Promise<RedactionResult>;
}

export interface VerdictCache {
  get<T>(tenantId: TenantId, key: string): Promise<T | null>;
  put<T>(tenantId: TenantId, key: string, value: T): Promise<void>;
}

// ---------------------------------------------------------------- cost metering (contracts v0.7)
/**
 * What we spend per tenant and product. Counters only: never payloads, URLs with paths, package names or repo names.
 * `temporal_action`: activity executions and workflow starts/signals; `http_request`: by host class; `ai_tokens`;
 * `cpu_ms`: activity wall time; `bytes_fetched`: repository / registry bytes downloaded.
 */
export type UsageKind = 'temporal_action' | 'http_request' | 'ai_tokens' | 'cpu_ms' | 'bytes_fetched';
export interface UsageRecord {
  tenantId: TenantId | 'platform';
  product: Product | 'platform';
  kind: UsageKind;
  /** Low-cardinality label, e.g. activity name, host class ("registry.npm", "github.api"), model family. */
  label: string;
  amount: number;
}
export interface Meter {
  /** Fire-and-forget; implementations batch and never throw into the caller. */
  record(rec: UsageRecord): void;
  flush(): Promise<void>;
}

export interface AiCallLog {
  record(rec: AiCallRecord): Promise<void>;
  tokensUsedThisMonth(tenantId: TenantId, at: string): Promise<number>;
}

export interface ReleaseRiskClassifier {
  classify(ctx: TenantContext, input: { packageName: string; from: string; to: string; notes: string; bump?: Bump; ecosystem?: Ecosystem }): Promise<ReleaseRisk>;
}

// ---------------------------------------------------------------- ownership
export interface OwnershipSource extends Keyed<OwnershipSourceKey> {
  /** null = no opinion; resolver falls through to the next source in registration order. */
  resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch | null>;
}

export interface OwnershipResolver {
  /** Always returns a match (falls back to the tenant's default team). */
  resolve(ctx: TenantContext, asset: Asset, target: Target): Promise<OwnerMatch>;
}

export interface TeamRepository {
  get(ctx: TenantContext, teamId: string): Promise<Team | null>;
  list(ctx: TenantContext): Promise<Team[]>;
  upsert(ctx: TenantContext, team: Team): Promise<void>;
  defaultTeamId(ctx: TenantContext): Promise<string>;
  setDefaultTeamId(ctx: TenantContext, teamId: string): Promise<void>;
}

// ---------------------------------------------------------------- notifications
export interface Notifier extends Keyed<NotifierKey> {
  /** Posts a new message/ticket. */
  notify(ctx: TenantContext, team: Team, event: NotificationEvent): Promise<MessageRef>;
  /** Edits the existing message/ticket in place. */
  update(ctx: TenantContext, ref: MessageRef, event: NotificationEvent): Promise<void>;
}

// ---------------------------------------------------------------- remediation
export interface RemediationRequest {
  ctx: TenantContext;
  finding: Finding;
  target: Target;
  fix: FixCandidate;
  /** Markdown context for the PR body (advisory, VEX, priority). */
  context: string;
}

export interface Remediator extends Keyed<RemediatorKey> {
  supports(req: RemediationRequest): boolean;
  /** Returns { kind: 'noop' } when the target already has the fixed version (the workflow then moves to FIXED). */
  propose(req: RemediationRequest): Promise<RemediationOutcome>;
}

export type AutoMergePolicy = (input: AutoMergeInput) => AutoMergeDecision;

export interface GitHubClient {
  readFile(ctx: TenantContext, repo: string, path: string, ref?: string): Promise<string | null>;
  listRepoTeams(ctx: TenantContext, repo: string): Promise<{ slug: string; permission: 'admin' | 'maintain' | 'push' | 'pull' }[]>;
  mergePullRequest(ctx: TenantContext, repo: string, prNumber: number, method: 'squash' | 'merge'): Promise<void>;
  checkout(ctx: TenantContext, repo: string, ref: string): Promise<{ path: string; cleanup(): Promise<void> }>;
  /**
   * contracts v0.6 (incremental inventory): a directory holding ONLY the files whose repo-relative path satisfies
   * `match`, at the commit `ref` resolves to, with their real relative paths. Never fetches other file contents
   * (tree API + blob fetches, or a blob-less partial clone for huge trees). Optional: callers fall back to checkout().
   */
  checkoutFiles?(ctx: TenantContext, repo: string, ref: string, match: (path: string) => boolean): Promise<{
    path: string; commit: string; files: RepoFileEntry[]; cleanup(): Promise<void>;
    /** Matching files that were not written (over the size cap, symlinks, unsafe paths): become coverage gaps. */
    skipped?: { path: string; reason: string }[];
  }>;
  /** contracts v0.6: paths changed between two commits; null when the provider cannot say (force push, too large). */
  changedPaths?(ctx: TenantContext, repo: string, base: string, head: string): Promise<string[] | null>;
  /** Optional: PR details (body markers, head branch, merge state) for webhook routing. */
  getPullRequest?(ctx: TenantContext, repo: string, prNumber: number): Promise<{ number: number; body: string; headRef: string; merged: boolean } | null>;
}

// ---------------------------------------------------------------- comply
export interface OpenVexStatement {
  vulnerability: { name: string; aliases?: string[] };
  products: { '@id': string }[];
  status: 'not_affected' | 'affected' | 'fixed' | 'under_investigation';
  justification?: string;
  impact_statement?: string;
  action_statement?: string;
  timestamp: string;
}

export interface OpenVexDocument {
  '@context': 'https://openvex.dev/ns/v0.2.0';
  '@id': string;
  author: string;
  timestamp: string;
  version: number;
  statements: OpenVexStatement[];
}

export interface VexBuilder {
  /** Pure & deterministic: same findings + timestamp -> byte-identical JSON via canonicalJson. */
  build(findings: Finding[], meta: { author: string; timestamp: string; docId: string }): OpenVexDocument;
}
