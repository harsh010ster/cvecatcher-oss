/**
 * Repo targets a workspace scans (contracts v0.8 "connections and repos API").
 *
 *   POST   /v1/repos          add one or many repos of a connection: {connectionId, fullName, environment, internetFacing}
 *                             or {repos: [...]}; verified against GitHostClient.listRepos (the connection must see it)
 *   POST   /v1/repos/url      add any Git URL: {gitUrl, deployKey?, environment?, internetFacing?, defaultBranch?}
 *   POST   /v1/repos/upload   a lockfile / dependency files / SBOM for a target with no Git connection (?name=...)
 *   GET    /v1/repos          list (paginated: ?limit&cursor, filters ?provider&connectionId&q)
 *   PUT    /v1/repos/:id      partial update {environment?, internetFacing?, defaultBranch?, vendoredScan?}
 *                             (the brief says PATCH; router.ts has no PATCH method yet, see the PR)
 *   DELETE /v1/repos/:id      deactivate (findings and SBOM history follow the retention policy, nothing is purged here)
 *
 * Every add checks LimitGuard.assertCanAdd(tenant, 'privateRepos' / 'publicRepos', <repos of that kind in this request>) BEFORE writing and
 * answers 409 `limit_reached` with {resource, limit}. Adding repos starts their first scan (inventoryWorkflow for
 * exactly those targets; inventory hands off to detect).
 *
 * Add-by-URL is SSRF-guarded: https or ssh only, no credentials in the URL, no loopback / link-local / reserved
 * addresses (literal or resolved), and no RFC 1918 / CGNAT / ULA unless the deployment runs in self-hosted mode.
 */
import { createHash } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import {
  LimitError,
  workflowIds,
  type Environment,
  type GitConnection,
  type GitProviderKey,
  type Logger,
  type LimitGuard,
  type RemoteRepo,
  type SecretStore,
  type Target,
  type TargetRepository,
  type TenantContext,
  type TenantId,
} from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS, type InventoryInput } from '@cvecatcher/contracts/temporal';
import type { RepoScanSettingsStore, ScanProgressStore } from '@cvecatcher/inventory';
import type { ScanDoneReason, ScanDoneRequest } from '@cvecatcher/notify';
import type { ApiDeps } from '../deps.js';
import { intParam, isRecord, readJson } from '../http.js';
import type { Permission } from '../rbac.js';
import type { RequestContext, Route } from '../router.js';
import { apiError, type ConnectionRouteDeps } from './connections.js';
import { DEFAULT_UPLOAD_MAX_BODY_BYTES, readUploadPayload, type UploadOutcomeReply, type UploadPayload } from './uploads.js';

// ---------------------------------------------------------------- ports

/**
 * Targets as the repo routes see them. Production: `TargetRepositoryRepoTargets` over the inventory TargetRepository
 * (contracts v0.9 `deactivate` / `Target.active`), so a removed repo is never listed, scheduled, scanned or routed to.
 */
export interface RepoTargetStore {
  /** Active targets only. */
  list(ctx: TenantContext): Promise<Target[]>;
  /** Active targets only. */
  get(ctx: TenantContext, targetId: string): Promise<Target | null>;
  /** Creates or updates; re-activates a deactivated target with the same id. */
  upsert(ctx: TenantContext, target: Target): Promise<void>;
  /** Stops scanning the target and hides it from lists. Idempotent. */
  deactivate(ctx: TenantContext, targetId: string, at: string): Promise<void>;
}

/** TargetRepository with the contracts v0.9 deactivation (the inventory PgTargetRepository has it). */
export type DeactivatableTargetRepository = Pick<TargetRepository, 'list' | 'get' | 'upsert'> & { deactivate: NonNullable<TargetRepository['deactivate']> };

/**
 * The repo routes' store over the inventory TargetRepository. Removing a repo or a connection calls
 * TargetRepository.deactivate, which the worker's scheduled rescans and the webhook bridge read (list() = active only).
 * Replaces the `repos.deactivated_targets` SecretStore list (hosted/adapters.ts SecretListRepoTargetStore), which only
 * the API read; migrate its contents once at start-up with migrateDeactivatedTargetsSecret.
 */
export class TargetRepositoryRepoTargets implements RepoTargetStore {
  constructor(private readonly targets: DeactivatableTargetRepository) {}

  async list(ctx: TenantContext): Promise<Target[]> {
    return (await this.targets.list(ctx)).filter((t) => t.tenantId === ctx.tenantId && t.active !== false);
  }

  /** Active only: a removed repo answers 404 to the repo routes (its history stays in the store). */
  async get(ctx: TenantContext, targetId: string): Promise<Target | null> {
    const t = await this.targets.get(ctx, targetId);
    return t && t.tenantId === ctx.tenantId && t.active !== false ? t : null;
  }

  /** Adding (or re-adding) a repo through the API makes it active again. */
  async upsert(ctx: TenantContext, target: Target): Promise<void> {
    await this.targets.upsert(ctx, { ...target, active: true });
  }

  async deactivate(ctx: TenantContext, targetId: string): Promise<void> {
    const t = await this.targets.get(ctx, targetId);
    if (!t || t.active === false) return;
    await this.targets.deactivate(ctx, targetId);
    ctx.logger.info('target deactivated', { target_id: targetId });
  }
}

/** SecretStore name of the pre-WP-101 deactivation list (apps/api hosted/adapters.ts, apps/webhook-bridge main.ts). */
export const LEGACY_DEACTIVATED_TARGETS_SECRET = 'repos.deactivated_targets';

export interface DeactivationMigrationResult {
  tenants: number;
  deactivated: number;
  failed: number;
}

/**
 * One-off start-up migration: every target id in a workspace's `repos.deactivated_targets` secret is deactivated through
 * TargetRepository.deactivate, then the secret is removed (or emptied when the store cannot delete). Idempotent: a
 * workspace without the secret costs one read. A failure for one workspace is logged by name and does not stop the
 * others; the secret is then left in place, so the next start retries.
 */
export async function migrateDeactivatedTargetsSecret(o: {
  tenants: TenantId[];
  secrets: SecretStore;
  targets: Pick<DeactivatableTargetRepository, 'get' | 'deactivate'>;
  context: (tenantId: TenantId) => Promise<TenantContext>;
  logger: Logger;
}): Promise<DeactivationMigrationResult> {
  const out: DeactivationMigrationResult = { tenants: 0, deactivated: 0, failed: 0 };
  for (const tenantId of o.tenants) {
    try {
      const raw = await o.secrets.get(tenantId, LEGACY_DEACTIVATED_TARGETS_SECRET);
      if (raw === null) continue;
      let ids: string[] = [];
      try {
        const v = JSON.parse(raw) as unknown;
        ids = Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
      } catch {
        ids = [];
      }
      const ctx = await o.context(tenantId);
      for (const id of ids) {
        const t = await o.targets.get(ctx, id);
        if (!t || t.active === false) continue;
        await o.targets.deactivate(ctx, id);
        out.deactivated++;
      }
      if (!(await o.secrets.delete?.(tenantId, LEGACY_DEACTIVATED_TARGETS_SECRET))) await o.secrets.put(tenantId, LEGACY_DEACTIVATED_TARGETS_SECRET, '[]');
      out.tenants++;
    } catch (e) {
      out.failed++;
      o.logger.warn('deactivated targets not migrated', { tenant_id: tenantId, error: e instanceof Error ? e.name : 'unknown' });
    }
  }
  o.logger.info('deactivated targets migrated to TargetRepository', { ...out });
  return out;
}

/** Starts the first scan of newly added targets. */
export interface ScanStarter {
  startScan(ctx: TenantContext, targetIds: string[]): Promise<'started' | 'already_started'>;
}

/** Structural subset of @temporalio/client's Client (the API's Temporal client bound to the tenant namespace). */
export interface TemporalStartClientLike {
  workflow: { start(workflowType: string, opts: { workflowId: string; taskQueue: string; args: unknown[] }): Promise<unknown> };
}

/**
 * ScanStarter over Temporal: inventoryWorkflow for exactly the added targets (same input as the push webhook), with a
 * deterministic workflow id so a retried request does not scan twice.
 */
export class TemporalScanStarter implements ScanStarter {
  constructor(
    private readonly clientFor: (ctx: TenantContext) => Promise<TemporalStartClientLike>,
    private readonly taskQueue: string = TASK_QUEUES.detect,
  ) {}

  async startScan(ctx: TenantContext, targetIds: string[]): Promise<'started' | 'already_started'> {
    const ids = [...targetIds].sort();
    const input: InventoryInput = { tenantId: ctx.tenantId, targetIds: ids };
    const workflowId = `${workflowIds.inventory(ctx.tenantId)}:add:${createHash('sha256').update(ids.join('\n')).digest('hex').slice(0, 16)}`;
    try {
      await (await this.clientFor(ctx)).workflow.start(WORKFLOWS.inventory, { workflowId, taskQueue: this.taskQueue, args: [input] });
      return 'started';
    } catch (e) {
      if (e instanceof Error && e.name === 'WorkflowExecutionAlreadyStartedError') return 'already_started';
      throw e;
    }
  }
}

/** Confirms a URL serves a Git repository (smart-HTTP `info/refs?service=git-upload-pack`, or `git ls-remote` over SSH). */
export interface GitUrlProbe {
  isGitRepository(input: { cloneUrl: string; deployKeyConnectionId?: string }): Promise<boolean>;
}

/** What the repo routes need (ApiDeps extends it through ConnectionRouteDeps). */
export interface RepoRouteDeps {
  repoTargets?: RepoTargetStore;
  limitGuard?: LimitGuard;
  scans?: ScanStarter;
  gitUrlProbe?: GitUrlProbe;
  /** DNS for the SSRF check. Default: node:dns lookup (all addresses). */
  resolveHost?: (hostname: string) => Promise<string[]>;
  /** Self-hosted mode: private-network Git hosts (RFC 1918, CGNAT, ULA, single-label names) are allowed. */
  selfHosted?: boolean;
  /**
   * Per-repository scan settings (includeTestFixtures; @cvecatcher/inventory PgRepoScanSettingsStore). Absent:
   * the field is not offered (PUT answers 503 for it) and GET /v1/repos leaves it out.
   */
  scanSettings?: RepoScanSettingsStore;
  /** Scan tracker progress; a first scan that starts is recorded as queued. */
  scanProgress?: ScanProgressStore;
  /**
   * Remembers who asked for a scan (added the repository, pressed "Try again") so the "scan done"
   * e-mail reaches that person (@cvecatcher/notify ScanDoneEmailService). Absent: no such e-mail. Never fails a request.
   */
  scanDoneRequests?: { requested(r: ScanDoneRequest): Promise<void> };
}


/** TODO(contract-change): `repos.read` / `repos.write`. Closest existing permissions that read / change tenant configuration. */
export const REPOS_READ: Permission = 'teams.read';
export const REPOS_WRITE: Permission = 'teams.write';

export const MAX_REPOS_PER_REQUEST = 100;

// ---------------------------------------------------------------- ids, keys, pagination

/** Identity of a repo across the tenant: provider + host (absent = provider cloud) + ref, case-insensitive. */
export function repoKey(provider: GitProviderKey, host: string | undefined, ref: string): string {
  return `${provider}|${(host ?? '').toLowerCase()}|${ref.toLowerCase()}`;
}

/**
 * Target id of a repo. GitHub cloud keeps the id the operator seed used (`repo-` + sha256(ref)), so repos added before
 * v0.8 are recognised as already added; every other provider/host hashes the full repo key.
 */
export function repoTargetId(provider: GitProviderKey, host: string | undefined, ref: string): string {
  const basis = provider === 'github' && !host ? ref : repoKey(provider, host, ref);
  return `repo-${createHash('sha256').update(basis).digest('hex').slice(0, 12)}`;
}

export function uploadTargetId(name: string): string {
  return `upload-${createHash('sha256').update(name.toLowerCase()).digest('hex').slice(0, 12)}`;
}

export const DEFAULT_PAGE_LIMIT = 50;
export const MAX_PAGE_LIMIT = 200;

export function parseLimit(url: URL): number {
  return intParam(url, 'limit', DEFAULT_PAGE_LIMIT, 1, MAX_PAGE_LIMIT);
}

export interface Page<T> {
  items: T[];
  /** Opaque; pass as ?cursor= for the next page. null on the last page. */
  nextCursor: string | null;
}

/** Keyset pagination over items sorted ascending by `key`. The cursor is the base64url key of the last item served. */
export function cursorPage<T>(sorted: T[], key: (t: T) => string, url: URL, limit: number): Page<T> {
  const raw = url.searchParams.get('cursor');
  let after: string | null = null;
  if (raw) {
    if (raw.length > 1000 || !/^[A-Za-z0-9_-]+$/.test(raw)) throw apiError(400, 'invalid_request', 'invalid cursor');
    after = Buffer.from(raw, 'base64url').toString('utf8');
  }
  const rest = after === null ? sorted : sorted.filter((t) => key(t) > after!);
  const items = rest.slice(0, limit);
  const more = rest.length > limit;
  return { items, nextCursor: more ? Buffer.from(key(items[items.length - 1]!), 'utf8').toString('base64url') : null };
}

/** Deactivates every target read through a connection (DELETE /connections/:id, installation removed). Returns their ids. */
export async function deactivateTargetsOf(ctx: TenantContext, deps: RepoRouteDeps, connectionId: string, at: string): Promise<string[]> {
  if (!deps.repoTargets) return [];
  const ids = (await deps.repoTargets.list(ctx)).filter((t) => t.connectionId === connectionId).map((t) => t.id).sort();
  for (const id of ids) await deps.repoTargets.deactivate(ctx, id, at);
  return ids;
}

// ---------------------------------------------------------------- SSRF policy

export type HostClass = 'public' | 'private' | 'loopback' | 'link-local' | 'reserved';

function v4Class(ip: string): HostClass {
  const [a, b] = ip.split('.').map(Number) as [number, number, number, number];
  if (a === 0) return 'reserved';
  if (a === 127) return 'loopback';
  if (a === 169 && b === 254) return 'link-local';
  if (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return 'private';
  if (a === 100 && b >= 64 && b <= 127) return 'private'; // CGNAT
  if (a === 198 && (b === 18 || b === 19)) return 'private'; // benchmarking
  if (a === 192 && b === 0 && ip.split('.')[2] === '0') return 'reserved';
  if (a >= 224) return 'reserved'; // multicast, class E, broadcast
  return 'public';
}

/** Expands an IPv6 literal to 8 16-bit groups (an embedded dotted IPv4 tail is converted to two groups first). */
function v6Groups(ip: string): number[] | null {
  let s = ip;
  const m = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (m) {
    const [a, b, c, d] = m.slice(1).map(Number) as [number, number, number, number];
    s = `${s.slice(0, m.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const parts = s.split('::');
  if (parts.length > 2) return null;
  const parse = (x: string) => (x ? x.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)) : []);
  const h = parse(parts[0]!);
  if (parts.length === 1) return h.length === 8 ? h : null;
  const r = parse(parts[1]!);
  const zeros = 8 - h.length - r.length;
  if (zeros < 1) return null;
  return [...h, ...new Array<number>(zeros).fill(0), ...r];
}

function v6Class(ip: string): HostClass {
  const g = v6Groups(ip.toLowerCase());
  if (!g || g.some((x) => Number.isNaN(x))) return 'reserved';
  if (g.every((x) => x === 0)) return 'reserved';
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return 'loopback';
  const v4 = (hi: number, lo: number) => `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
  // IPv4-mapped (::ffff:a.b.c.d), IPv4-compatible (::a.b.c.d) and NAT64 (64:ff9b::/96): judge the embedded address.
  if (g.slice(0, 5).every((x) => x === 0) && (g[5] === 0xffff || g[5] === 0)) return v4Class(v4(g[6]!, g[7]!));
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return v4Class(v4(g[6]!, g[7]!));
  if ((g[0]! & 0xffc0) === 0xfe80) return 'link-local';
  if ((g[0]! & 0xfe00) === 0xfc00) return 'private'; // ULA
  if ((g[0]! & 0xff00) === 0xff00) return 'reserved'; // multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return 'reserved'; // documentation
  return 'public';
}

export function classifyIp(ip: string): HostClass {
  const fam = isIP(ip);
  if (fam === 4) return v4Class(ip);
  if (fam === 6) return v6Class(ip);
  return 'reserved';
}

/** Classifies a URL hostname WITHOUT DNS: IP literals by range, reserved names by suffix. */
export function classifyHostLiteral(hostname: string): HostClass {
  const h = hostname.toLowerCase().replace(/\.$/, '');
  const bare = h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
  if (isIP(bare)) return classifyIp(bare);
  if (!h || h === 'localhost' || h.endsWith('.localhost')) return 'loopback';
  if (!h.includes('.') || /\.(local|internal|lan|intranet|corp|home\.arpa|localdomain)$/.test(h)) return 'private';
  return 'public';
}

export function allowedHostClass(c: HostClass, selfHosted: boolean): boolean {
  return c === 'public' || (selfHosted && c === 'private');
}

// ---------------------------------------------------------------- Git URLs

export interface ParsedGitUrl {
  scheme: 'https' | 'ssh';
  hostname: string;
  /** Canonical clone URL (https://host/path.git or ssh://user@host[:port]/path.git). */
  cloneUrl: string;
  /** Target ref: host + path without ".git" (e.g. "git.example.com/team/app"). */
  ref: string;
}

const PATH_RE = /^[A-Za-z0-9._~-]+(\/[A-Za-z0-9._~-]+)+$/;
const NON_GIT_SUFFIX = /\.(html?|php|aspx?|jsp|zip|tar|tgz|gz|bz2|xz|7z|rar|json|xml|txt|md|pdf|png|jpe?g|svg|exe)$/i;

/** Syntax check only (no network). Throws `invalid_git_url` for anything that is not an https/ssh Git remote. */
export function parseGitUrl(raw: unknown): ParsedGitUrl {
  const bad = (why: string) => apiError(400, 'invalid_git_url', why);
  if (typeof raw !== 'string' || !raw.trim()) throw bad('gitUrl is required');
  const s = raw.trim();
  if (s.length > 500 || /[\s\0]/.test(s)) throw bad('gitUrl is malformed');
  // scp-like SSH: git@host:owner/repo.git
  const scp = /^([A-Za-z0-9._-]+)@([A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\]):(?!\/)(.+)$/.exec(s);
  let u: URL;
  try {
    u = scp ? new URL(`ssh://${scp[1]}@${scp[2]}/${scp[3]}`) : new URL(s);
  } catch {
    throw bad('gitUrl is not a URL');
  }
  if (u.protocol !== 'https:' && u.protocol !== 'ssh:') throw bad('only https:// and ssh:// Git URLs are supported');
  if (u.password || (u.protocol === 'https:' && u.username)) throw bad('credentials must not be part of the URL; use a deploy key');
  if (u.search || u.hash) throw bad('gitUrl must not have a query or fragment');
  let path: string;
  try {
    path = decodeURIComponent(u.pathname).replace(/^\/+/, '').replace(/\/+$/, '');
  } catch {
    throw bad('gitUrl is malformed');
  }
  if (!PATH_RE.test(path) || path.split('/').some((seg) => seg === '.' || seg === '..')) throw bad('gitUrl must name a repository path such as owner/repo');
  if (NON_GIT_SUFFIX.test(path)) throw bad('gitUrl points to a file or web page, not a Git repository');
  const bare = path.replace(/\.git$/i, '');
  if (!bare.includes('/')) throw bad('gitUrl must name a repository path such as owner/repo');
  const host = u.host.toLowerCase();
  const user = u.protocol === 'ssh:' ? `${u.username || 'git'}@` : '';
  return {
    scheme: u.protocol === 'https:' ? 'https' : 'ssh',
    hostname: u.hostname.toLowerCase(),
    cloneUrl: `${u.protocol}//${user}${host}/${bare}.git`,
    ref: `${u.hostname.toLowerCase()}/${bare}`,
  };
}

/** Rejects private-network hosts: literal check, then every resolved address (a name pointing inside is refused too). */
export async function assertPublicHost(hostname: string, deps: RepoRouteDeps): Promise<void> {
  const selfHosted = deps.selfHosted === true;
  const literal = classifyHostLiteral(hostname);
  if (!allowedHostClass(literal, selfHosted)) throw apiError(400, 'private_network_url', 'gitUrl points to a private or local network address');
  const bare = hostname.replace(/^\[|\]$/g, '');
  if (isIP(bare)) return;
  let addrs: string[];
  try {
    addrs = await (deps.resolveHost ?? defaultResolve)(bare);
  } catch {
    throw apiError(400, 'invalid_git_url', 'the Git host name does not resolve');
  }
  if (addrs.length === 0) throw apiError(400, 'invalid_git_url', 'the Git host name does not resolve');
  if (addrs.some((a) => !allowedHostClass(classifyIp(a), selfHosted))) throw apiError(400, 'private_network_url', 'gitUrl resolves to a private or local network address');
}

async function defaultResolve(hostname: string): Promise<string[]> {
  return (await lookup(hostname, { all: true, verbatim: true })).map((a) => a.address);
}

// ---------------------------------------------------------------- views and parsing

export interface RepoView {
  id: string;
  kind: 'repo' | 'upload';
  provider: GitProviderKey;
  host: string | null;
  ref: string;
  defaultBranch: string | null;
  environment: Environment;
  internetFacing: boolean;
  connectionId: string | null;
  vendoredScan: boolean;
  /** contracts v0.13: visibility as the Git host reports it; null = unknown (counted as private against the plan). */
  private: boolean | null;
  /**
   * Scan dependency files under test-fixture directories (fixtures/, testdata/, golden/, __snapshots__/, ...).
   * Default false: they are skipped and the report names how many. Present only when scan settings are configured.
   */
  includeTestFixtures?: boolean;
  /**
   * WP-128 coverage note: dependency files the last scan left out as test fixtures (the report says "Skipped N
   * dependency files in test fixtures"). null before the first scan. Present only when scan progress is configured.
   */
  skippedTestFixtures?: number | null;
}

export const isUploadTarget = (t: Target) => t.id.startsWith('upload-') && !t.connectionId && !t.host;

export function repoView(t: Target): RepoView {
  return {
    id: t.id,
    kind: isUploadTarget(t) ? 'upload' : 'repo',
    provider: t.provider ?? 'github',
    host: t.host ?? null,
    ref: t.ref,
    defaultBranch: t.defaultBranch ?? null,
    environment: t.environment,
    internetFacing: t.internetFacing,
    connectionId: t.connectionId ?? null,
    vendoredScan: t.vendoredScan === true,
    private: t.private ?? null,
  };
}

const ENVIRONMENTS: readonly Environment[] = ['prod', 'staging', 'dev'];

function environment(v: unknown, dflt?: Environment): Environment {
  if (v === undefined && dflt) return dflt;
  if (typeof v !== 'string' || !(ENVIRONMENTS as readonly string[]).includes(v)) throw apiError(400, 'invalid_request', `environment must be one of ${ENVIRONMENTS.join(', ')}`);
  return v as Environment;
}

function bool(v: unknown, name: string, dflt?: boolean): boolean {
  if (v === undefined && dflt !== undefined) return dflt;
  if (typeof v !== 'boolean') throw apiError(400, 'invalid_request', `${name} must be a boolean`);
  return v;
}

const BRANCH_RE = /^(?!\/)(?!.*\.\.)(?!.*\/$)[A-Za-z0-9._\/-]{1,200}$/;
function branch(v: unknown): string | undefined {
  if (v === undefined || v === null) return undefined;
  if (typeof v !== 'string' || !BRANCH_RE.test(v)) throw apiError(400, 'invalid_request', 'defaultBranch is not a valid branch name');
  return v;
}

const TARGET_ID = /^(repo|upload)-[0-9a-f]{12}$/;

const deps = (ctx: RequestContext) => ctx.deps as ApiDeps & ConnectionRouteDeps;

function need<T>(v: T | undefined, what: string): T {
  if (v === undefined) throw apiError(503, 'not_configured', `${what} is not configured`);
  return v;
}

async function jsonBody(ctx: RequestContext): Promise<unknown> {
  return readJson(ctx.req);
}

/** LimitGuard check; maps LimitError to 409 `limit_reached`. Private and public repositories have separate limits. */
export async function assertWithinLimits(ctx: RequestContext, privateRepos: number, publicRepos = 0): Promise<void> {
  const guard = deps(ctx).limitGuard;
  if (!guard) return;
  for (const [resource, n] of [['privateRepos', privateRepos], ['publicRepos', publicRepos]] as const) {
    if (n <= 0) continue;
    try {
      await guard.assertCanAdd(ctx.tenant.tenantId, resource, n);
    } catch (e) {
      if (e instanceof LimitError) {
        ctx.logger.info('limit reached', { resource: e.resource });
        throw apiError(409, 'limit_reached', e.message, { resource: e.resource, limit: e.limit, requested: n });
      }
      throw e;
    }
  }
}

/**
 * The signed-in person asked for these repositories' scans (`askedAt` taken before the scan was
 * started). API keys and anonymous callers have no account to e-mail: nothing is recorded.
 */
export async function recordScanRequests(ctx: RequestContext, targetIds: readonly string[], reason: ScanDoneReason, askedAt: string): Promise<void> {
  const store = deps(ctx).scanDoneRequests;
  const s = ctx.principal.session;
  if (!store || !s) return;
  for (const targetId of targetIds) {
    try {
      await store.requested({ tenantId: ctx.tenant.tenantId, targetId, userId: s.userId, reason, requestedAt: askedAt });
    } catch (e) {
      ctx.logger.warn('scan-done request not stored', { error: e instanceof Error ? e.name : 'unknown' });
    }
  }
}

export interface FirstScan {
  status: 'started' | 'already_started' | 'not_configured' | 'failed';
  targetIds: string[];
}

async function startFirstScan(ctx: RequestContext, targetIds: string[]): Promise<FirstScan> {
  const scans = deps(ctx).scans;
  if (targetIds.length === 0) return { status: 'already_started', targetIds };
  if (!scans) return { status: 'not_configured', targetIds };
  try {
    const status = await scans.startScan(ctx.tenant, targetIds);
    if (status === 'started') await markQueued(ctx, targetIds);
    return { status, targetIds };
  } catch (e) {
    // The repos are added; the nightly inventory picks them up. The UI shows "first scan pending".
    ctx.logger.warn('first scan could not be started', { targets: targetIds.length, error: e instanceof Error ? e.name : 'unknown' });
    return { status: 'failed', targetIds };
  }
}

/** The tracker shows "In line" until the worker picks the scan up. Never fails the request. */
async function markQueued(ctx: RequestContext, targetIds: string[]): Promise<void> {
  const progress = deps(ctx).scanProgress;
  if (!progress) return;
  try {
    for (const targetId of targetIds) await progress.put(ctx.tenant, { targetId, stage: 'queued', updatedAt: ctx.now() });
  } catch (e) {
    ctx.logger.warn('scan progress not stored', { targets: targetIds.length, error: e instanceof Error ? e.name : 'unknown' });
  }
}

/**
 * Repo views with each repository's includeTestFixtures and the last scan's skipped fixture files (each only
 * when its store is configured).
 */
async function withScanSettings(ctx: RequestContext, views: RepoView[]): Promise<RepoView[]> {
  const { scanSettings: settings, scanProgress: progress } = deps(ctx);
  if (!views.length || (!settings && !progress)) return views;
  const skipped = progress ? new Map((await progress.list(ctx.tenant, views.map((v) => v.id))).map((r) => [r.targetId, r.skippedFixtures ?? null])) : null;
  return Promise.all(views.map(async (v) => ({
    ...v,
    ...(settings ? { includeTestFixtures: (await settings.get(ctx.tenant, v.id)).includeTestFixtures } : {}),
    ...(skipped ? { skippedTestFixtures: skipped.get(v.id) ?? null } : {}),
  })));
}

// ---------------------------------------------------------------- handlers

interface AddItem {
  connectionId: string;
  fullName: string;
  environment: Environment;
  internetFacing: boolean;
}

function addItems(b: unknown): AddItem[] {
  const list = Array.isArray(b) ? b : isRecord(b) && Array.isArray(b['repos']) ? b['repos'] : isRecord(b) ? [b] : null;
  if (!list) throw apiError(400, 'invalid_request', 'body must be a repo object, {repos: [...]} or an array');
  if (list.length === 0) throw apiError(400, 'invalid_request', 'no repos given');
  if (list.length > MAX_REPOS_PER_REQUEST) throw apiError(400, 'invalid_request', `at most ${MAX_REPOS_PER_REQUEST} repos per request`);
  const seen = new Set<string>();
  return list.map((x: unknown, i: number) => {
    if (!isRecord(x)) throw apiError(400, 'invalid_request', `repos[${i}] must be an object`);
    if (typeof x['connectionId'] !== 'string' || !x['connectionId']) throw apiError(400, 'invalid_request', `repos[${i}].connectionId is required`);
    if (typeof x['fullName'] !== 'string' || !x['fullName'] || x['fullName'].length > 300) throw apiError(400, 'invalid_request', `repos[${i}].fullName is required`);
    const k = `${x['connectionId']}|${x['fullName'].toLowerCase()}`;
    if (seen.has(k)) throw apiError(400, 'invalid_request', `repos[${i}] is listed twice`);
    seen.add(k);
    return { connectionId: x['connectionId'], fullName: x['fullName'], environment: environment(x['environment'], 'prod'), internetFacing: bool(x['internetFacing'], 'internetFacing', false) };
  });
}

async function addRepos(ctx: RequestContext) {
  const d = deps(ctx);
  const store = need(d.repoTargets, 'repo targets');
  const conns = need(d.gitConnections, 'git connections');
  const hosts = need(d.gitHosts, 'git hosts');
  const items = addItems(await jsonBody(ctx));

  // Resolve each connection once and list what it can see (verifies access and gives private/defaultBranch).
  const byConn = new Map<string, { c: GitConnection; repos: Map<string, RemoteRepo> }>();
  for (const id of new Set(items.map((i) => i.connectionId))) {
    const c = await conns.get(ctx.tenant, id);
    if (!c) throw apiError(404, 'connection_not_found', 'connection not found', { connectionId: id });
    if (c.provider === 'generic') throw apiError(400, 'invalid_request', 'generic connections add repos through POST /v1/repos/url', { connectionId: id });
    let remote: RemoteRepo[];
    try {
      remote = await hosts.forProvider(c.provider).listRepos(ctx.tenant, c);
    } catch (e) {
      ctx.logger.warn('listRepos failed', { connection_id: c.id, provider: c.provider, error: e instanceof Error ? e.name : 'unknown' });
      throw apiError(502, 'provider_error', 'the Git host did not answer; try again');
    }
    byConn.set(id, { c, repos: new Map(remote.map((r) => [r.fullName.toLowerCase(), r])) });
  }

  const existing = new Map((await store.list(ctx.tenant)).map((t) => [repoKey(t.provider ?? 'github', t.host, t.ref), t]));
  const toAdd: { item: AddItem; c: GitConnection; r: RemoteRepo }[] = [];
  const skipped: { connectionId: string; fullName: string; reason: 'already_added' | 'archived'; targetId?: string }[] = [];
  for (const item of items) {
    const { c, repos } = byConn.get(item.connectionId)!;
    const r = repos.get(item.fullName.toLowerCase());
    if (!r) throw apiError(404, 'repo_not_found', 'the connection cannot see this repository', { connectionId: c.id, fullName: item.fullName });
    const prev = existing.get(repoKey(c.provider, c.host, r.fullName));
    if (prev) {
      skipped.push({ connectionId: c.id, fullName: r.fullName, reason: 'already_added', targetId: prev.id });
      continue;
    }
    if (r.archived) {
      skipped.push({ connectionId: c.id, fullName: r.fullName, reason: 'archived' });
      continue;
    }
    toAdd.push({ item, c, r });
  }

  await assertWithinLimits(ctx, toAdd.filter((x) => x.r.private).length, toAdd.filter((x) => !x.r.private).length);

  const added: RepoView[] = [];
  for (const { item, c, r } of toAdd) {
    const t: Target = {
      id: repoTargetId(c.provider, c.host, r.fullName),
      tenantId: ctx.tenant.tenantId,
      kind: 'repo',
      ref: r.fullName,
      defaultBranch: r.defaultBranch,
      internetFacing: item.internetFacing,
      environment: item.environment,
      provider: c.provider,
      ...(c.host ? { host: c.host } : {}),
      connectionId: c.id,
      private: r.private,
    };
    await store.upsert(ctx.tenant, t);
    await ctx.audit('repo.add', { type: 'target', id: t.id }, { provider: c.provider, connectionId: c.id, private: r.private, environment: t.environment });
    added.push(repoView(t));
  }
  const askedAt = ctx.now();
  const firstScan = await startFirstScan(ctx, added.map((a) => a.id));
  await recordScanRequests(ctx, added.map((a) => a.id), 'added', askedAt);
  if (added.length === 0) {
    // Nothing written: still a mutation request, so it is audited (the router fails closed otherwise).
    await ctx.audit('repo.add.noop', { type: 'tenant', id: ctx.tenant.tenantId }, { skipped: skipped.length });
  }
  ctx.logger.info('repos added', { added: added.length, skipped: skipped.length, scan: firstScan.status });
  return { status: added.length ? 201 : 200, json: { added, skipped, firstScan } };
}

async function addByUrl(ctx: RequestContext) {
  const d = deps(ctx);
  const store = need(d.repoTargets, 'repo targets');
  const b = await jsonBody(ctx);
  if (!isRecord(b)) throw apiError(400, 'invalid_request', 'body must be a JSON object');
  const parsed = parseGitUrl(b['gitUrl']);
  let keyConn: GitConnection | undefined;
  if (b['deployKey'] !== undefined) {
    if (typeof b['deployKey'] !== 'string') throw apiError(400, 'invalid_request', 'deployKey must be the id of a generic deploy-key connection');
    const c = await need(d.gitConnections, 'git connections').get(ctx.tenant, b['deployKey']);
    if (!c || c.provider !== 'generic' || c.auth !== 'deploy-key') throw apiError(404, 'connection_not_found', 'deploy key connection not found');
    if (parsed.scheme !== 'ssh') throw apiError(400, 'invalid_git_url', 'deploy keys need an SSH URL (git@host:owner/repo.git)');
    keyConn = c;
  } else if (parsed.scheme === 'ssh') {
    throw apiError(400, 'invalid_git_url', 'SSH URLs need a deploy key; create one with POST /v1/connections {provider: "generic"}');
  }
  const env = environment(b['environment'], 'prod');
  const internetFacing = bool(b['internetFacing'], 'internetFacing', false);
  const defaultBranch = branch(b['defaultBranch']);

  await assertPublicHost(parsed.hostname, d);

  const id = repoTargetId('generic', parsed.cloneUrl, parsed.ref);
  const already = (await store.list(ctx.tenant)).find((t) => (t.provider ?? 'github') === 'generic' && t.ref.toLowerCase() === parsed.ref.toLowerCase());
  if (already) throw apiError(409, 'repo_exists', 'this repository is already added', { targetId: already.id });

  if (d.gitUrlProbe) {
    let ok: boolean;
    try {
      ok = await d.gitUrlProbe.isGitRepository({ cloneUrl: parsed.cloneUrl, ...(keyConn ? { deployKeyConnectionId: keyConn.id } : {}) });
    } catch {
      ok = false;
    }
    if (!ok) throw apiError(400, 'not_a_git_repository', keyConn ? 'no Git repository at this URL, or the deploy key has no read access' : 'no public Git repository at this URL');
  }

  // Anonymous https = public; a deploy key means the repo is private.
  await assertWithinLimits(ctx, keyConn ? 1 : 0, keyConn ? 0 : 1);
  const t: Target = {
    id,
    tenantId: ctx.tenant.tenantId,
    kind: 'repo',
    ref: parsed.ref,
    ...(defaultBranch ? { defaultBranch } : {}),
    internetFacing,
    environment: env,
    provider: 'generic',
    host: parsed.cloneUrl,
    ...(keyConn ? { connectionId: keyConn.id } : {}),
    private: !!keyConn,
  };
  await store.upsert(ctx.tenant, t);
  await ctx.audit('repo.add', { type: 'target', id }, { provider: 'generic', private: !!keyConn, environment: env });
  const askedAt = ctx.now();
  const firstScan = await startFirstScan(ctx, [id]);
  await recordScanRequests(ctx, [id], 'added', askedAt);
  return { status: 201, json: { added: [repoView(t)], skipped: [], firstScan } };
}

interface RejectionLike {
  name: string;
  code: string;
  status: number;
  message: string;
  path?: string;
}
const isRejection = (e: unknown): e is RejectionLike =>
  e instanceof Error && e.name === 'UploadRejectedError' && typeof (e as unknown as RejectionLike).code === 'string';

const UPLOAD_NAME = /^[A-Za-z0-9][A-Za-z0-9 ._\/-]{0,119}$/;

async function upload(ctx: RequestContext) {
  const d = deps(ctx);
  const store = need(d.repoTargets, 'repo targets');
  const ingestor = need(d.uploads, 'uploads');
  const name = (ctx.url.searchParams.get('name') ?? '').trim();
  if (!UPLOAD_NAME.test(name)) throw apiError(400, 'invalid_request', 'name is required (letters, digits, space, . _ / -; up to 120 characters)');
  const qp = (k: string) => ctx.url.searchParams.get(k) ?? undefined;
  const ie = qp('internetFacing');
  if (ie !== undefined && ie !== 'true' && ie !== 'false') throw apiError(400, 'invalid_request', 'internetFacing must be true or false');

  // Parse (and size-limit) the body first: a malformed upload never creates a target or uses plan quota.
  const payload: UploadPayload = await readUploadPayload(ctx, d.uploadMaxBodyBytes ?? DEFAULT_UPLOAD_MAX_BODY_BYTES);

  const id = uploadTargetId(name);
  const prev = await store.get(ctx.tenant, id);
  if (prev && !isUploadTarget(prev)) throw apiError(409, 'repo_exists', 'name is taken by a repository target');
  let target: Target;
  if (prev) {
    target = prev;
  } else {
    // An upload's visibility is unknown: it counts as private.
    await assertWithinLimits(ctx, 1);
    target = {
      id,
      tenantId: ctx.tenant.tenantId,
      kind: 'repo',
      ref: name,
      internetFacing: ie === 'true',
      environment: environment(qp('environment'), 'prod'),
      // TODO(contract-change): a target source/kind for uploads; 'generic' without host or connection is never cloned.
      provider: 'generic',
      private: true,
    };
    await store.upsert(ctx.tenant, target);
  }
  let result: UploadOutcomeReply;
  try {
    result = await ingestor.ingest(ctx.tenant, target, payload);
  } catch (e) {
    if (!prev) await store.deactivate(ctx.tenant, id, ctx.now());
    if (isRejection(e)) {
      ctx.logger.info('upload rejected', { target_id: id, code: e.code });
      throw apiError(e.status === 413 ? 413 : 400, 'upload_rejected', e.message, { reason: e.code, ...(e.path ? { path: e.path } : {}) });
    }
    throw e;
  }
  await ctx.audit(prev ? 'inventory.upload' : 'repo.add', { type: 'target', id }, {
    provider: 'upload',
    outcome: result.outcome,
    sbomId: result.sbomId,
    uploadId: result.uploadId,
    format: result.format,
    components: result.components,
    files: payload.kind === 'files' ? payload.files.length : 0,
  });
  return { status: prev ? (result.outcome === 'stored' ? 201 : 200) : 201, json: { target: repoView(target), created: !prev, upload: result } };
}

async function getTarget(ctx: RequestContext): Promise<Target> {
  const id = ctx.params['id'] ?? '';
  if (!TARGET_ID.test(id)) throw apiError(400, 'invalid_request', 'invalid repo id');
  const t = await need(deps(ctx).repoTargets, 'repo targets').get(ctx.tenant, id);
  if (!t || t.kind !== 'repo') throw apiError(404, 'target_not_found', 'repo not found');
  return t;
}

export const repoRoutes: Route[] = [
  { method: 'POST', path: '/v1/repos', permission: REPOS_WRITE, handler: addRepos },
  { method: 'POST', path: '/v1/repos/url', permission: REPOS_WRITE, handler: addByUrl },
  { method: 'POST', path: '/v1/repos/upload', permission: REPOS_WRITE, handler: upload },
  {
    method: 'GET',
    path: '/v1/repos',
    permission: REPOS_READ,
    async handler(ctx) {
      const provider = ctx.url.searchParams.get('provider');
      const connectionId = ctx.url.searchParams.get('connectionId');
      const q = (ctx.url.searchParams.get('q') ?? '').toLowerCase();
      const all = (await need(deps(ctx).repoTargets, 'repo targets').list(ctx.tenant))
        .filter((t) => t.kind === 'repo')
        .map(repoView)
        .filter((r) => (!provider || (provider === 'upload' ? r.kind === 'upload' : r.provider === provider && r.kind === 'repo')) && (!connectionId || r.connectionId === connectionId) && (!q || r.ref.toLowerCase().includes(q)))
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      const page = cursorPage(all, (r) => r.id, ctx.url, parseLimit(ctx.url));
      return { json: { ...page, items: await withScanSettings(ctx, page.items) } };
    },
  },
  {
    method: 'PUT',
    path: '/v1/repos/:id',
    permission: REPOS_WRITE,
    async handler(ctx) {
      const t = await getTarget(ctx);
      const b = await jsonBody(ctx);
      if (!isRecord(b)) throw apiError(400, 'invalid_request', 'body must be a JSON object');
      const allowed = ['environment', 'internetFacing', 'defaultBranch', 'vendoredScan'];
      const unknown = Object.keys(b).filter((k) => !allowed.includes(k) && k !== 'includeTestFixtures');
      if (unknown.length) throw apiError(400, 'invalid_request', `unknown fields: ${unknown.join(', ')}`);
      // Stored next to the target (repository scan settings), applied from the next scan on.
      const fixtures = b['includeTestFixtures'] === undefined ? undefined : bool(b['includeTestFixtures'], 'includeTestFixtures');
      const settings = fixtures === undefined ? undefined : need(deps(ctx).scanSettings, 'repository scan settings');
      const next: Target = { ...t };
      if (b['environment'] !== undefined) next.environment = environment(b['environment']);
      if (b['internetFacing'] !== undefined) next.internetFacing = bool(b['internetFacing'], 'internetFacing');
      if (b['vendoredScan'] !== undefined) next.vendoredScan = bool(b['vendoredScan'], 'vendoredScan');
      if (b['defaultBranch'] !== undefined) {
        const br = branch(b['defaultBranch']);
        if (br) next.defaultBranch = br;
      }
      const changed = allowed.filter((k) => (t as unknown as Record<string, unknown>)[k] !== (next as unknown as Record<string, unknown>)[k]);
      if (changed.length) await need(deps(ctx).repoTargets, 'repo targets').upsert(ctx.tenant, next);
      if (settings && fixtures !== undefined) {
        const before = await settings.get(ctx.tenant, t.id);
        if (before.includeTestFixtures !== fixtures) {
          await settings.set(ctx.tenant, t.id, { ...before, includeTestFixtures: fixtures });
          changed.push('includeTestFixtures');
        }
      }
      await ctx.audit('repo.update', { type: 'target', id: t.id }, { changed });
      const [view] = await withScanSettings(ctx, [repoView(next)]);
      return { json: { repo: view!, changed } };
    },
  },
  {
    method: 'DELETE',
    path: '/v1/repos/:id',
    permission: REPOS_WRITE,
    async handler(ctx) {
      const t = await getTarget(ctx);
      await need(deps(ctx).repoTargets, 'repo targets').deactivate(ctx.tenant, t.id, ctx.now());
      await ctx.audit('repo.remove', { type: 'target', id: t.id }, { provider: t.provider ?? 'github' });
      return { json: { deactivated: t.id } };
    },
  },
];

/** Alias the integrator registers in router.ts (the brief's convention). */
export const routes: Route[] = repoRoutes;

