/**
 * One webhook handler per Git host ("multi-host webhooks").
 *
 * Order of work for every delivery: parse -> normalise (to GitHostEvent) -> route the account to a tenant
 * (GitConnectionStore, static file fallback) -> verify the signature/token with that connection's secret (or the
 * provider-wide one) -> replay check -> act. Nothing is started or signalled before verification; an unknown account
 * is answered 202 "ignored" with no side effect; every lookup after routing is scoped to the routed tenant.
 *
 * Connections scoped to a person (GitLab/Gitea/Bitbucket OAuth or token, stored per user) are not found by
 * account; the delivery is routed by repository instead (RepositoryRouter: every workspace with an active target for that
 * repo), and acted on only for the workspaces whose own webhook secret verifies it. Pushes skip targets that are inactive
 * or paused by a policy (TargetScanPolicy): nothing is started, the delivery answers 202 with the reason.
 *
 * Acting: push to the default branch -> incremental inventory for that repo's targets (push filter as for GitHub);
 * merged PR -> `merged`, final CI status -> `ciResult` (the existing Fix signals, remediation workflow); GitHub
 * installation events -> create/remove the connection.
 */
import { workflowIds, type Clock, type GitConnectionStore, type GitProviderKey, type Logger, type PersonalRefStore, type Region, type TenantContext, type TenantId } from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS, type CiResultSignal, type InventoryInput, type MergedSignal } from '@cvecatcher/contracts/temporal';
import { findingIdFromBody, GitHubWebhookHandler, isRemediationBranch, NO_DEPENDENCY_CHANGE, pushFilterDecision, type GitHubWebhookDeps } from '../github.js';
import { contextFactory, type ContextFactory, type FindingBranchLocator, type PullRequestReader } from '../lookups.js';
import { findingBelongsTo, type TenantRouting } from '../routing.js';
import type { RequestHandler } from '../server.js';
import type { TemporalGateway } from '../temporal.js';
import { DEFAULT_SIGNAL_ROUTES, emptyOutcome, json, SIGNAL_NAMES, type BridgeResponse, type InboundRequest, type Outcome, type SignalRoutes } from '../types.js';
import { normaliseDelivery, isRealSha, type NormalisedDelivery } from './normalise.js';
import {
  ConnectionTenantRouting, HostTenantRouter, InMemoryDeliveryLog, notScannableReason, scannableTargets, TargetRepositoryHostLocator,
  type DeliveryLog, type HostRoute, type HostTargetLocator, type RepositoryRouter, type TargetScanPolicy,
} from './routing.js';
import { deliveryId, HOST_PROVIDERS, verifyHostWebhook, type HostProvider } from './verify.js';

export const HOST_WEBHOOK_PATHS: Record<HostProvider, string> = {
  github: '/webhooks/github',
  gitlab: '/webhooks/gitlab',
  bitbucket: '/webhooks/bitbucket',
  'azure-devops': '/webhooks/azure-devops',
  gitea: '/webhooks/gitea',
};

/** Deactivates the targets read through a connection (removed installation / repos). Implemented over the repo store. */
export interface ConnectionTargets {
  deactivateForConnection(ctx: TenantContext, connectionId: string): Promise<string[]>;
  deactivateRepos?(ctx: TenantContext, connectionId: string, fullNames: string[]): Promise<string[]>;
}

/** Provider-aware compare API (GitHostClient.changedPaths); null = the host cannot say. */
export interface HostChangedPaths {
  changedPaths(tenantId: TenantId, provider: GitProviderKey, repo: string, base: string, head: string): Promise<string[] | null>;
}

/** Provider-aware PR body reader (GitHostClient.getPullRequest), for CI events that carry only a PR number. */
export interface HostPullRequestReader {
  pullRequestBody(tenantId: TenantId, provider: GitProviderKey, repo: string, prNumber: number): Promise<string | null>;
}

export interface HostWebhookDeps {
  connections: GitConnectionStore;
  gateway: TemporalGateway;
  targets: HostTargetLocator;
  logger: Logger;
  clock: Clock;
  /** Provider-wide secrets (GitHub App webhook secret; or one secret per host type for self-hosted). */
  secrets: Partial<Record<HostProvider, string>>;
  /** Per-connection webhook secret (tenant_secrets), preferred over the provider-wide one when it returns a value. */
  connectionSecret?: (route: Required<Pick<HostRoute, 'tenantId' | 'connectionId'>>, provider: HostProvider) => Promise<string | null>;
  /** The static routing file (self-hosted fallback). */
  fallbackRouting?: TenantRouting;
  region?: (tenantId: TenantId) => Promise<Region | null>;
  deliveries?: DeliveryLog;
  branchLocator?: FindingBranchLocator;
  prReader?: HostPullRequestReader;
  changedPaths?: HostChangedPaths;
  isDependencyFile?: (path: string) => boolean;
  connectionTargets?: ConnectionTargets;
  routes?: SignalRoutes;
  inventoryTaskQueue?: string;
  /** Passed through to the GitHub handler (personal refs of PR mergers, CI event choice). */
  personalRefs: PersonalRefStore;
  ciEvents?: GitHubWebhookDeps['ciEvents'];
  /**
   * Routing by repository for person-scoped connections (PgGitConnectionStore.routeByRepository). Absent:
   * deliveries route by account only (pre-WP-101 behaviour).
   */
  repoRoutes?: RepositoryRouter;
  /** Optional policy. Pushes; Absent: every active target is scanned. */
  scanPolicy?: TargetScanPolicy;
}

/** At most this many workspaces are acted on for one delivery routed by repository (each is verified first). */
export const MAX_REPOSITORY_ROUTES = 50;

const parse = (raw: Buffer): Record<string, unknown> | null => {
  try {
    const v = JSON.parse(raw.toString('utf8')) as unknown;
    return typeof v === 'object' && v !== null && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
};

/** Shared parts of the per-host handlers. */
abstract class HostHandlerBase implements RequestHandler {
  protected readonly router: HostTenantRouter;
  protected readonly deliveries: DeliveryLog;
  protected readonly ctx: ContextFactory;
  protected readonly routes: SignalRoutes;
  constructor(readonly provider: HostProvider, protected readonly deps: HostWebhookDeps) {
    this.router = new HostTenantRouter(deps.connections, deps.fallbackRouting);
    this.deliveries = deps.deliveries ?? new InMemoryDeliveryLog();
    this.ctx = contextFactory(deps.logger, async (t) => (await deps.region?.(t)) ?? (deps.fallbackRouting ? deps.fallbackRouting.region(t) : null));
    this.routes = deps.routes ?? DEFAULT_SIGNAL_ROUTES;
  }

  abstract handle(req: InboundRequest): Promise<BridgeResponse>;

  /**
   * Secrets that may sign a delivery for a route: the route's connection's own (by account), or the own secrets of the
   * connections its targets are read through (by repository); else the provider-wide one.
   */
  protected async secretsFor(route: HostRoute, connectionIds: string[]): Promise<string[]> {
    const own: string[] = [];
    if (this.deps.connectionSecret) {
      for (const connectionId of route.connectionId ? [route.connectionId] : connectionIds) {
        const s = await this.deps.connectionSecret({ tenantId: route.tenantId, connectionId }, this.provider);
        if (s && !own.includes(s)) own.push(s);
      }
    }
    if (own.length) return own;
    const wide = this.deps.secrets[this.provider];
    return wide ? [wide] : [];
  }

  /** 'ok' | response to return. Replay = a delivery id seen before: acknowledged, nothing done. */
  protected async replayed(req: InboundRequest, payload: unknown, log: Logger): Promise<BridgeResponse | null> {
    const id = deliveryId(this.provider, req.headers, payload);
    if (!id || id.length > 200) return null;
    if (await this.deliveries.firstSeen(`${this.provider}:${id}`, this.deps.clock.now().getTime())) return null;
    log.info('webhook delivery replayed; ignored');
    return json(200, { ok: true, duplicate: true });
  }

  protected async signal(tenantId: TenantId, workflowId: string, signalName: string, arg: unknown, out: Outcome) {
    const r = await this.deps.gateway.signal(tenantId, { workflowId, signalName, arg });
    if (r === 'delivered') out.signals++;
    else out.notRunning++;
    this.deps.logger.info('signal sent', { tenant_id: tenantId, workflowId, signal: signalName, result: r });
  }
}

/** GitLab, Bitbucket, Azure DevOps and Gitea. */
export class HostWebhookHandler extends HostHandlerBase {
  constructor(provider: Exclude<HostProvider, 'github'>, deps: HostWebhookDeps) {
    super(provider, deps);
  }

  async handle(req: InboundRequest): Promise<BridgeResponse> {
    const provider = this.provider as Exclude<HostProvider, 'github'>;
    const log = this.deps.logger.child({ source: provider });
    const payload = parse(req.rawBody);
    if (!payload) return json(400, { error: 'invalid JSON' });
    const n = normaliseDelivery(provider, req.headers, payload);
    if (!n.ok) {
      // Nothing to route: only the provider-wide secret can vouch for the delivery.
      const secret = this.deps.secrets[provider];
      if (!secret) return json(202, { ok: true, ignored: n.reason });
      if (!verifyHostWebhook(provider, secret, req.rawBody, req.headers)) {
        log.warn('webhook rejected: bad signature');
        return json(401, { error: 'invalid signature' });
      }
      return json(202, { ok: true, ignored: n.reason });
    }
    const candidates = await this.candidates(provider, n.value, log);
    if (candidates.length === 0) {
      const secret = this.deps.secrets[provider];
      if (secret && !verifyHostWebhook(provider, secret, req.rawBody, req.headers)) {
        log.warn('webhook rejected: bad signature');
        return json(401, { error: 'invalid signature' });
      }
      log.info('webhook for an unknown account; ignored', { event: n.value.event.kind });
      return json(202, { ok: true, ignored: 'unknown account' });
    }
    // Act only for the workspaces whose own secret (or the provider-wide one) verifies this delivery.
    const verified: HostRoute[] = [];
    let anySecret = false;
    for (const c of candidates) {
      const secrets = await this.secretsFor(c.route, c.connectionIds);
      if (secrets.length) anySecret = true;
      if (secrets.some((s) => verifyHostWebhook(provider, s, req.rawBody, req.headers))) verified.push(c.route);
    }
    if (verified.length === 0) {
      log.warn(anySecret ? 'webhook rejected: bad signature' : 'webhook rejected: no secret configured for this connection');
      return json(401, { error: 'invalid signature' });
    }
    const dup = await this.replayed(req, payload, log.child({ event: n.value.event.kind }));
    if (dup) return dup;
    if (verified.length === 1) return this.act(verified[0]!, n.value, log.child({ tenant_id: verified[0]!.tenantId, event: n.value.event.kind }));
    // Several workspaces use this repository: each gets its own (tenant-scoped) work; the answer sums them up.
    const total = emptyOutcome();
    const ignored: string[] = [];
    for (const route of verified) {
      const r = await this.act(route, n.value, log.child({ tenant_id: route.tenantId, event: n.value.event.kind }));
      const b = r.body as Partial<Outcome> & { ignored?: string };
      if (typeof b.ignored === 'string') ignored.push(b.ignored);
      for (const k of Object.keys(total) as (keyof Outcome)[]) if (typeof b[k] === 'number') total[k] += b[k];
    }
    if (ignored.length === verified.length) return json(202, { ok: true, ignored: [...new Set(ignored)].sort().join('; '), workspaces: verified.length });
    return json(200, { ok: true, ...total, workspaces: verified.length });
  }

  /**
   * Workspaces a delivery may be for: the connection routed by account (installation / organisation scoped), then every
   * other workspace with an active target for the repository (person-scoped connections, WP-101). Tenant ids are never
   * trusted from the payload; each candidate is still verified with its own secret before anything is done.
   */
  private async candidates(provider: Exclude<HostProvider, 'github'>, d: NormalisedDelivery, log: Logger): Promise<{ route: HostRoute; connectionIds: string[] }[]> {
    const out: { route: HostRoute; connectionIds: string[] }[] = [];
    const byAccount = await this.router.route(provider, d.event.connectionAccount, d.host);
    if (byAccount) out.push({ route: byAccount, connectionIds: [] });
    if (!this.deps.repoRoutes || d.event.kind === 'installation') return out;
    let rows: { tenantId: TenantId; targetId: string }[];
    try {
      rows = await this.deps.repoRoutes.routeByRepository(provider, d.event.repo, d.host);
    } catch (e) {
      log.warn('routing by repository unavailable', { error: e instanceof Error ? e.name : 'unknown' });
      return out;
    }
    const byTenant = new Map<TenantId, string[]>();
    for (const r of rows) {
      if (r.tenantId === byAccount?.tenantId) continue;
      byTenant.set(r.tenantId, [...(byTenant.get(r.tenantId) ?? []), r.targetId]);
    }
    if (byTenant.size > MAX_REPOSITORY_ROUTES) log.warn('repository used by more workspaces than one delivery serves', { workspaces: byTenant.size });
    for (const [tenantId, targetIds] of [...byTenant].sort(([a], [b]) => (a < b ? -1 : 1)).slice(0, MAX_REPOSITORY_ROUTES)) {
      const targets = (await this.deps.targets.targetsFor(tenantId, { provider, ...(d.host ? { host: d.host } : {}), repo: d.event.repo })).filter((t) => targetIds.includes(t.id));
      if (targets.length === 0) continue;
      const connectionIds = [...new Set(targets.map((t) => t.connectionId).filter((c): c is string => !!c))].sort();
      out.push({ route: { tenantId, via: 'repository', targetIds: targets.map((t) => t.id) }, connectionIds });
    }
    return out;
  }

  private async act(route: HostRoute, d: NormalisedDelivery, log: Logger): Promise<BridgeResponse> {
    const e = d.event;
    const out = emptyOutcome();
    const tenantId = route.tenantId;
    switch (e.kind) {
      case 'push': {
        if (!e.ref.startsWith('refs/heads/')) return json(202, { ok: true, ignored: 'not a branch' });
        if (d.push?.deleted || !isRealSha(e.after)) return json(202, { ok: true, ignored: 'no head commit' });
        const found = (await this.deps.targets.targetsFor(tenantId, { provider: e.provider, ...(d.host ? { host: d.host } : {}), repo: e.repo, ...(route.connectionId ? { connectionId: route.connectionId } : {}) }))
          .filter((t) => !route.targetIds || route.targetIds.includes(t.id));
        if (found.length === 0) return json(202, { ok: true, ignored: 'no target for repository' });
        const defaultBranch = d.defaultBranch ?? found.find((t) => t.defaultBranch)?.defaultBranch;
        if (!defaultBranch || e.ref !== `refs/heads/${defaultBranch}`) return json(202, { ok: true, ignored: 'not the default branch' });
        // Removed (inactive) and paused targets are never scanned by a push.
        const scan = await scannableTargets(tenantId, found, this.deps.scanPolicy);
        if (scan.paused.length || scan.inactive.length) log.info('push skips targets that may not be scanned', { paused: scan.paused.length, inactive: scan.inactive.length });
        const targets = scan.allowed;
        if (targets.length === 0) return json(202, { ok: true, ignored: notScannableReason(scan) });
        if (!(await this.dependencyFilesChanged(tenantId, d, log))) return json(202, { ok: true, ignored: NO_DEPENDENCY_CHANGE });
        const input: InventoryInput = { tenantId, targetIds: targets.map((t) => t.id) };
        const r = await this.deps.gateway.start(tenantId, {
          workflowType: WORKFLOWS.inventory,
          // Per-commit id: redeliveries of one push dedupe in Temporal too; the nightly run is untouched.
          workflowId: `${workflowIds.inventory(tenantId)}:push:${e.provider}:${e.repo}@${e.after}`,
          taskQueue: this.deps.inventoryTaskQueue ?? TASK_QUEUES.detect,
          args: [input],
        });
        if (r === 'started') out.started++;
        log.info('inventory requested by push', { targets: targets.length, result: r });
        break;
      }
      case 'pull-request': {
        if (e.action !== 'merged') return json(202, { ok: true, ignored: `pull request ${e.action}` });
        const findingId = await this.findingFor(tenantId, e.provider, e.repo, e.number, d.pr?.body, d.pr?.headRef, log);
        if (!findingId) return json(202, { ok: true, ignored: 'not a remediation pull request' });
        const arg: MergedSignal = { prId: String(e.number) };
        await this.signal(tenantId, this.routes.merged(findingId), SIGNAL_NAMES.merged, arg, out);
        break;
      }
      case 'ci-status': {
        const status: CiResultSignal['status'] | null = e.state === 'success' ? 'success' : e.state === 'failure' ? 'failure' : null;
        if (!status) return json(202, { ok: true, ignored: 'no final CI status' });
        const routed: { findingId: string; prId: string }[] = [];
        for (const pr of d.ci?.prNumbers ?? []) {
          const f = await this.findingFor(tenantId, e.provider, e.repo, pr, undefined, d.ci?.branch, log);
          if (f) routed.push({ findingId: f, prId: String(pr) });
        }
        if (routed.length === 0 && isRemediationBranch(d.ci?.branch) && this.deps.branchLocator) {
          const f = await this.deps.branchLocator.findingForBranch(tenantId, e.repo, d.ci!.branch!);
          if (f && findingBelongsTo(f, tenantId)) routed.push({ findingId: f, prId: d.ci!.branch! });
        }
        if (routed.length === 0) return json(202, { ok: true, ignored: 'not a remediation pull request' });
        for (const r of routed) {
          const arg: CiResultSignal = { prId: r.prId, status, ...(d.ci?.url ? { url: d.ci.url } : {}), ...(d.ci?.summary ? { summary: d.ci.summary } : {}) };
          await this.signal(tenantId, this.routes.ciResult(r.findingId), SIGNAL_NAMES.ciResult, arg, out);
        }
        break;
      }
      case 'installation':
        return json(202, { ok: true, ignored: 'installation events are GitHub only' });
    }
    return json(200, { ok: true, ...out });
  }

  /** Push filter: listed paths first, the host's compare API second; anything uncertain runs the inventory. */
  private async dependencyFilesChanged(tenantId: TenantId, d: NormalisedDelivery, log: Logger): Promise<boolean> {
    const isDep = this.deps.isDependencyFile;
    if (!isDep || d.event.kind !== 'push') return true;
    const e = d.event;
    const decision = pushFilterDecision({ before: e.before, ...d.push }, isDep);
    if (decision.decision === 'run' || decision.decision === 'unknown') return true;
    if (decision.decision === 'skip') {
      log.info('push changed no dependency file; no inventory run', { paths: decision.paths });
      return false;
    }
    if (!this.deps.changedPaths) return true;
    try {
      const paths = await this.deps.changedPaths.changedPaths(tenantId, e.provider, e.repo, e.before, e.after);
      if (paths === null) return true;
      const changed = paths.some(isDep);
      if (!changed) log.info('push changed no dependency file (compare); no inventory run', { paths: paths.length });
      return changed;
    } catch (err) {
      log.warn('changed paths unavailable; running the inventory', { error: err instanceof Error ? err.name : 'unknown' });
      return true;
    }
  }

  /** Marker in the PR body, then the PR body from the host, then the remediation branch. Never crosses tenants. */
  private async findingFor(tenantId: TenantId, provider: GitProviderKey, repo: string, prNumber: number, body: string | null | undefined, headRef: string | null | undefined, log: Logger): Promise<string | null> {
    let id = findingIdFromBody(body);
    if (!id && body === undefined && this.deps.prReader && (isRemediationBranch(headRef) || !headRef)) {
      id = findingIdFromBody(await this.deps.prReader.pullRequestBody(tenantId, provider, repo, prNumber));
    }
    if (!id && isRemediationBranch(headRef) && this.deps.branchLocator) id = await this.deps.branchLocator.findingForBranch(tenantId, repo, headRef);
    if (!id) return null;
    if (!findingBelongsTo(id, tenantId)) {
      log.warn('finding marker references another tenant; ignored');
      return null;
    }
    return id;
  }
}

interface GhPushPayload {
  installation?: { id?: number | string };
  repository?: { full_name?: string };
}

interface GhInstallationPayload {
  action?: string;
  installation?: { id?: number | string; account?: { login?: string } };
  repositories_removed?: { full_name?: string }[];
}

/**
 * GitHub: installation events here (create/remove the connection), everything else delegated to the existing
 * GitHubWebhookHandler (push filter, Fix signals) with tenant routing through the connection store.
 */
export class GitHubHostHandler extends HostHandlerBase {
  private readonly inner: GitHubWebhookHandler;
  constructor(deps: HostWebhookDeps & { github?: Partial<Omit<GitHubWebhookDeps, 'webhookSecret' | 'routing' | 'gateway' | 'personalRefs' | 'logger'>> }) {
    super('github', deps);
    const routing = new ConnectionTenantRouting(this.router, deps.fallbackRouting, deps.region);
    const prReader: PullRequestReader | undefined = deps.prReader ? { pullRequestBody: (t, repo, n) => deps.prReader!.pullRequestBody(t, 'github', repo, n) } : undefined;
    this.inner = new GitHubWebhookHandler({
      webhookSecret: deps.secrets.github ?? '',
      routing,
      gateway: deps.gateway,
      personalRefs: deps.personalRefs,
      logger: deps.logger,
      targets: {
        // Inactive and paused targets are left out of push-started inventory runs.
        targetIdsForRepo: async (tenantId, repo) => (await this.scannable(tenantId, repo)).allowed.map((t) => t.id),
      },
      ...(prReader ? { prReader } : {}),
      ...(deps.branchLocator ? { branchLocator: deps.branchLocator } : {}),
      ...(deps.routes ? { routes: deps.routes } : {}),
      ...(deps.ciEvents ? { ciEvents: deps.ciEvents } : {}),
      ...(deps.inventoryTaskQueue ? { inventoryTaskQueue: deps.inventoryTaskQueue } : {}),
      ...(deps.isDependencyFile ? { isDependencyFile: deps.isDependencyFile } : {}),
      ...(deps.changedPaths ? { changedPaths: { changedPaths: (t, repo, b, h) => deps.changedPaths!.changedPaths(t, 'github', repo, b, h) } } : {}),
      ...deps.github,
    });
  }

  async handle(req: InboundRequest): Promise<BridgeResponse> {
    const log = this.deps.logger.child({ source: 'github' });
    const secret = this.deps.secrets.github;
    // The GitHub App has ONE webhook secret: verify before anything else.
    if (!secret || !verifyHostWebhook('github', secret, req.rawBody, req.headers)) {
      log.warn('github webhook rejected: bad signature');
      return json(401, { error: 'invalid signature' });
    }
    const payload = parse(req.rawBody);
    if (!payload) return json(400, { error: 'invalid JSON' });
    const dup = await this.replayed(req, payload, log);
    if (dup) return dup;
    const event = req.headers['x-github-event'] ?? '';
    if (event === 'installation' || event === 'installation_repositories') return this.installation(event, payload as GhInstallationPayload, log);
    if (event === 'push') {
      const paused = await this.pushNotScannable(payload as GhPushPayload, log);
      if (paused) return paused;
    }
    return this.inner.handle(req);
  }

  private async scannable(tenantId: TenantId, repo: string) {
    return scannableTargets(tenantId, await this.deps.targets.targetsFor(tenantId, { provider: 'github', repo }), this.deps.scanPolicy);
  }

  /**
   * A push whose repo has targets, none of which may be scanned (paused by a policy, or deactivated), answers 202
   * with the reason instead of the inner handler's "no target for repository". Mixed cases go to the inner handler,
   * whose target lookup (targetIdsForRepo) leaves the paused ones out.
   */
  private async pushNotScannable(p: GhPushPayload, log: Logger): Promise<BridgeResponse | null> {
    const id = p.installation?.id;
    const repo = p.repository?.full_name;
    if (id === undefined || id === null || typeof repo !== 'string' || !/^\d{1,20}$/.test(String(id))) return null;
    const route = await this.router.route('github', String(id));
    if (!route) return null;
    const scan = await this.scannable(route.tenantId, repo);
    if (scan.allowed.length || (!scan.paused.length && !scan.inactive.length)) return null;
    log.info('push skips targets that may not be scanned', { tenant_id: route.tenantId, paused: scan.paused.length, inactive: scan.inactive.length });
    return json(202, { ok: true, ignored: notScannableReason(scan) });
  }

  private async installation(event: string, p: GhInstallationPayload, log: Logger): Promise<BridgeResponse> {
    const id = p.installation?.id;
    if (id === undefined || id === null || !/^\d{1,20}$/.test(String(id))) return json(400, { error: 'missing installation' });
    const account = String(id);
    const route = await this.router.route('github', account);
    if (event === 'installation_repositories') {
      if (!route?.connectionId) return json(202, { ok: true, ignored: 'unknown installation' });
      const removed = (p.repositories_removed ?? []).map((r) => r.full_name).filter((n): n is string => typeof n === 'string');
      const ctx = await this.ctx(route.tenantId);
      const deactivated = removed.length && this.deps.connectionTargets?.deactivateRepos ? await this.deps.connectionTargets.deactivateRepos(ctx, route.connectionId, removed) : [];
      log.info('github installation repositories changed', { tenant_id: route.tenantId, removed: removed.length, deactivated: deactivated.length });
      return json(200, { ok: true, deactivatedTargets: deactivated.length });
    }
    switch (p.action) {
      case 'deleted': {
        if (!route?.connectionId) return json(202, { ok: true, ignored: 'unknown installation' });
        const ctx = await this.ctx(route.tenantId);
        const deactivated = (await this.deps.connectionTargets?.deactivateForConnection(ctx, route.connectionId)) ?? [];
        await this.deps.connections.remove(ctx, route.connectionId);
        log.info('github installation removed; connection deleted', { tenant_id: route.tenantId, connection_id: route.connectionId, deactivated: deactivated.length });
        return json(200, { ok: true, removed: route.connectionId, deactivatedTargets: deactivated.length });
      }
      case 'created': {
        if (route?.via === 'connection') return json(200, { ok: true, ignored: 'already connected' });
        // Hosted: the connect callback (POST /v1/connections/callback) creates the connection, because only it knows
        // which workspace started the install. Self-hosted: the static file names the tenant, so create it here.
        if (!route) return json(202, { ok: true, ignored: 'awaiting connect callback' });
        const ctx = await this.ctx(route.tenantId);
        const c = await this.deps.connections.create(
          ctx,
          { provider: 'github', auth: 'app', account, secretRef: `github-app-installation/${account}`, createdBy: 'system:webhook' },
          this.deps.clock.now().toISOString(),
        );
        log.info('github installation created; connection added from static routing', { tenant_id: route.tenantId, connection_id: c.id });
        return json(201, { ok: true, created: c.id });
      }
      case 'suspend':
      case 'unsuspend':
      case 'new_permissions_accepted':
        return json(202, { ok: true, ignored: `installation ${p.action}` });
      default:
        return json(202, { ok: true, ignored: `installation ${p.action ?? 'unknown'}` });
    }
  }
}

export type HostHandlerMap = Record<HostProvider, RequestHandler>;

/**
 * The handler map the integrator mounts in app.ts / server.ts at HOST_WEBHOOK_PATHS. A host whose secret is not
 * configured (and that has no per-connection secret lookup) is left out, so its path answers 404.
 */
export function createHostWebhookHandlers(
  deps: HostWebhookDeps & { github?: ConstructorParameters<typeof GitHubHostHandler>[0]['github'] },
): Partial<HostHandlerMap> {
  const out: Partial<HostHandlerMap> = {};
  for (const p of HOST_PROVIDERS) {
    const configured = !!deps.secrets[p] || (p !== 'github' && !!deps.connectionSecret);
    if (!configured) continue;
    out[p] = p === 'github' ? new GitHubHostHandler(deps) : new HostWebhookHandler(p, deps);
  }
  return out;
}

/** Default HostTargetLocator over a TargetRepository. */
export function hostTargetLocator(targets: ConstructorParameters<typeof TargetRepositoryHostLocator>[0], logger: Logger, region: (t: TenantId) => Promise<Region | null>): HostTargetLocator {
  return new TargetRepositoryHostLocator(targets, contextFactory(logger, region));
}

/** Path -> handler, for mounting next to the existing WEBHOOK_PATHS. */
export function hostHandlerForPath(handlers: Partial<HostHandlerMap>, path: string): RequestHandler | undefined {
  for (const p of HOST_PROVIDERS) if (HOST_WEBHOOK_PATHS[p] === path) return handlers[p];
  return undefined;
}
