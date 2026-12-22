/**
 * Tenant routing for host webhooks through GitConnectionStore.routeByAccount (contracts v0.8), with the static
 * routing file (ConfigTenantRouting) kept as a fallback for self-hosted deployments. Plus replay detection and the
 * provider-aware repo -> target lookup.
 */
import type { GitConnectionStore, GitProviderKey, Region, TargetRepository, TenantContext, TenantId } from '@cvecatcher/contracts';
import type { ConnectionTargets } from './handler.js';
import type { ContextFactory } from '../lookups.js';
import type { TenantRouting } from '../routing.js';

export interface HostRoute {
  tenantId: TenantId;
  /** Absent when routed by the static file (no GitConnection row) or by repository. */
  connectionId?: string;
  /** 'repository': a person-scoped connection's workspace, found through the repo's targets. */
  via: 'connection' | 'static' | 'repository';
  /** via 'repository': the workspace's targets for the delivered repo (ids from RepositoryRouter). */
  targetIds?: string[];
}

/**
 * Cross-workspace lookup (provider, host, repo full name) -> the active targets using it, ids only.
 * PgGitConnectionStore.routeByRepository (platform-core, SECURITY DEFINER git_repo_route) implements it.
 * TODO(contract-change): GitConnectionStore.routeByRepository.
 */
export interface RepositoryRouter {
  routeByRepository(provider: GitProviderKey, repo: string, host?: string): Promise<{ tenantId: TenantId; targetId: string }[]>;
}

/** May this target be scanned now? A seam for deployments that pause some targets; without one every active target is scanned. */
export interface TargetScanPolicy {
  rescanPolicy(tenantId: TenantId, targetId: string): Promise<{ allowed: boolean; reason?: string }>;
}

/** `ignored` reasons of a push whose targets may not be scanned. */
export const IGNORED_TARGET_PAUSED = 'target paused';
export const IGNORED_TARGET_INACTIVE = 'target inactive';

/** Splits targets into those a push may scan, those paused by the policy and those deactivated (repo/connection removed). */
export async function scannableTargets<T extends { id: string; active?: boolean }>(
  tenantId: TenantId,
  targets: T[],
  policy: TargetScanPolicy | undefined,
): Promise<{ allowed: T[]; paused: T[]; inactive: T[] }> {
  const out = { allowed: [] as T[], paused: [] as T[], inactive: [] as T[] };
  for (const t of targets) {
    if (t.active === false) out.inactive.push(t);
    else if (policy && !(await policy.rescanPolicy(tenantId, t.id)).allowed) out.paused.push(t);
    else out.allowed.push(t);
  }
  return out;
}

/** The 202 `ignored` reason when no target of a push may be scanned. */
export function notScannableReason(s: { paused: unknown[]; inactive: unknown[] }): string {
  return s.paused.length ? IGNORED_TARGET_PAUSED : s.inactive.length ? IGNORED_TARGET_INACTIVE : 'no target for repository';
}

/** Static fallback: today only GitHub installations are in the file. */
export type StaticHostRouting = Pick<TenantRouting, 'tenantForGitHubInstallation'>;

export class HostTenantRouter {
  constructor(
    private readonly connections: Pick<GitConnectionStore, 'routeByAccount'>,
    private readonly fallback?: StaticHostRouting,
  ) {}

  async route(provider: GitProviderKey, account: string, host?: string): Promise<HostRoute | null> {
    if (!account || account.length > 200) return null;
    const r = await this.connections.routeByAccount(provider, account, host);
    if (r) return { tenantId: r.tenantId, connectionId: r.connectionId, via: 'connection' };
    if (provider === 'github' && !host && this.fallback) {
      const t = await this.fallback.tenantForGitHubInstallation(account);
      if (t) return { tenantId: t, via: 'static' };
    }
    return null;
  }
}

/**
 * TenantRouting for the existing GitHubWebhookHandler: installations resolve through the connection store first, then
 * the static file. Slack, tenant list and regions stay with the file (or the injected region lookup).
 */
export class ConnectionTenantRouting implements TenantRouting {
  constructor(
    private readonly router: HostTenantRouter,
    private readonly fallback?: TenantRouting,
    private readonly regionOf?: (tenantId: TenantId) => Promise<Region | null>,
  ) {}
  async tenantForGitHubInstallation(installationId: string) {
    return (await this.router.route('github', installationId))?.tenantId ?? null;
  }
  async tenantForSlackTeam(teamId: string) {
    return this.fallback ? this.fallback.tenantForSlackTeam(teamId) : null;
  }
  async tenants() {
    return this.fallback ? this.fallback.tenants() : [];
  }
  async region(tenantId: TenantId) {
    return (await this.regionOf?.(tenantId)) ?? (this.fallback ? this.fallback.region(tenantId) : null);
  }
}

/** Replay detection: true the first time a delivery key is seen within the window. */
export interface DeliveryLog {
  firstSeen(key: string, nowMs: number): Promise<boolean>;
}

/**
 * Process-local log (one bridge replica). Multi-replica deployments inject a shared one (Postgres unique key or Redis
 * SET NX); the deterministic workflow ids stay the second line of defence either way.
 */
export class InMemoryDeliveryLog implements DeliveryLog {
  private readonly seen = new Map<string, number>();
  constructor(private readonly ttlMs = 24 * 3600 * 1000, private readonly maxEntries = 100_000) {}
  async firstSeen(key: string, nowMs: number): Promise<boolean> {
    const at = this.seen.get(key);
    if (at !== undefined && nowMs - at < this.ttlMs) return false;
    this.seen.delete(key);
    if (this.seen.size >= this.maxEntries) {
      for (const [k, t] of this.seen) if (nowMs - t >= this.ttlMs) this.seen.delete(k);
      // Still full: drop the oldest (Map keeps insertion order).
      for (const k of this.seen.keys()) {
        if (this.seen.size < this.maxEntries) break;
        this.seen.delete(k);
      }
    }
    this.seen.set(key, nowMs);
    return true;
  }
}

export interface HostTarget {
  id: string;
  defaultBranch?: string;
  /** The connection the target is read through (its webhook secret verifies deliveries routed by repository). */
  connectionId?: string;
  /** false = deactivated (contracts v0.9). TargetRepository.list() returns active targets only. */
  active?: boolean;
}

/** Repo of a host -> the tenant's targets for it. */
export interface HostTargetLocator {
  targetsFor(tenantId: TenantId, q: { provider: GitProviderKey; host?: string; repo: string; connectionId?: string }): Promise<HostTarget[]>;
}

/**
 * Over TargetRepository: same provider (absent = github), same host, same ref (case-insensitive), and when the event was
 * routed through a connection, only targets read through THAT connection (or legacy targets with none).
 */
export class TargetRepositoryHostLocator implements HostTargetLocator {
  constructor(private readonly targets: Pick<TargetRepository, 'list'>, private readonly ctx: ContextFactory) {}
  async targetsFor(tenantId: TenantId, q: { provider: GitProviderKey; host?: string; repo: string; connectionId?: string }): Promise<HostTarget[]> {
    const ctx: TenantContext = await this.ctx(tenantId);
    const want = q.repo.toLowerCase();
    const host = q.host?.toLowerCase();
    return (await this.targets.list(ctx))
      .filter((t) => t.tenantId === tenantId && t.kind === 'repo' && (t.provider ?? 'github') === q.provider && (t.host?.toLowerCase() ?? undefined) === host && t.ref.toLowerCase() === want)
      .filter((t) => !q.connectionId || !t.connectionId || t.connectionId === q.connectionId)
      .map((t) => ({
        id: t.id,
        ...(t.defaultBranch ? { defaultBranch: t.defaultBranch } : {}),
        ...(t.connectionId ? { connectionId: t.connectionId } : {}),
        ...(t.active === false ? { active: false } : {}),
      }))
      .sort((a, b) => (a.id < b.id ? -1 : 1));
  }
}

/**
 * ConnectionTargets over the inventory TargetRepository (contracts v0.9 `deactivate`). A removed GitHub
 * installation, or repos removed from it, deactivate their targets where the worker and the API read them. Replaces
 * main.ts SecretListConnectionTargets (the `repos.deactivated_targets` SecretStore list the worker never read).
 */
export class TargetRepositoryConnectionTargets implements ConnectionTargets {
  constructor(private readonly targets: Pick<TargetRepository, 'list'> & { deactivate: NonNullable<TargetRepository['deactivate']> }) {}

  private async deactivate(ctx: TenantContext, ids: string[]): Promise<string[]> {
    const sorted = [...new Set(ids)].sort();
    for (const id of sorted) await this.targets.deactivate(ctx, id);
    return sorted;
  }

  async deactivateForConnection(ctx: TenantContext, connectionId: string): Promise<string[]> {
    return this.deactivate(ctx, (await this.targets.list(ctx)).filter((t) => t.tenantId === ctx.tenantId && t.connectionId === connectionId).map((t) => t.id));
  }

  async deactivateRepos(ctx: TenantContext, connectionId: string, fullNames: string[]): Promise<string[]> {
    const names = new Set(fullNames.map((n) => n.toLowerCase()));
    return this.deactivate(
      ctx,
      (await this.targets.list(ctx)).filter((t) => t.tenantId === ctx.tenantId && t.connectionId === connectionId && names.has(t.ref.toLowerCase())).map((t) => t.id),
    );
  }
}
