/**
 * Where ownership.yaml comes from, and how GitHub team handles map to cvecatcher team ids.
 */
import type { Clock, GitHubClient, Target, TenantContext } from '@cvecatcher/contracts';
import { loadOwnershipConfig, normalizeGithubTeam, type OwnershipConfig } from './config.js';

/** Supplies the tenant's ownership config for a target; null = none configured. */
export type OwnershipConfigProvider = (ctx: TenantContext, target: Target) => Promise<OwnershipConfig | null>;

/** A fixed config (e.g. loaded at worker start-up, or in tests). */
export function staticConfigProvider(config: OwnershipConfig | null): OwnershipConfigProvider {
  return async () => config;
}

const systemClock: Clock = { now: () => new Date() };

/** Small TTL cache keyed per tenant. Failed loads are not cached. */
export class TtlCache<V> {
  private readonly entries = new Map<string, { at: number; value: Promise<V> }>();
  constructor(private readonly ttlMs: number, private readonly clock: Clock = systemClock) {}
  get(key: string, load: () => Promise<V>): Promise<V> {
    const now = this.clock.now().getTime();
    const hit = this.entries.get(key);
    if (hit && this.ttlMs > 0 && now - hit.at < this.ttlMs) return hit.value;
    const value = load();
    this.entries.set(key, { at: now, value });
    value.catch(() => {
      if (this.entries.get(key)?.value === value) this.entries.delete(key);
    });
    return value;
  }
  clear(): void {
    this.entries.clear();
  }
}

export interface RepoConfigProviderOptions {
  github: GitHubClient;
  /** Repo holding ownership.yaml, "owner/name". */
  repo: string;
  path?: string;
  ref?: string;
  clock?: Clock;
  /** Default 5 minutes; 0 disables caching. */
  cacheTtlMs?: number;
}

/**
 * Reads ownership.yaml from a config repository through GitHubClient.readFile.
 * A missing file yields null; an invalid file throws OwnershipConfigError (do not silently mis-route).
 */
export function repoConfigProvider(opts: RepoConfigProviderOptions): OwnershipConfigProvider & { clearCache(): void } {
  const path = opts.path ?? 'ownership.yaml';
  const cache = new TtlCache<OwnershipConfig | null>(opts.cacheTtlMs ?? 300_000, opts.clock);
  const provider = (ctx: TenantContext) =>
    cache.get(`${ctx.tenantId}\0${opts.repo}\0${path}\0${opts.ref ?? ''}`, async () => {
      const text = await opts.github.readFile(ctx, opts.repo, path, opts.ref);
      return text === null ? null : loadOwnershipConfig(text);
    });
  return Object.assign(provider, { clearCache: () => cache.clear() });
}

/**
 * Maps a GitHub team handle ("@org/slug", "org/slug" or "slug") to a cvecatcher team id:
 * 1. a configured team whose `github_team` equals "org/slug";
 * 2. a configured team whose `github_team` is just "slug" (no org);
 * 3. otherwise the slug itself.
 */
export function mapGithubTeam(handle: string, config: OwnershipConfig | null): string {
  const h = normalizeGithubTeam(handle);
  const slug = h.includes('/') ? h.slice(h.indexOf('/') + 1) : h;
  const teams = config?.teams ?? [];
  const exact = teams.find((t) => t.githubTeam === h);
  if (exact) return exact.id;
  const bySlug = teams.find((t) => t.githubTeam === slug);
  if (bySlug) return bySlug.id;
  return slug;
}

/** True for "@org/team" handles; false for users ("@alice") and emails, which are personal data and never routed to. */
export function isTeamHandle(owner: string): boolean {
  return /^@[^/\s@]+\/[^/\s]+$/.test(owner);
}
