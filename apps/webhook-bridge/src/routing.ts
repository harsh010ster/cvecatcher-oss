import { readFile } from 'node:fs/promises';
import type { Region, TenantId } from '@cvecatcher/contracts';

/**
 * Resolves which tenant an inbound event belongs to. Unknown ids resolve to null and the
 * bridge answers 404 without sending any signal.
 */
export interface TenantRouting {
  tenantForGitHubInstallation(installationId: string): Promise<TenantId | null>;
  tenantForSlackTeam(teamId: string): Promise<TenantId | null>;
  /** All tenants (used for registry events, which are not tenant-addressed). */
  tenants(): Promise<TenantId[]>;
  region(tenantId: TenantId): Promise<Region | null>;
}

/**
 * Config-file format (JSON). Contains no secrets: only public routing ids.
 * {
 *   "tenants": {
 *     "t-acme": { "region": "eu", "githubInstallations": ["12345"], "slackTeams": ["T0123"] }
 *   }
 * }
 */
export interface TenantRoutingConfig {
  tenants: Record<TenantId, { region: Region; githubInstallations?: string[]; slackTeams?: string[] }>;
}

export class ConfigTenantRouting implements TenantRouting {
  private readonly byInstallation = new Map<string, TenantId>();
  private readonly bySlackTeam = new Map<string, TenantId>();

  constructor(private readonly config: TenantRoutingConfig) {
    for (const [tenantId, t] of Object.entries(config.tenants)) {
      if (t.region !== 'eu' && t.region !== 'us') throw new Error(`tenant routing: invalid region for ${tenantId}`);
      for (const id of t.githubInstallations ?? []) add(this.byInstallation, String(id), tenantId, 'GitHub installation');
      for (const id of t.slackTeams ?? []) add(this.bySlackTeam, id, tenantId, 'Slack team');
    }
  }

  static async fromFile(path: string): Promise<ConfigTenantRouting> {
    return new ConfigTenantRouting(JSON.parse(await readFile(path, 'utf8')) as TenantRoutingConfig);
  }

  async tenantForGitHubInstallation(installationId: string) { return this.byInstallation.get(installationId) ?? null; }
  async tenantForSlackTeam(teamId: string) { return this.bySlackTeam.get(teamId) ?? null; }
  async tenants() { return Object.keys(this.config.tenants).sort(); }
  async region(tenantId: TenantId) { return Object.hasOwn(this.config.tenants, tenantId) ? this.config.tenants[tenantId]!.region : null; }

  /** Reverse lookup (tenant -> first installation), usable as a GitHubInstallationLocator. */
  async installationId(tenantId: TenantId): Promise<string | null> {
    if (!Object.hasOwn(this.config.tenants, tenantId)) return null;
    return this.config.tenants[tenantId]!.githubInstallations?.[0] ?? null;
  }
}

function add(map: Map<string, TenantId>, key: string, tenantId: TenantId, what: string) {
  const prev = map.get(key);
  if (prev && prev !== tenantId) throw new Error(`tenant routing: ${what} ${key} is mapped to two tenants`);
  map.set(key, tenantId);
}

/** Finding ids embed their tenant (`finding:{tenant}|...`); never signal a finding of another tenant. */
export function findingBelongsTo(findingId: string, tenantId: TenantId): boolean {
  return findingId.startsWith(`finding:${tenantId}|`) && findingId.length > `finding:${tenantId}|`.length;
}
