import type { ActivityContextFactory, Logger, Region, TenantContext, TenantId, TenantRepository } from '@cvecatcher/contracts';

/** The activity named a tenant this deployment does not know. Not retryable: the tenant must be provisioned first. */
export class UnknownTenantError extends Error {
  constructor(readonly tenantId: TenantId) {
    super(`unknown tenant "${tenantId}"`);
    this.name = 'UnknownTenantError';
  }
}

/** Data residency violation: this worker serves one region and must never act on another region's tenant. */
export class TenantRegionMismatchError extends Error {
  constructor(readonly tenantId: TenantId, readonly tenantRegion: Region, readonly workerRegion: Region) {
    super(`tenant "${tenantId}" is pinned to region ${tenantRegion}; this worker serves ${workerRegion}`);
    this.name = 'TenantRegionMismatchError';
  }
}

export interface ActivityContextFactoryOptions {
  tenants: TenantRepository;
  /** Base logger (a JsonLogger in production); each context gets `child({ tenant_id })`. */
  logger: Logger;
  /** Region this worker serves. When set, tenants pinned elsewhere are refused. */
  region?: Region;
}

/**
 * ActivityContextFactory (contracts): activities only receive serializable tenant ids, this turns one into a
 * TenantContext. The region comes from the TenantRepository (never from the caller). A tenant's region can never
 * change (PgTenantRepository enforces it), so resolved regions are cached for the life of the process.
 */
export function createActivityContextFactory(opts: ActivityContextFactoryOptions): ActivityContextFactory {
  const regions = new Map<TenantId, Region>();
  return async (tenantId: TenantId): Promise<TenantContext> => {
    if (!tenantId) throw new UnknownTenantError(tenantId);
    let region = regions.get(tenantId);
    if (!region) {
      const tenant = await opts.tenants.get(tenantId);
      if (!tenant) throw new UnknownTenantError(tenantId);
      region = tenant.region;
      regions.set(tenantId, region);
    }
    if (opts.region && region !== opts.region) throw new TenantRegionMismatchError(tenantId, region, opts.region);
    return { tenantId, region, logger: opts.logger.child({ tenant_id: tenantId }) };
  };
}

/** Error types Temporal must not retry (pass to activity retry policies / ApplicationFailure mapping). */
export const NON_RETRYABLE_CONTEXT_ERRORS = ['UnknownTenantError', 'TenantRegionMismatchError'] as const;
