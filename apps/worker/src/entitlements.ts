import type { Entitlement, Product } from '@cvecatcher/contracts';

/** Products that ship Temporal workflows/activities in this worker. comply/vendor have none (yet). */
export type WorkerProduct = Extract<Product, 'detect' | 'watch' | 'fix'>;
export const WORKER_PRODUCTS: readonly WorkerProduct[] = ['detect', 'watch', 'fix'];

/**
 * Which product workers this process registers, from the tenant's entitlements (VC_ENTITLEMENTS in shape A).
 * - detect is always on (the platform's free tier).
 * - An entitlement whose expiresAt is at or before `now` does not count (same rule as PgEntitlementService.has).
 * - Output is in WORKER_PRODUCTS order, so the worker plan is deterministic.
 * Granting a product later means a restart (Helm upgrade changes VC_ENTITLEMENTS -> pods roll); the lifecycle
 * workflow independently re-checks entitlements at workflow time through PlatformActivities.hasEntitlement.
 */
export function activeProducts(entitlements: readonly Entitlement[], now: Date): WorkerProduct[] {
  const held = new Set<Product>(['detect']);
  for (const e of entitlements) {
    if (e.expiresAt !== undefined && !(Date.parse(e.expiresAt) > now.getTime())) continue;
    held.add(e.product);
  }
  return WORKER_PRODUCTS.filter((p) => held.has(p));
}
