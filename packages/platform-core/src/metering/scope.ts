/**
 * Usage scope: who (tenant, product) the current async call chain works for. The activity interceptor sets it, so
 * shared clients (HTTP, AI, checkouts) can attribute usage without threading a tenant through every signature.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { UsageRecord } from '@cvecatcher/contracts';

export interface UsageScope {
  tenantId: UsageRecord['tenantId'];
  product: UsageRecord['product'];
}

export const PLATFORM_SCOPE: Readonly<UsageScope> = Object.freeze({ tenantId: 'platform', product: 'platform' });

const storage = new AsyncLocalStorage<UsageScope>();

export function runWithUsageScope<T>(scope: UsageScope, fn: () => T): T {
  return storage.run({ tenantId: scope.tenantId, product: scope.product }, fn);
}

/** The scope of the current call chain; platform-wide when none is set. */
export function currentUsageScope(): UsageScope {
  return storage.getStore() ?? PLATFORM_SCOPE;
}
