import type { ProductEvent, ProductEventName, TenantId } from '@cvecatcher/contracts';
import { actorHasher } from '../src/index.js';

export const PEPPER = 'test-pepper-test-pepper-test-pepper-0123';
export const hash = actorHasher(PEPPER);
export const NOW = '2026-11-30T12:00:00.000Z';

export const ev = (name: ProductEventName, tenantId: TenantId, at: string, props?: ProductEvent['props'], user?: string): ProductEvent => ({
  name, tenantId, at, ...(user ? { actor: hash(user) } : {}), ...(props ? { props } : {}),
});

/** ISO time `days` before NOW (fractional days allowed). */
export const ago = (days: number) => new Date(Date.parse(NOW) - days * 86_400_000).toISOString();
