/** WP-124 test helpers: an in-memory CheckHistoryStore (same semantics as platform-core's PgCheckHistoryRepository). */
import type { CheckRecord, TenantContext } from '@cvecatcher/contracts';
import type { CheckHistoryStore, CheckStateLike } from '../src/activities/checks.js';

export class InMemoryCheckHistory implements CheckHistoryStore {
  readonly rows = new Map<string, CheckRecord & { state?: CheckStateLike }>();

  async record(ctx: TenantContext, check: CheckRecord & { state?: CheckStateLike }): Promise<void> {
    if (check.tenantId !== ctx.tenantId) throw new Error('check record belongs to a different tenant');
    this.rows.set(`${check.tenantId}\u0000${check.targetId}\u0000${check.checkId}`, structuredClone(check));
  }

  private of(ctx: TenantContext, targetId: string) {
    return [...this.rows.values()]
      .filter((r) => r.tenantId === ctx.tenantId && r.targetId === targetId)
      .sort((a, b) => (a.checkedAt < b.checkedAt ? 1 : a.checkedAt > b.checkedAt ? -1 : a.checkId < b.checkId ? 1 : -1));
  }

  async list(ctx: TenantContext, targetId: string, opts: { limit?: number; before?: string } = {}): Promise<CheckRecord[]> {
    return this.of(ctx, targetId)
      .filter((r) => opts.before === undefined || r.checkedAt < opts.before)
      .slice(0, opts.limit ?? 30)
      .map(({ state: _s, ...r }) => r);
  }

  async latestState(ctx: TenantContext, targetId: string, opts: { excludeCheckId?: string } = {}) {
    const r = this.of(ctx, targetId).find((x) => x.checkId !== opts.excludeCheckId);
    if (!r) return null;
    const { state, ...check } = r;
    return { check, state: state ?? null };
  }

  /** All records, oldest first, for assertions. */
  all(): (CheckRecord & { state?: CheckStateLike })[] {
    return [...this.rows.values()].sort((a, b) => (a.checkedAt < b.checkedAt ? -1 : a.checkedAt > b.checkedAt ? 1 : 0));
  }
}
