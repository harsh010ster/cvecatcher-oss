/** LimitGuard over the stores that own the counted things, plus the products a new workspace starts with. */
import {
  LimitError,
  type AccountsStore, type EntitlementService, type LimitedResource, type LimitGuard, type TargetRepository, type TenantContext, type TenantId, type WorkspaceLimits,
} from '@cvecatcher/contracts';

export interface LimitsServiceOptions {
  limits: WorkspaceLimits;
  targets: Pick<TargetRepository, 'list'>;
  accounts: Pick<AccountsStore, 'members'>;
  contextFor(tenantId: TenantId): TenantContext;
  entitlements: Pick<EntitlementService, 'list' | 'grant'>;
}

export class LimitsService implements LimitGuard {
  constructor(private readonly o: LimitsServiceOptions) {}

  async limits(_tenantId: TenantId): Promise<WorkspaceLimits> {
    return { ...this.o.limits, entitlements: [...this.o.limits.entitlements] };
  }

  async assertCanAdd(tenantId: TenantId, resource: LimitedResource, n: number): Promise<void> {
    if (!Number.isInteger(n) || n < 0) throw new RangeError('n must be a non-negative integer');
    const max = this.o.limits[resource];
    if (max === null || n === 0) return;
    if ((await this.used(tenantId, resource)) + n > max) throw new LimitError(resource, max);
  }

  /** A repository of unknown visibility counts as private until its Git host has been asked. */
  private async used(tenantId: TenantId, resource: LimitedResource): Promise<number> {
    if (resource === 'members') return (await this.o.accounts.members(tenantId)).length;
    const repos = (await this.o.targets.list(this.o.contextFor(tenantId))).filter((t) => t.tenantId === tenantId && t.kind === 'repo');
    return repos.filter((t) => (t.private === false) === (resource === 'publicRepos')).length;
  }

  /** Grants a workspace the installation's products it does not have yet. Never takes one away. */
  async grantProducts(tenantId: TenantId): Promise<void> {
    const have = new Set((await this.o.entitlements.list(tenantId)).map((e) => e.product));
    for (const product of this.o.limits.entitlements) if (!have.has(product)) await this.o.entitlements.grant(tenantId, { product });
  }
}
