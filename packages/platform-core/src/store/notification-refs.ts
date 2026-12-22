import type { MessageRef, NotificationRefRepository, NotifierKey, TenantContext } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

/**
 * Postgres NotificationRefRepository: one MessageRef per (finding, provider), so notifiers can
 * update their message in place. Runs through db.withTenant (RLS).
 */
export class PgNotificationRefRepository implements NotificationRefRepository {
  constructor(private readonly db: Db) {}

  async get(ctx: TenantContext, findingId: string, provider: NotifierKey): Promise<MessageRef | null> {
    const { rows } = await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query<{ ref: unknown }>(
        `SELECT ref FROM notification_refs WHERE tenant_id = $1 AND finding_id = $2 AND provider = $3`,
        [ctx.tenantId, findingId, provider],
      ),
    );
    const ref = rows[0]?.ref;
    if (ref === undefined) return null;
    return (typeof ref === 'string' ? JSON.parse(ref) : ref) as MessageRef;
  }

  async put(ctx: TenantContext, findingId: string, ref: MessageRef): Promise<void> {
    if (!ref.provider) throw new RangeError('ref.provider required');
    await this.db.withTenant(ctx.tenantId, (sql) =>
      sql.query(
        `INSERT INTO notification_refs (tenant_id, finding_id, provider, ref) VALUES ($1, $2, $3, $4::jsonb)
         ON CONFLICT (tenant_id, finding_id, provider) DO UPDATE SET ref = EXCLUDED.ref`,
        [ctx.tenantId, findingId, ref.provider, JSON.stringify(ref)],
      ),
    );
  }
}
