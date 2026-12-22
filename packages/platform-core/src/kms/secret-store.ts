import type { Kms, SecretStore, TenantId } from '@cvecatcher/contracts';
import type { Db } from '../runtime/index.js';

/** AAD for a secret value; binds the ciphertext to its name so rows cannot be swapped. */
export function secretAad(name: string): string {
  return `secret:${name}`;
}

/** SecretStore backed by tenant_secrets; values are Kms-encrypted, the table only ever holds ciphertext. */
export class PgSecretStore implements SecretStore {
  constructor(
    private readonly db: Db,
    private readonly kms: Kms,
  ) {}

  async get(tenantId: TenantId, name: string): Promise<string | null> {
    assertName(name);
    const res = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ ciphertext: Uint8Array }>(`SELECT ciphertext FROM tenant_secrets WHERE tenant_id = $1 AND name = $2`, [tenantId, name]),
    );
    const row = res.rows[0];
    if (!row) return null;
    const plain = await this.kms.decrypt(tenantId, new Uint8Array(row.ciphertext), secretAad(name));
    return new TextDecoder('utf-8', { fatal: true }).decode(plain);
  }

  async put(tenantId: TenantId, name: string, value: string): Promise<void> {
    assertName(name);
    const ciphertext = await this.kms.encrypt(tenantId, new TextEncoder().encode(value), secretAad(name));
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(
        `INSERT INTO tenant_secrets (tenant_id, name, ciphertext) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id, name) DO UPDATE SET ciphertext = EXCLUDED.ciphertext, updated_at = now()`,
        [tenantId, name, ciphertext],
      ),
    );
  }

  /** SecretStore.delete (optional in the contract): removes a secret (e.g. uninstalling an integration). */
  async delete(tenantId: TenantId, name: string): Promise<boolean> {
    assertName(name);
    const res = await this.db.withTenant(tenantId, (sql) =>
      sql.query(`DELETE FROM tenant_secrets WHERE tenant_id = $1 AND name = $2 RETURNING name`, [tenantId, name]),
    );
    return res.rows.length > 0;
  }
}

function assertName(name: string): void {
  if (typeof name !== 'string' || name === '') throw new Error('secret name required');
}
