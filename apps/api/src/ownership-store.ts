/**
 * Where the tenant's ownership.yaml text lives once uploaded through the API.
 * TODO(contract-change): there is no tenant-config table in the contracts; this stores the YAML in the tenant's
 * SecretStore (KMS-encrypted, RLS) under a fixed name. Ask for a `TenantConfigStore` (or an ownership_config table
 * owned by packages/ownership) so the worker can read the same document without touching secrets.
 */
import type { SecretStore, TenantId } from '@cvecatcher/contracts';

export const OWNERSHIP_YAML_SECRET_NAME = 'ownership.yaml';

export interface OwnershipDocumentStore {
  get(tenantId: TenantId): Promise<string | null>;
  put(tenantId: TenantId, yamlText: string): Promise<void>;
}

export class SecretStoreOwnershipDocumentStore implements OwnershipDocumentStore {
  constructor(private readonly secrets: SecretStore) {}
  get(tenantId: TenantId): Promise<string | null> {
    return this.secrets.get(tenantId, OWNERSHIP_YAML_SECRET_NAME);
  }
  put(tenantId: TenantId, yamlText: string): Promise<void> {
    return this.secrets.put(tenantId, OWNERSHIP_YAML_SECRET_NAME, yamlText);
  }
}
