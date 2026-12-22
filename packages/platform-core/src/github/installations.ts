import type { GitConnectionStore, SecretStore, TenantContext, TenantId } from '@cvecatcher/contracts';

/** Maps a tenant to its GitHub App installation id. */
export interface GitHubInstallationLocator {
  installationId(tenantId: TenantId): Promise<string | null>;
}

/** Fixed map (config file / tests). */
export class StaticInstallationLocator implements GitHubInstallationLocator {
  constructor(private readonly byTenant: Record<TenantId, string>) {}
  async installationId(tenantId: TenantId): Promise<string | null> {
    return this.byTenant[tenantId] ?? null;
  }
}

/** Secret name under which the tenant's installation id is stored. */
export const GITHUB_INSTALLATION_SECRET = 'github.installation_id';

/** Reads the installation id from the tenant's SecretStore (stored when the App is installed). */
export class SecretStoreInstallationLocator implements GitHubInstallationLocator {
  constructor(private readonly secrets: SecretStore) {}
  installationId(tenantId: TenantId): Promise<string | null> {
    return this.secrets.get(tenantId, GITHUB_INSTALLATION_SECRET);
  }
}

/**
 * WP-141 (root cause of the stopped hosted scan): in the hosted product a workspace's GitHub App installation is a git
 * connection (`provider: 'github'`, `auth: 'app'`, `account` = installation id) created by the API's connect flow; no
 * `github.installation_id` secret is written. Several installations: the first by connection id, as the API's
 * ConnectionInstallationLocator does. Self-managed GitHub (a `host`) is not this App's.
 */
export class GitConnectionInstallationLocator implements GitHubInstallationLocator {
  constructor(
    private readonly connections: Pick<GitConnectionStore, 'list'>,
    private readonly contextFor: (tenantId: TenantId) => TenantContext,
  ) {}

  async installationId(tenantId: TenantId): Promise<string | null> {
    const apps = (await this.connections.list(this.contextFor(tenantId)))
      .filter((c) => c.provider === 'github' && c.auth === 'app' && !c.host && /^\d+$/.test(c.account))
      .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    return apps[0]?.account ?? null;
  }
}

/** The first locator that knows the tenant's installation (hosted: git connections, then the self-hosted secret). */
export class FirstInstallationLocator implements GitHubInstallationLocator {
  constructor(private readonly locators: readonly GitHubInstallationLocator[]) {}
  async installationId(tenantId: TenantId): Promise<string | null> {
    for (const l of this.locators) {
      const id = await l.installationId(tenantId);
      if (id) return id;
    }
    return null;
  }
}
