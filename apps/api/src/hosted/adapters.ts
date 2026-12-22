/**
 * WP-98 adapters between the Wave 13 modules and what the API routes need. Each one works around an open
 * contract-change request (see the PR) and is replaced once the contract lands.
 */
import type {
  AuditLog,
  GitConnectionStore,
  Invite,
  Logger,
  Membership,
  ProviderProfile,
  Region,
  TenantContext,
  TenantId,
  User,
  WorkspaceRole,
} from '@cvecatcher/contracts';
import type { GitHubInstallationLocator } from '@cvecatcher/platform-core';
import type { AccountsPort } from '../auth/ports.js';

/**
 * @deprecated The old per-tenant SecretStore list of deactivated targets. WP-101 replaced it with
 * `Target.active` (TargetRepositoryRepoTargets) and migrates leftovers once at start-up; WP-104 removed the
 * SecretListRepoTargetStore that read it. Kept as a name only, for the start-up migration and its tests.
 */
export { LEGACY_DEACTIVATED_TARGETS_SECRET as DEACTIVATED_TARGETS_SECRET } from '../routes/repos.js';

/**
 * The accounts store, plus what a new workspace starts with (its products, its default team). Sign-up creates the
 * workspace inside routes/auth.ts and routes/workspaces.ts, so the hook sits on the store. A failure is logged and does
 * not fail the sign-up: the worker's hourly maintenance run grants what is missing.
 */
export class WorkspaceSetupAccounts implements AccountsPort {
  constructor(
    private readonly inner: AccountsPort,
    private readonly grantProducts: (tenantId: TenantId) => Promise<unknown>,
    private readonly logger: Logger,
    /** Seeds the workspace's default team ("Everyone"). A failure is logged; the worker's maintenance run backfills it. */
    private readonly seedDefaultTeam?: (tenantId: TenantId) => Promise<unknown>,
  ) {}

  async createWorkspace(input: { name: string; ownerId: string; region: Region }, now: string): Promise<{ tenantId: TenantId }> {
    const r = await this.inner.createWorkspace(input, now);
    try {
      await this.grantProducts(r.tenantId);
    } catch (e) {
      this.logger.error('products not granted to a new workspace', { tenant_id: r.tenantId, error: e instanceof Error ? e.name : 'unknown' });
    }
    if (this.seedDefaultTeam) {
      try {
        await this.seedDefaultTeam(r.tenantId);
      } catch (e) {
        this.logger.error('default team not created for a new workspace', { tenant_id: r.tenantId, error: e instanceof Error ? e.name : 'unknown' });
      }
    }
    return r;
  }

  signIn(profile: ProviderProfile, now: string): Promise<{ user: User; created: boolean }> { return this.inner.signIn(profile, now); }
  getUser(userId: string): Promise<User | null> { return this.inner.getUser(userId); }
  identities(userId: string) { return this.inner.identities(userId); }
  memberships(userId: string): Promise<Membership[]> { return this.inner.memberships(userId); }
  members(tenantId: TenantId): Promise<Membership[]> { return this.inner.members(tenantId); }
  membership(tenantId: TenantId, userId: string): Promise<Membership | null> { return this.inner.membership(tenantId, userId); }
  setRole(tenantId: TenantId, userId: string, role: WorkspaceRole): Promise<void> { return this.inner.setRole(tenantId, userId, role); }
  removeMember(tenantId: TenantId, userId: string): Promise<void> { return this.inner.removeMember(tenantId, userId); }
  createInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<Invite> { return this.inner.createInvite(invite); }
  issueInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<{ invite: Invite; token: string }> { return this.inner.issueInvite(invite); }
  invites(tenantId: TenantId): Promise<Invite[]> { return this.inner.invites(tenantId); }
  getInvite(inviteId: string): Promise<Invite | null> { return this.inner.getInvite(inviteId); }
  acceptInvite(inviteId: string, userId: string, now: string, token?: string): Promise<Membership> { return this.inner.acceptInvite(inviteId, userId, now, token); }
  eraseUser(userId: string): Promise<void> { return this.inner.eraseUser(userId); }
}

/**
 * GitHubAppClient finds a tenant's installation through this locator; in the hosted product installations are the
 * tenant's GitHub App connections. Several installations: the first by id (GitHubHostClient binds per connection for
 * listRepos; the App client's own calls need the contract's per-target binding, WP-90).
 */
export class ConnectionInstallationLocator implements GitHubInstallationLocator {
  constructor(
    private readonly connections: Pick<GitConnectionStore, 'list'>,
    private readonly contextFor: (tenantId: TenantId) => TenantContext,
  ) {}

  async installationId(tenantId: TenantId): Promise<string | null> {
    const apps = (await this.connections.list(this.contextFor(tenantId))).filter((c) => c.provider === 'github' && c.auth === 'app' && !c.host);
    apps.sort((a, b) => a.id.localeCompare(b.id));
    return apps[0]?.account ?? null;
  }
}

/**
 * Out-of-scope workaround (see the PR's "Out-of-scope findings"): the hosted sign-in routes audit public mutations
 * (magic-link request, refresh, logout) with the human actor ref "anonymous", which PgAuditLog rejects (human actors
 * must be personal_refs ids), so those routes answer 500 against the real audit log. Recorded here as a system actor
 * "anonymous" (nobody is identified, which is what the event means). Remove once auth/session-auth.ts and
 * auth/hosted.ts write a system actor themselves.
 */
export class AnonymousActorAuditLog implements AuditLog {
  constructor(private readonly inner: AuditLog) {}
  append(e: Parameters<AuditLog['append']>[0]): ReturnType<AuditLog['append']> {
    const anonymous = e.actor.type === 'human' && e.actor.ref === 'anonymous';
    return this.inner.append(anonymous ? { ...e, actor: { type: 'system', ref: 'anonymous' } } : e);
  }
  list(...a: Parameters<AuditLog['list']>): ReturnType<AuditLog['list']> {
    return this.inner.list(...a);
  }
  verify(...a: Parameters<AuditLog['verify']>): ReturnType<AuditLog['verify']> {
    return this.inner.verify(...a);
  }
}
