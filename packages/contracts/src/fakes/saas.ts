/**
 * contracts v0.8: in-memory fakes for the Wave 13 interfaces (saas.ts). Deterministic: ids are counters, no clock reads.
 */
import type { Region, Target, TenantId } from '../domain.js';
import type { TenantContext } from '../interfaces.js';
import {
  FEATURE_FLAGS, LimitError,
  type EventSink, type FeatureFlagKey, type FeatureFlags, type ProductEvent, type EmailConsentState, type EmailConsentStore,
  type AccountsStore, type CommitStatus, type EmailMessage, type GitConnection, type GitHostClient,
  type GitConnectionStore, type GitHostRegistry, type GitProviderKey, type Identity, type Invite, type Mailer, type Membership, type LimitGuard,
  type LimitedResource, type WorkspaceLimits, type ProviderProfile, type RemoteRepo, type SessionClaims, type SessionIssuer,
  type Suppression, type TriageStore, type User, type WorkspaceRole,
} from '../saas.js';

export class FakeAccountsStore implements AccountsStore {
  readonly users = new Map<string, User>();
  readonly identitiesList: Identity[] = [];
  readonly membershipsList: Membership[] = [];
  readonly invites = new Map<string, Invite>();
  private seq = 0;
  private next(prefix: string): string { return `${prefix}_${++this.seq}`; }

  async signIn(p: ProviderProfile, now: string): Promise<{ user: User; created: boolean }> {
    const known = this.identitiesList.find((i) => i.provider === p.provider && i.subject === p.subject && i.host === p.host);
    if (known) return { user: this.users.get(known.userId)!, created: false };
    const byEmail = p.emailVerified ? [...this.users.values()].find((u) => u.emailVerifiedAt && u.email === p.email.toLowerCase()) : undefined;
    const user = byEmail ?? { id: this.next('usr'), email: p.email.toLowerCase(), displayName: p.displayName, createdAt: now, ...(p.emailVerified ? { emailVerifiedAt: now } : {}) };
    this.users.set(user.id, user);
    this.identitiesList.push({ userId: user.id, provider: p.provider, subject: p.subject, ...(p.host ? { host: p.host } : {}), linkedAt: now });
    return { user, created: !byEmail };
  }
  async getUser(id: string) { return this.users.get(id) ?? null; }
  async identities(userId: string) { return this.identitiesList.filter((i) => i.userId === userId); }
  async memberships(userId: string) { return this.membershipsList.filter((m) => m.userId === userId); }
  async members(tenantId: TenantId) { return this.membershipsList.filter((m) => m.tenantId === tenantId); }
  async createWorkspace(input: { name: string; ownerId: string; region: Region }, now: string) {
    const tenantId = this.next('ten') as TenantId;
    this.membershipsList.push({ tenantId, userId: input.ownerId, role: 'owner', joinedAt: now });
    return { tenantId };
  }
  async setRole(tenantId: TenantId, userId: string, role: WorkspaceRole) {
    const m = this.membershipsList.find((x) => x.tenantId === tenantId && x.userId === userId);
    if (!m) throw new Error('not a member');
    m.role = role;
  }
  async removeMember(tenantId: TenantId, userId: string) {
    const i = this.membershipsList.findIndex((x) => x.tenantId === tenantId && x.userId === userId);
    if (i >= 0) this.membershipsList.splice(i, 1);
  }
  async createInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>) {
    const full: Invite = { ...invite, id: this.next('inv') };
    this.invites.set(full.id, full);
    return full;
  }
  async acceptInvite(inviteId: string, userId: string, now: string) {
    const inv = this.invites.get(inviteId);
    if (!inv || inv.acceptedAt || inv.expiresAt < now) throw new Error('invite not valid');
    inv.acceptedAt = now;
    const m: Membership = { tenantId: inv.tenantId, userId, role: inv.role, joinedAt: now };
    this.membershipsList.push(m);
    return m;
  }
  async eraseUser(userId: string) {
    for (let i = this.identitiesList.length - 1; i >= 0; i--) if (this.identitiesList[i]!.userId === userId) this.identitiesList.splice(i, 1);
    for (let i = this.membershipsList.length - 1; i >= 0; i--) if (this.membershipsList[i]!.userId === userId) this.membershipsList.splice(i, 1);
    const u = this.users.get(userId);
    if (u) this.users.set(userId, { ...u, email: `erased+${userId}@invalid`, displayName: 'Erased user' });
  }
}

/** Not a real signature: tokens are base64 JSON. Only for tests. */
export class FakeSessionIssuer implements SessionIssuer {
  constructor(private readonly ttlSeconds = 3600) {}
  async issue(c: Omit<SessionClaims, 'iat' | 'exp'>, now: number) {
    return Buffer.from(JSON.stringify({ ...c, iat: now, exp: now + this.ttlSeconds })).toString('base64url');
  }
  async verify(token: string, now: number) {
    try {
      const c = JSON.parse(Buffer.from(token, 'base64url').toString('utf8')) as SessionClaims;
      return c.exp > now ? c : null;
    } catch { return null; }
  }
}

export class FakeGitHostClient implements GitHostClient {
  readonly files = new Map<string, string>(); // "repo@ref:path" or "repo:path"
  readonly repos: RemoteRepo[] = [];
  readonly opened: { repo: string; base: string; head: string; title: string }[] = [];
  status: CommitStatus = { state: 'none', checks: [] };
  constructor(readonly key: GitProviderKey = 'github') {}
  async readFile(_ctx: TenantContext, repo: string, path: string, ref?: string) {
    return this.files.get(`${repo}@${ref}:${path}`) ?? this.files.get(`${repo}:${path}`) ?? null;
  }
  async checkout(): Promise<{ path: string; cleanup(): Promise<void> }> { throw new Error('FakeGitHostClient.checkout: not supported'); }
  async listRepos(_ctx: TenantContext, c: GitConnection) {
    return this.repos.filter((r) => r.provider === c.provider).sort((a, b) => (a.fullName < b.fullName ? -1 : a.fullName > b.fullName ? 1 : 0));
  }
  async listRepoTeams() { return []; }
  async openPullRequest(_ctx: TenantContext, repo: string, pr: { base: string; head: string; title: string; body: string }) {
    this.opened.push({ repo, base: pr.base, head: pr.head, title: pr.title });
    return { number: this.opened.length, url: `https://example.invalid/${repo}/pull/${this.opened.length}` };
  }
  async commitStatus() { return this.status; }
}

export class FakeGitHostRegistry implements GitHostRegistry {
  constructor(private readonly clients: Partial<Record<GitProviderKey, GitHostClient>> = {}) {}
  forProvider(p: GitProviderKey): GitHostClient {
    const c = this.clients[p];
    if (!c) throw new Error(`no fake GitHostClient for ${p}`);
    return c;
  }
  forTarget(t: Pick<Target, 'provider' | 'host' | 'connectionId'>) { return this.forProvider(t.provider ?? 'github'); }
}

/** Limits for tests only: small enough to hit. */
export const FAKE_LIMITS: WorkspaceLimits = {
  privateRepos: 5, publicRepos: 20, members: 3, rescanIntervalMinutes: 1440, entitlements: ['detect', 'watch', 'fix', 'comply'],
  slack: true, sso: true, autoFix: true, packagesPerScan: 10_000, historyDays: 90,
};

export class FakeLimitGuard implements LimitGuard {
  readonly perTenant = new Map<TenantId, Partial<WorkspaceLimits>>();
  readonly usage = new Map<string, number>(); // `${tenant}|${resource}`
  async limits(tenantId: TenantId) { return { ...FAKE_LIMITS, ...this.perTenant.get(tenantId) }; }
  async assertCanAdd(tenantId: TenantId, resource: LimitedResource, n: number) {
    const max = (await this.limits(tenantId))[resource];
    const used = this.usage.get(`${tenantId}|${resource}`) ?? 0;
    // n = 0 never throws, even when a lowered limit left usage over it.
    if (n > 0 && max !== null && used + n > max) throw new LimitError(resource, max);
  }
}

export class FakeMailer implements Mailer {
  readonly key = 'fake' as const;
  readonly sent: EmailMessage[] = [];
  async send(m: EmailMessage) {
    const dup = this.sent.findIndex((x) => x.idempotencyKey === m.idempotencyKey);
    if (dup < 0) this.sent.push(m);
    return { messageId: `msg_${dup < 0 ? this.sent.length : dup + 1}` };
  }
}

export class FakeTriageStore implements TriageStore {
  readonly active = new Map<string, Suppression>();
  readonly assignments = new Map<string, { teamId?: string; userId?: string }>();
  async suppress(_ctx: TenantContext, id: string, s: Suppression) { this.active.set(id, s); }
  async unsuppress(_ctx: TenantContext, id: string) { this.active.delete(id); }
  async assign(_ctx: TenantContext, id: string, a: { teamId?: string; userId?: string }) { this.assignments.set(id, a); }
  async suppressions(_ctx: TenantContext, ids: string[], now: string) {
    const out = new Map<string, Suppression>();
    for (const id of ids) {
      const s = this.active.get(id);
      if (!s) continue;
      if (s.kind === 'snooze' && s.until && s.until <= now) continue;
      out.set(id, s);
    }
    return out;
  }
}

export class FakeGitConnectionStore implements GitConnectionStore {
  readonly rows: GitConnection[] = [];
  private seq = 0;
  async create(ctx: TenantContext, c: Omit<GitConnection, 'id' | 'createdAt' | 'tenantId'>, now: string) {
    const row: GitConnection = { ...c, id: `conn_${++this.seq}`, tenantId: ctx.tenantId, createdAt: now };
    this.rows.push(row);
    return row;
  }
  async list(ctx: TenantContext) { return this.rows.filter((r) => r.tenantId === ctx.tenantId); }
  async get(ctx: TenantContext, id: string) { return this.rows.find((r) => r.tenantId === ctx.tenantId && r.id === id) ?? null; }
  async remove(ctx: TenantContext, id: string) {
    const i = this.rows.findIndex((r) => r.tenantId === ctx.tenantId && r.id === id);
    if (i >= 0) this.rows.splice(i, 1);
  }
  async routeByAccount(provider: GitProviderKey, account: string, host?: string) {
    const norm = (h?: string) => (h ?? '').replace(/\/+$/, '').toLowerCase();
    const rs = this.rows.filter((x) => x.provider === provider && x.account === account && norm(x.host) === norm(host));
    // Same as PgGitConnectionStore: an account connected by two workspaces cannot be routed (WP-101 finding C).
    return rs.length === 1 ? { tenantId: rs[0]!.tenantId, connectionId: rs[0]!.id } : null;
  }
}

/** Everything off except the digest, so a test switches on what it needs. */
export class FakeFeatureFlags implements FeatureFlags {
  readonly global = new Map<FeatureFlagKey, boolean>();
  readonly perTenant = new Map<string, boolean>();
  constructor(readonly defaults: Partial<Record<FeatureFlagKey, boolean>> = { 'email-digest': true }) {}
  async isEnabled(flag: FeatureFlagKey, tenantId?: TenantId) {
    const t = tenantId ? this.perTenant.get(`${tenantId}|${flag}`) : undefined;
    return t ?? this.global.get(flag) ?? this.defaults[flag] ?? false;
  }
  async snapshot(tenantId?: TenantId) {
    const out = {} as Record<FeatureFlagKey, boolean>;
    for (const f of FEATURE_FLAGS) out[f] = await this.isEnabled(f, tenantId);
    return out;
  }
  async setGlobal(flag: FeatureFlagKey, enabled: boolean) { this.global.set(flag, enabled); }
  async setForTenant(flag: FeatureFlagKey, tenantId: TenantId, enabled: boolean | null) {
    if (enabled === null) this.perTenant.delete(`${tenantId}|${flag}`); else this.perTenant.set(`${tenantId}|${flag}`, enabled);
  }
}

export class FakeEventSink implements EventSink {
  readonly events: ProductEvent[] = [];
  async record(e: ProductEvent) { this.events.push(e); }
}

/** In-memory e-mail consent (same rules as packages/accounts PgEmailConsentStore). */
export class FakeEmailConsentStore implements EmailConsentStore {
  readonly states = new Map<string, EmailConsentState>();
  async get(userId: string) { const s = this.states.get(userId); return s ? { ...s } : null; }
  async optIn(userId: string, at: string) { this.states.set(userId, { optedInAt: at }); }
  async optOut(userId: string, at: string) {
    const s = this.states.get(userId);
    if (s?.optedOutAt && !s.optedInAt) return; // keep the first opt-out time
    this.states.set(userId, { optedOutAt: at });
  }
}
