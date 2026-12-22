/**
 * Postgres AccountsStore.
 *
 * signIn(): identity first (provider + host + subject), then link to the user with the same VERIFIED email (only
 * when the provider verified it too), else create a user. An unverified email never links to an existing user.
 *
 * Access paths (see migrations/accounts_0001_accounts.sql):
 * - users / identities / sessions: db.withPublic (vc_app, global tables, no tenant).
 * - memberships / invites of one workspace: db.withTenant(tenantId) (RLS).
 * - a person's memberships across workspaces: db.withPublic + transaction-local app.user_id (RLS policy key).
 * - one invite by id (accept): app.invite_id; invites to one email (erasure): app.email_hash.
 * - the tenant row: platform-core's TenantRepository (sign-up creates the workspace on the Free plan).
 */
import { randomBytes } from 'node:crypto';
import {
  DEFAULT_RETENTION,
  type AccountsStore,
  type Clock,
  type Identity,
  type Invite,
  type LoginProviderKey,
  type Membership,
  type ProviderProfile,
  type Region,
  type TenantId,
  type TenantRepository,
  type User,
  type WorkspaceRole,
} from '@cvecatcher/contracts';
import type { Db, Sql } from '@cvecatcher/platform-core';
import { emailHash, normaliseEmail, randomId, randomToken, safeEqual, sha256 } from './crypto.js';
import { AccountsError, requireIso, toIso } from './errors.js';
import type { SessionRevoker, SessionStore } from './session-store.js';

export const WORKSPACE_ROLES: readonly WorkspaceRole[] = ['owner', 'admin', 'member', 'viewer'];
const REGIONS: readonly Region[] = ['eu', 'us'];
const MAX_NAME = 200;

export function isWorkspaceRole(v: unknown): v is WorkspaceRole {
  return typeof v === 'string' && (WORKSPACE_ROLES as readonly string[]).includes(v);
}

export interface PgAccountsStoreOptions {
  db: Db;
  /** Creates the tenant row for a new workspace (platform-core PgTenantRepository). */
  tenants: TenantRepository;
  /** Revokes sessions on role change, removal and erasure. Strongly recommended; the API wires it. */
  sessions?: SessionRevoker & Partial<Pick<SessionStore, 'eraseUser'>>;
  clock?: Clock;
  /** New tenant ids; default "t-" + 20 random hex chars. */
  newTenantId?: () => TenantId;
  /** Who may create an account (lower-cased address). Absent: everyone. An open invitation always lets its address in. */
  maySignUp?(email: string): boolean;
}

interface UserRow {
  id: string;
  email: string | null;
  display_name: string;
  created_at: unknown;
  email_verified_at: unknown;
  erased_at: unknown;
}

interface InviteRow {
  id: string;
  tenant_id: string;
  email: string | null;
  email_hash: string;
  role: WorkspaceRole;
  invited_by: string;
  token_hash: string | null;
  created_at: unknown;
  expires_at: unknown;
  accepted_at: unknown;
}

const USER_COLS = 'id, email, display_name, created_at, email_verified_at, erased_at';
const INVITE_COLS = 'id, tenant_id, email, email_hash, role, invited_by, token_hash, created_at, expires_at, accepted_at';

/** Stores the host's login, account age and verified addresses (hashed) on the identity. */
async function refreshIdentity(sql: Sql, profile: ProviderProfile, host: string): Promise<void> {
  const verified = new Set<string>();
  for (const e of [...(profile.verifiedEmails ?? []), ...(profile.emailVerified ? [profile.email] : [])]) {
    const n = normaliseEmail(e);
    if (n) verified.add(emailHash(n));
  }
  const created = profile.accountCreatedAt && !Number.isNaN(Date.parse(profile.accountCreatedAt)) ? new Date(profile.accountCreatedAt).toISOString() : null;
  await sql.query(
    `UPDATE identities SET login = $4, account_created_at = $5::timestamptz, verified_email_hashes = $6::text[]
     WHERE provider = $1 AND host = $2 AND subject = $3`,
    [profile.provider, host, profile.subject, profile.login?.slice(0, 100) || null, created, [...verified].sort()],
  );
}

function hydrateUser(r: UserRow): User {
  return {
    id: r.id,
    // Erased users keep their row (ids are referenced from audit trails) but no personal data.
    email: r.email ?? `erased+${r.id}@invalid`,
    displayName: r.display_name,
    createdAt: toIso(r.created_at),
    ...(r.email_verified_at ? { emailVerifiedAt: toIso(r.email_verified_at) } : {}),
  };
}

function hydrateInvite(r: InviteRow): Invite {
  return {
    id: r.id,
    tenantId: r.tenant_id,
    email: r.email ?? '',
    role: r.role,
    invitedBy: r.invited_by,
    createdAt: toIso(r.created_at),
    expiresAt: toIso(r.expires_at),
    ...(r.accepted_at ? { acceptedAt: toIso(r.accepted_at) } : {}),
  };
}

function cleanName(raw: string, fallback: string): string {
  // Strip control characters; keep it short. Display names are personal data and never logged.
  const s = raw.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, MAX_NAME);
  return s || fallback;
}

async function setGuc(sql: Sql, name: 'app.user_id' | 'app.invite_id' | 'app.email_hash', value: string): Promise<void> {
  await sql.query(`SELECT set_config($1, $2, true)`, [name, value]);
}

export class PgAccountsStore implements AccountsStore {
  private readonly db: Db;
  private readonly clock: Clock;

  constructor(private readonly opts: PgAccountsStoreOptions) {
    this.db = opts.db;
    this.clock = opts.clock ?? { now: () => new Date() };
  }

  async signIn(profile: ProviderProfile, now: string): Promise<{ user: User; created: boolean }> {
    const at = requireIso(now, 'now');
    if (!profile.subject) throw new AccountsError('invalid_input', 'profile subject required');
    const email = normaliseEmail(profile.email);
    if (!email) throw new AccountsError('invalid_input', 'profile email is not a valid address');
    const hash = emailHash(email);
    const host = profile.host ?? '';
    return this.db.withPublic(async (sql) => {
      const findByIdentity = async () =>
        (
          await sql.query<UserRow>(
            `SELECT ${USER_COLS.split(', ').map((c) => `u.${c}`).join(', ')} FROM identities i JOIN users u ON u.id = i.user_id
             WHERE i.provider = $1 AND i.host = $2 AND i.subject = $3`,
            [profile.provider, host, profile.subject],
          )
        ).rows[0];
      const known = await findByIdentity();
      if (known) {
        if (known.erased_at) throw new AccountsError('user_erased', 'this account was erased');
        // A provider that now verifies the address we already hold upgrades the user to verified.
        if (!known.email_verified_at && profile.emailVerified && known.email === email) {
          await sql.query(`UPDATE users SET email_verified_at = $2::timestamptz WHERE id = $1`, [known.id, at]);
          known.email_verified_at = at;
        }
        await refreshIdentity(sql, profile, host);
        return { user: hydrateUser(known), created: false };
      }

      let user: UserRow | undefined;
      if (profile.emailVerified) {
        user = (
          await sql.query<UserRow>(
            `SELECT ${USER_COLS} FROM users WHERE email_hash = $1 AND email_verified_at IS NOT NULL AND erased_at IS NULL
             ORDER BY created_at, id LIMIT 1`,
            [hash],
          )
        ).rows[0];
      }
      const created = !user;
      if (created && this.opts.maySignUp && !(profile.emailVerified && (this.opts.maySignUp(email) || (await this.hasOpenInvite(sql, hash, at))))) {
        throw new AccountsError('signup_not_allowed', 'this installation does not accept new accounts for this address');
      }
      if (!user) {
        const fallback = email.split('@')[0]!;
        user = (
          await sql.query<UserRow>(
            `INSERT INTO users (id, email, email_hash, display_name, created_at, email_verified_at)
             VALUES ($1, $2, $3, $4, $5::timestamptz, $6::timestamptz) RETURNING ${USER_COLS}`,
            [randomId('usr'), email, hash, cleanName(profile.displayName, fallback), at, profile.emailVerified ? at : null],
          )
        ).rows[0]!;
      }
      const linked = await sql.query(
        `INSERT INTO identities (provider, host, subject, user_id, linked_at) VALUES ($1, $2, $3, $4, $5::timestamptz)
         ON CONFLICT (provider, host, subject) DO NOTHING RETURNING user_id`,
        [profile.provider, host, profile.subject, user.id, at],
      );
      if (linked.rows.length === 0) {
        // A concurrent sign-in linked the identity first: use its user (our fresh row, if any, rolls back on throw).
        if (created) throw new AccountsError('invalid_input', 'concurrent sign-in; retry');
        const winner = await findByIdentity();
        return { user: hydrateUser(winner!), created: false };
      }
      await refreshIdentity(sql, profile, host);
      return { user: hydrateUser(user), created };
    });
  }

  /** Someone invited this address and the invitation can still be accepted. */
  private async hasOpenInvite(sql: Sql, hash: string, at: string): Promise<boolean> {
    await setGuc(sql, 'app.email_hash', hash);
    const { rows } = await sql.query(`SELECT 1 FROM invites WHERE email_hash = $1 AND accepted_at IS NULL AND expires_at > $2::timestamptz LIMIT 1`, [hash, at]);
    return rows.length > 0;
  }

  async getUser(userId: string): Promise<User | null> {
    const { rows } = await this.db.withPublic((sql) => sql.query<UserRow>(`SELECT ${USER_COLS} FROM users WHERE id = $1`, [userId]));
    return rows[0] ? hydrateUser(rows[0]) : null;
  }

  async identities(userId: string): Promise<Identity[]> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ provider: LoginProviderKey; host: string; subject: string; user_id: string; linked_at: unknown }>(
        `SELECT provider, host, subject, user_id, linked_at FROM identities WHERE user_id = $1 ORDER BY linked_at, provider`,
        [userId],
      ),
    );
    return rows.map((r) => ({ userId: r.user_id, provider: r.provider, subject: r.subject, ...(r.host ? { host: r.host } : {}), linkedAt: toIso(r.linked_at) }));
  }

  /**
   * What the Git host told us at the user's last sign-in with it (login, account creation time). Null when the
   * user has no identity at that provider.
   */
  async hostAccount(userId: string, provider: LoginProviderKey = 'github'): Promise<{ login?: string; accountCreatedAt?: string } | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ login: string | null; account_created_at: unknown }>(
        `SELECT login, account_created_at FROM identities WHERE user_id = $1 AND provider = $2 ORDER BY linked_at LIMIT 1`,
        [userId, provider],
      ),
    );
    const r = rows[0];
    if (!r) return null;
    return { ...(r.login ? { login: r.login } : {}), ...(r.account_created_at ? { accountCreatedAt: toIso(r.account_created_at) } : {}) };
  }

  async memberships(userId: string): Promise<Membership[]> {
    const { rows } = await this.db.withPublic(async (sql) => {
      await setGuc(sql, 'app.user_id', userId);
      return sql.query<MembershipRow>(`SELECT tenant_id, user_id, role, joined_at FROM memberships WHERE user_id = $1 ORDER BY joined_at, tenant_id`, [userId]);
    });
    return rows.map(hydrateMembership);
  }

  async members(tenantId: TenantId): Promise<Membership[]> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<MembershipRow>(`SELECT tenant_id, user_id, role, joined_at FROM memberships WHERE tenant_id = $1 ORDER BY joined_at, user_id`, [tenantId]),
    );
    return rows.map(hydrateMembership);
  }

  async membership(tenantId: TenantId, userId: string): Promise<Membership | null> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<MembershipRow>(`SELECT tenant_id, user_id, role, joined_at FROM memberships WHERE tenant_id = $1 AND user_id = $2`, [tenantId, userId]),
    );
    return rows[0] ? hydrateMembership(rows[0]) : null;
  }

  async createWorkspace(input: { name: string; ownerId: string; region: Region }, now: string): Promise<{ tenantId: TenantId }> {
    const at = requireIso(now, 'now');
    const name = typeof input.name === 'string' ? cleanName(input.name, '') : '';
    if (!name) throw new AccountsError('invalid_input', `workspace name must be a non-empty string (max ${MAX_NAME})`);
    if (!REGIONS.includes(input.region)) throw new AccountsError('invalid_input', `region must be one of ${REGIONS.join(', ')}`);
    const owner = await this.getUser(input.ownerId);
    if (!owner) throw new AccountsError('not_found', 'owner not found');
    const tenantId = this.opts.newTenantId?.() ?? `t-${randomBytes(10).toString('hex')}`;
    // AI off until someone switches it on; the products come from the installation's limits (packages/limits).
    await this.opts.tenants.upsert({
      id: tenantId,
      name,
      region: input.region,
      entitlements: [{ product: 'detect' }],
      aiProvider: 'disabled',
      aiTokenBudget: 0,
      retention: DEFAULT_RETENTION,
      createdAt: at,
    });
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(`INSERT INTO memberships (tenant_id, user_id, role, joined_at) VALUES ($1, $2, 'owner', $3::timestamptz)`, [tenantId, input.ownerId, at]),
    );
    return { tenantId };
  }

  async setRole(tenantId: TenantId, userId: string, role: WorkspaceRole): Promise<void> {
    if (!isWorkspaceRole(role)) throw new AccountsError('invalid_input', `role must be one of ${WORKSPACE_ROLES.join(', ')}`);
    const changed = await this.db.withTenant(tenantId, async (sql) => {
      const cur = await this.lockMembers(sql, tenantId);
      const m = cur.find((x) => x.user_id === userId);
      if (!m) throw new AccountsError('not_member', 'not a member of this workspace');
      if (m.role === role) return false;
      if (m.role === 'owner' && cur.filter((x) => x.role === 'owner').length === 1) throw new AccountsError('last_owner', 'a workspace needs at least one owner');
      await sql.query(`UPDATE memberships SET role = $3 WHERE tenant_id = $1 AND user_id = $2`, [tenantId, userId, role]);
      return true;
    });
    // Old tokens carry the old role: revoke them so the person signs in again with the new one.
    if (changed) await this.opts.sessions?.revokeUser(userId, tenantId, this.clock.now().toISOString());
  }

  async removeMember(tenantId: TenantId, userId: string): Promise<void> {
    const removed = await this.db.withTenant(tenantId, async (sql) => {
      const cur = await this.lockMembers(sql, tenantId);
      const m = cur.find((x) => x.user_id === userId);
      if (!m) return false;
      if (m.role === 'owner' && cur.filter((x) => x.role === 'owner').length === 1) throw new AccountsError('last_owner', 'a workspace needs at least one owner');
      await sql.query(`DELETE FROM memberships WHERE tenant_id = $1 AND user_id = $2`, [tenantId, userId]);
      return true;
    });
    if (removed) await this.opts.sessions?.revokeUser(userId, tenantId, this.clock.now().toISOString());
  }

  private async lockMembers(sql: Sql, tenantId: TenantId): Promise<{ user_id: string; role: WorkspaceRole }[]> {
    return (await sql.query<{ user_id: string; role: WorkspaceRole }>(`SELECT user_id, role FROM memberships WHERE tenant_id = $1 FOR UPDATE`, [tenantId])).rows;
  }

  async createInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<Invite> {
    return (await this.insertInvite(invite, null)).invite;
  }

  /**
   * Like createInvite, plus a single-use secret for the invite email. Whoever holds the token may accept the invite
   * with any account; without it, only a user whose VERIFIED email equals the invited address can accept.
   */
  async issueInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>): Promise<{ invite: Invite; token: string }> {
    const token = randomToken();
    return { invite: (await this.insertInvite(invite, sha256(token))).invite, token };
  }

  private async insertInvite(invite: Omit<Invite, 'id' | 'acceptedAt'>, tokenHash: string | null): Promise<{ invite: Invite }> {
    const email = normaliseEmail(invite.email ?? '');
    if (!email) throw new AccountsError('invalid_input', 'invite email is not a valid address');
    if (!isWorkspaceRole(invite.role)) throw new AccountsError('invalid_input', `role must be one of ${WORKSPACE_ROLES.join(', ')}`);
    const createdAt = requireIso(invite.createdAt, 'createdAt');
    const expiresAt = requireIso(invite.expiresAt, 'expiresAt');
    if (expiresAt <= createdAt) throw new AccountsError('invalid_input', 'expiresAt must be after createdAt');
    const { rows } = await this.db.withTenant(invite.tenantId, (sql) =>
      sql.query<InviteRow>(
        `INSERT INTO invites (id, tenant_id, email, email_hash, role, invited_by, token_hash, created_at, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz, $9::timestamptz) RETURNING ${INVITE_COLS}`,
        [randomId('inv'), invite.tenantId, email, emailHash(email), invite.role, invite.invitedBy, tokenHash, createdAt, expiresAt],
      ),
    );
    return { invite: hydrateInvite(rows[0]!) };
  }

  /** Pending and accepted invites of a workspace, newest first. */
  async invites(tenantId: TenantId): Promise<Invite[]> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<InviteRow>(`SELECT ${INVITE_COLS} FROM invites WHERE tenant_id = $1 ORDER BY created_at DESC, id`, [tenantId]),
    );
    return rows.map(hydrateInvite);
  }

  /** The invite by id regardless of workspace (for the accept page). */
  async getInvite(inviteId: string): Promise<Invite | null> {
    const { rows } = await this.db.withPublic(async (sql) => {
      await setGuc(sql, 'app.invite_id', inviteId);
      return sql.query<InviteRow>(`SELECT ${INVITE_COLS} FROM invites WHERE id = $1`, [inviteId]);
    });
    return rows[0] ? hydrateInvite(rows[0]) : null;
  }

  /**
   * Accepts an invite. `token` is the secret from the invite email; it is required unless the accepting user's
   * VERIFIED email is the invited address. Already a member: the existing membership is kept (no role change).
   */
  async acceptInvite(inviteId: string, userId: string, now: string, token?: string): Promise<Membership> {
    const at = requireIso(now, 'now');
    const row = await this.db.withPublic(async (sql) => {
      await setGuc(sql, 'app.invite_id', inviteId);
      return (await sql.query<InviteRow>(`SELECT ${INVITE_COLS} FROM invites WHERE id = $1`, [inviteId])).rows[0];
    });
    if (!row || row.accepted_at || toIso(row.expires_at) <= at || !row.email) throw new AccountsError('invite_invalid', 'invite is unknown, used or expired');
    const user = await this.getUserRow(userId);
    if (!user || user.erased_at) throw new AccountsError('not_found', 'user not found');
    const sameVerifiedEmail = (!!user.email_verified_at && !!user.email && emailHash(user.email) === row.email_hash)
      // Or any address the user's Git host verified at the last sign-in (GitHub lists every verified address).
      || (await this.hostVerifiedEmail(userId, row.email_hash));
    const tokenOk = token !== undefined && row.token_hash !== null && safeEqual(sha256(token), row.token_hash);
    if (!sameVerifiedEmail && !tokenOk) throw new AccountsError('invite_email_mismatch', 'this invite was sent to another email address; open the link from the invite email');
    return this.db.withTenant(row.tenant_id, async (sql) => {
      const used = await sql.query(
        `UPDATE invites SET accepted_at = $2::timestamptz, accepted_by = $3, email = NULL
         WHERE id = $1 AND accepted_at IS NULL RETURNING id`,
        [inviteId, at, userId],
      );
      if (used.rows.length === 0) throw new AccountsError('invite_invalid', 'invite is unknown, used or expired');
      const { rows } = await sql.query<MembershipRow>(
        `INSERT INTO memberships (tenant_id, user_id, role, joined_at) VALUES ($1, $2, $3, $4::timestamptz)
         ON CONFLICT (tenant_id, user_id) DO UPDATE SET tenant_id = memberships.tenant_id
         RETURNING tenant_id, user_id, role, joined_at`,
        [row.tenant_id, userId, row.role, at],
      );
      return hydrateMembership(rows[0]!);
    });
  }

  /**
   * What the invite page shows before sign-in: the invited address and role. Only with the invite's own token
   * (from the invite e-mail or link), so an invite id alone reveals nothing. Null when unknown, used, expired or the
   * token does not match.
   */
  async previewInvite(inviteId: string, token: string, now: string): Promise<{ email: string; role: WorkspaceRole; expiresAt: string } | null> {
    const at = requireIso(now, 'now');
    const row = await this.db.withPublic(async (sql) => {
      await setGuc(sql, 'app.invite_id', inviteId);
      return (await sql.query<InviteRow>(`SELECT ${INVITE_COLS} FROM invites WHERE id = $1`, [inviteId])).rows[0];
    });
    if (!row || row.accepted_at || toIso(row.expires_at) <= at || !row.email || row.token_hash === null) return null;
    if (!safeEqual(sha256(token), row.token_hash)) return null;
    return { email: row.email, role: row.role, expiresAt: toIso(row.expires_at) };
  }

  private async hostVerifiedEmail(userId: string, hash: string): Promise<boolean> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query(`SELECT 1 FROM identities WHERE user_id = $1 AND $2 = ANY(verified_email_hashes) LIMIT 1`, [userId, hash]),
    );
    return rows.length > 0;
  }

  private async getUserRow(userId: string): Promise<(UserRow & { email_hash: string | null }) | undefined> {
    const { rows } = await this.db.withPublic((sql) => sql.query<UserRow & { email_hash: string | null }>(`SELECT ${USER_COLS}, email_hash FROM users WHERE id = $1`, [userId]));
    return rows[0];
  }

  async eraseUser(userId: string): Promise<void> {
    const user = await this.getUserRow(userId);
    if (!user) return;
    const at = this.clock.now().toISOString();
    const hash = user.email_hash;
    await this.db.withPublic(async (sql) => {
      await setGuc(sql, 'app.user_id', userId);
      await sql.query(`DELETE FROM memberships WHERE user_id = $1`, [userId]);
      if (hash) {
        await setGuc(sql, 'app.email_hash', hash);
        await sql.query(`DELETE FROM invites WHERE email_hash = $1`, [hash]);
      }
      await sql.query(`DELETE FROM identities WHERE user_id = $1`, [userId]);
      await sql.query(
        `UPDATE users SET email = NULL, email_hash = NULL, display_name = 'Erased user', email_verified_at = NULL, erased_at = $2::timestamptz,
           email_opted_in_at = NULL, email_opted_out_at = NULL WHERE id = $1`,
        [userId, at],
      );
    });
    if (this.opts.sessions?.eraseUser) await this.opts.sessions.eraseUser(userId, hash);
    else await this.opts.sessions?.revokeUser(userId, undefined, at);
  }
}

interface MembershipRow {
  tenant_id: string;
  user_id: string;
  role: WorkspaceRole;
  joined_at: unknown;
}

function hydrateMembership(r: MembershipRow): Membership {
  return { tenantId: r.tenant_id, userId: r.user_id, role: r.role, joinedAt: toIso(r.joined_at) };
}
