/**
 * Server-side session records: the revocation list for our JWTs, rotating refresh tokens, and pending magic links.
 * All in the global `sessions` table (no tenant RLS: a session belongs to a person; tenant_id is a column).
 * Only sha256 hashes of secrets are stored.
 */
import type { TenantId } from '@cvecatcher/contracts';
import type { Db, Sql } from '@cvecatcher/platform-core';
import { toIso } from './errors.js';

export interface SessionRecord {
  id: string;
  userId: string;
  tenantId: TenantId;
  /** sha256 of the refresh secret. */
  refreshHash: string;
  issuedAt: string;
  expiresAt: string;
  refreshExpiresAt: string;
  revokedAt?: string;
  replacedBy?: string;
}

export interface MagicLinkRecord {
  id: string;
  secretHash: string;
  email: string;
  emailHash: string;
  returnTo?: string;
  issuedAt: string;
  expiresAt: string;
}

/** What setRole/removeMember/eraseUser need: revoke a person's sessions. */
export interface SessionRevoker {
  /** Revokes every live session of the user (in one workspace, or all). Returns how many were revoked. */
  revokeUser(userId: string, tenantId: TenantId | undefined, at: string): Promise<number>;
}

export interface SessionStore extends SessionRevoker {
  record(s: SessionRecord): Promise<void>;
  get(id: string): Promise<SessionRecord | null>;
  /** True when the session exists, is not revoked and its refresh window has not ended. */
  isActive(id: string, now: string): Promise<boolean>;
  revoke(id: string, at: string): Promise<void>;
  /** Marks `id` revoked and replaced by `replacedBy`, only if it is still live. False when someone else won. */
  replace(id: string, replacedBy: string, at: string): Promise<boolean>;
  createMagicLink(m: MagicLinkRecord): Promise<void>;
  /** Atomically marks the link used and returns it (email removed from the row), or null if unknown/used/expired. */
  consumeMagicLink(id: string, secretHash: string, now: string): Promise<{ email: string; returnTo?: string } | null>;
  /** Deletes expired magic links and sessions whose refresh window ended before `before`. */
  purge(before: string): Promise<number>;
  /** Erasure: removes every session and magic link of a person. */
  eraseUser(userId: string, emailHash: string | null): Promise<void>;
}

interface Row {
  id: string;
  user_id: string;
  tenant_id: string;
  secret_hash: string;
  issued_at: unknown;
  expires_at: unknown;
  refresh_expires_at: unknown;
  revoked_at: unknown;
  replaced_by: string | null;
}

function hydrate(r: Row): SessionRecord {
  return {
    id: r.id,
    userId: r.user_id,
    tenantId: r.tenant_id,
    refreshHash: r.secret_hash,
    issuedAt: toIso(r.issued_at),
    expiresAt: toIso(r.expires_at),
    refreshExpiresAt: toIso(r.refresh_expires_at),
    ...(r.revoked_at ? { revokedAt: toIso(r.revoked_at) } : {}),
    ...(r.replaced_by ? { replacedBy: r.replaced_by } : {}),
  };
}

export class PgSessionStore implements SessionStore {
  constructor(private readonly db: Db) {}

  private q<T>(fn: (sql: Sql) => Promise<T>): Promise<T> {
    return this.db.withPublic(fn);
  }

  async record(s: SessionRecord): Promise<void> {
    await this.q((sql) =>
      sql.query(
        `INSERT INTO sessions (id, kind, user_id, tenant_id, secret_hash, issued_at, expires_at, refresh_expires_at)
         VALUES ($1, 'session', $2, $3, $4, $5::timestamptz, $6::timestamptz, $7::timestamptz)`,
        [s.id, s.userId, s.tenantId, s.refreshHash, s.issuedAt, s.expiresAt, s.refreshExpiresAt],
      ),
    );
  }

  async get(id: string): Promise<SessionRecord | null> {
    const { rows } = await this.q((sql) =>
      sql.query<Row>(
        `SELECT id, user_id, tenant_id, secret_hash, issued_at, expires_at, refresh_expires_at, revoked_at, replaced_by
         FROM sessions WHERE id = $1 AND kind = 'session'`,
        [id],
      ),
    );
    return rows[0] ? hydrate(rows[0]) : null;
  }

  async isActive(id: string, now: string): Promise<boolean> {
    const { rows } = await this.q((sql) =>
      sql.query(`SELECT 1 FROM sessions WHERE id = $1 AND kind = 'session' AND revoked_at IS NULL AND refresh_expires_at > $2::timestamptz`, [id, now]),
    );
    return rows.length === 1;
  }

  async revoke(id: string, at: string): Promise<void> {
    await this.q((sql) => sql.query(`UPDATE sessions SET revoked_at = $2::timestamptz WHERE id = $1 AND kind = 'session' AND revoked_at IS NULL`, [id, at]));
  }

  async replace(id: string, replacedBy: string, at: string): Promise<boolean> {
    const { rows } = await this.q((sql) =>
      sql.query(
        `UPDATE sessions SET revoked_at = $3::timestamptz, replaced_by = $2 WHERE id = $1 AND kind = 'session' AND revoked_at IS NULL RETURNING id`,
        [id, replacedBy, at],
      ),
    );
    return rows.length === 1;
  }

  async revokeUser(userId: string, tenantId: TenantId | undefined, at: string): Promise<number> {
    const { rows } = await this.q((sql) =>
      sql.query(
        `UPDATE sessions SET revoked_at = $3::timestamptz
         WHERE kind = 'session' AND user_id = $1 AND ($2::text IS NULL OR tenant_id = $2) AND revoked_at IS NULL RETURNING id`,
        [userId, tenantId ?? null, at],
      ),
    );
    return rows.length;
  }

  async createMagicLink(m: MagicLinkRecord): Promise<void> {
    await this.q((sql) =>
      sql.query(
        `INSERT INTO sessions (id, kind, secret_hash, email, email_hash, return_to, issued_at, expires_at)
         VALUES ($1, 'magic-link', $2, $3, $4, $5, $6::timestamptz, $7::timestamptz)`,
        [m.id, m.secretHash, m.email, m.emailHash, m.returnTo ?? null, m.issuedAt, m.expiresAt],
      ),
    );
  }

  async consumeMagicLink(id: string, secretHash: string, now: string): Promise<{ email: string; returnTo?: string } | null> {
    return this.q(async (sql) => {
      // Lock the row so two concurrent clicks cannot both read the email before it is cleared.
      const { rows } = await sql.query<{ email: string | null; return_to: string | null }>(
        `SELECT email, return_to FROM sessions
         WHERE id = $1 AND kind = 'magic-link' AND secret_hash = $2 AND used_at IS NULL AND expires_at > $3::timestamptz
         FOR UPDATE`,
        [id, secretHash, now],
      );
      const r = rows[0];
      if (!r || !r.email) return null;
      await sql.query(`UPDATE sessions SET used_at = $2::timestamptz, email = NULL WHERE id = $1`, [id, now]);
      return { email: r.email, ...(r.return_to ? { returnTo: r.return_to } : {}) };
    });
  }

  async purge(before: string): Promise<number> {
    const { rows } = await this.q((sql) =>
      sql.query(
        `DELETE FROM sessions WHERE (kind = 'magic-link' AND expires_at < $1::timestamptz)
           OR (kind = 'session' AND refresh_expires_at < $1::timestamptz) RETURNING id`,
        [before],
      ),
    );
    return rows.length;
  }

  async eraseUser(userId: string, emailHash: string | null): Promise<void> {
    await this.q((sql) => sql.query(`DELETE FROM sessions WHERE user_id = $1 OR ($2::text IS NOT NULL AND email_hash = $2)`, [userId, emailHash]));
  }
}

/** In-memory SessionStore with the same semantics, for tests and single-process development. */
export class InMemorySessionStore implements SessionStore {
  readonly sessions = new Map<string, SessionRecord>();
  readonly links = new Map<string, MagicLinkRecord & { usedAt?: string }>();

  async record(s: SessionRecord) { this.sessions.set(s.id, { ...s }); }
  async get(id: string) { const s = this.sessions.get(id); return s ? { ...s } : null; }
  async isActive(id: string, now: string) {
    const s = this.sessions.get(id);
    return !!s && !s.revokedAt && s.refreshExpiresAt > now;
  }
  async revoke(id: string, at: string) {
    const s = this.sessions.get(id);
    if (s && !s.revokedAt) s.revokedAt = at;
  }
  async replace(id: string, replacedBy: string, at: string) {
    const s = this.sessions.get(id);
    if (!s || s.revokedAt) return false;
    s.revokedAt = at;
    s.replacedBy = replacedBy;
    return true;
  }
  async revokeUser(userId: string, tenantId: TenantId | undefined, at: string) {
    let n = 0;
    for (const s of this.sessions.values()) {
      if (s.userId === userId && (tenantId === undefined || s.tenantId === tenantId) && !s.revokedAt) {
        s.revokedAt = at;
        n++;
      }
    }
    return n;
  }
  async createMagicLink(m: MagicLinkRecord) { this.links.set(m.id, { ...m }); }
  async consumeMagicLink(id: string, secretHash: string, now: string) {
    const l = this.links.get(id);
    if (!l || l.usedAt || l.secretHash !== secretHash || l.expiresAt <= now || !l.email) return null;
    const out = { email: l.email, ...(l.returnTo ? { returnTo: l.returnTo } : {}) };
    l.usedAt = now;
    l.email = '';
    return out;
  }
  async purge(before: string) {
    let n = 0;
    for (const [k, l] of this.links) if (l.expiresAt < before) { this.links.delete(k); n++; }
    for (const [k, s] of this.sessions) if (s.refreshExpiresAt < before) { this.sessions.delete(k); n++; }
    return n;
  }
  async eraseUser(userId: string, emailHash: string | null) {
    for (const [k, s] of this.sessions) if (s.userId === userId) this.sessions.delete(k);
    for (const [k, l] of this.links) if (emailHash && l.emailHash === emailHash) this.links.delete(k);
  }
}
