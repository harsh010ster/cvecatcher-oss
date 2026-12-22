/**
 * E-mail consent per person (contracts EmailConsentStore), in two columns of `users`
 * (migrations/accounts_0003_email_consent.sql): global like the person and cleared by PgAccountsStore.eraseUser.
 */
import type { EmailConsentState, EmailConsentStore } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import { requireIso, toIso } from './errors.js';

export class PgEmailConsentStore implements EmailConsentStore {
  constructor(private readonly db: Db) {}

  async get(userId: string): Promise<EmailConsentState | null> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query<{ opted_in: unknown; opted_out: unknown }>(
        `SELECT email_opted_in_at AS opted_in, email_opted_out_at AS opted_out FROM users WHERE id = $1 AND erased_at IS NULL`,
        [userId],
      ),
    );
    const r = rows[0];
    if (!r) return null;
    return { ...(r.opted_in ? { optedInAt: toIso(r.opted_in) } : {}), ...(r.opted_out ? { optedOutAt: toIso(r.opted_out) } : {}) };
  }

  async optIn(userId: string, at: string): Promise<void> {
    const when = requireIso(at, 'at');
    await this.db.withPublic((sql) =>
      sql.query(`UPDATE users SET email_opted_in_at = $2::timestamptz, email_opted_out_at = NULL WHERE id = $1 AND erased_at IS NULL`, [userId, when]),
    );
  }

  async optOut(userId: string, at: string): Promise<void> {
    const when = requireIso(at, 'at');
    // Already out (and not back in since): keep the first opt-out time.
    await this.db.withPublic((sql) =>
      sql.query(
        `UPDATE users SET email_opted_out_at = $2::timestamptz, email_opted_in_at = NULL
          WHERE id = $1 AND erased_at IS NULL AND (email_opted_out_at IS NULL OR email_opted_in_at IS NOT NULL)`,
        [userId, when],
      ),
    );
  }
}
