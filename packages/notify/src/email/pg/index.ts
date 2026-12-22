/**
 * Postgres implementations of the email stores (EmailIdempotencyStore, UnsubscribeStore, DeliverabilityStore).
 * Tables come from `NOTIFY_MIGRATIONS` (notify_0001_email_stores.sql). They are global (not tenant data): a person or
 * an address spans workspaces, so every query runs through `db.withPublic` as the app role. Nothing here stores an
 * address in clear. First write wins everywhere (same semantics as the in-memory stores).
 *
 * TODO: re-export from ../index.ts (`export * from './pg/index.js';`); that barrel is not this WP's path.
 */
import { fileURLToPath } from 'node:url';
import type { Db } from '@cvecatcher/platform-core';
import type { DeliverabilityStore, EmailIdempotencyStore, UndeliverableReason, UnsubscribeStore } from '../stores.js';
import type { UnsubscribeCategory } from '../unsubscribe.js';

/** Directory of notify_*.sql (pass to platform-core `migrate` after platform-core's own). */
export const NOTIFY_MIGRATIONS = fileURLToPath(new URL('../../../migrations', import.meta.url));

export class PgEmailIdempotencyStore implements EmailIdempotencyStore {
  constructor(private readonly db: Db) {}

  async get(key: string): Promise<{ messageId: string } | null> {
    const { rows } = await this.db.withPublic((sql) => sql.query<{ message_id: string }>('SELECT message_id FROM email_sent WHERE idempotency_key = $1', [key]));
    return rows[0] ? { messageId: rows[0].message_id } : null;
  }

  async put(key: string, messageId: string, at: string): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query('INSERT INTO email_sent (idempotency_key, message_id, sent_at) VALUES ($1, $2, $3::timestamptz) ON CONFLICT (idempotency_key) DO NOTHING', [key, messageId, at]),
    );
  }

  /** Drops keys older than `before` (retries happen within hours; run daily with e.g. a 30-day horizon). */
  async purge(before: string): Promise<number> {
    const { rows } = await this.db.withPublic((sql) => sql.query<{ n: number }>('WITH d AS (DELETE FROM email_sent WHERE sent_at < $1::timestamptz RETURNING 1) SELECT count(*)::int AS n FROM d', [before]));
    return rows[0]?.n ?? 0;
  }
}

export class PgUnsubscribeStore implements UnsubscribeStore {
  constructor(private readonly db: Db) {}

  async isUnsubscribed(recipientKey: string, category: UnsubscribeCategory): Promise<boolean> {
    const { rows } = await this.db.withPublic((sql) =>
      sql.query("SELECT 1 FROM email_unsubscribes WHERE recipient_key = $1 AND category IN ($2, 'all') LIMIT 1", [recipientKey, category]),
    );
    return rows.length > 0;
  }

  async unsubscribe(recipientKey: string, category: UnsubscribeCategory, at: string): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query(
        'INSERT INTO email_unsubscribes (recipient_key, category, unsubscribed_at) VALUES ($1, $2, $3::timestamptz) ON CONFLICT (recipient_key, category) DO NOTHING',
        [recipientKey, category, at],
      ),
    );
  }
}

export class PgDeliverabilityStore implements DeliverabilityStore {
  constructor(private readonly db: Db) {}

  async isUndeliverable(addressHash: string): Promise<boolean> {
    const { rows } = await this.db.withPublic((sql) => sql.query('SELECT 1 FROM email_undeliverable WHERE address_hash = $1', [addressHash]));
    return rows.length > 0;
  }

  async markUndeliverable(addressHash: string, reason: UndeliverableReason, at: string): Promise<void> {
    await this.db.withPublic((sql) =>
      sql.query(
        'INSERT INTO email_undeliverable (address_hash, reason, marked_at) VALUES ($1, $2, $3::timestamptz) ON CONFLICT (address_hash) DO NOTHING',
        [addressHash, reason, at],
      ),
    );
  }
}

/** The three stores over one database. */
export function pgEmailStores(db: Db): { idempotency: PgEmailIdempotencyStore; unsubscribes: PgUnsubscribeStore; deliverability: PgDeliverabilityStore } {
  return { idempotency: new PgEmailIdempotencyStore(db), unsubscribes: new PgUnsubscribeStore(db), deliverability: new PgDeliverabilityStore(db) };
}
