/**
 * Storage for product events, feedback and the per-workspace opt-out. Writes go through db.withTenant (RLS);
 * the insights read (every workspace, aggregated in insights.ts) and retention go through db.admin().
 */
import { fileURLToPath } from 'node:url';
import type { ProductEvent, ProductEventName, TenantId } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import { SUGGESTION_TOPICS, validateFeedback, type SuggestionTopic, type TelemetryFeedbackEntry as FeedbackEntry } from './feedback.js';

/** Directory with this package's SQL migrations (pass to platform-core `migrate`). */
export const TELEMETRY_MIGRATIONS_DIR = fileURLToPath(new URL('../migrations/', import.meta.url));

/** 13 months for events and feedback rows, 180 days for feedback free text (data inventory, README). */
export const EVENT_RETENTION_MONTHS = 13;
export const FEEDBACK_TEXT_RETENTION_DAYS = 180;

export interface TelemetryStore {
  /** Inserts already-validated events (BufferedEventSink validates). Grouped per tenant, one transaction each. */
  insertEvents(events: readonly ProductEvent[]): Promise<void>;
  /** Validates (InvalidFeedbackError) and stores one entry. */
  insertFeedback(entry: FeedbackEntry): Promise<FeedbackEntry>;
  isOptedOut(tenantId: TenantId): Promise<boolean>;
  setOptOut(tenantId: TenantId, optedOut: boolean, now: string): Promise<void>;
  /** Cross-workspace read for insights (admin): events at or after `from`, optionally only some names. */
  eventsSince(from: string, names?: readonly ProductEventName[]): Promise<ProductEvent[]>;
  feedbackSince(from: string): Promise<FeedbackEntry[]>;
  /** Retention: deletes events/feedback older than 13 months and clears feedback text older than 180 days. */
  prune(now: string): Promise<{ events: number; feedback: number; texts: number }>;
  /** GDPR erasure of a person: every row with this actor HMAC. */
  eraseActor(actor: string): Promise<number>;
  /** Workspace deletion. */
  eraseTenant(tenantId: TenantId): Promise<number>;
}

export function retentionCutoffs(now: string): { events: string; text: string } {
  const d = new Date(now);
  const events = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() - EVENT_RETENTION_MONTHS, d.getUTCDate(), d.getUTCHours(), d.getUTCMinutes()));
  const text = new Date(d.getTime() - FEEDBACK_TEXT_RETENTION_DAYS * 86_400_000);
  return { events: events.toISOString(), text: text.toISOString() };
}

const iso = (v: Date | string): string => (v instanceof Date ? v : new Date(v)).toISOString();
const json = (v: unknown): Record<string, string | number | boolean> => (typeof v === 'string' ? JSON.parse(v) : (v as Record<string, string | number | boolean>)) ?? {};

interface EventRow { tenant_id: string; name: ProductEventName; actor: string | null; at: Date | string; props: unknown }
interface FeedbackRow {
  tenant_id: string; actor: string; kind: FeedbackEntry['kind']; advisory_id: string | null; ecosystem: string | null;
  reason: FeedbackEntry['reason'] | null; rating: number | null; text: string | null; topic: string | null; at: Date | string;
}

function toEvent(r: EventRow): ProductEvent {
  const props = json(r.props);
  return {
    name: r.name, tenantId: r.tenant_id, at: iso(r.at),
    ...(r.actor ? { actor: r.actor } : {}),
    ...(Object.keys(props).length ? { props } : {}),
  };
}

function toFeedback(r: FeedbackRow): FeedbackEntry {
  return {
    tenantId: r.tenant_id, actor: r.actor, kind: r.kind, at: iso(r.at),
    ...(r.advisory_id ? { advisoryId: r.advisory_id } : {}),
    ...(r.ecosystem ? { ecosystem: r.ecosystem } : {}),
    ...(r.reason ? { reason: r.reason } : {}),
    ...(r.rating === 1 || r.rating === -1 ? { rating: r.rating as 1 | -1 } : {}),
    ...(r.text ? { text: r.text } : {}),
    ...(r.topic && (SUGGESTION_TOPICS as readonly string[]).includes(r.topic) ? { topic: r.topic as SuggestionTopic } : {}),
  };
}

export class PgTelemetryStore implements TelemetryStore {
  constructor(private readonly db: Db) {}

  async insertEvents(events: readonly ProductEvent[]): Promise<void> {
    const byTenant = new Map<TenantId, ProductEvent[]>();
    for (const e of events) byTenant.set(e.tenantId, [...(byTenant.get(e.tenantId) ?? []), e]);
    for (const [tenantId, list] of byTenant) {
      await this.db.withTenant(tenantId, async (sql) => {
        // One multi-row INSERT per tenant (chunks of 200 rows).
        for (let i = 0; i < list.length; i += 200) {
          const chunk = list.slice(i, i + 200);
          const params: unknown[] = [];
          const values = chunk.map((e) => {
            params.push(e.tenantId, e.name, e.actor ?? null, e.at, JSON.stringify(e.props ?? {}));
            const n = params.length;
            return `($${n - 4}, $${n - 3}, $${n - 2}, $${n - 1}, $${n}::jsonb)`;
          });
          await sql.query(`INSERT INTO product_events (tenant_id, name, actor, at, props) VALUES ${values.join(', ')}`, params);
        }
      });
    }
  }

  async insertFeedback(entry: FeedbackEntry): Promise<FeedbackEntry> {
    const e = validateFeedback(entry);
    await this.db.withTenant(e.tenantId, (sql) =>
      sql.query(
        `INSERT INTO product_feedback (tenant_id, actor, kind, advisory_id, ecosystem, reason, rating, text, topic, at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
        [e.tenantId, e.actor, e.kind, e.advisoryId ?? null, e.ecosystem ?? null, e.reason ?? null, e.rating ?? null, e.text ?? null, e.topic ?? null, e.at],
      ),
    );
    return e;
  }

  async isOptedOut(tenantId: TenantId): Promise<boolean> {
    const { rows } = await this.db.withTenant(tenantId, (sql) =>
      sql.query<{ opted_out: boolean }>(`SELECT opted_out FROM telemetry_settings WHERE tenant_id = $1`, [tenantId]),
    );
    return rows[0]?.opted_out === true;
  }

  async setOptOut(tenantId: TenantId, optedOut: boolean, now: string): Promise<void> {
    await this.db.withTenant(tenantId, (sql) =>
      sql.query(
        `INSERT INTO telemetry_settings (tenant_id, opted_out, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT (tenant_id) DO UPDATE SET opted_out = EXCLUDED.opted_out, updated_at = EXCLUDED.updated_at`,
        [tenantId, optedOut, now],
      ),
    );
  }

  async eventsSince(from: string, names?: readonly ProductEventName[]): Promise<ProductEvent[]> {
    const { rows } = await this.db.admin((sql) =>
      names?.length
        ? sql.query<EventRow>(`SELECT tenant_id, name, actor, at, props FROM product_events WHERE at >= $1 AND name = ANY($2::text[]) ORDER BY at, id`, [from, [...names]])
        : sql.query<EventRow>(`SELECT tenant_id, name, actor, at, props FROM product_events WHERE at >= $1 ORDER BY at, id`, [from]),
    );
    return rows.map(toEvent);
  }

  async feedbackSince(from: string): Promise<FeedbackEntry[]> {
    const { rows } = await this.db.admin((sql) =>
      sql.query<FeedbackRow>(`SELECT tenant_id, actor, kind, advisory_id, ecosystem, reason, rating, text, topic, at FROM product_feedback WHERE at >= $1 ORDER BY at, id`, [from]),
    );
    return rows.map(toFeedback);
  }

  async prune(now: string): Promise<{ events: number; feedback: number; texts: number }> {
    const cut = retentionCutoffs(now);
    return this.db.admin(async (sql) => {
      const events = (await sql.query<{ id: number }>(`DELETE FROM product_events WHERE at < $1 RETURNING id`, [cut.events])).rows.length;
      const feedback = (await sql.query<{ id: number }>(`DELETE FROM product_feedback WHERE at < $1 RETURNING id`, [cut.events])).rows.length;
      const texts = (await sql.query<{ id: number }>(`UPDATE product_feedback SET text = NULL WHERE text IS NOT NULL AND at < $1 RETURNING id`, [cut.text])).rows.length;
      return { events, feedback, texts };
    });
  }

  async eraseActor(actor: string): Promise<number> {
    return this.db.admin(async (sql) => {
      const a = (await sql.query<{ id: number }>(`DELETE FROM product_events WHERE actor = $1 RETURNING id`, [actor])).rows.length;
      const b = (await sql.query<{ id: number }>(`DELETE FROM product_feedback WHERE actor = $1 RETURNING id`, [actor])).rows.length;
      return a + b;
    });
  }

  async eraseTenant(tenantId: TenantId): Promise<number> {
    return this.db.admin(async (sql) => {
      const a = (await sql.query<{ id: number }>(`DELETE FROM product_events WHERE tenant_id = $1 RETURNING id`, [tenantId])).rows.length;
      const b = (await sql.query<{ id: number }>(`DELETE FROM product_feedback WHERE tenant_id = $1 RETURNING id`, [tenantId])).rows.length;
      await sql.query(`DELETE FROM telemetry_settings WHERE tenant_id = $1`, [tenantId]);
      return a + b;
    });
  }
}

/** Same semantics in memory, for tests of code that uses telemetry. */
export class InMemoryTelemetryStore implements TelemetryStore {
  readonly events: ProductEvent[] = [];
  readonly feedback: FeedbackEntry[] = [];
  readonly optOut = new Map<TenantId, boolean>();
  /** Set to make inserts fail (sink failure tests). */
  failInserts = false;
  async insertEvents(events: readonly ProductEvent[]) {
    if (this.failInserts) throw new Error('store unavailable');
    this.events.push(...events.map((e) => structuredClone(e)));
  }
  async insertFeedback(entry: FeedbackEntry) {
    const e = validateFeedback(entry);
    this.feedback.push(e);
    return e;
  }
  async isOptedOut(t: TenantId) { return this.optOut.get(t) === true; }
  async setOptOut(t: TenantId, v: boolean) { this.optOut.set(t, v); }
  async eventsSince(from: string, names?: readonly ProductEventName[]) {
    return this.events.filter((e) => e.at >= from && (!names?.length || names.includes(e.name))).sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : 0));
  }
  async feedbackSince(from: string) { return this.feedback.filter((f) => f.at >= from); }
  async prune(now: string) {
    const cut = retentionCutoffs(now);
    const e0 = this.events.length, f0 = this.feedback.length;
    this.events.splice(0, this.events.length, ...this.events.filter((e) => e.at >= cut.events));
    this.feedback.splice(0, this.feedback.length, ...this.feedback.filter((f) => f.at >= cut.events));
    let texts = 0;
    for (const f of this.feedback) if (f.text !== undefined && f.at < cut.text) { delete f.text; texts++; }
    return { events: e0 - this.events.length, feedback: f0 - this.feedback.length, texts };
  }
  async eraseActor(actor: string) {
    const n = this.events.length + this.feedback.length;
    this.events.splice(0, this.events.length, ...this.events.filter((e) => e.actor !== actor));
    this.feedback.splice(0, this.feedback.length, ...this.feedback.filter((f) => f.actor !== actor));
    return n - this.events.length - this.feedback.length;
  }
  async eraseTenant(t: TenantId) {
    const n = this.events.length + this.feedback.length;
    this.events.splice(0, this.events.length, ...this.events.filter((e) => e.tenantId !== t));
    this.feedback.splice(0, this.feedback.length, ...this.feedback.filter((f) => f.tenantId !== t));
    this.optOut.delete(t);
    return n - this.events.length - this.feedback.length;
  }
}
