/**
 * BatchingMeter: aggregates UsageRecords in memory and flushes one row per (day, tenant, product, kind, label)
 * into `usage_daily` (migration platform_core_0500_usage.sql). Tenant rows are written through db.withTenant (RLS);
 * platform-wide rows use the pseudo-tenant "platform".
 *
 * Guarantees: record() is synchronous, cheap and never throws; flush() never rejects. A failed flush puts the
 * aggregates back (bounded by `maxBufferedKeys`; beyond that they are dropped and counted).
 */
import { PRODUCTS, type Clock, type Logger, type Meter, type UsageKind, type UsageRecord } from '@cvecatcher/contracts';
import type { Db } from '../runtime/db.js';

export const USAGE_KINDS: readonly UsageKind[] = ['temporal_action', 'http_request', 'ai_tokens', 'cpu_ms', 'bytes_fetched'] as const;
export const USAGE_PRODUCTS: readonly UsageRecord['product'][] = [...PRODUCTS, 'platform'];

/** Labels are identifiers (activity names, host classes, model families): no paths, URLs, '@' or whitespace. */
export const LABEL_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;
const TENANT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** The label to store: unchanged when safe, else "invalid" (we never try to repair something that may hold data). */
export function sanitizeLabel(label: unknown): string {
  return typeof label === 'string' && LABEL_PATTERN.test(label) ? label : 'invalid';
}

export function isUsageTenant(v: unknown): v is UsageRecord['tenantId'] {
  return typeof v === 'string' && TENANT_PATTERN.test(v);
}

export interface BatchingMeterOptions {
  db: Db;
  clock?: Clock;
  logger?: Logger;
  /** Flush in the background once this many distinct aggregates are buffered. Default 2000. */
  flushAtKeys?: number;
  /** Hard cap on buffered aggregates (e.g. while the database is down). Default 50000. */
  maxBufferedKeys?: number;
  /** Interval for start(). Default 60s. */
  flushIntervalMs?: number;
}

export interface MeterStats {
  buffered: number;
  recorded: number;
  rejected: number;
  flushedRows: number;
  failedFlushes: number;
  dropped: number;
}

interface Aggregate {
  day: string;
  tenantId: string;
  product: string;
  kind: UsageKind;
  label: string;
  amount: number;
  events: number;
}

const systemClock: Clock = { now: () => new Date() };

export class BatchingMeter implements Meter {
  private buffer = new Map<string, Aggregate>();
  private chain: Promise<void> = Promise.resolve();
  private timer: ReturnType<typeof setInterval> | null = null;
  private readonly counters = { recorded: 0, rejected: 0, flushedRows: 0, failedFlushes: 0, dropped: 0 };
  private readonly clock: Clock;
  private readonly flushAtKeys: number;
  private readonly maxBufferedKeys: number;

  constructor(private readonly opts: BatchingMeterOptions) {
    this.clock = opts.clock ?? systemClock;
    this.flushAtKeys = opts.flushAtKeys ?? 2000;
    this.maxBufferedKeys = Math.max(opts.maxBufferedKeys ?? 50_000, this.flushAtKeys);
  }

  record(rec: UsageRecord): void {
    try {
      if (
        !rec ||
        !isUsageTenant(rec.tenantId) ||
        !USAGE_PRODUCTS.includes(rec.product) ||
        !USAGE_KINDS.includes(rec.kind) ||
        typeof rec.amount !== 'number' ||
        !Number.isFinite(rec.amount) ||
        rec.amount < 0
      ) {
        this.counters.rejected++;
        return;
      }
      if (rec.amount === 0) return;
      const day = this.clock.now().toISOString().slice(0, 10);
      this.add({ day, tenantId: rec.tenantId, product: rec.product, kind: rec.kind, label: sanitizeLabel(rec.label), amount: rec.amount, events: 1 });
      this.counters.recorded++;
      if (this.buffer.size >= this.flushAtKeys) void this.flush();
    } catch {
      this.counters.rejected++;
    }
  }

  /** Writes everything buffered so far. Concurrent calls are serialised; never rejects. */
  flush(): Promise<void> {
    this.chain = this.chain.then(() => this.flushOnce()).catch(() => undefined);
    return this.chain;
  }

  /** Background flush every `flushIntervalMs` (timer is unref'd so it never keeps the process alive). */
  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => void this.flush(), this.opts.flushIntervalMs ?? 60_000);
    this.timer.unref?.();
  }

  /** Stops the timer and flushes what is left (call on worker shutdown). */
  async stop(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.flush();
  }

  stats(): MeterStats {
    return { buffered: this.buffer.size, ...this.counters };
  }

  private add(a: Aggregate): boolean {
    const key = `${a.day}|${a.tenantId}|${a.product}|${a.kind}|${a.label}`;
    const cur = this.buffer.get(key);
    if (cur) {
      cur.amount += a.amount;
      cur.events += a.events;
      return true;
    }
    if (this.buffer.size >= this.maxBufferedKeys) {
      this.counters.dropped++;
      return false;
    }
    this.buffer.set(key, { ...a });
    return true;
  }

  private async flushOnce(): Promise<void> {
    if (!this.buffer.size) return;
    const batch = [...this.buffer.values()];
    this.buffer = new Map();
    const byTenant = new Map<string, Aggregate[]>();
    for (const a of batch) {
      const list = byTenant.get(a.tenantId) ?? [];
      list.push(a);
      byTenant.set(a.tenantId, list);
    }
    for (const tenantId of [...byTenant.keys()].sort()) {
      const rows = byTenant.get(tenantId)!;
      try {
        await this.opts.db.withTenant(tenantId, (sql) => writeAggregates(sql, rows));
        this.counters.flushedRows += rows.length;
      } catch (e) {
        this.counters.failedFlushes++;
        for (const r of rows) this.add(r);
        // Never the rows themselves: labels are safe, but error messages from the driver may echo parameters.
        this.opts.logger?.warn('usage flush failed; aggregates kept for the next flush', { error: e instanceof Error ? e.name : 'unknown', rows: rows.length });
      }
    }
  }
}

async function writeAggregates(sql: { query(text: string, params?: unknown[]): Promise<unknown> }, rows: Aggregate[]): Promise<void> {
  // Deterministic order also keeps lock order stable between concurrent flushers.
  const sorted = [...rows].sort((a, b) => (a.day + a.product + a.kind + a.label < b.day + b.product + b.kind + b.label ? -1 : 1));
  for (let i = 0; i < sorted.length; i += 500) {
    const chunk = sorted.slice(i, i + 500);
    const params: unknown[] = [];
    const values = chunk.map((r) => {
      params.push(r.tenantId, r.day, r.product, r.kind, r.label, r.amount, r.events);
      const n = params.length;
      return `($${n - 6}, $${n - 5}::date, $${n - 4}, $${n - 3}, $${n - 2}, $${n - 1}::float8, $${n}::bigint)`;
    });
    await sql.query(
      `INSERT INTO usage_daily (tenant_id, day, product, kind, label, amount, events) VALUES ${values.join(', ')}
       ON CONFLICT (tenant_id, day, product, kind, label)
       DO UPDATE SET amount = usage_daily.amount + EXCLUDED.amount, events = usage_daily.events + EXCLUDED.events, updated_at = now()`,
      params,
    );
  }
}
