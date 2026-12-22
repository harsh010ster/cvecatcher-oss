/**
 * EventSink that is never in the request path: record() validates synchronously, queues and returns; a timer (or the
 * batch size) flushes to the store. Invalid events, opted-out workspaces, a full buffer and store failures are logged
 * (event name and rule only) and dropped. record() never throws and never waits for the database.
 */
import type { EventSink, Logger, ProductEvent, TenantId } from '@cvecatcher/contracts';
import type { Db } from '@cvecatcher/platform-core';
import { InvalidEventError, validateEvent } from './schema.js';
import { PgTelemetryStore, type TelemetryStore } from './store.js';

export interface BufferedEventSinkOptions {
  store: TelemetryStore;
  logger: Logger;
  /** Flush every N ms (timer is unref'd). 0 disables the timer (tests, or call flush() yourself). Default 5000. */
  flushIntervalMs?: number;
  /** Flush as soon as this many events are queued. Default 200. */
  batchSize?: number;
  /** Queue bound; beyond it new events are dropped (and counted). Default 10000. */
  maxBuffer?: number;
  /** How long an opt-out lookup is cached. Default 60 s. */
  optOutTtlMs?: number;
  /** Global kill switch (e.g. self-hosted with telemetry off). Default true. */
  enabled?: boolean;
  now?: () => number;
}

export interface SinkStats {
  recorded: number;
  written: number;
  invalid: number;
  optedOut: number;
  overflow: number;
  failed: number;
}

export class BufferedEventSink implements EventSink {
  private queue: ProductEvent[] = [];
  private flushing: Promise<void> | null = null;
  private timer: ReturnType<typeof setInterval> | null = null;
  private readonly optOut = new Map<TenantId, { value: boolean; until: number }>();
  readonly stats: SinkStats = { recorded: 0, written: 0, invalid: 0, optedOut: 0, overflow: 0, failed: 0 };
  private readonly batchSize: number;
  private readonly maxBuffer: number;
  private readonly ttl: number;
  private readonly now: () => number;

  constructor(private readonly opts: BufferedEventSinkOptions) {
    this.batchSize = Math.max(1, opts.batchSize ?? 200);
    this.maxBuffer = Math.max(this.batchSize, opts.maxBuffer ?? 10_000);
    this.ttl = opts.optOutTtlMs ?? 60_000;
    this.now = opts.now ?? Date.now;
    const every = opts.flushIntervalMs ?? 5_000;
    if (every > 0 && opts.enabled !== false) {
      this.timer = setInterval(() => void this.flush(), every);
      this.timer.unref?.();
    }
  }

  /** Never throws. Resolves once the event is queued (or dropped), not when it is written. */
  async record(event: ProductEvent): Promise<void> {
    if (this.opts.enabled === false) return;
    let e: ProductEvent;
    try {
      e = validateEvent(event);
    } catch (err) {
      this.stats.invalid++;
      const rule = err instanceof InvalidEventError ? err.rule : 'invalid';
      const key = err instanceof InvalidEventError ? err.key : undefined;
      this.opts.logger.warn('product event rejected', { event: typeof event?.name === 'string' ? event.name.slice(0, 40) : 'unknown', rule, ...(key ? { key } : {}) });
      return;
    }
    if (this.queue.length >= this.maxBuffer) {
      this.stats.overflow++;
      if (this.stats.overflow === 1 || this.stats.overflow % 1000 === 0) this.opts.logger.warn('product event buffer full; dropping', { dropped: this.stats.overflow });
      return;
    }
    this.queue.push(e);
    this.stats.recorded++;
    if (this.queue.length >= this.batchSize) void this.flush();
  }

  /** Writes everything queued. Safe to call concurrently; never throws. */
  flush(): Promise<void> {
    if (this.flushing) return this.flushing.then(() => (this.queue.length ? this.flush() : undefined));
    if (!this.queue.length) return Promise.resolve();
    this.flushing = this.drain().finally(() => { this.flushing = null; });
    return this.flushing;
  }

  /** Stops the timer and flushes. */
  async close(): Promise<void> {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
    await this.flush();
  }

  /** Drops the cached opt-out of a workspace (call after changing it). */
  forgetOptOut(tenantId: TenantId): void {
    this.optOut.delete(tenantId);
  }

  private async isOptedOut(tenantId: TenantId): Promise<boolean> {
    const hit = this.optOut.get(tenantId);
    if (hit && hit.until > this.now()) return hit.value;
    const value = await this.opts.store.isOptedOut(tenantId);
    this.optOut.set(tenantId, { value, until: this.now() + this.ttl });
    return value;
  }

  private async drain(): Promise<void> {
    while (this.queue.length) {
      const batch = this.queue.splice(0, this.batchSize);
      try {
        const keep: ProductEvent[] = [];
        for (const e of batch) {
          if (await this.isOptedOut(e.tenantId)) this.stats.optedOut++;
          else keep.push(e);
        }
        if (keep.length) await this.opts.store.insertEvents(keep);
        this.stats.written += keep.length;
      } catch (err) {
        this.stats.failed += batch.length;
        // The error message may hold SQL or values: log its class only.
        this.opts.logger.error('product events dropped: store write failed', { events: batch.length, error: err instanceof Error ? err.name : 'unknown' });
      }
    }
  }
}

/** The production sink: BufferedEventSink over PgTelemetryStore (product_events). */
export class PgEventSink extends BufferedEventSink {
  readonly store: PgTelemetryStore;
  constructor(db: Db, opts: Omit<BufferedEventSinkOptions, 'store'>) {
    const store = new PgTelemetryStore(db);
    super({ ...opts, store });
    this.store = store;
  }

  /** Changes the workspace opt-out and applies it to this process at once. */
  async setOptOut(tenantId: TenantId, optedOut: boolean, now: string): Promise<void> {
    await this.store.setOptOut(tenantId, optedOut, now);
    this.forgetOptOut(tenantId);
  }
}

/** A sink that records nothing (telemetry disabled). */
export const NOOP_EVENT_SINK: EventSink = { record: async () => {} };
