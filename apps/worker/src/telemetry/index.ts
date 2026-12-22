/**
 * WP-106 worker telemetry hooks: scan health (scan_completed / scan_failed with duration, component and gap counts per
 * ecosystem, first_scan_completed for the funnel) and fix PR outcomes (opened / merged / failed CI per ecosystem).
 *
 * Integrator wiring (compose.ts is not WP-106's): build one `WorkerTelemetry` over @cvecatcher/telemetry's
 * PgEventSink and call it where detect finishes a scan and where Fix learns a PR's fate, e.g.
 *   const telemetry = createWorkerTelemetry({ sink: new PgEventSink(db, { logger }), clock, logger });
 *   telemetry.scanCompleted({ tenantId, durationMs, components: sbom.components, coverageGaps: result.coverageGaps, first });
 * Every hook is fire-and-forget: it never throws and never waits for the database. Only counts, durations and
 * enumerations leave this module (ecosystems outside the known list become "other"); paths, purls, repo and package
 * names are read to count them and then dropped.
 */
import { ECOSYSTEMS, type Clock, type CoverageGap, type Ecosystem, type EventSink, type Logger, type ProductEvent, type ProductEventName, type TenantId } from '@cvecatcher/contracts';

export type ScanFailureReason = 'timeout' | 'clone-failed' | 'tool-failed' | 'feed-failed' | 'too-large' | 'cancelled' | 'other';

/** Anything with an ecosystem: SBOM components (`ecosystem`) or purl strings (`pkg:npm/...`). */
export type CountableComponent = { ecosystem?: string | null; purl?: string | null } | string;

export interface ScanCompletedInput {
  tenantId: TenantId;
  durationMs: number;
  components: readonly CountableComponent[];
  coverageGaps?: readonly Pick<CoverageGap, 'kind' | 'ecosystem'>[];
  /** The workspace's first completed scan (the funnel step first_scan_completed). */
  first?: boolean;
  trigger?: 'manual' | 'schedule' | 'push' | 'onboarding';
  findings?: number;
}

export interface ScanFailedInput {
  tenantId: TenantId;
  durationMs?: number;
  reason: ScanFailureReason;
  ecosystem?: string;
  trigger?: ScanCompletedInput['trigger'];
}

export interface FixPrInput {
  tenantId: TenantId;
  ecosystem?: string;
  /** fix_pr_merged only: merged by the auto-merge policy, not by a person (not counted as activity). */
  auto?: boolean;
}

export interface WorkerTelemetry {
  scanCompleted(input: ScanCompletedInput): void;
  scanFailed(input: ScanFailedInput): void;
  fixPrOpened(input: FixPrInput): void;
  fixPrMerged(input: FixPrInput): void;
  fixPrFailedCi(input: FixPrInput): void;
}

const ECO = new Set<string>(ECOSYSTEMS);
/** purl types that differ from our ecosystem keys. */
const PURL_TYPE: Readonly<Record<string, Ecosystem>> = { gem: 'rubygems', golang: 'go', docker: 'oci', apk: 'apk', alpm: 'generic' };

export function ecosystemKey(e: string | null | undefined): Ecosystem | 'other' {
  if (!e) return 'other';
  const k = e.toLowerCase();
  if (ECO.has(k)) return k as Ecosystem;
  const purl = /^pkg:([a-z0-9.+-]+)\//.exec(k)?.[1] ?? (k.startsWith('pkg:') ? k.slice(4) : undefined);
  if (purl) return ECO.has(purl) ? (purl as Ecosystem) : PURL_TYPE[purl] ?? 'other';
  return PURL_TYPE[k] ?? 'other';
}

function componentEcosystem(c: CountableComponent): Ecosystem | 'other' {
  if (typeof c === 'string') return ecosystemKey(c);
  return ecosystemKey(c.ecosystem ?? c.purl ?? null);
}

/** Per-ecosystem component and gap counts as event props (`components.npm`, `gaps.npm`). */
export function scanProps(input: Pick<ScanCompletedInput, 'components' | 'coverageGaps'>): Record<string, number> {
  const components = new Map<string, number>();
  for (const c of input.components) {
    const k = componentEcosystem(c);
    components.set(k, (components.get(k) ?? 0) + 1);
  }
  const gaps = new Map<string, number>();
  for (const g of input.coverageGaps ?? []) {
    const k = ecosystemKey(g.ecosystem ?? null);
    gaps.set(k, (gaps.get(k) ?? 0) + 1);
  }
  const out: Record<string, number> = {};
  for (const k of [...new Set([...components.keys(), ...gaps.keys()])].sort()) {
    out[`components.${k}`] = components.get(k) ?? 0;
    out[`gaps.${k}`] = gaps.get(k) ?? 0;
  }
  return out;
}

const duration = (ms: number | undefined) => (ms === undefined || !Number.isFinite(ms) ? undefined : Math.max(0, Math.round(ms)));

export function createWorkerTelemetry(opts: { sink: EventSink; clock: Clock; logger?: Logger }): WorkerTelemetry {
  const emit = (name: ProductEventName, tenantId: TenantId, props: NonNullable<ProductEvent['props']>) => {
    try {
      const event: ProductEvent = { name, tenantId, at: opts.clock.now().toISOString(), props };
      opts.sink.record(event).catch(() => opts.logger?.warn('product event dropped', { event: name }));
    } catch {
      opts.logger?.warn('product event dropped', { event: name });
    }
  };
  const fix = (name: ProductEventName) => (i: FixPrInput) =>
    emit(name, i.tenantId, { ecosystem: ecosystemKey(i.ecosystem), source: 'worker', ...(name === 'fix_pr_merged' && i.auto ? { auto: true } : {}) });
  return {
    scanCompleted(i) {
      try {
        const per = scanProps(i);
        const ecosystems = Object.keys(per).filter((k) => k.startsWith('components.')).length;
        const props: NonNullable<ProductEvent['props']> = {
          ...per,
          components: i.components.length,
          gaps: i.coverageGaps?.length ?? 0,
          ecosystems,
          ...(duration(i.durationMs) !== undefined ? { durationMs: duration(i.durationMs)! } : {}),
          ...(i.trigger ? { trigger: i.trigger } : {}),
          ...(i.findings !== undefined ? { findings: Math.max(0, Math.trunc(i.findings)) } : {}),
        };
        emit('scan_completed', i.tenantId, props);
        if (i.first) emit('first_scan_completed', i.tenantId, { components: i.components.length, ...(props.durationMs !== undefined ? { durationMs: props.durationMs } : {}) });
      } catch {
        opts.logger?.warn('product event dropped', { event: 'scan_completed' });
      }
    },
    scanFailed(i) {
      const d = duration(i.durationMs);
      emit('scan_failed', i.tenantId, {
        reason: i.reason,
        ...(i.ecosystem ? { ecosystem: ecosystemKey(i.ecosystem) } : {}),
        ...(d !== undefined ? { durationMs: d } : {}),
        ...(i.trigger ? { trigger: i.trigger } : {}),
      });
    },
    fixPrOpened: fix('fix_pr_opened'),
    fixPrMerged: fix('fix_pr_merged'),
    fixPrFailedCi: fix('fix_pr_failed_ci'),
  };
}

/** Maps a thrown error to a failure reason by its class/code only (never its message, which may hold paths). */
export function scanFailureReason(e: unknown): ScanFailureReason {
  if (!e || typeof e !== 'object') return 'other';
  const name = String((e as { name?: unknown }).name ?? '');
  const code = String((e as { code?: unknown }).code ?? '');
  if (/timeout/i.test(name) || code === 'ETIMEDOUT' || name === 'TimeoutFailure') return 'timeout';
  if (/cancel/i.test(name)) return 'cancelled';
  if (/clone|checkout|git/i.test(name)) return 'clone-failed';
  if (/too.?large|size/i.test(name)) return 'too-large';
  if (/feed|advisory/i.test(name)) return 'feed-failed';
  if (/tool|command|spawn/i.test(name) || code === 'ENOENT') return 'tool-failed';
  return 'other';
}

/**
 * Daily retention activity (13 months for events and feedback, 180 days for feedback text). The integrator registers it
 * with the platform schedules, passing @cvecatcher/telemetry's PgTelemetryStore.
 */
export function createTelemetryRetentionActivity(opts: { store: { prune(now: string): Promise<{ events: number; feedback: number; texts: number }> }; clock: Clock; logger: Logger }) {
  return async function pruneProductTelemetry(): Promise<{ events: number; feedback: number; texts: number }> {
    const r = await opts.store.prune(opts.clock.now().toISOString());
    opts.logger.info('product telemetry retention applied', r);
    return r;
  };
}

// WP-116 wiring (compose.ts): activity decorators that emit the events above, the first-scan ledger and the pepper.
export * from './wiring.js';
export * from './pepper.js';
