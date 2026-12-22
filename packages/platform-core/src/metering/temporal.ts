/**
 * Temporal instrumentation, typed structurally so platform-core does not depend on @temporalio/worker or
 * @temporalio/client. The shapes match the SDK's ActivityInterceptorsFactory and WorkflowClientInterceptor.
 *
 * Activities: one `temporal_action` and the wall time (`cpu_ms`) per execution, labelled with the activity name;
 * the tenant comes from the first argument (a tenant id string or an object with `tenantId`), else "platform".
 * The execution runs inside a usage scope, so MeteredHttpClient and the AI/checkout helpers attribute to it.
 */
import type { Meter, Product, UsageRecord } from '@cvecatcher/contracts';
import { isUsageTenant, sanitizeLabel } from './meter.js';
import { currentUsageScope, runWithUsageScope, type UsageScope } from './scope.js';

export interface MeteringInterceptorOptions {
  /** Product an activity / workflow type belongs to. Default: "platform". */
  productOf?: (typeName: string) => Product | 'platform';
  /** Monotonic milliseconds; injectable for tests. */
  nowMs?: () => number;
}

/** First-argument tenant: a tenant id string, or `{ tenantId }` (activity inputs are serialisable objects). */
export function tenantFromArgs(args: readonly unknown[] | undefined): UsageRecord['tenantId'] {
  const first = args?.[0];
  if (isUsageTenant(first)) return first;
  if (first && typeof first === 'object' && 'tenantId' in first) {
    const t = (first as { tenantId?: unknown }).tenantId;
    if (isUsageTenant(t)) return t;
  }
  return 'platform';
}

function safeRecord(meter: Meter, rec: UsageRecord): void {
  try {
    meter.record(rec);
  } catch {
    /* metering never breaks the caller */
  }
}

/** Minimal activity context: the SDK passes `Context` whose `info.activityType` is the activity name. */
export interface MeteredActivityContext {
  readonly info: { readonly activityType: string };
}

export interface MeteringActivityInbound {
  execute<I extends { readonly args: unknown[] }, O>(input: I, next: (input: I) => Promise<O>): Promise<O>;
}

/** Worker option `interceptors.activity: [meteringActivityInterceptors(meter, opts)]`. */
export function meteringActivityInterceptors(meter: Meter, opts: MeteringInterceptorOptions = {}): (ctx: MeteredActivityContext) => { inbound: MeteringActivityInbound } {
  const nowMs = opts.nowMs ?? (() => performance.now());
  return (ctx) => {
    const name = sanitizeLabel(ctx.info.activityType);
    return {
      inbound: {
        async execute(input, next) {
          let scope: UsageScope;
          try {
            const tenantId = tenantFromArgs(input.args);
            scope = { tenantId, product: opts.productOf?.(ctx.info.activityType) ?? 'platform' };
          } catch {
            scope = { tenantId: 'platform', product: 'platform' };
          }
          const started = nowMs();
          try {
            return await runWithUsageScope(scope, () => next(input));
          } finally {
            const ms = Math.max(0, Math.round(nowMs() - started));
            safeRecord(meter, { ...scope, kind: 'temporal_action', label: name, amount: 1 });
            safeRecord(meter, { ...scope, kind: 'cpu_ms', label: name, amount: ms });
          }
        },
      },
    };
  };
}

/** Structural subset of the SDK's WorkflowClientInterceptor inputs. */
interface StartLike {
  readonly workflowType: string;
  readonly options: { readonly args?: unknown };
}
interface SignalLike {
  readonly signalName: string;
}
interface SignalWithStartLike extends StartLike {
  readonly signalName: string;
}

export interface MeteringWorkflowClientInterceptor {
  startWithDetails<I extends StartLike, O>(input: I, next: (input: I) => Promise<O>): Promise<O>;
  signal<I extends SignalLike, O>(input: I, next: (input: I) => Promise<O>): Promise<O>;
  signalWithStart<I extends SignalWithStartLike, O>(input: I, next: (input: I) => Promise<O>): Promise<O>;
}

/**
 * Client option `interceptors.workflow: [meteringWorkflowClientInterceptor(meter, opts)]`: one `temporal_action` per
 * workflow start / signal (label = workflow type or "signal.<name>"). Tenant: first workflow argument, else the
 * current usage scope (e.g. a signal sent from inside a metered activity), else "platform". Only successful calls count.
 */
export function meteringWorkflowClientInterceptor(meter: Meter, opts: MeteringInterceptorOptions = {}): MeteringWorkflowClientInterceptor {
  const scopeFor = (typeName: string | null, args: unknown): UsageScope => {
    const current = currentUsageScope();
    const fromArgs = Array.isArray(args) ? tenantFromArgs(args) : 'platform';
    const tenantId = fromArgs !== 'platform' ? fromArgs : current.tenantId;
    const product = typeName ? (opts.productOf?.(typeName) ?? current.product) : current.product;
    return { tenantId, product };
  };
  return {
    async startWithDetails(input, next) {
      const out = await next(input);
      safeRecord(meter, { ...scopeFor(input.workflowType, input.options.args), kind: 'temporal_action', label: sanitizeLabel(input.workflowType), amount: 1 });
      return out;
    },
    async signal(input, next) {
      const out = await next(input);
      safeRecord(meter, { ...scopeFor(null, undefined), kind: 'temporal_action', label: sanitizeLabel(`signal.${input.signalName}`), amount: 1 });
      return out;
    },
    async signalWithStart(input, next) {
      const out = await next(input);
      const scope = scopeFor(input.workflowType, input.options.args);
      safeRecord(meter, { ...scope, kind: 'temporal_action', label: sanitizeLabel(input.workflowType), amount: 1 });
      safeRecord(meter, { ...scope, kind: 'temporal_action', label: sanitizeLabel(`signal.${input.signalName}`), amount: 1 });
      return out;
    },
  };
}
