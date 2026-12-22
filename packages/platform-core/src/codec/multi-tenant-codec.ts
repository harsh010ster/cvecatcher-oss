/**
 * Temporal PayloadCodec for a worker that serves every workspace (hosted mode, one namespace).
 *
 * The hosted API encrypts each workspace's payloads with that workspace's key (TenantPayloadCodec per tenant). The
 * hosted worker sees payloads of every workspace on one connection, so a single-tenant codec either refuses them
 * (TenantIsolationError) or, for payloads the worker produces, would encrypt them under the deployment's key. This codec:
 *
 * - **decode:** picks the key from the payload's `vc-tenant` metadata. The Kms decrypts only with that tenant's key, so
 *   a relabelled payload fails to decrypt. When the serialization context names a workflow whose tenant is already
 *   known (from an earlier payload, or from its id), a payload labelled for any other tenant is refused before any key
 *   is touched (TenantIsolationError).
 * - **encode:** encrypts with the tenant of the workflow that owns the payload (Temporal's SerializationContext):
 *   first the tenant learned from that workflow's decoded payloads, then the tenant in its id (`inventory:<t>:...`,
 *   `finding:<t>|...`, see `tenantFromWorkflowId`), then the fallback tenant (the deployment's own: advisory sync,
 *   maintenance). Payloads encoded without a context (none in the worker today) also use the fallback.
 *
 * Wire format is TenantPayloadCodec's, so the API's per-tenant codecs and this one read each other's payloads.
 */
import type { Payload, PayloadCodec, SerializationContext } from '@temporalio/common';
import { TenantIsolationError, type Kms, type TenantId } from '@cvecatcher/contracts';
import { ENCRYPTED_ENCODING, TENANT_METADATA_KEY, TenantPayloadCodec } from './payload-codec.js';

const fromUtf8 = (b: Uint8Array | null | undefined) => (b ? new TextDecoder().decode(b) : undefined);

/** Workflow-id prefixes followed by `:<tenantId>` (contracts workflowIds, apps/worker schedules and hosted schedules). */
const TENANT_PREFIXES = [
  'inventory',
  'detect',
  'packagewatch',
  'detect-keepalive',
  'package-watch-keepalive',
  'planned-rescan',
  'weekly-digest',
] as const;
/** Temporal schedules append `-<RFC 3339 time>` to the workflow ids they start. */
const SCHEDULE_SUFFIX = /-\d{4}-\d{2}-\d{2}T[0-9:.]+Z?$/;
const TENANT_ID = /^[A-Za-z0-9_.-]{1,128}$/;

/**
 * The tenant a workflow id names, or undefined when it names none (system workflows such as `advisory-sync:osv`).
 * Finding-scoped ids (`lifecycle:finding:<t>|...`, `triage:`, `fixwatch:`, `remediation:`) carry it in the finding id.
 */
export function tenantFromWorkflowId(workflowId: string): TenantId | undefined {
  const finding = /(?:^|:)finding:([^|:]+)\|/.exec(workflowId);
  if (finding) return TENANT_ID.test(finding[1]!) ? finding[1]! : undefined;
  const id = workflowId.replace(SCHEDULE_SUFFIX, '');
  for (const prefix of TENANT_PREFIXES) {
    if (!id.startsWith(`${prefix}:`)) continue;
    const tenant = id.slice(prefix.length + 1).split(':')[0]!;
    return TENANT_ID.test(tenant) ? tenant : undefined;
  }
  return undefined;
}

export interface MultiTenantPayloadCodecOptions {
  /** The deployment's own tenant: encodes payloads of workflows that belong to no workspace. */
  fallbackTenantId: TenantId;
  /** Workflow ids whose tenant is remembered (bounded, oldest dropped first). Default 50 000. */
  maxRememberedWorkflows?: number;
  /** Override for tests or other id schemes. Default `tenantFromWorkflowId`. */
  tenantOfWorkflow?: (workflowId: string) => TenantId | undefined;
}

export class MultiTenantPayloadCodec implements PayloadCodec {
  private readonly codecs = new Map<TenantId, TenantPayloadCodec>();
  private readonly learned = new Map<string, TenantId>();
  private readonly max: number;
  private readonly parse: (workflowId: string) => TenantId | undefined;

  constructor(
    private readonly kms: Kms,
    private readonly opts: MultiTenantPayloadCodecOptions,
  ) {
    if (!opts.fallbackTenantId) throw new Error('MultiTenantPayloadCodec: fallbackTenantId required');
    this.max = opts.maxRememberedWorkflows ?? 50_000;
    this.parse = opts.tenantOfWorkflow ?? tenantFromWorkflowId;
  }

  /** The tenant whose key encodes payloads in this context. */
  tenantFor(context?: SerializationContext): TenantId {
    const wf = workflowOf(context);
    return (wf && (this.learned.get(wf) ?? this.parse(wf))) || this.opts.fallbackTenantId;
  }

  async encode(payloads: Payload[], context?: SerializationContext): Promise<Payload[]> {
    return this.codec(this.tenantFor(context)).encode(payloads);
  }

  async decode(payloads: Payload[], context?: SerializationContext): Promise<Payload[]> {
    const wf = workflowOf(context);
    const expected = wf ? (this.learned.get(wf) ?? this.parse(wf)) : undefined;
    return Promise.all(
      payloads.map(async (p) => {
        if (fromUtf8(p.metadata?.encoding) !== ENCRYPTED_ENCODING) return p;
        const owner = fromUtf8(p.metadata?.[TENANT_METADATA_KEY]);
        if (!owner || !TENANT_ID.test(owner)) throw new TenantIsolationError('payload names no valid tenant');
        if (expected && owner !== expected) throw new TenantIsolationError('payload belongs to another tenant than its workflow');
        const [decoded] = await this.codec(owner).decode([p]);
        if (wf && !expected) this.remember(wf, owner);
        return decoded!;
      }),
    );
  }

  private codec(tenantId: TenantId): TenantPayloadCodec {
    let c = this.codecs.get(tenantId);
    if (!c) {
      c = new TenantPayloadCodec(tenantId, this.kms);
      this.codecs.set(tenantId, c);
    }
    return c;
  }

  private remember(workflowId: string, tenantId: TenantId): void {
    if (this.learned.size >= this.max) this.learned.delete(this.learned.keys().next().value!);
    this.learned.set(workflowId, tenantId);
  }
}

function workflowOf(context?: SerializationContext): string | undefined {
  if (!context || context.type === 'nexus') return undefined;
  return context.workflowId || undefined;
}

/**
 * The codec a worker process uses: hosted mode serves every workspace (MultiTenantPayloadCodec, the given codec's
 * tenant as fallback); self-hosted keeps its single-tenant codec unchanged.
 */
export function workerPayloadCodec(codec: PayloadCodec, opts: { hosted: boolean }): PayloadCodec {
  if (!opts.hosted || codec instanceof MultiTenantPayloadCodec) return codec;
  if (!(codec instanceof TenantPayloadCodec)) throw new Error('workerPayloadCodec: hosted mode needs a TenantPayloadCodec (its Kms and tenant)');
  return new MultiTenantPayloadCodec(codec.kms, { fallbackTenantId: codec.tenantId });
}
