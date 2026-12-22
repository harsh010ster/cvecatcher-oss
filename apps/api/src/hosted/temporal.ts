/**
 * Temporal for the multi-tenant API. Every tenant's payloads are encrypted with ITS key (TenantPayloadCodec), so
 * the API keeps one Temporal client per tenant over one shared connection.
 *
 * WorkflowSignaler (ApiDeps.workflows) has no tenant argument, and lifecycle workflow ids carry no tenant. The tenant of
 * the request in flight comes from an AsyncLocalStorage that the hosted handler opens per request and the
 * authenticator fills in (`withRequestTenant`, `tenantRecordingAuthenticator`).
 * TODO(contract-change): `WorkflowSignaler.signal(ctx, ...)` (the router has ctx.tenant) would remove this.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import type { SignalDefinition } from '@temporalio/common';
import type { TenantId } from '@cvecatcher/contracts';
import { TemporalUploadPipeline, type UploadPipeline } from '@cvecatcher/inventory';
import type { Authenticator } from '../auth/principal.js';
import type { TemporalStartClientLike } from '../routes/repos.js';
import { TemporalWorkflowSignaler, type TemporalClientLike, type WorkflowSignaler } from '../temporal.js';

type SignalWithStartClientLike = ConstructorParameters<typeof TemporalUploadPipeline>[0];

/** What the API uses of a tenant's Temporal client. @temporalio/client's Client fits. */
export interface TenantTemporalClient {
  workflow: TemporalClientLike['workflow'] & TemporalStartClientLike['workflow'] & SignalWithStartClientLike['workflow'];
}

export interface TenantTemporal {
  clientFor(tenantId: TenantId): Promise<TenantTemporalClient>;
  ready(): Promise<boolean>;
}

/** Caches one client per tenant; `create` builds it (shared connection, tenant codec). */
export class CachingTenantTemporal implements TenantTemporal {
  private readonly clients = new Map<TenantId, Promise<TenantTemporalClient>>();
  constructor(
    private readonly create: (tenantId: TenantId) => TenantTemporalClient | Promise<TenantTemporalClient>,
    private readonly probe: () => Promise<boolean> = async () => true,
  ) {}

  clientFor(tenantId: TenantId): Promise<TenantTemporalClient> {
    let c = this.clients.get(tenantId);
    if (!c) {
      c = Promise.resolve(this.create(tenantId));
      this.clients.set(tenantId, c);
      c.catch(() => this.clients.delete(tenantId));
    }
    return c;
  }

  ready(): Promise<boolean> {
    return this.probe();
  }
}

const requestTenant = new AsyncLocalStorage<{ tenantId?: TenantId }>();

/** Runs one request with a slot for its tenant (filled by the authenticator). */
export function withRequestTenant<T>(fn: () => Promise<T>): Promise<T> {
  return requestTenant.run({}, fn);
}

export function currentRequestTenant(): TenantId | undefined {
  return requestTenant.getStore()?.tenantId;
}

/** Records the authenticated principal's tenant for the request in flight. */
export function tenantRecordingAuthenticator(inner: Authenticator): Authenticator {
  return {
    async authenticate(req) {
      const p = await inner.authenticate(req);
      const slot = requestTenant.getStore();
      if (slot && !p.anonymous) slot.tenantId = p.tenantId;
      return p;
    },
  };
}

/** Signals with the client of the request's tenant. Fails closed when no tenant is known. */
export class TenantWorkflowSignaler implements WorkflowSignaler {
  constructor(private readonly temporal: TenantTemporal) {}

  async signal<A>(workflowId: string, def: SignalDefinition<[A]>, arg: A): Promise<void> {
    const tenantId = currentRequestTenant();
    if (!tenantId) throw new Error('no tenant for this workflow signal');
    await new TemporalWorkflowSignaler(await this.temporal.clientFor(tenantId)).signal(workflowId, def, arg);
  }

  ready(): Promise<boolean> {
    return this.temporal.ready();
  }
}

/** CI uploads: the detect signal goes through the uploading tenant's client (the event names the tenant). */
export class TenantUploadPipeline implements UploadPipeline {
  constructor(private readonly temporal: TenantTemporal) {}
  async sbomUploaded(e: Parameters<UploadPipeline['sbomUploaded']>[0]): Promise<void> {
    await new TemporalUploadPipeline(await this.temporal.clientFor(e.tenantId)).sbomUploaded(e);
  }
}
