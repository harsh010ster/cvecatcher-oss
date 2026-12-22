import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { TenantId } from '@cvecatcher/contracts';

export interface SignalRequest {
  workflowId: string;
  signalName: string;
  arg: unknown;
}

export interface StartRequest {
  workflowType: string;
  workflowId: string;
  taskQueue: string;
  args: unknown[];
}

/**
 * The bridge's only door into Temporal. Each tenant has its own namespace, so every call names the tenant.
 * Implementations: TemporalClientGateway (production) and RecordingTemporalGateway (tests).
 */
export interface TemporalGateway {
  /** 'not_found' when the workflow is not running (e.g. stale Slack button); the bridge treats it as a no-op. */
  signal(tenantId: TenantId, req: SignalRequest): Promise<'delivered' | 'not_found'>;
  /** 'already_started' when a run with this id is open (webhook redelivery). */
  start(tenantId: TenantId, req: StartRequest): Promise<'started' | 'already_started'>;
}

/** In-memory gateway for tests: records calls; optionally pretends some workflows don't exist. */
export class RecordingTemporalGateway implements TemporalGateway {
  readonly signals: (SignalRequest & { tenantId: TenantId })[] = [];
  readonly starts: (StartRequest & { tenantId: TenantId })[] = [];
  constructor(private readonly opts: { missingWorkflows?: Set<string>; fail?: boolean } = {}) {}
  async signal(tenantId: TenantId, req: SignalRequest) {
    if (this.opts.fail) throw new Error('temporal unavailable');
    if (this.opts.missingWorkflows?.has(req.workflowId)) return 'not_found' as const;
    this.signals.push({ tenantId, ...req });
    return 'delivered' as const;
  }
  async start(tenantId: TenantId, req: StartRequest) {
    if (this.opts.fail) throw new Error('temporal unavailable');
    if (this.starts.some((s) => s.tenantId === tenantId && s.workflowId === req.workflowId)) return 'already_started' as const;
    this.starts.push({ tenantId, ...req });
    return 'started' as const;
  }
}

/** Structural subset of @temporalio/client's Client that the gateway uses (keeps tests free of a server). */
export interface TemporalClientLike {
  workflow: {
    getHandle(workflowId: string): { signal(name: string, arg: unknown): Promise<void> };
    start(workflowType: string, opts: { workflowId: string; taskQueue: string; args: unknown[] }): Promise<unknown>;
  };
}

/**
 * Production gateway over @temporalio/client. `clientFor(tenantId)` returns a Client bound to the tenant's
 * namespace (and its per-tenant payload codec); see createTemporalClientFactory().
 */
export class TemporalClientGateway implements TemporalGateway {
  constructor(private readonly clientFor: (tenantId: TenantId) => Promise<TemporalClientLike>) {}

  async signal(tenantId: TenantId, req: SignalRequest): Promise<'delivered' | 'not_found'> {
    const client = await this.clientFor(tenantId);
    try {
      await client.workflow.getHandle(req.workflowId).signal(req.signalName, req.arg);
      return 'delivered';
    } catch (e) {
      if (errorName(e) === 'WorkflowNotFoundError') return 'not_found';
      throw e;
    }
  }

  async start(tenantId: TenantId, req: StartRequest): Promise<'started' | 'already_started'> {
    const client = await this.clientFor(tenantId);
    try {
      await client.workflow.start(req.workflowType, { workflowId: req.workflowId, taskQueue: req.taskQueue, args: req.args });
      return 'started';
    } catch (e) {
      if (errorName(e) === 'WorkflowExecutionAlreadyStartedError') return 'already_started';
      throw e;
    }
  }
}

function errorName(e: unknown): string | undefined {
  return e instanceof Error ? e.name : undefined;
}

/** mTLS settings of the Temporal connection (same files and variables as apps/worker loadTemporalTls). */
export interface TemporalTlsSettings {
  /** Directory with tls.crt, tls.key and optionally ca.crt (VC_TEMPORAL_TLS_DIR; helm mounts the Secret there). */
  tlsDir?: string;
  /** SNI / certificate name override (VC_TEMPORAL_TLS_SERVER_NAME). */
  tlsServerName?: string;
}

/** The `tls` option of @temporalio/client Connection.connect. */
export interface TemporalTlsConfig {
  clientCertPair: { crt: Buffer; key: Buffer };
  serverRootCACertificate?: Buffer;
  serverNameOverride?: string;
}

/** Reads the TLS files; undefined without a directory (plain gRPC, the single-server stack). File errors throw. */
export async function loadTemporalTls(t: TemporalTlsSettings): Promise<TemporalTlsConfig | undefined> {
  if (!t.tlsDir?.trim()) return undefined;
  const [crt, key, ca] = await Promise.all([
    readFile(join(t.tlsDir, 'tls.crt')),
    readFile(join(t.tlsDir, 'tls.key')),
    readFile(join(t.tlsDir, 'ca.crt')).catch(() => undefined),
  ]);
  return {
    clientCertPair: { crt, key },
    ...(ca ? { serverRootCACertificate: ca } : {}),
    ...(t.tlsServerName?.trim() ? { serverNameOverride: t.tlsServerName.trim() } : {}),
  };
}

/** VC_TEMPORAL_TLS_DIR / VC_TEMPORAL_TLS_SERVER_NAME from an env object. */
export function temporalTlsFromEnv(env: Record<string, string | undefined>): TemporalTlsSettings {
  return {
    ...(env['VC_TEMPORAL_TLS_DIR']?.trim() ? { tlsDir: env['VC_TEMPORAL_TLS_DIR'].trim() } : {}),
    ...(env['VC_TEMPORAL_TLS_SERVER_NAME']?.trim() ? { tlsServerName: env['VC_TEMPORAL_TLS_SERVER_NAME'].trim() } : {}),
  };
}

/** The parts of @temporalio/client the factory uses (a seam for tests; production imports the real module). */
export interface TemporalClientModule {
  Connection: { connect(opts: { address: string; tls?: TemporalTlsConfig }): Promise<unknown> };
  Client: new (opts: { connection: unknown; namespace: string; dataConverter?: unknown }) => unknown;
}

export interface TemporalClientFactoryOptions {
  address: string;
  /** Tenant -> namespace. Default: `vc-${tenantId}`. */
  namespaceFor?: (tenantId: TenantId) => string;
  /** Per-tenant data converter (payload codec from platform-core's codec area). */
  dataConverterFor?: (tenantId: TenantId) => unknown;
  /**
   * WP-104 (PR #98 finding 5): mTLS. Default: VC_TEMPORAL_TLS_DIR / VC_TEMPORAL_TLS_SERVER_NAME from `env` (default
   * process.env), as the worker reads them, so every bridge mode honours the variable helm sets.
   * TODO: main.ts can pass `tls: temporalTlsFromEnv(env)` explicitly.
   */
  tls?: TemporalTlsSettings;
  env?: Record<string, string | undefined>;
  /** Test seam. Default: `import('@temporalio/client')`. */
  loadModule?: () => Promise<TemporalClientModule>;
}

/** Lazily connects once (with TLS when configured) and caches one Client per tenant namespace. */
export function createTemporalClientFactory(opts: TemporalClientFactoryOptions): (tenantId: TenantId) => Promise<TemporalClientLike> {
  let connection: Promise<unknown> | undefined;
  const clients = new Map<TenantId, Promise<TemporalClientLike>>();
  const tlsSettings = opts.tls ?? temporalTlsFromEnv(opts.env ?? process.env);
  const load = opts.loadModule ?? (async () => (await import('@temporalio/client')) as unknown as TemporalClientModule);
  return (tenantId) => {
    let c = clients.get(tenantId);
    if (!c) {
      c = (async () => {
        const temporal = await load();
        connection ??= (async () => {
          const tls = await loadTemporalTls(tlsSettings);
          return temporal.Connection.connect({ address: opts.address, ...(tls ? { tls } : {}) });
        })().catch((e: unknown) => {
          connection = undefined;
          throw e;
        });
        const conn = await connection;
        const dataConverter = opts.dataConverterFor?.(tenantId);
        return new temporal.Client({
          connection: conn,
          namespace: (opts.namespaceFor ?? ((t) => `vc-${t}`))(tenantId),
          ...(dataConverter ? { dataConverter } : {}),
        }) as unknown as TemporalClientLike;
      })();
      c.catch(() => clients.delete(tenantId));
      clients.set(tenantId, c);
    }
    return c;
  };
}
