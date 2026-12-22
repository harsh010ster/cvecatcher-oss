import { ECOSYSTEM_INFO, ECOSYSTEMS, workflowIds, type Ecosystem, type Logger, type TenantId } from '@cvecatcher/contracts';
import { signals, TASK_QUEUES, WORKFLOWS, type PackagesReleasedSignal, type PackageWatchInput, type RegistryReleasedSignal } from '@cvecatcher/contracts/temporal';
import type { WatchedFindingLocator } from './lookups.js';
import { findingBelongsTo, type TenantRouting } from './routing.js';
import { verifyRegistrySignature } from './signatures.js';
import type { TemporalGateway } from './temporal.js';
import { DEFAULT_SIGNAL_ROUTES, emptyOutcome, json, SIGNAL_NAMES, type BridgeResponse, type InboundRequest, type SignalRoutes } from './types.js';

export interface RegistryWebhookDeps {
  /** Shared HMAC secret of the registry relay. */
  secret: string;
  routing: TenantRouting;
  gateway: TemporalGateway;
  watches: WatchedFindingLocator;
  logger: Logger;
  routes?: SignalRoutes;
  /**
   * WP-77 (watch packages, not findings). Which workflows a release event reaches:
   * - `daemon`: the tenant's package-watch daemon, ONE packagesReleased signal per (tenant, package), started with the
   *   package pending if it is not running;
   * - `legacyFixWatch`: one registryReleased per watching finding to its fixWatchWorkflow (pre-WP-77). Keep it on while
   *   tenants still have running fix-watches (until packageWatchHandoverWorkflow ran), then turn it off.
   * Default (option absent): the pre-WP-77 behaviour, `{ daemon: false, legacyFixWatch: true }`.
   */
  packageWatch?: RegistryRoutingMode;
}

export interface RegistryRoutingMode {
  daemon: boolean;
  legacyFixWatch: boolean;
}

export const LEGACY_REGISTRY_ROUTING: RegistryRoutingMode = { daemon: false, legacyFixWatch: true };
/** During the migration: the daemon and the still-running fix-watches. */
export const MIGRATION_REGISTRY_ROUTING: RegistryRoutingMode = { daemon: true, legacyFixWatch: true };
/** After the hand-over: the daemon only. */
export const PACKAGE_WATCH_REGISTRY_ROUTING: RegistryRoutingMode = { daemon: true, legacyFixWatch: false };

/** Ecosystems whose registry release events are accepted (contracts v0.5 ECOSYSTEM_INFO.registryEvents). */
const EVENT_ECOSYSTEMS: readonly Ecosystem[] = ECOSYSTEMS.filter((e) => ECOSYSTEM_INFO[e].registryEvents);

/**
 * Generic package-release event (POST /webhooks/registry), signed with
 * X-Cvecatcher-Signature-256: sha256=HMAC(secret, body):
 *   { "ecosystem": "npm", "packageName": "lodash", "version": "4.17.21", "tenantId"?: "t-acme" }
 * Without tenantId, every routed tenant with a finding watching that package is signalled.
 */
export interface RegistryReleaseEvent {
  ecosystem: Ecosystem;
  packageName: string;
  version: string;
  tenantId?: TenantId;
}

export function parseRegistryEvent(v: unknown): RegistryReleaseEvent | null {
  if (typeof v !== 'object' || v === null) return null;
  const o = v as Record<string, unknown>;
  if (typeof o.ecosystem !== 'string' || !EVENT_ECOSYSTEMS.includes(o.ecosystem as Ecosystem)) return null;
  if (typeof o.packageName !== 'string' || !o.packageName || o.packageName.length > 512) return null;
  if (typeof o.version !== 'string' || !o.version || o.version.length > 128) return null;
  if (o.tenantId !== undefined && typeof o.tenantId !== 'string') return null;
  return { ecosystem: o.ecosystem as Ecosystem, packageName: o.packageName, version: o.version, ...(o.tenantId ? { tenantId: o.tenantId as string } : {}) };
}

export class RegistryWebhookHandler {
  private readonly routes: SignalRoutes;
  constructor(private readonly deps: RegistryWebhookDeps) {
    this.routes = deps.routes ?? DEFAULT_SIGNAL_ROUTES;
  }

  async handle(req: InboundRequest): Promise<BridgeResponse> {
    const log = this.deps.logger.child({ source: 'registry' });
    if (!verifyRegistrySignature(this.deps.secret, req.rawBody, req.headers['x-cvecatcher-signature-256'])) {
      log.warn('registry webhook rejected: bad signature');
      return json(401, { error: 'invalid signature' });
    }
    let ev: RegistryReleaseEvent | null;
    try {
      ev = parseRegistryEvent(JSON.parse(req.rawBody.toString('utf8')));
    } catch {
      ev = null;
    }
    if (!ev) return json(400, { error: 'invalid release event' });

    let tenants: TenantId[];
    if (ev.tenantId) {
      if ((await this.deps.routing.region(ev.tenantId)) === null) return json(404, { error: 'unknown tenant' });
      tenants = [ev.tenantId];
    } else {
      tenants = await this.deps.routing.tenants();
    }
    const out = emptyOutcome();
    const mode = this.deps.packageWatch ?? LEGACY_REGISTRY_ROUTING;
    const arg: RegistryReleasedSignal = { packageName: ev.packageName, version: ev.version };
    for (const tenantId of tenants) {
      const findingIds = (await this.deps.watches.findingsWatching(tenantId, { ecosystem: ev.ecosystem, packageName: ev.packageName }))
        .filter((id) => findingBelongsTo(id, tenantId));
      if (mode.daemon && findingIds.length > 0) {
        const r = await this.signalDaemon(tenantId, ev);
        if (r === 'started') out.started++;
        else if (r === 'delivered') out.signals++;
      }
      if (!mode.legacyFixWatch) continue;
      for (const findingId of findingIds) {
        const workflowId = this.routes.registryReleased(findingId);
        const r = await this.deps.gateway.signal(tenantId, { workflowId, signalName: SIGNAL_NAMES.registryReleased, arg });
        if (r === 'delivered') out.signals++;
        else out.notRunning++;
      }
    }
    log.info('registry release processed', { ecosystem: ev.ecosystem, packageName: ev.packageName, version: ev.version, daemon: mode.daemon, legacyFixWatch: mode.legacyFixWatch, ...out });
    return json(200, { ok: true, ...out });
  }

  /** One packagesReleased per (tenant, package); starts the daemon with the package pending if it is not running. */
  private async signalDaemon(tenantId: TenantId, ev: RegistryReleaseEvent): Promise<'delivered' | 'started'> {
    const workflowId = workflowIds.packageWatch(tenantId);
    const sig: PackagesReleasedSignal = { packages: [{ ecosystem: ev.ecosystem, packageName: ev.packageName, version: ev.version }] };
    const send = () => this.deps.gateway.signal(tenantId, { workflowId, signalName: signals.packagesReleased.name, arg: sig });
    if ((await send()) === 'delivered') return 'delivered';
    const input: PackageWatchInput = { tenantId, pending: [{ ecosystem: ev.ecosystem, packageName: ev.packageName }] };
    const started = await this.deps.gateway.start(tenantId, { workflowType: WORKFLOWS.packageWatch, workflowId, taskQueue: TASK_QUEUES.watch, args: [input] });
    if (started === 'started') return 'started';
    await send(); // a concurrent start won the race: it is running now
    return 'delivered';
  }
}
