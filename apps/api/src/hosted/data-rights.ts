/**
 * "Download my data" and "Delete my account / workspace" in the hosted product (WP-109 routes, wired).
 *
 * The API takes the requests (typed confirmation, 7-day undo window, undo), serves the workspace export, the access
 * log and the signed receipts. The worker runs due deletions on its hourly erasure sweep (apps/worker/src/erasure),
 * with the same pepper and receipt key:
 *
 *   erasure pepper        VC_ERASURE_PEPPER, else the platform SecretStore entry `erasure.pepper` (created here on
 *                         first start). Hashes the workspace / person id in the ledger and the requests.
 *   receipt signing key   VC_RECEIPT_SIGNING_KEY (Ed25519 private key, PEM), else `erasure.receipt-signing-key` (created
 *                         here on first start). The worker signs; the API publishes the key id with every receipt.
 *
 * The API only creates these two secrets; the worker only reads them (as with the telemetry pepper), so two processes
 * starting together never keep different values.
 */
import type { AccountsStore, Logger, SecretStore, TenantId, TenantRepository } from '@cvecatcher/contracts';
import {
  DataRightsService, Ed25519ReceiptSigner, ErasureEngine, PgAccessLog, PgDeletionLedger, PgErasureRequestStore, PgReceiptStore, SubjectHasher,
  type Db,
} from '@cvecatcher/platform-core';
import type { Clock } from '@cvecatcher/contracts';
import {
  DATA_RIGHTS_PUBLIC_ROUTES, DATA_RIGHTS_SESSION_ROUTES, dataRightsRoutes, onlyMemberWorkspaces, soleOwnerWorkspaces, type DataRightsPort, type DeletionRequestView,
} from '../routes/data-rights.js';
import type { Route } from '../router.js';
import { PLATFORM_TENANT, type SecretResolver } from './secrets.js';

export const ERASURE_PEPPER_SECRET = 'erasure.pepper';
export const ERASURE_PEPPER_ENV = 'VC_ERASURE_PEPPER';
export const RECEIPT_KEY_SECRET = 'erasure.receipt-signing-key';
export const RECEIPT_KEY_ENV = 'VC_RECEIPT_SIGNING_KEY';

/** The receipt signing key: env, else the platform secret, else a new Ed25519 key stored there (API only). */
export async function loadOrCreateReceiptKey(env: Record<string, string | undefined>, secrets: SecretStore, logger: Logger): Promise<Ed25519ReceiptSigner> {
  const fromEnv = env[RECEIPT_KEY_ENV]?.trim();
  if (fromEnv) return new Ed25519ReceiptSigner(fromEnv.replace(/\\n/g, '\n'));
  const stored = await secrets.get(PLATFORM_TENANT, RECEIPT_KEY_SECRET);
  if (stored) return new Ed25519ReceiptSigner(stored);
  const { privateKeyPem } = Ed25519ReceiptSigner.generatePem();
  await secrets.put(PLATFORM_TENANT, RECEIPT_KEY_SECRET, privateKeyPem);
  logger.warn('created a platform secret (first start)', { secret: RECEIPT_KEY_SECRET });
  return new Ed25519ReceiptSigner((await secrets.get(PLATFORM_TENANT, RECEIPT_KEY_SECRET)) ?? privateKeyPem);
}

export interface HostedDataRightsOptions {
  db: Db;
  env: Record<string, string | undefined>;
  secrets: SecretStore;
  resolver: SecretResolver;
  accounts: Pick<AccountsStore, 'memberships' | 'members' | 'getUser' | 'eraseUser'>;
  tenants: Pick<TenantRepository, 'get'>;
  logger: Logger;
  clock: Clock;
  /** Public API origin, for the receipt's "how to verify" link. */
  apiUrl: string;
}

export interface HostedDataRights {
  routes: Route[];
  sessionRoutes: typeof DATA_RIGHTS_SESSION_ROUTES;
  publicRoutes: typeof DATA_RIGHTS_PUBLIC_ROUTES;
  service: DataRightsService;
  signer: Ed25519ReceiptSigner;
}

/** The service as the routes' structural port (requests are returned as their public view). */
function port(svc: DataRightsService): DataRightsPort {
  const v = (r: Awaited<ReturnType<DataRightsService['status']>>): DeletionRequestView | null => r && ({
    id: r.id, scope: r.scope, status: r.status, requestedAt: r.requestedAt, executeAfter: r.executeAfter,
    ...(r.cancelledAt ? { cancelledAt: r.cancelledAt } : {}), ...(r.completedAt ? { completedAt: r.completedAt } : {}),
    ...(r.receiptId ? { receiptId: r.receiptId } : {}),
  });
  return {
    requestWorkspaceDeletion: async (i) => v(await svc.requestWorkspaceDeletion({ ...i, tenantId: i.tenantId as TenantId }))!,
    requestAccountDeletion: async (i) => v(await svc.requestAccountDeletion(i))!,
    status: async (scope, id) => v(await svc.status(scope, id)),
    cancel: async (scope, id) => v(await svc.cancel(scope, id))!,
  };
}

export async function composeHostedDataRights(o: HostedDataRightsOptions): Promise<HostedDataRights> {
  const pepper = await o.resolver.get({ env: ERASURE_PEPPER_ENV, name: ERASURE_PEPPER_SECRET, autoCreate: true });
  const signer = await loadOrCreateReceiptKey(o.env, o.secrets, o.logger);
  const logger = o.logger.child({ component: 'data-rights' });
  const engine = new ErasureEngine({ db: o.db, logger, clock: o.clock });
  const receipts = new PgReceiptStore(o.db);
  const service = new DataRightsService({
    db: o.db, engine, requests: new PgErasureRequestStore(o.db), receipts, signer,
    // The API only asks "already deleted?"; the worker appends (and keeps the file copy outside backups).
    ledger: new PgDeletionLedger(o.db), hasher: new SubjectHasher(pepper || 'x'.repeat(32)), logger, clock: o.clock,
    accounts: { getUser: async (id) => o.accounts.getUser(id), eraseUser: (id) => o.accounts.eraseUser(id) },
  });
  const accessLog = new PgAccessLog(o.db);
  const routes = dataRightsRoutes({
    service: port(service),
    exporter: engine,
    accessLog: {
      list: async (tenantId, opts) => {
        const page = await accessLog.list(tenantId as TenantId, opts);
        return { items: page.items.map((i) => ({ ...i, commit: i.commit ?? null })), cursor: page.cursor };
      },
    },
    receipts: { get: async (id, token, now) => receipts.get(id, token, now) },
    workspaceName: async (tenantId) => (await o.tenants.get(tenantId as TenantId))?.name ?? null,
    soleOwnerOf: soleOwnerWorkspaces(o.accounts),
    onlyMemberOf: onlyMemberWorkspaces(o.accounts),
    receiptKey: { keyId: signer.keyId, publicKeyUrl: `${o.apiUrl.replace(/\/+$/, '')}/v1/data/receipt-key` },
  });
  // The published public key the receipt's `verify.publicKeyUrl` points at (public, no session).
  routes.push({
    method: 'GET', path: '/v1/data/receipt-key', permission: 'workspace.read',
    handler: async () => ({ text: signer.publicKeyPem(), contentType: 'application/x-pem-file', headers: { 'X-Key-Id': signer.keyId } }),
  });
  return {
    routes, service, signer,
    sessionRoutes: DATA_RIGHTS_SESSION_ROUTES,
    publicRoutes: [...DATA_RIGHTS_PUBLIC_ROUTES, { method: 'GET', path: '/v1/data/receipt-key' }],
  };
}
