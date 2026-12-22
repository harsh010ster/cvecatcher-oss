/**
 * Composition root for apps/api: parseDeploymentConfig + parseApiConfig -> Postgres, KMS, governance stores,
 * repositories -> OIDC authenticator -> Temporal client (signals only, payloads encrypted with the tenant codec)
 * -> HTTP server on $PORT. Migrations are run by apps/worker, not here (one migrator per deployment).
 *
 * VC_HOSTED=1 starts the hosted product instead (`mainHosted`): multi-tenant, our own sign-in, Git
 * connections and email, all built from environment and the SecretStore (hosted/compose.ts). Without it the
 * self-hosted single-tenant start-up below is unchanged.
 */
import { PgCheckHistoryRepository, PgDuePolicyRepository, PgScanReportRepository } from '@cvecatcher/platform-core';
import { randomBytes } from 'node:crypto';
import { PgCoverageStatsStore } from '@cvecatcher/detect';
import { createEcosystemAdapters } from '@cvecatcher/ecosystems';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { Client, Connection, type ConnectionOptions } from '@temporalio/client';
import type { Kms, Logger, SecretStore, TenantId } from '@cvecatcher/contracts';
import { PgAdvisoryStore } from '@cvecatcher/advisory-plane';
import { createReadersOnlyDirectoryInventory, manifestSourcesFrom, PgRepoScanSettingsStore, PgSbomRepository, PgScanProgressStore, PgTargetRepository, TemporalUploadPipeline, UploadIngestService, UploadInventorySource } from '@cvecatcher/inventory';
import { PgTeamRepository } from '@cvecatcher/ownership';
import {
  AwsKms,
  createPgDb,
  describeDeploymentConfig,
  FetchHttpClient,
  JsonLogger,
  LocalKms,
  NodeCommandRunner,
  parseDeploymentConfig,
  parseMasterKey,
  PgAuditLog,
  PgEntitlementService,
  PgFindingRepository,
  PgPersonalRefStore,
  PgSecretStore,
  TenantPayloadCodec,
  type Db,
  type DeploymentConfig,
  PgUsageRepository,
} from '@cvecatcher/platform-core';
import { JwksClient } from './auth/jwt.js';
import { OidcAuthenticator } from './auth/principal.js';
import { describeHostedConfig, isHosted, parseApiConfig, parseHostedConfig } from './config.js';
import type { ApiDeps } from './deps.js';
import { SecretStoreOwnershipDocumentStore } from './ownership-store.js';
import { createApiServer } from './server.js';
import { TemporalWorkflowSignaler } from './temporal.js';
import { composeHostedApi } from './hosted/compose.js';
import { createHostedServer } from './hosted/http.js';
import { PLATFORM_TENANT } from './hosted/secrets.js';
import { CachingTenantTemporal } from './hosted/temporal.js';

/**
 * Secret-store name of the personal_refs lookup pepper.
 * TODO(contract-change): the pepper's location is not part of any contract; apps/worker must load the same secret,
 * otherwise the two processes mint different refs for the same person.
 */
export const PERSONAL_REF_PEPPER_SECRET = 'governance.personal_ref_pepper';

export async function loadOrCreatePepper(secrets: SecretStore, tenantId: TenantId, logger: Logger): Promise<string> {
  const existing = await secrets.get(tenantId, PERSONAL_REF_PEPPER_SECRET);
  if (existing) return existing;
  const fresh = randomBytes(32).toString('base64');
  await secrets.put(tenantId, PERSONAL_REF_PEPPER_SECRET, fresh);
  logger.warn('created a new personal_refs pepper (first start)');
  return (await secrets.get(tenantId, PERSONAL_REF_PEPPER_SECRET)) ?? fresh;
}

export function createKms(cfg: DeploymentConfig, db: Db, logger: Logger): Kms {
  switch (cfg.kms.mode) {
    case 'local':
      return new LocalKms(db, parseMasterKey(cfg.kms.localMasterKey), { logger });
    case 'aws':
      return new AwsKms(db, { region: cfg.tenant.region, keyArns: { [cfg.tenant.region]: cfg.kms.awsKeyArn }, logger });
    default:
      throw new Error('apps/api needs a KMS (VC_KMS_MODE=local|aws)');
  }
}

async function temporalTls(cfg: DeploymentConfig): Promise<ConnectionOptions['tls']> {
  const dir = cfg.temporal.tlsDir;
  if (!dir) return undefined;
  // Helm mounts a kubernetes.io/tls secret (tls.crt, tls.key) plus ca.crt (deploy/helm/cvecatcher/values.yaml).
  const [crt, key, ca] = await Promise.all(['tls.crt', 'tls.key', 'ca.crt'].map((f) => readFile(join(dir, f)).catch(() => undefined)));
  return {
    ...(cfg.temporal.tlsServerName ? { serverNameOverride: cfg.temporal.tlsServerName } : {}),
    ...(ca ? { serverRootCACertificate: ca } : {}),
    ...(crt && key ? { clientCertPair: { crt, key } } : {}),
  };
}

export interface RunningApi {
  close(): Promise<void>;
  port: number;
}

export async function main(env: Record<string, string | undefined> = process.env): Promise<RunningApi> {
  if (isHosted(env)) return mainHosted(env);
  const cfg = parseDeploymentConfig(env);
  if (cfg.component !== 'api') throw new Error(`VC_COMPONENT must be "api" (got "${cfg.component}")`);
  const apiCfg = parseApiConfig(env);
  const logger: Logger = new JsonLogger({ service: 'api', tenant_id: cfg.tenant.id });
  logger.info('api starting', describeDeploymentConfig(cfg));

  const db = await createPgDb(cfg.databaseUrl!);
  const kms = createKms(cfg, db, logger);
  const secrets = new PgSecretStore(db, kms);
  const tenantId = cfg.tenant.id;
  const personalRefs = new PgPersonalRefStore(db, { kms, pepper: await loadOrCreatePepper(secrets, tenantId, logger), logger });
  const http = new FetchHttpClient();
  const jwks = new JwksClient({ issuer: apiCfg.oidc.issuer, ...(apiCfg.oidc.jwksUrl ? { jwksUrl: apiCfg.oidc.jwksUrl } : {}), http, logger });

  const tls = await temporalTls(cfg);
  const connection = await Connection.connect({ address: cfg.temporal.address, ...(tls ? { tls } : {}) });
  const client = new Client({ connection, namespace: cfg.temporal.namespace, dataConverter: { payloadCodecs: [new TenantPayloadCodec(tenantId, kms)] } });
  const workflows = new TemporalWorkflowSignaler(client, async () => {
    await connection.ensureConnected();
    return true;
  });

  const deps: ApiDeps = {
    tenantId,
    region: cfg.tenant.region,
    tenantName: cfg.tenant.name,
    logger,
    clock: { now: () => new Date() },
    authenticator: new OidcAuthenticator({ oidc: apiCfg.oidc, tenantId, keys: jwks, personalRefs }),
    findings: new PgFindingRepository(db),
    coverageStats: new PgCoverageStatsStore(db),
    checks: new PgCheckHistoryRepository(db),
    scanReports: new PgScanReportRepository(db),
    duePolicies: new PgDuePolicyRepository(db),
    usage: new PgUsageRepository(db),
    teams: new PgTeamRepository(db),
    ownershipDocs: new SecretStoreOwnershipDocumentStore(secrets),
    entitlements: new PgEntitlementService(db),
    audit: new PgAuditLog(db, { logger }),
    personalRefs,
    workflows,
    advisories: new PgAdvisoryStore(db),
    targets: new PgTargetRepository(db),
    sboms: new PgSbomRepository(db),
    // Scan tracker progress (written by the worker) and per-repository scan settings.
    scanProgress: new PgScanProgressStore(db),
    scanSettings: new PgRepoScanSettingsStore(db, { now: () => new Date() }),
    // CI uploads. Readers only (no cdxgen, nothing executed); a stored upload signals the tenant's detect daemon.
    uploads: (() => {
      const clock = { now: () => new Date() };
      const schemes = createSchemeRegistry({ genericFallback: true });
      const adapters = createEcosystemAdapters({ http: new FetchHttpClient(), scheme: (e) => schemes.get(e) });
      const sboms = new PgSbomRepository(db);
      const source = new UploadInventorySource({
        clock, sboms, directory: createReadersOnlyDirectoryInventory({ clock, manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }) }),
      });
      return new UploadIngestService({ source, sboms, pipeline: new TemporalUploadPipeline(client) });
    })(),
    codec: { namespace: cfg.temporal.namespace, kms, allowedOrigins: apiCfg.corsOrigins },
    readinessChecks: {
      database: async () => (await db.withTenant(tenantId, (sql) => sql.query('SELECT 1'))).rows.length === 1,
      oidc: async () => {
        if (!jwks.loaded) await jwks.refresh();
        return jwks.loaded;
      },
    },
    corsOrigins: apiCfg.corsOrigins,
    maxBodyBytes: apiCfg.maxBodyBytes,
  };

  const server = createApiServer(deps);
  await new Promise<void>((resolve) => server.listen(cfg.http.port, resolve));
  const address = server.address();
  const port = typeof address === 'object' && address ? address.port : cfg.http.port;
  logger.info('api listening', { port });

  let closing: Promise<void> | null = null;
  const close = () =>
    (closing ??= (async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await connection.close().catch(() => {});
      await db.close();
    })());
  return { close, port };
}

/**
 * The hosted product. The deployment tenant (VC_TENANT_ID) is the operator's own: its audit log receives platform
 * actions, its pepper is not used (hosted personal refs use the platform pepper). Every request is served for the
 * signed-in person's workspace.
 */
export async function mainHosted(env: Record<string, string | undefined> = process.env): Promise<RunningApi> {
  const cfg = parseDeploymentConfig(env);
  if (cfg.component !== 'api') throw new Error(`VC_COMPONENT must be "api" (got "${cfg.component}")`);
  const hosted = parseHostedConfig(env);
  const logger: Logger = new JsonLogger({ service: 'api', mode: 'hosted' });
  logger.info('api starting', { ...describeDeploymentConfig(cfg), hosted: describeHostedConfig(hosted) });

  const db = await createPgDb(cfg.databaseUrl!);
  const closers: (() => Promise<void>)[] = [() => db.close()];
  try {
    const kms = createKms(cfg, db, logger);
    const secrets = new PgSecretStore(db, kms);
    // TODO(WP-99): the worker must load the same platform pepper, or the two processes mint different refs.
    const personalRefs = new PgPersonalRefStore(db, { kms, pepper: await loadOrCreatePepper(secrets, PLATFORM_TENANT, logger), logger });
    const http = new FetchHttpClient();

    const tls = await temporalTls(cfg);
    const connection = await Connection.connect({ address: cfg.temporal.address, ...(tls ? { tls } : {}) });
    closers.unshift(() => connection.close().catch(() => {}));
    // One namespace for the hosted product (VC_TEMPORAL_NAMESPACE); each tenant's payloads carry its own key.
    const temporal = new CachingTenantTemporal(
      (tenantId) => new Client({ connection, namespace: cfg.temporal.namespace, dataConverter: { payloadCodecs: [new TenantPayloadCodec(tenantId, kms)] } }),
      async () => {
        await connection.ensureConnected();
        return true;
      },
    );
    let oidc: OidcAuthenticator | undefined;
    if (hosted.oidc) {
      const jwks = new JwksClient({ issuer: hosted.oidc.issuer, ...(hosted.oidc.jwksUrl ? { jwksUrl: hosted.oidc.jwksUrl } : {}), http, logger });
      oidc = new OidcAuthenticator({ oidc: hosted.oidc, tenantId: cfg.tenant.id, keys: jwks, personalRefs });
    }
    const api = await composeHostedApi({
      hosted, env, tenantId: cfg.tenant.id, tenantName: cfg.tenant.name, db, kms, secrets, personalRefs, logger,
      ...(oidc ? { oidc } : {}),
      readinessChecks: { database: async () => (await db.withPublic((sql) => sql.query('SELECT 1'))).rows.length === 1 },
      external: { http, commands: new NodeCommandRunner(), temporal },
    });
    const stopJobs = api.jobs.start();
    closers.unshift(async () => stopJobs());
    closers.unshift(() => api.modules.telemetry.close().catch(() => {}));

    const server = createHostedServer(api.handler);
    await new Promise<void>((resolve) => server.listen(cfg.http.port, resolve));
    closers.unshift(() => new Promise<void>((r) => server.close(() => r())));
    const address = server.address();
    const port = typeof address === 'object' && address ? address.port : cfg.http.port;
    logger.info('api listening', { port, mode: 'hosted' });
    let closing: Promise<void> | null = null;
    const close = () =>
      (closing ??= (async () => {
        for (const c of closers) await c();
      })());
    return { close, port };
  } catch (e) {
    for (const c of closers) await c().catch(() => {});
    throw e;
  }
}

const isEntry = process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntry) {
  main().then(
    (api) => {
      for (const sig of ['SIGTERM', 'SIGINT'] as const) process.once(sig, () => void api.close().then(() => process.exit(0)));
    },
    (e: unknown) => {
      // Config errors list every problem and contain no secrets (see DeploymentConfigError); others: name only.
      const msg = e instanceof Error && e.name === 'DeploymentConfigError' ? e.message : e instanceof Error ? e.name : 'unknown error';
      process.stderr.write(`api failed to start: ${msg}\n`);
      process.exit(1);
    },
  );
}
