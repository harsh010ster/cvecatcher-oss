/**
 * Process entry point (run with a TS loader, e.g. `tsx apps/webhook-bridge/src/main.ts`; the deploy image owns this).
 * Three start-ups, chosen from the environment:
 *
 * Self-hosted with a database (DATABASE_URL set; deploy/prod and helm): parseDeploymentConfig (VC_COMPONENT=
 * webhook-bridge, VC_TENANT_ID, VC_REGION, DATABASE_URL, VC_KMS_*, VC_TEMPORAL_ADDRESS, VC_TEMPORAL_NAMESPACE, PORT) plus
 *   TENANT_ROUTING_FILE (JSON, see routing.ts), GITHUB_WEBHOOK_SECRET, SLACK_SIGNING_SECRET, REGISTRY_WEBHOOK_SECRET,
 *   GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY (optional: PR markers for CI events, compare API for pushes),
 *   VC_WEBHOOK_SECRET_{GITLAB,BITBUCKET,AZURE_DEVOPS,GITEA} (optional provider-wide secrets; per-connection secrets come
 *   from the SecretStore, `<connection secretRef>.webhook`).
 *   The repositories (targets, findings, Git connections, personal refs) are the Postgres ones the worker and api use;
 *   Temporal payloads go to VC_TEMPORAL_NAMESPACE, encrypted with the tenant's key, like the worker's.
 *   GitHub keeps its own handler (GITHUB_WEBHOOK_SECRET, installations from the routing file); the other Git hosts are
 *   mounted at /webhooks/<provider> and routed by the Git connections.
 *
 * Self-hosted without a database (no DATABASE_URL; local development): as before WP-102, with in-memory
 *   repositories (no target is known, so pushes start nothing) and a warning saying so.
 *
 * Hosted (VC_HOSTED=1, WP-98): parseDeploymentConfig as above plus
 *   VC_WEBHOOK_SECRET_{GITHUB,GITLAB,BITBUCKET,AZURE_DEVOPS,GITEA}  provider-wide webhook secrets (GitHub: the App's)
 *   VC_SLACK_SIGNING_SECRET, VC_REGISTRY_WEBHOOK_SECRET               as in self-hosted mode
 *   VC_GITHUB_APP_ID + VC_GITHUB_APP_PRIVATE_KEY (or SecretStore platform/github.app_private_key), VC_GITHUB_API_URL
 *   TENANT_ROUTING_FILE                                                optional static fallback (self-managed installs)
 * Tenants are routed by GitConnectionStore (createHostWebhookHandlers), per-connection secrets come from the tenant's
 * SecretStore (`<connection secretRef>.webhook`), removed installations/repos deactivate their targets, Temporal
 * payloads are encrypted with the tenant's key in the one hosted namespace.
 *
 * Every mode: the Temporal address is VC_TEMPORAL_ADDRESS. TEMPORAL_ADDRESS (the pre-WP-102 name) still works when
 * VC_TEMPORAL_ADDRESS is unset, with a deprecation warning.
 */
import type { Server } from 'node:http';
import type { GitConnectionStore, GitProviderKey, Kms, Logger, Region, SecretStore, TargetRepository, TenantContext, TenantId } from '@cvecatcher/contracts';
import { InMemoryFindingRepository, InMemoryPersonalRefStore, InMemoryTargetRepository } from '@cvecatcher/contracts/fakes';
import { isDependencyFile, PgTargetRepository } from '@cvecatcher/inventory';
import {
  AwsKms,
  createGitHostRegistry,
  createPgDb,
  describeDeploymentConfig,
  FetchHttpClient,
  GitHubAppClient,
  JsonLogger,
  LocalKms,
  NodeCommandRunner,
  parseDeploymentConfig,
  parseMasterKey,
  PgFindingRepository,
  PgGitConnectionStore,
  PgPersonalRefStore,
  PgSecretStore,
  PgTenantRepository,
  TenantPayloadCodec,
  type Db,
  type DeploymentConfig,
  type GitHubInstallationLocator,
} from '@cvecatcher/platform-core';
import { createWebhookBridge, gitHubChangedPathsReader, gitHubPullRequestReader } from './app.js';
import { createHostWebhookHandlers, hostTargetLocator, TargetRepositoryConnectionTargets, type ConnectionTargets, type HostChangedPaths, type HostPullRequestReader } from './hosts/index.js';
import type { HostProvider } from './hosts/verify.js';
import { ConfigTenantRouting, type TenantRouting } from './routing.js';
import { createTemporalClientFactory, TemporalClientGateway, type TemporalGateway } from './temporal.js';

/** Test seams: an open database (PGlite), a recording Temporal gateway, a recording logger. */
export interface BridgeOverrides {
  db?: Db;
  gateway?: TemporalGateway;
  logger?: Logger;
}

export interface RunningBridge {
  server: Server;
  close(): Promise<void>;
}
/** @deprecated name kept for existing imports; same shape as RunningBridge. */
export type HostedBridge = RunningBridge;

const isOn = (v: string | undefined) => v === '1' || v?.toLowerCase() === 'true';

/**
 * VC_TEMPORAL_ADDRESS, the deployment contract's name (platform-core runtime/config.ts). The bridge used to read
 * TEMPORAL_ADDRESS: when only that is set, it is copied over and a deprecation warning is logged (name only).
 */
export function temporalAddressEnv(env: NodeJS.ProcessEnv, logger: Logger): NodeJS.ProcessEnv {
  if (env['VC_TEMPORAL_ADDRESS']?.trim()) return env;
  const legacy = env['TEMPORAL_ADDRESS']?.trim();
  if (!legacy) return env;
  logger.warn('TEMPORAL_ADDRESS is deprecated: set VC_TEMPORAL_ADDRESS instead (TEMPORAL_ADDRESS will stop working in a later release)');
  return { ...env, VC_TEMPORAL_ADDRESS: legacy };
}

export async function main(env: NodeJS.ProcessEnv = process.env): Promise<Server> {
  return (await startBridge(env)).server;
}

/** Picks the start-up (see the file comment) and listens on PORT. */
export async function startBridge(env: NodeJS.ProcessEnv = process.env, o: BridgeOverrides = {}): Promise<RunningBridge> {
  const logger = o.logger ?? new JsonLogger({ service: 'webhook-bridge' });
  const e = temporalAddressEnv(env, logger);
  if (isOn(e['VC_HOSTED'])) return mainHosted(e, { ...o, logger });
  if (e['DATABASE_URL']?.trim() || o.db) return mainSelfHosted(e, { ...o, logger });
  return mainInMemory(e, logger);
}

/** No database: local development only. Nothing is persisted and no target is known. */
async function mainInMemory(env: NodeJS.ProcessEnv, logger: Logger): Promise<RunningBridge> {
  if (!env.TENANT_ROUTING_FILE) throw new Error('TENANT_ROUTING_FILE is required');
  logger.warn('no DATABASE_URL: in-memory repositories (development only; pushes cannot find their targets)');
  const routing = await ConfigTenantRouting.fromFile(env.TENANT_ROUTING_FILE);
  const gateway = new TemporalClientGateway(createTemporalClientFactory({ address: env['VC_TEMPORAL_ADDRESS'] ?? 'localhost:7233' }));
  const github = env.GITHUB_APP_ID && env.GITHUB_APP_PRIVATE_KEY
    ? new GitHubAppClient({ appId: env.GITHUB_APP_ID, privateKeyPem: env.GITHUB_APP_PRIVATE_KEY, http: new FetchHttpClient(), commands: new NodeCommandRunner(), installations: routing })
    : undefined;
  const prReader = github ? gitHubPullRequestReader(github, logger, routing) : undefined;
  const changedPaths = github ? gitHubChangedPathsReader(github, logger, routing) : undefined;
  const bridge = createWebhookBridge({
    secrets: { githubWebhookSecret: env.GITHUB_WEBHOOK_SECRET, slackSigningSecret: env.SLACK_SIGNING_SECRET, registrySecret: env.REGISTRY_WEBHOOK_SECRET },
    routing,
    gateway,
    personalRefs: new InMemoryPersonalRefStore({ now: () => new Date() }),
    repositories: { targets: new InMemoryTargetRepository(), findings: new InMemoryFindingRepository() },
    logger,
    clock: { now: () => new Date() },
    ...(prReader ? { prReader } : {}),
    ...(changedPaths ? { changedPaths } : {}),
    // Wave 8 push filter: a push that changes no dependency file starts no inventory run.
    isDependencyFile,
  });
  return listen(bridge.createServer(), Number(env.PORT ?? 8080), logger, { mode: 'in-memory' }, async () => {});
}

async function listen(server: Server, port: number, logger: Logger, fields: Record<string, unknown>, closeDeps: () => Promise<void>): Promise<RunningBridge> {
  await new Promise<void>((resolve) => server.listen(port, resolve));
  logger.info('webhook-bridge listening', { port, ...fields });
  return {
    server,
    async close() {
      await new Promise<void>((r) => server.close(() => r()));
      await closeDeps();
    },
  };
}

/** Temporal gateway of the database modes: the deployment's namespace, payloads encrypted with the tenant's key. */
function tenantPayloadGateway(cfg: DeploymentConfig, kms: Kms): TemporalGateway {
  return new TemporalClientGateway(createTemporalClientFactory({
    address: cfg.temporal.address,
    namespaceFor: () => cfg.temporal.namespace,
    dataConverterFor: (tenantId) => ({ payloadCodecs: [new TenantPayloadCodec(tenantId, kms)] }),
  }));
}

/** Compare API (push filter) and PR bodies (CI events) through the Git host registry, on every provider. */
function gitHostReaders(
  hosts: ReturnType<typeof createGitHostRegistry>,
  contextFor: (tenantId: TenantId) => Promise<TenantContext>,
  logger: Logger,
): { changedPaths: HostChangedPaths; prReader: HostPullRequestReader } {
  return {
    changedPaths: {
      async changedPaths(tenantId, provider: GitProviderKey, repo, base, head) {
        try {
          return (await hosts.forProvider(provider).changedPaths?.(await contextFor(tenantId), repo, base, head)) ?? null;
        } catch (e) {
          logger.warn('changed paths lookup failed', { provider, error: e instanceof Error ? e.name : 'unknown' });
          return null;
        }
      },
    },
    prReader: {
      async pullRequestBody(tenantId, provider: GitProviderKey, repo, prNumber) {
        try {
          return (await hosts.forProvider(provider).getPullRequest?.(await contextFor(tenantId), repo, prNumber))?.body ?? null;
        } catch (e) {
          logger.warn('pull request lookup failed', { provider, error: e instanceof Error ? e.name : 'unknown' });
          return null;
        }
      },
    },
  };
}

/** Provider-wide webhook secrets from VC_WEBHOOK_SECRET_<PROVIDER>. */
function hostSecretsFrom(env: NodeJS.ProcessEnv, providers: readonly HostProvider[]): Partial<Record<HostProvider, string>> {
  const out: Partial<Record<HostProvider, string>> = {};
  for (const p of providers) {
    const v = env[HOST_SECRET_ENV[p]]?.trim();
    if (v) out[p] = v;
  }
  return out;
}

/** Per-connection webhook secret from the tenant's SecretStore. */
function connectionSecretReader(connections: GitConnectionStore, secrets: SecretStore, contextFor: (t: TenantId) => Promise<TenantContext>) {
  return async (route: { tenantId: TenantId; connectionId: string }): Promise<string | null> => {
    const c = await connections.get(await contextFor(route.tenantId), route.connectionId);
    return c ? secrets.get(route.tenantId, connectionWebhookSecretName(c.secretRef)) : null;
  };
}

// ---------------------------------------------------------------- self-hosted with a database

/**
 * The single-tenant (or routing-file) deployment, on the same Postgres as the worker and api. GitHub keeps the
 * self-hosted handler and its variable names; the other Git hosts are added (routed by Git connections).
 */
export async function mainSelfHosted(env: NodeJS.ProcessEnv = process.env, o: BridgeOverrides = {}): Promise<RunningBridge> {
  const cfg = parseDeploymentConfig(env);
  if (cfg.component !== 'webhook-bridge') throw new Error(`VC_COMPONENT must be "webhook-bridge" (got "${cfg.component}")`);
  const routingFile = env['TENANT_ROUTING_FILE']?.trim();
  if (!routingFile) throw new Error('TENANT_ROUTING_FILE is required');
  const logger = o.logger ?? new JsonLogger({ service: 'webhook-bridge' });
  const get = (k: string) => env[k]?.trim() || undefined;
  // GitHub is not a host handler here: its handler is the self-hosted one (GITHUB_WEBHOOK_SECRET), unchanged.
  const hostSecrets = hostSecretsFrom(env, ['gitlab', 'bitbucket', 'azure-devops', 'gitea']);
  logger.info('webhook-bridge starting', { ...describeDeploymentConfig(cfg), mode: 'self-hosted', hostSecrets: Object.keys(hostSecrets) });

  const db = o.db ?? (await createPgDb(cfg.databaseUrl!));
  const closeDb = o.db ? async () => {} : () => db.close();
  try {
    const kms = createKmsFor(cfg, db, logger);
    const secrets = new PgSecretStore(db, kms);
    const routing = await ConfigTenantRouting.fromFile(routingFile);
    const region = async (t: TenantId): Promise<Region | null> => (await routing.region(t)) ?? (t === cfg.tenant.id ? cfg.tenant.region : null);
    const contextFor = async (tenantId: TenantId): Promise<TenantContext> => ({ tenantId, region: (await region(tenantId)) ?? cfg.tenant.region, logger: logger.child({ tenant_id: tenantId }) });
    const connections = new PgGitConnectionStore(db);
    const targets = new PgTargetRepository(db);
    const findings = new PgFindingRepository(db);
    const gateway = o.gateway ?? tenantPayloadGateway(cfg, kms);
    const personalRefs = new PgPersonalRefStore(db, { kms, pepper: await tenantPepper(secrets, cfg.tenant.id), logger });
    const clock = { now: () => new Date() };

    const http = new FetchHttpClient();
    const commands = new NodeCommandRunner();
    const appId = get('GITHUB_APP_ID');
    const appKey = get('GITHUB_APP_PRIVATE_KEY');
    const github = appId && appKey ? new GitHubAppClient({ appId, privateKeyPem: appKey, http, commands, installations: routing }) : undefined;
    const hosts = createGitHostRegistry({ http, commands, secrets, connections, ...(github ? { github } : {}), userAgent: 'cvecatcher' });
    const readers = gitHostReaders(hosts, contextFor, logger);

    const hostHandlers = createHostWebhookHandlers({
      connections,
      gateway,
      targets: hostTargetLocator(targets, logger, region),
      logger,
      clock,
      secrets: hostSecrets,
      connectionSecret: connectionSecretReader(connections, secrets, contextFor),
      fallbackRouting: routing,
      region,
      changedPaths: readers.changedPaths,
      prReader: readers.prReader,
      isDependencyFile,
      connectionTargets: new TargetRepositoryConnectionTargets(targets),
      // Route person-scoped connections by repository.
      repoRoutes: connections,
      personalRefs,
    });
    delete hostHandlers.github; // never mounted in self-hosted mode (see above)

    const bridge = createWebhookBridge({
      secrets: { githubWebhookSecret: get('GITHUB_WEBHOOK_SECRET'), slackSigningSecret: get('SLACK_SIGNING_SECRET'), registrySecret: get('REGISTRY_WEBHOOK_SECRET') },
      routing: { ...bindRouting(routing), region },
      gateway,
      personalRefs,
      repositories: { targets, findings },
      logger,
      clock,
      ...(github ? { prReader: gitHubPullRequestReader(github, logger, routing), changedPaths: gitHubChangedPathsReader(github, logger, routing) } : {}),
      isDependencyFile,
      hostHandlers,
    });
    return await listen(bridge.createServer(), cfg.http.port, logger, { mode: 'self-hosted', hosts: Object.keys(hostHandlers) }, closeDb);
  } catch (e) {
    await closeDb().catch(() => {});
    throw e;
  }
}

/** A TenantRouting's methods bound to it (so one of them can be replaced in a spread). */
function bindRouting(r: TenantRouting): TenantRouting {
  return {
    tenantForGitHubInstallation: (id) => r.tenantForGitHubInstallation(id),
    tenantForSlackTeam: (id) => r.tenantForSlackTeam(id),
    tenants: () => r.tenants(),
    region: (t) => r.region(t),
  };
}

/** The deployment tenant's personal-refs pepper (apps/api creates it on first start; the bridge only reads it). */
async function tenantPepper(secrets: SecretStore, tenantId: TenantId): Promise<string> {
  const p = await secrets.get(tenantId, 'governance.personal_ref_pepper');
  if (!p) throw new Error('the personal-refs pepper is missing: start apps/api first');
  return p;
}

// ---------------------------------------------------------------- hosted

/** SecretStore tenant for platform-wide secrets (as in @cvecatcher/accounts and apps/api hosted/secrets.ts). */
const PLATFORM_TENANT: TenantId = 'platform';

export const HOST_SECRET_ENV: Record<HostProvider, string> = {
  github: 'VC_WEBHOOK_SECRET_GITHUB',
  gitlab: 'VC_WEBHOOK_SECRET_GITLAB',
  bitbucket: 'VC_WEBHOOK_SECRET_BITBUCKET',
  'azure-devops': 'VC_WEBHOOK_SECRET_AZURE_DEVOPS',
  gitea: 'VC_WEBHOOK_SECRET_GITEA',
};

/** Per-connection webhook secret: stored next to the connection's credential, `<secretRef>.webhook`. */
export function connectionWebhookSecretName(secretRef: string): string {
  return `${secretRef}.webhook`;
}

/** Tenant routing over the database: GitHub installations are connections; tenants and regions from the tenants table. */
export class DbTenantRouting implements TenantRouting, GitHubInstallationLocator {
  constructor(
    private readonly connections: GitConnectionStore,
    private readonly tenantRepo: Pick<PgTenantRepository, 'get' | 'list'>,
    private readonly fallback?: TenantRouting,
  ) {}

  async tenantForGitHubInstallation(installationId: string): Promise<TenantId | null> {
    const r = await this.connections.routeByAccount('github', installationId);
    return r?.tenantId ?? (await this.fallback?.tenantForGitHubInstallation(installationId)) ?? null;
  }

  async tenantForSlackTeam(teamId: string): Promise<TenantId | null> {
    return (await this.fallback?.tenantForSlackTeam(teamId)) ?? null;
  }

  async tenants(): Promise<TenantId[]> {
    return (await this.tenantRepo.list()).map((t) => t.id).sort();
  }

  async region(tenantId: TenantId): Promise<Region | null> {
    return (await this.tenantRepo.get(tenantId))?.region ?? (await this.fallback?.region(tenantId)) ?? null;
  }

  /** GitHubAppClient: the tenant's (first) GitHub App installation. */
  async installationId(tenantId: TenantId): Promise<string | null> {
    const region = (await this.region(tenantId)) ?? 'eu';
    const ctx: TenantContext = { tenantId, region, logger: new JsonLogger({ service: 'webhook-bridge' }) };
    const apps = (await this.connections.list(ctx)).filter((c) => c.provider === 'github' && c.auth === 'app' && !c.host).sort((a, b) => a.id.localeCompare(b.id));
    return apps[0]?.account ?? null;
  }
}

/**
 * LocalKms (self-hosted) or AwsKms, per VC_KMS_MODE; the bridge decrypts secrets and encrypts Temporal payloads.
 * It is also the bridge's source of the repository routing key: PgGitConnectionStore built on the same Db uses
 * RepoRouteKey.for(db), so createKmsFor must run before the first routeByRepository (it does, in both database modes).
 */
function createKmsFor(cfg: DeploymentConfig, db: Db, logger: Logger): Kms {
  switch (cfg.kms.mode) {
    case 'local':
      return new LocalKms(db, parseMasterKey(cfg.kms.localMasterKey), { logger });
    case 'aws':
      return new AwsKms(db, { region: cfg.tenant.region, keyArns: { [cfg.tenant.region]: cfg.kms.awsKeyArn }, logger });
    default:
      throw new Error('the webhook-bridge needs a KMS (VC_KMS_MODE=local|aws)');
  }
}

export async function mainHosted(env: NodeJS.ProcessEnv = process.env, o: BridgeOverrides = {}): Promise<RunningBridge> {
  const cfg = parseDeploymentConfig(env);
  if (cfg.component !== 'webhook-bridge') throw new Error(`VC_COMPONENT must be "webhook-bridge" (got "${cfg.component}")`);
  const logger = (o.logger ?? new JsonLogger({ service: 'webhook-bridge' })).child({ mode: 'hosted' });
  const get = (k: string) => env[k]?.trim() || undefined;
  const hostSecrets = hostSecretsFrom(env, Object.keys(HOST_SECRET_ENV) as HostProvider[]);
  logger.info('webhook-bridge starting', { ...describeDeploymentConfig(cfg), hostSecrets: Object.keys(hostSecrets) });

  const db = o.db ?? (await createPgDb(cfg.databaseUrl!));
  const closeDb = o.db ? async () => {} : () => db.close();
  try {
    const kms = createKmsFor(cfg, db, logger);
    const secrets = new PgSecretStore(db, kms);
    const tenants = new PgTenantRepository(db);
    const connections = new PgGitConnectionStore(db);
    const targets = new PgTargetRepository(db);
    const fallback = get('TENANT_ROUTING_FILE') ? await ConfigTenantRouting.fromFile(get('TENANT_ROUTING_FILE')!) : undefined;
    const routing = new DbTenantRouting(connections, tenants, fallback);
    const region = (t: TenantId) => routing.region(t);
    const contextFor = async (tenantId: TenantId): Promise<TenantContext> => ({ tenantId, region: (await region(tenantId)) ?? cfg.tenant.region, logger: logger.child({ tenant_id: tenantId }) });

    // One namespace for the hosted product; every tenant's payloads carry its own key (as in apps/api).
    const gateway = o.gateway ?? tenantPayloadGateway(cfg, kms);

    // Git hosts: compare API for push filtering and PR bodies for CI events, on every provider.
    const http = new FetchHttpClient();
    const commands = new NodeCommandRunner();
    const appId = get('VC_GITHUB_APP_ID');
    const appKey = get('VC_GITHUB_APP_PRIVATE_KEY') ?? (appId ? await secrets.get(PLATFORM_TENANT, 'github.app_private_key') : null);
    if (appId && !appKey) throw new Error('VC_GITHUB_APP_ID needs VC_GITHUB_APP_PRIVATE_KEY (or SecretStore platform/github.app_private_key)');
    const apiBaseUrl = get('VC_GITHUB_API_URL');
    const github = appId && appKey
      ? new GitHubAppClient({ appId, privateKeyPem: appKey, http, commands, installations: routing, ...(apiBaseUrl ? { apiBaseUrl } : {}) })
      : undefined;
    const hosts = createGitHostRegistry({ http, commands, secrets, connections, ...(github ? { github } : {}), ...(apiBaseUrl ? { githubApiBaseUrl: apiBaseUrl } : {}), userAgent: 'cvecatcher' });
    const readers = gitHostReaders(hosts, contextFor, logger);

    const personalRefs = new PgPersonalRefStore(db, { kms, pepper: await platformPepper(secrets), logger });
    const clock = { now: () => new Date() };
    const hostHandlers = createHostWebhookHandlers({
      connections,
      gateway,
      targets: hostTargetLocator(targets, logger, region),
      logger,
      clock,
      secrets: hostSecrets,
      connectionSecret: connectionSecretReader(connections, secrets, contextFor),
      ...(fallback ? { fallbackRouting: fallback } : {}),
      region,
      changedPaths: readers.changedPaths,
      prReader: readers.prReader,
      isDependencyFile,
      connectionTargets: new TargetRepositoryConnectionTargets(targets),
      // Route person-scoped connections by repository.
      repoRoutes: connections,
      personalRefs,
    });

    const bridge = createWebhookBridge({
      secrets: { githubWebhookSecret: hostSecrets.github, slackSigningSecret: get('VC_SLACK_SIGNING_SECRET'), registrySecret: get('VC_REGISTRY_WEBHOOK_SECRET') },
      routing,
      gateway,
      personalRefs,
      repositories: { targets, findings: new PgFindingRepository(db) },
      logger,
      clock,
      ...(github ? { prReader: gitHubPullRequestReader(github, logger, routing), changedPaths: gitHubChangedPathsReader(github, logger, routing) } : {}),
      isDependencyFile,
      hostHandlers,
    });
    return await listen(bridge.createServer(), cfg.http.port, logger, { mode: 'hosted', hosts: Object.keys(hostHandlers) }, closeDb);
  } catch (e) {
    await closeDb().catch(() => {});
    throw e;
  }
}

/** The platform personal-refs pepper (apps/api creates it on first start; the bridge only reads it). */
async function platformPepper(secrets: SecretStore): Promise<string> {
  const p = await secrets.get(PLATFORM_TENANT, 'governance.personal_ref_pepper');
  if (!p) throw new Error('the personal-refs pepper is missing: start apps/api (VC_HOSTED=1) first');
  return p;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  main().catch((e: unknown) => {
    process.stderr.write(`webhook-bridge failed to start: ${e instanceof Error ? e.message : 'unknown error'}\n`);
    process.exit(1);
  });
}
