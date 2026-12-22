import { PgAccessLog } from '@cvecatcher/platform-core';
import { isDependencyFile } from '@cvecatcher/inventory';
import { createAccessLoggedGit, pruneAccessLog } from './hosts/access-log.js';
import { NOOP_EVENT_SINK, PgEventSink, PgTelemetryStore, TELEMETRY_MIGRATIONS_DIR } from '@cvecatcher/telemetry';
import type { EventSink, Finding, Product, Region, SecretStore, TenantId } from '@cvecatcher/contracts';
import {
  createTelemetryRetentionActivity, createTelemetryWiring, PgFirstScanLedger, telemetryActorSource,
  type AttemptOf, type FirstScanLedger, type TelemetryActorSource, type TelemetryWiring,
} from './telemetry/index.js';
/**
 * The composition root, minus process side effects: config + Db -> repositories, registries, activities,
 * worker plan and schedules. main.ts adds the process concerns (Postgres pool, Temporal connections, HTTP server).
 * Everything here is deterministic for a given config and `now`, so tests run it against PGlite with fakes.
 */
import { createRequire } from 'node:module';
import { detectMigrationsDir, PgCoverageStatsStore } from '@cvecatcher/detect';
import type { HandoverTemporalClientLike as TemporalClientLike } from '@cvecatcher/watch';
import { BatchingMeter, MeteredAiCallLog, MeteredHttpClient, PersistentRegistryCache, PgRegistryCacheStore } from '@cvecatcher/platform-core';
import { dirname, join } from 'node:path';
import { ADVISORY_PLANE_MIGRATIONS_DIR, createAdvisoryActivities, PgAdvisoryStore } from '@cvecatcher/advisory-plane';
import { AI_MIGRATIONS_DIR, type AiProviderRegistryDeps } from '@cvecatcher/ai';
import { OpenVexBuilder } from '@cvecatcher/comply';
import {
  DEFAULT_RETENTION,
  type Clock,
  type CommandRunner,
  type GitHubClient,
  type HttpClient,
  type Kms,
  type Logger,
  type Tenant,
  type TenantRepository,
} from '@cvecatcher/contracts';
import { defaultAutoMergePolicy } from '@cvecatcher/fix';
import {
  createInventoryActivities, createScanProgressActivities, DependencyTrackRestClient, INVENTORY_MIGRATIONS_DIR, MAX_PACKAGES_PER_SCAN, PgInventoryDeltaRepository,
  PgRepoScanSettingsStore, PgSbomRepository, PgScanProgressStore, PgTargetRepository, syncRepoVisibility,
} from '@cvecatcher/inventory';
import { Context as ActivityContext } from '@temporalio/activity';
import { DefaultMatcher, DefaultScorer } from '@cvecatcher/matching';
import { alertPolicyFor, checkEmail, createNotifyActivities, NOTIFY_MIGRATIONS, pgEmailStores } from '@cvecatcher/notify';
import { DefaultOwnershipResolver, OWNERSHIP_MIGRATIONS_DIR, PgTeamRepository } from '@cvecatcher/ownership';
import {
  AwsKms,
  FetchHttpClient,
  GitHubAppClient,
  LocalCheckoutGitHubClient,
  LocalKms,
  NodeCommandRunner,
  parseMasterKey,
  PgAuditLog,
  PgEntitlementService,
  PgFindingRepository,
  PgNotificationRefRepository,
  PgSecretStore,
  PgPersonalRefStore,
  PgTenantRepository,
  SecretStoreInstallationLocator,
  FirstInstallationLocator,
  GitConnectionInstallationLocator,
  PgGitConnectionStore,
  TenantPayloadCodec,
  type GitHubInstallationLocator,
  type Db,
  type DeploymentConfig,
} from '@cvecatcher/platform-core';
import { ACCOUNTS_MIGRATIONS } from '@cvecatcher/accounts';
import { DEFAULT_CHECK_HISTORY_DAYS, PgCheckHistoryRepository, PgScanReportRepository, PgTriageStore } from '@cvecatcher/platform-core';
import { scanReportWriter } from './scan-reports.js';
import { fixAvailableSender } from './fix-available.js';
import { createActivityContextFactory } from './context.js';
import { activeProducts, WORKER_PRODUCTS, type WorkerProduct } from './entitlements.js';
import { createHostedActivities } from './hosted/activities.js';
import { createWorkerErasure, PERSONAL_REF_PEPPER_SECRET, type WorkerErasure } from './erasure/compose.js';
import { erasureSweepSchedule } from './erasure/schedules.js';
import { TemporalWorkflowEraser, temporalErasureApi } from './erasure/temporal-eraser.js';
import { createHostedServices, type HostedEmailStores, type HostedServices } from './hosted/compose.js';
import { accountsTeamDirectory, appLinks, withDefaultEmailChannel } from './hosted/email.js';
import { hostedMaintenanceSchedule, telemetryRetentionSchedule } from './hosted/schedules.js';
import { TargetGitRouter } from './hosts/router.js';
import type { ScheduleGateway } from './schedules.js';
import type { WorkerExtraEnv } from './extra-env.js';
import { createPlatformActivities } from './platform-activities.js';
import { PRODUCT_MODULES, type ProductDeps, type ProductModules } from './products.js';
import { createRegistries, DisabledDependencyTrackClient, UnconfiguredGitHubClient, type Registries } from './registries.js';
import { scheduleDefinitions, type ScheduleDefinition } from './schedules.js';
import { planWorkers, type BuiltActivities, type WorkerSpec } from './workers.js';

const systemClock: Clock = { now: () => new Date() };

/** Migration directories of every package that owns tables (MIGRATION_PREFIX), for platform-core `migrate`. */
export function migrationDirs(): string[] {
  const require = createRequire(import.meta.url);
  const platformCore = join(dirname(require.resolve('@cvecatcher/platform-core')), '..', 'migrations');
  // Accounts (workspace members for email) and billing (plans) tables, read by the hosted worker.
  // Product events and feedback (written by the API, pruned by the worker).
  return [platformCore, ADVISORY_PLANE_MIGRATIONS_DIR, INVENTORY_MIGRATIONS_DIR, AI_MIGRATIONS_DIR, OWNERSHIP_MIGRATIONS_DIR, detectMigrationsDir, ACCOUNTS_MIGRATIONS, NOTIFY_MIGRATIONS, TELEMETRY_MIGRATIONS_DIR];
}

/** LocalKms (self-hosted / air-gapped) or AwsKms (hosted), per VC_KMS_MODE. */
export function createKms(config: DeploymentConfig, db: Db, logger: Logger): Kms {
  const kms = config.kms;
  switch (kms.mode) {
    case 'local':
      return new LocalKms(db, parseMasterKey(kms.localMasterKey), { logger });
    case 'aws':
      return new AwsKms(db, { region: config.tenant.region, keyArns: { [config.tenant.region]: kms.awsKeyArn }, logger });
    case 'none':
      throw new Error('the worker needs a KMS (VC_KMS_MODE=local|aws)');
  }
}

/**
 * Shape A: the tenant is defined by the deployment (VC_TENANT_*, VC_ENTITLEMENTS, VC_AI_*). Upserts it so the
 * TenantRepository, EntitlementService and AI budget all agree with config. Keeps createdAt/retention of an existing
 * tenant; a region change is refused by PgTenantRepository (data residency).
 */
export async function bootstrapTenant(tenants: TenantRepository, config: DeploymentConfig, clock: Clock): Promise<Tenant> {
  const existing = await tenants.get(config.tenant.id);
  const tenant: Tenant = {
    id: config.tenant.id,
    name: config.tenant.name,
    region: config.tenant.region,
    entitlements: config.tenant.entitlements,
    aiProvider: config.airgap.enabled ? 'disabled' : config.ai.provider,
    aiTokenBudget: config.airgap.enabled ? 0 : config.ai.tokenBudget,
    retention: existing?.retention ?? DEFAULT_RETENTION,
    createdAt: existing?.createdAt ?? clock.now().toISOString(),
  };
  await tenants.upsert(tenant);
  return tenant;
}

/** Startup warnings (logged; never fatal). */
export function startupWarnings(config: DeploymentConfig, extra: WorkerExtraEnv): string[] {
  const w: string[] = [];
  if (config.tenant.region === 'eu' && config.ai.provider === 'anthropic-api') {
    w.push('EU tenant uses the anthropic-api AI provider: a zero-data-retention (ZDR) agreement with Anthropic is required for EU residency; prefer bedrock-eu or vertex-eu otherwise');
  }
  if (config.temporal.taskQueue) {
    w.push('VC_TEMPORAL_TASK_QUEUE is ignored: the worker polls the contract task queues (vc-advisory, vc-detect, vc-watch, vc-fix, vc-ai)');
  }
  if (extra.devLocalRepos) w.push(`DEV: local checkouts instead of the GitHub App for ${Object.keys(extra.devLocalRepos).join(', ')} (VC_DEV_LOCAL_REPOS); merging PRs is unavailable`);
  if (extra.devNotifyFile) w.push('DEV: notifications are written to a file instead of Slack (VC_DEV_NOTIFY_FILE)');
  if (!extra.githubApp && !extra.devLocalRepos) w.push('no GitHub App configured (GITHUB_APP_ID / GITHUB_APP_PRIVATE_KEY): repo checkouts, CODEOWNERS and team lookups will fail');
  if (!extra.dependencyTrackUrl) w.push('no Dependency-Track configured (VC_DEPENDENCY_TRACK_URL): SBOM uploads and VEX pushes are skipped');
  if (config.airgap.enabled) w.push('air-gapped mode: feeds read from VC_FEED_MIRROR_DIR, AI disabled, ghsa and vendor-csaf feeds unavailable');
  if (extra.hosted) w.push('hosted mode (VC_HOSTED=1): all products are constructed; each workspace is gated by its plan at workflow time');
  return w;
}

export interface ComposeOptions {
  config: DeploymentConfig;
  extra: WorkerExtraEnv;
  db: Db;
  logger: Logger;
  /** Defaults to createKms(config, db, logger). Tests pass FakeKms. */
  kms?: Kms;
  http?: HttpClient;
  runner?: CommandRunner;
  clock?: Clock;
  github?: GitHubClient;
  modules?: ProductModules;
  aiClients?: AiProviderRegistryDeps['clients'];
  /** WP-99 test seams for the hosted services (fake mailer, email stores, Git host registry). */
  hosted?: Partial<Pick<Parameters<typeof createHostedServices>[0], 'mailer' | 'registry' | 'flags'>> & { emailStores?: Partial<HostedEmailStores> };
  /**
   * WP-116 product telemetry seams. Default: on in hosted mode (PgEventSink over product_events, PgFirstScanLedger,
   * pepper from process.env / the platform SecretStore), off self-hosted. Passing a sink turns it on in any mode.
   */
  telemetry?: { sink?: EventSink & { close?(): Promise<void> }; firstScan?: FirstScanLedger; attempt?: AttemptOf; env?: Record<string, string | undefined> };
  /**
   * Erasure sweep: the environment the shared erasure secrets are read from (default process.env).
   */
  erasure?: { env?: Record<string, string | undefined> };
}

/** The worker's product telemetry. */
export interface WorkerTelemetryComposition {
  enabled: boolean;
  sink: EventSink;
  /** Activity decorators (absent when telemetry is off). */
  wiring?: TelemetryWiring;
  /** The pseudonymous actor hasher from the shared pepper (platform/telemetry.pepper), read-only. */
  actors: TelemetryActorSource;
  /** Waits for background emissions and flushes the sink. Also runs from `meter.stop()` (main's shutdown path). */
  close(): Promise<void>;
}

export interface Composition {
  products: WorkerProduct[];
  registries: Registries;
  deps: ProductDeps;
  activities: BuiltActivities;
  workers: WorkerSpec[];
  schedules: ScheduleDefinition[];
  /** The Temporal data converter's payload codec: Temporal (and its database) only ever see ciphertext. */
  codec: TenantPayloadCodec;
  kms: Kms;
  warnings: string[];
  /** Called by main once the Temporal client exists (activities that manage other workflows use it). */
  bindTemporalClient(client: TemporalClientLike): void;
  /** Started by main after composition, flushed on shutdown. */
  meter: BatchingMeter;
  /** Which product an activity belongs to (metering label). */
  productOfActivity(activity: string): Product | 'platform';
  /** Hosted services (VC_HOSTED=1), absent in self-hosted mode. */
  hosted?: HostedServices;
  /** The per-target Git router (GitHub targets -> `github`; other hosts -> the WP-90 registry in hosted mode). */
  git: TargetGitRouter;
  /** Called by main once Temporal is connected (the hosted reconcile manages schedules). */
  bindScheduleGateway(gateway: ScheduleGateway): void;
  /** Product events from the worker (scan health, fix PR outcomes); flushed on shutdown with the meter. */
  telemetry: WorkerTelemetryComposition;
  /** Self-service deletion sweep (hosted only). */
  erasure?: WorkerErasure;
}

export function composeWorker(opts: ComposeOptions): Composition {
  const { config, extra, db } = opts;
  const clock = opts.clock ?? systemClock;
  const logger = opts.logger;
  // What this deployment costs per tenant and product (counters only), and one shared, persistent cache for
  // public registry metadata (requests with credentials are never shared). Tests that inject `http` keep it as is.
  const meter = new BatchingMeter({ db, logger: opts.logger, clock });
  const http = opts.http ?? new PersistentRegistryCache(new MeteredHttpClient(new FetchHttpClient(), meter), { store: new PgRegistryCacheStore(db), logger: opts.logger });
  const runner = opts.runner ?? new NodeCommandRunner();
  const modules = opts.modules ?? PRODUCT_MODULES;
  const kms = opts.kms ?? createKms(config, db, logger);

  const tenants = new PgTenantRepository(db);
  const entitlements = new PgEntitlementService(db);
  const findings = new PgFindingRepository(db, clock);
  const audit = new PgAuditLog(db, { clock, logger });
  const secrets = new PgSecretStore(db, kms);
  const teams = new PgTeamRepository(db);
  const context = createActivityContextFactory({ tenants, logger, region: config.tenant.region });
  const github =
    opts.github ??
    (extra.devLocalRepos
      ? new LocalCheckoutGitHubClient(extra.devLocalRepos)
      : extra.githubApp
      ? new GitHubAppClient({ ...extra.githubApp, http, commands: runner, installations: githubInstallations(extra, db, secrets, config.tenant.region, logger), clock })
      : new UnconfiguredGitHubClient());
  const dependencyTrack = extra.dependencyTrackUrl
    ? new DependencyTrackRestClient({ http, secrets, baseUrl: extra.dependencyTrackUrl })
    : new DisabledDependencyTrackClient(logger);

  const advisories = new PgAdvisoryStore(db);
  const targets = new PgTargetRepository(db);
  // Hosted product services (Git hosts, accounts, limits, email). Self-hosted: none of it exists.
  const hosted = extra.hosted
    ? createHostedServices({
        env: extra.hosted, db, http, runner, secrets, tenants, targets, entitlements, region: config.tenant.region, clock, logger,
        ...(github instanceof GitHubAppClient ? { githubApp: github } : {}),
        ...(opts.hosted?.mailer ? { mailer: opts.hosted.mailer } : {}),
        ...(opts.hosted?.registry ? { registry: opts.hosted.registry } : {}),
        ...(opts.hosted?.flags ? { flags: opts.hosted.flags } : {}),
        // Postgres email stores: idempotency, unsubscribes and bounces survive restarts and are shared with the API.
        emailStores: opts.hosted?.emailStores ?? pgEmailStores(db),
      })
    : undefined;
  const git = new TargetGitRouter({ github, ...(hosted ? { registry: hosted.registry } : {}) });
  // Hosted proof of access (GET /v1/data/access-log): every repository read goes through a per-purpose wrapper that
  // logs it per workspace and refuses reads outside the dependency-file / CODEOWNERS policy (logged as denied).
  const accessLog = hosted ? new PgAccessLog(db) : undefined;
  const accessGit = hosted && accessLog
    ? createAccessLoggedGit(git, github, {
        log: accessLog,
        isDependencyFile,
        sourceAllowed: (tenantId) => hosted.flags.isEnabled('source-analysis', tenantId),
        now: () => clock.now().toISOString(),
      })
    : undefined;
  const emailLinks = extra.hosted ? appLinks(extra.hosted.appBaseUrl) : undefined;
  const teamMembers = hosted ? accountsTeamDirectory(hosted.accounts) : undefined;
  const registries = createRegistries({
    config, extra, db, http, runner, secrets, tenants, github, clock, logger,
    ...(opts.aiClients ? { aiClients: opts.aiClients } : {}),
    ...(hosted ? { hosts: { router: git, credentials: hosted.credentials, ...(accessGit ? { access: accessGit } : {}) }, sourceAnalysis: (tenantId: TenantId) => hosted.flags.isEnabled('source-analysis', tenantId) } : {}),
    ...(hosted?.mailer && emailLinks && teamMembers ? { email: { mailer: hosted.mailer, members: teamMembers, links: emailLinks, teams, consent: hosted.emailConsent } } : {}),
  });
  const sboms = new PgSbomRepository(db);
  // Wave 8: what each inventory run changed, so detect matches only the delta.
  const inventoryDeltas = new PgInventoryDeltaRepository(db);
  // Scan tracker progress and per-repository scan settings (tables: SCAN_STATE_DDL, see the WP-128 PR).
  const scanProgress = new PgScanProgressStore(db);
  const scanSettings = new PgRepoScanSettingsStore(db, clock);

  const platform = createPlatformActivities({ entitlements, findings, audit, context });

  // Worker product events (hosted by default). The decorators sit on the registered activities only, so the
  // products themselves are unchanged and an emission can never fail or slow an activity.
  const telemetryOn = !!opts.telemetry?.sink || !!extra.hosted;
  const telemetrySink: EventSink & { close?(): Promise<void> } = opts.telemetry?.sink
    ?? (telemetryOn ? new PgEventSink(db, { logger: logger.child({ component: 'telemetry' }) }) : NOOP_EVENT_SINK);
  const wiring = telemetryOn
    ? createTelemetryWiring({
        sink: telemetrySink, clock, logger: logger.child({ component: 'telemetry' }), findings, context,
        firstScan: opts.telemetry?.firstScan ?? new PgFirstScanLedger(db),
        ...(opts.telemetry?.attempt ? { attempt: opts.telemetry.attempt } : {}),
      })
    : undefined;
  const telemetry: WorkerTelemetryComposition = {
    enabled: telemetryOn,
    sink: telemetrySink,
    ...(wiring ? { wiring } : {}),
    actors: telemetryActorSource({ env: opts.telemetry?.env ?? process.env, secrets, logger: logger.child({ component: 'telemetry' }) }),
    async close() {
      await wiring?.idle();
      await telemetrySink.close?.();
    },
  };
  // main.ts starts the meter after composition and stops it on shutdown: the telemetry sink rides along, so its
  // buffer is flushed on SIGTERM without a second shutdown hook. TODO: call composition.telemetry.close()
  // from main.ts explicitly and drop this.
  const meterStart = meter.start.bind(meter);
  const meterStop = meter.stop.bind(meter);
  meter.start = () => {
    meterStart();
    // Checks the shared pepper once at start (a warning when the API has not created it yet; never the value).
    if (telemetryOn) void telemetry.actors.actor();
  };
  meter.stop = async () => {
    try {
      await meterStop();
    } finally {
      await telemetry.close().catch((e: unknown) => logger.warn('telemetry flush on shutdown failed', { error: e instanceof Error ? e.name : 'unknown' }));
    }
  };
  // Hosted workspaces email their teams by default (a team without an email channel gets 'members').
  const notifyTeams = hosted?.mailer ? withDefaultEmailChannel(teams) : teams;
  // Pricing 2026-12-02: hosted workspaces alert by their plan (Free: "now exploited" right away, the rest weekly; Team
  // and up: instant and fix-released alerts, Slack). The one gate is notifyOwner's alertPolicy.
  const notify = createNotifyActivities({
    notifiers: registries.notifiers, teams: notifyTeams, refs: new PgNotificationRefRepository(db), context,
    ...(hosted ? { alertPolicy: async (ctx: { tenantId: TenantId }) => alertPolicyFor(await hosted.limits.limits(ctx.tenantId)) } : {}),
  });

  // One stored record per scan or daily re-match (the report's timeline and change strip).
  // Hosted: each workspace keeps its plan's history (WorkspaceLimits.historyDays: Free 90 days, Team 1 year, Business 3
  // years); self-hosted keeps DEFAULT_CHECK_HISTORY_DAYS. A plan that cannot be read falls back to that default.
  const historyDays = hosted ? {
    historyDays: async (tenantId: string) => {
      try {
        return (await hosted.limits.limits(tenantId as TenantId)).historyDays;
      } catch (e) {
        logger.warn('check history: plan not readable, keeping the default history', { tenant_id: tenantId, error: e instanceof Error ? e.name : 'unknown' });
        return DEFAULT_CHECK_HISTORY_DAYS;
      }
    },
  } : {};
  const checkHistory = new PgCheckHistoryRepository(db, historyDays);
  // Every completed scan saves a report (same retention as the check history).
  const coverageStats = new PgCoverageStatsStore(db);
  const scanReports = new PgScanReportRepository(db, historyDays);
  // Daily-check alerts go through the owner notification path, so the per-finding notification refs keep them single.
  const alertFindings = async (ctx: { tenantId: TenantId }, list: readonly Finding[]): Promise<void> => {
    for (const finding of list) {
      const open = finding.state !== 'FIXED';
      await notify.notifyOwner(ctx.tenantId, {
        kind: 'affected', finding, actions: open ? ['not_affected', 'take_it'] : [], aiDerived: finding.verdict?.source === 'ai',
        mentionOnCall: finding.priority.factors.kev || finding.priority.tier === 'critical',
      });
    }
  };

  let boundClient: TemporalClientLike | undefined;
  const deps: ProductDeps = {
    checkHistory,
    scanReports: scanReportWriter({ reports: scanReports, targets, triage: new PgTriageStore(db, findings), coverage: coverageStats }),
    checkEmail: {
      decide: checkEmail, alert: alertFindings,
      // After daily re-matches and scheduled rescans, one mail per repository when findings without a
      // fix at the previous check have one now (hosted with e-mail only).
      ...(hosted?.mailer && teamMembers && extra.hosted
        ? { fixAvailable: fixAvailableSender({ mailer: hosted.mailer, members: teamMembers, targets, appBaseUrl: extra.hosted.appBaseUrl, consent: hosted.emailConsent }) }
        : {}),
    },
    temporalClient: async () => {
      if (!boundClient) throw new Error('Temporal client not bound yet (composition.bindTemporalClient)');
      return boundClient;
    },
    coverageStats,
    inventoryDeltas,
    scanProgress,
    context, logger, clock, tenants, entitlements, findings, audit, secrets, platform, notify, advisories, targets, sboms,
    // Hosted: content reads (watch's manifest reads, detect's reachability checkout) are logged as inventory reads.
    dependencyTrack, github: accessGit?.inventoryGithub ?? github,
    ...(hosted ? { git: accessGit?.inventory ?? git, plan: hosted.limits } : {}),
    // Hosted reads dependency files only; a source checkout for reachability needs the workspace's opt-in flag.
    ...(hosted ? { sourceCheckout: (tenantId: TenantId) => hosted.flags.isEnabled('source-analysis', tenantId) } : {}),
    matcher: new DefaultMatcher({ schemes: registries.schemes, logger }),
    scorer: new DefaultScorer(),
    schemes: registries.schemes,
    http,
    ownership: new DefaultOwnershipResolver(registries.ownershipSources, teams),
    teams,
    reachability: registries.reachability,
    vex: new OpenVexBuilder(),
    ecosystems: registries.ecosystems,
    releaseRisk: registries.releaseRisk,
    remediators: registries.remediators,
    autoMergePolicy: defaultAutoMergePolicy,
    aiProviders: registries.aiProviders,
    aiProviderFor: registries.aiProviderFor,
    triageUnanalyzed: config.triageUnanalyzed,
    redactor: registries.aiDeps.redactor,
    verdictCache: registries.aiDeps.cache,
    aiCallLog: new MeteredAiCallLog(registries.aiDeps.callLog, meter),
  };

  // Hosted: every workspace has its own plan, so every product is constructed and gated per tenant at workflow time
  // (PlatformActivities.hasEntitlement).
  const products = extra.hosted ? [...WORKER_PRODUCTS] : activeProducts(config.tenant.entitlements, clock.now());
  let scheduleGateway: ScheduleGateway | undefined;
  // Due deletions and disconnected-source retention, hourly on the hosted queue.
  const erasure = hosted
    ? createWorkerErasure({
        db, env: opts.erasure?.env ?? process.env, secrets, logger, clock, region: config.tenant.region,
        accounts: {
          getUser: async (id) => { const u = await hosted.accounts.getUser(id); return u?.email ? { email: u.email } : null; },
          eraseUser: (id) => hosted.accounts.eraseUser(id),
        },
        owners: async (tenantId) => (await hosted.accounts.members(tenantId)).filter((m) => m.role === 'owner').map((m) => m.userId).sort(),
        ...(extra.hosted?.erasure?.ledgerPath ? { ledgerPath: extra.hosted.erasure.ledgerPath } : {}),
        // Bound by main once Temporal is connected; a run before that fails and the next sweep retries it.
        workflows: {
          stop: (t) => erasureTemporal().stop(t),
          purge: (t) => erasureTemporal().purge(t),
        },
        ...('clearCache' in kms && typeof (kms as { clearCache?: unknown }).clearCache === 'function' ? { keyCaches: [kms as unknown as { clearCache(): void }] } : {}),
        personalRefs: async () => {
          const pepper = await secrets.get('platform', PERSONAL_REF_PEPPER_SECRET).catch(() => null);
          return pepper ? new PgPersonalRefStore(db, { kms, pepper, logger }) : null;
        },
        actorHash: () => telemetry.actors.actor(),
        ...(hosted.mailer && extra.hosted
          ? { mail: { mailer: hosted.mailer, appBaseUrl: extra.hosted.appBaseUrl, apiBaseUrl: extra.hosted.erasure?.apiBaseUrl ?? extra.hosted.appBaseUrl } }
          : {}),
        targets: { deactivate: (ctx, id) => targets.deactivate(ctx, id) },
      })
    : undefined;
  function erasureTemporal(): TemporalWorkflowEraser {
    if (!boundClient) throw new Error('Temporal client not bound yet (composition.bindTemporalClient)');
    // main binds the real @temporalio/client Client (TemporalClientLike is its structural subset).
    return new TemporalWorkflowEraser(temporalErasureApi(boundClient as unknown as Parameters<typeof temporalErasureApi>[0]));
  }
  const activities: BuiltActivities = {
    advisory: createAdvisoryActivities({ feeds: registries.feeds, store: advisories, logger }),
    platform: wiring ? wiring.platform(platform) : platform,
    inventory: ((a) => (wiring ? wiring.inventory(a) : a))(
      {
        ...createInventoryActivities({
          tenants, targets, sboms, sources: registries.inventorySources, dependencyTrack, logger, deltas: inventoryDeltas, clock,
          // Progress for the scan tracker, the repository's fixture setting, heartbeats during fetch and
          // inventory (the workflow's heartbeat timeout notices a dead worker), and the hosted package limit.
          progress: scanProgress, settings: scanSettings, heartbeat: scanHeartbeat,
          // The plan's WorkspaceLimits.packagesPerScan (contracts v0.11); MAX_PACKAGES_PER_SCAN if the plan cannot be read.
          ...(hosted
            ? {
                maxPackages: async (tenantId: string) => {
                  try {
                    return (await hosted.limits.limits(tenantId)).packagesPerScan;
                  } catch (e) {
                    logger.warn('plan package limit not read; default used', { tenant_id: tenantId, error: e instanceof Error ? e.name : 'unknown' });
                    return MAX_PACKAGES_PER_SCAN;
                  }
                },
              }
            : {}),
        }),
        // The inventory workflow records a target's final failure reason (registered on vc-detect with inventory).
        ...createScanProgressActivities({ progress: scanProgress, context, clock }),
      },
    ),
    notify,
    detect: modules.detect.createActivities(deps),
    // Not entitled = not constructed: no watch/fix code path exists in this process.
    ...(products.includes('watch') ? { watch: modules.watch.createActivities(deps) } : {}),
    ...(products.includes('fix') ? { fix: ((a) => (wiring ? wiring.fix(a) : a))(modules.fix.createActivities(deps)) } : {}),
    ...(hosted
      ? {
          hosted: {
            ...erasure!.activities,
            ...createHostedActivities({
            tenants, context, region: config.tenant.region, excludeTenantIds: [config.tenant.id], limits: hosted.limits, targets, findings, teams,
            triage: new PgTriageStore(db, findings), logger: logger.child({ component: 'hosted' }),
            repoVisibility: (ctx) => syncRepoVisibility({ targets, connections: hosted.connections, hosts: hosted.registry }, ctx),
            schedules: () => {
              if (!scheduleGateway) throw new Error('schedule gateway not bound yet (composition.bindScheduleGateway)');
              return scheduleGateway;
            },
            ...(hosted.mailer && teamMembers && emailLinks ? { digest: { mailer: hosted.mailer, members: teamMembers, links: emailLinks, consent: hosted.emailConsent } } : {}),
            pruneTelemetry: createTelemetryRetentionActivity({
              store: {
                // The daily retention run also prunes check history and scan reports past each workspace's history window.
                prune: async (now) => {
                  const r = await new PgTelemetryStore(db).prune(now);
                  const checks = await checkHistory.prune(now);
                  logger.info('check history pruned', { removed: checks });
                  const reports = await scanReports.prune(now);
                  logger.info('scan reports pruned', { removed: reports });
                  // The access log keeps 1 year (ACCESS_LOG_RETENTION_DAYS), per workspace.
                  if (accessLog) {
                    const reads = await pruneAccessLog(accessLog, (await tenants.list()).map((t) => t.id), new Date(now));
                    logger.info('access log pruned', { removed: reads });
                  }
                  return r;
                },
              },
              clock, logger: logger.child({ component: 'telemetry' }),
            }),
          }),
          },
        }
      : {}),
  };

  return {
    products,
    registries,
    deps,
    activities,
    workers: planWorkers({ products, modules, activities, maxConcurrentActivities: config.worker.maxConcurrentActivities }),
    schedules: [
      ...scheduleDefinitions({ tenantId: config.tenant.id, feeds: registries.feeds.list().map((f) => f.key), watch: products.includes('watch') }),
      ...(hosted ? [hostedMaintenanceSchedule(), telemetryRetentionSchedule(), erasureSweepSchedule()] : []),
    ].sort((a, b) => (a.scheduleId < b.scheduleId ? -1 : a.scheduleId > b.scheduleId ? 1 : 0)),
    codec: new TenantPayloadCodec(config.tenant.id, kms),
    kms,
    warnings: [...startupWarnings(config, extra), ...(hosted?.warnings ?? []), ...(erasure?.warnings ?? [])],
    bindTemporalClient: (client) => { boundClient = client; },
    bindScheduleGateway: (g) => { scheduleGateway = g; },
    meter,
    productOfActivity: productOfActivityFrom(activities),
    ...(hosted ? { hosted } : {}),
    ...(erasure ? { erasure } : {}),
    git,
    telemetry,
  };
}

/**
 * WP-141 (root cause of the stopped hosted scan): where the GitHub App client finds a workspace's installation.
 * Self-hosted: the tenant secret `github.installation_id`. Hosted: the workspace's GitHub App git connection (what the
 * API's connect flow stores; it writes no secret), then the secret. Before WP-141 the hosted worker read only the
 * secret, so every hosted GitHub App scan failed with GitHubNotInstalledError while "Fetching dependency files".
 */
export function githubInstallations(extra: Pick<WorkerExtraEnv, 'hosted'>, db: Db, secrets: SecretStore, region: Region, logger: Logger): GitHubInstallationLocator {
  const fromSecret = new SecretStoreInstallationLocator(secrets);
  if (!extra.hosted) return fromSecret;
  const connections = new GitConnectionInstallationLocator(new PgGitConnectionStore(db), (tenantId) => ({ tenantId, region, logger: logger.child({ tenant_id: tenantId }) }));
  return new FirstInstallationLocator([connections, fromSecret]);
}

/** Activity name -> product, from the built activity groups (inventory belongs to detect; plumbing is platform). */
function productOfActivityFrom(a: BuiltActivities): (activity: string) => Product | 'platform' {
  const map = new Map<string, Product | 'platform'>();
  const add = (group: object | undefined, product: Product | 'platform') => { for (const k of Object.keys(group ?? {})) if (!map.has(k)) map.set(k, product); };
  add(a.detect, 'detect'); add(a.inventory, 'detect'); add(a.watch, 'watch'); add(a.fix, 'fix');
  add(a.advisory, 'platform'); add(a.platform, 'platform'); add(a.notify, 'platform'); add(a.hosted, 'platform');
  return (activity) => map.get(activity) ?? 'platform';
}

/** Temporal activity heartbeat with the scan's progress as details. Throws outside an activity (callers catch). */
export function scanHeartbeat(details: unknown): void {
  ActivityContext.current().heartbeat(details);
}
