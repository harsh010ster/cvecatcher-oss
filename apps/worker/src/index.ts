// Apps/worker composition root. See ../README.md.
export {
  runWorker, main, parseMigrationsMode, pendingMigrations, MigrationsPendingError, type MigrationsMode, type RunWorkerOptions, type RunningWorker,
} from './main.js';
export { composeWorker, bootstrapTenant, createKms, migrationDirs, startupWarnings, type ComposeOptions, type Composition } from './compose.js';
export { createActivityContextFactory, UnknownTenantError, TenantRegionMismatchError, NON_RETRYABLE_CONTEXT_ERRORS, type ActivityContextFactoryOptions } from './context.js';
export { createPlatformActivities, WORKER_ACTOR, AI_ACTOR, type PlatformActivityDeps } from './platform-activities.js';
export { activeProducts, WORKER_PRODUCTS, type WorkerProduct } from './entitlements.js';
export { planWorkers, type WorkerSpec, type WorkerFactory, type RunnableWorker, type BuiltActivities, type ActivityMap } from './workers.js';
export {
  scheduleDefinitions, ensureSchedules, scheduleHash, FEED_CRON, INVENTORY_CRON, DETECT_CRON, SCHEDULE_HASH_MEMO_KEY,
  type ScheduleDefinition, type ScheduleGateway, type ScheduleOutcome,
} from './schedules.js';
export { createRegistries, createFeedRegistry, createEcosystemRegistry, aiProvidersConfig, UnconfiguredGitHubClient, DisabledDependencyTrackClient, type Registries } from './registries.js';
export { createHealthServer, type ReadinessCheck } from './health.js';
export { parseWorkerExtraEnv, describeWorkerExtraEnv, type WorkerExtraEnv } from './extra-env.js';
export { connectTemporal, loadTemporalTls, TemporalWorkerFactory, TemporalScheduleGateway, tsSourceWebpackHook } from './temporal.js';
export { createOfflineFeeds, OfflineNvdFeed, OfflineOsvFeed, OFFLINE_SOURCES, readBundleId } from './airgap/offline-feeds.js';
export { MirrorHttpClient, MIRROR_BASE_URL } from './airgap/mirror-http.js';
export { PRODUCT_MODULES, type ProductDeps, type ProductModules } from './products.js';
// Every Git host, plan-aware schedules, email.
export { TargetGitRouter, gitHubClientAsHost, hostAsGitHubClient, isGitHubTarget, type TargetGitRouterOptions } from './hosts/router.js';
export { HostRoutingInventorySource, gitGapSbom, GIT_GAP_GENERATOR } from './hosts/inventory.js';
export { createHostCredentials, hostAccessResolver, secretOf, type HostCredentials, type TargetCredential } from './hosts/credentials.js';
export { gitAuthorization, PR_HOST_PROVIDERS, type PrHostProvider } from './hosts/platforms.js';
// Hosted settings beyond parseWorkerExtraEnv (OAuth refresh parity, unsubscribe secret from the SecretStore).
export {
  parseWorkerEnv, withHostedEmail, resolveHostedEmail, resolveUnsubscribeSecrets, hostedGitOAuth, oauthTokenUrl, connectionOAuth,
  AZURE_DEVOPS_OAUTH_SCOPE, UNSUBSCRIBE_SECRET_NAME, type ParsedWorkerEnv,
} from './hosted/extra-env.js';
export { createHostedServices, type HostedServices, type HostedEmailStores } from './hosted/compose.js';
export { createHostedActivities, type HostedActivityDeps, type HostedLimits } from './hosted/activities.js';
export { accountsTeamDirectory, appLinks, withDefaultEmailChannel, EMAILED_ROLES } from './hosted/email.js';
export { hostedTenantSchedules, hostedMaintenanceSchedule, rescanCron, digestCron, digestPeriod, HOSTED_MAINTENANCE_CRON } from './hosted/schedules.js';
export { HOSTED_TASK_QUEUE, HOSTED_WORKFLOWS, type HostedActivities, type PlannedRescanInput, type WeeklyDigestInput } from './hosted/constants.js';
export { hostedWorkflowsPath } from './workers.js';
export { parseHostedWorkerEnv, type HostedWorkerEnv } from './extra-env.js';
