/**
 * Composition of the multi-tenant product (VC_HOSTED=1). Builds every module from configuration and wires it into the
 * API: accounts and sessions, sign-in providers and magic links, limits, Git connections and hosts, repos, triage, the
 * mailer with its Pg stores and endpoints, and the periodic jobs (sessions purge daily, scan-done mails).
 *
 * Feature flags (PgFeatureFlags, defaults from VC_FLAG_*) gate capabilities, Git hosts and sign-in methods
 * (`gateRoutes` + the auth routes answer 404 `feature_disabled`); GET /v1/me carries the flag snapshot; operators switch
 * flags at /v1/admin/flags.
 *
 * External services are seams (`HostedExternal`): the real process passes FetchHttpClient, NodeCommandRunner and a
 * Temporal client per tenant; tests pass recorded/fake ones. Nothing here opens a socket by itself.
 */
import { PgCheckHistoryRepository, PgDuePolicyRepository, PgScanReportRepository } from '@cvecatcher/platform-core';
import type {
  AuditLog,
  Clock,
  CommandRunner,
  GitHostRegistry,
  HttpClient,
  Kms,
  Logger,
  Mailer,
  PersonalRefStore,
  Region,
  SecretStore,
  TenantContext,
  TenantId,
} from '@cvecatcher/contracts';
import { PgAdvisoryStore } from '@cvecatcher/advisory-plane';
import {
  JwtSessionIssuer,
  LoginFlow,
  LoginProviderRegistry,
  loadOrCreateSessionKey,
  loginProvidersFromEnv,
  MagicLinkService,
  parseKey,
  PgAccountsStore,
  PgEmailConsentStore,
  PgSessionStore,
  SESSION_KEY_SECRET,
  type SigningKey,
} from '@cvecatcher/accounts';
import { LimitsService } from '@cvecatcher/limits';
import { PgCoverageStatsStore } from '@cvecatcher/detect';
import { createEcosystemAdapters } from '@cvecatcher/ecosystems';
import { createReadersOnlyDirectoryInventory, manifestSourcesFrom, PgRepoScanSettingsStore, PgSbomRepository, PgScanProgressStore, PgTargetRepository, UploadIngestService, UploadInventorySource } from '@cvecatcher/inventory';
import { createSchemeRegistry } from '@cvecatcher/matching';
import { PgTeamMemberStore, PgTeamRepository } from '@cvecatcher/ownership';
import {
  createGitHostRegistry,
  DeploymentConfigError,
  GitHubAppClient,
  PgAuditLog,
  PgEntitlementService,
  PgFindingRepository,
  PgGitConnectionStore,
  PgTenantRepository,
  PgTriageStore,
  PgUsageRepository,
  type Db,
} from '@cvecatcher/platform-core';
import {
  accountsRecipientResolver,
  createEmailEndpoints,
  createMailer,
  PgScanDoneRequestStore,
  ScanDoneEmailService,
  type ScanDoneSweepResult,
  emailConfigFromEnv,
  emailConsentFrom,
  EmailConfigError,
  UnsubscribeTokens,
  type EmailConfig,
  pgEmailStores,
  type PgEmailIdempotencyStore,
} from '@cvecatcher/notify';
import type { Authenticator } from '../auth/principal.js';
import { RateLimiter } from '../auth/rate-limit.js';
import { platformAdminAuthenticator } from '../auth/platform-admin.js';
import { INSIGHTS_KEY_ENV, insightsKeyAuthenticator, parseInsightsKeyHashes } from '../auth/insights-key.js';
import { SessionAuthenticator, sessionExternalId } from '../auth/session-auth.js';
import { latestScanEnd, repoReportTiles } from './scan-done.js';
import { signupAllowed, type HostedConfig } from '../config.js';
import type { ApiDeps } from '../deps.js';
import { SecretStoreOwnershipDocumentStore } from '../ownership-store.js';
import type { Router } from '../router.js';
import { AUTH_PUBLIC_ROUTES, AUTH_SESSION_ROUTES, authRoutes } from '../routes/auth.js';
import type { ConnectExchanger } from '../routes/connections.js';
import { TemporalScanStarter, type GitUrlProbe } from '../routes/repos.js';
import { INVITE_PUBLIC_ROUTES, WORKSPACE_SESSION_ROUTES, workspaceRoutes } from '../routes/workspaces.js';
import { EMAIL_CONSENT_SESSION_ROUTES, emailConsentRoutes } from '../routes/email-consent.js';
import { ACCOUNT_EXPORT_SESSION_ROUTES, accountExportRoutes } from '../routes/data-rights.js';
import { scanRoutes } from '../routes/scans.js';
import { composeHostedDataRights } from './data-rights.js';
import type { DataRightsService } from '@cvecatcher/platform-core';
import { createApiHandler, createRouter, type ApiHandler } from '../server.js';
import { AnonymousActorAuditLog, ConnectionInstallationLocator, WorkspaceSetupAccounts } from './adapters.js';
import { reportRoutes } from '../routes/reports.js';
import { TargetRepositoryRepoTargets } from '../routes/repos.js';
import { HostConnectExchanger, HttpGitUrlProbe, registryOAuthConfig } from './connect.js';
import { createHostedHandler } from './http.js';
import { flagRoutes, gateRoutes, featureGates, type FlagAdmin } from '../routes/flags.js';
import { feedbackRoutes } from '../routes/feedback.js';
import { insightsRoutes, type InsightsReportView, type InsightsSource } from '../routes/insights.js';
import { actorHasher, createRouteEventHook, InsightsService, PgEventSink, PgTelemetryStore } from '@cvecatcher/telemetry';
import { Router as ApiRouter } from '../router.js';
import { PgFeatureFlags } from '@cvecatcher/platform-core';
import type { FeatureFlagKey } from '@cvecatcher/contracts';
import { PLATFORM_TENANT, SecretResolver } from './secrets.js';
import { TenantUploadPipeline, TenantWorkflowSignaler, tenantRecordingAuthenticator, type TenantTemporal } from './temporal.js';

/** OAuth callback of a sign-in provider: on the web app's origin, which holds the session cookie. */
export function signInCallbackUrl(hosted: Pick<HostedConfig, 'signInUrl'>, provider: string): string {
  return `${hosted.signInUrl}/v1/auth/${provider}/callback`;
}

/** The magic link in the e-mail: the web app's scanner-safe landing page (`?token=` is appended). */
export function magicLinkLandingUrl(hosted: Pick<HostedConfig, 'signInUrl'>): string {
  return `${hosted.signInUrl}/sign-in/email`;
}

/** Email stores are kept this long for idempotency (retries happen within hours). */
export const EMAIL_IDEMPOTENCY_RETENTION_DAYS = 30;

export interface HostedExternal {
  /** Every outbound HTTP call: sign-in providers, the mail provider, Git hosts, the connect exchange. */
  http: HttpClient;
  /** git for the Git host clients (checkout paths are not used by the API, listing repos is HTTP). */
  commands: CommandRunner;
  /** One Temporal client per tenant (shared connection, tenant payload codec). */
  temporal: TenantTemporal;
  /** Test seams: replace a built module with a fake. Production passes none of these. */
  overrides?: {
    loginProviders?: LoginProviderRegistry;
    mailer?: Mailer;
    gitHosts?: GitHostRegistry;
    connectExchanger?: ConnectExchanger;
    gitUrlProbe?: GitUrlProbe;
    resolveHost?: (hostname: string) => Promise<string[]>;
    /** A flag store (tests: FakeFeatureFlags plus overview/changes). Default: PgFeatureFlags over `db`. */
    flags?: FlagAdmin;
  };
}

export interface HostedApiInput {
  hosted: HostedConfig;
  /** The process environment (secrets given as env, login provider credentials). */
  env: Record<string, string | undefined>;
  /** The deployment tenant (the operator's own; audit of platform actions). */
  tenantId: TenantId;
  tenantName: string;
  db: Db;
  kms: Kms;
  secrets: SecretStore;
  personalRefs: PersonalRefStore;
  logger: Logger;
  clock?: Clock;
  /** Bring-your-own OIDC authenticator for operator staff (VC_OIDC_*); absent: sessions only. */
  oidc?: Authenticator;
  /** Extra /readyz checks (database, Temporal). */
  readinessChecks?: Record<string, () => Promise<boolean>>;
  /** What an untouched flag means (tests). Default: hosted.flagDefaults (VC_FLAG_*). */
  flagDefaults?: Record<FeatureFlagKey, boolean>;
  external: HostedExternal;
}

export interface HostedJobs {
  /** Expired sessions and magic links (accounts), old email idempotency keys. */
  purgeSessions(): Promise<{ sessions: number; emailKeys: number }>;
  /** "scan done" e-mails for requested scans that finished (every SCAN_DONE_SWEEP_INTERVAL_MS). */
  scanDoneSweep(): Promise<ScanDoneSweepResult>;
  /** Starts the timers (unref'd). Returns a stop function. */
  start(): () => void;
}

export interface HostedApi {
  deps: ApiDeps;
  router: Router;
  /** The full HTTP handler: email endpoints + API in a per-request tenant slot. */
  handler: ApiHandler;
  jobs: HostedJobs;
  /** Built modules, for tests and the worker-facing integration notes. */
  modules: {
    accounts: WorkspaceSetupAccounts;
    accountsStore: PgAccountsStore;
    sessions: JwtSessionIssuer;
    sessionStore: PgSessionStore;
    limits: LimitsService;
    mailer: Mailer;
    gitConnections: PgGitConnectionStore;
    gitHosts: GitHostRegistry;
    repoTargets: TargetRepositoryRepoTargets;
    providers: LoginProviderRegistry;
    /** WP-105 feature flags (PgFeatureFlags in production). */
    flags: FlagAdmin;
    /** WP-106 product-event sink: close() on shutdown flushes the buffer. */
    telemetry: PgEventSink;
    /** Optional e-mail: each person's own answer. */
    emailConsent: PgEmailConsentStore;
    /** WP-141 self-service deletion (requests; the worker runs them). */
    dataRights: DataRightsService;
  };
}

/** Session signing keys: the first configured name signs (created on first start when it is the default), all verify. */
export async function loadSessionKeys(names: readonly string[], secrets: SecretStore, resolver: SecretResolver, logger: Logger): Promise<SigningKey[]> {
  const keys: SigningKey[] = [];
  for (const [i, name] of names.entries()) {
    if (i === 0 && name === SESSION_KEY_SECRET) {
      keys.push(await loadOrCreateSessionKey(secrets, logger));
      continue;
    }
    const raw = await resolver.named(name);
    if (!raw) continue;
    try {
      keys.push(parseKey(raw));
    } catch {
      throw new DeploymentConfigError([`SecretStore "${PLATFORM_TENANT}/${name}" is not a session key ("<kid>:<base64url of 32+ bytes>")`]);
    }
  }
  return keys;
}

/** EmailConfig from env with the resolved unsubscribe secret(s) and the API as unsubscribe link base. */
export function hostedEmailConfig(hosted: HostedConfig, unsubscribeSecrets: string): EmailConfig {
  try {
    return emailConfigFromEnv({ ...hosted.email.env, VC_APP_BASE_URL: hosted.email.unsubscribeBaseUrl, VC_EMAIL_UNSUBSCRIBE_SECRETS: unsubscribeSecrets });
  } catch (e) {
    if (e instanceof EmailConfigError) throw new DeploymentConfigError([e.message]);
    throw e;
  }
}

export async function composeHostedApi(input: HostedApiInput): Promise<HostedApi> {
  const { hosted, db, secrets, personalRefs, external } = input;
  const o = external.overrides ?? {};
  const logger = input.logger;
  const clock: Clock = input.clock ?? { now: () => new Date() };
  const region: Region = hosted.defaultRegion;
  const contextFor = (tenantId: TenantId): TenantContext => ({ tenantId, region, logger: logger.child({ tenant_id: tenantId }) });

  // ---- feature flags: defaults from configuration, stored values win
  const flagDefaults = input.flagDefaults ?? hosted.flagDefaults;
  const flags: FlagAdmin = o.flags ?? new PgFeatureFlags(db, { defaults: flagDefaults, clock, logger: logger.child({ component: 'flags' }) });
  // ---- secrets (all missing ones reported together)
  const resolver = new SecretResolver(input.env, secrets, logger);
  const sessionKeys = await loadSessionKeys(hosted.sessionKeySecrets, secrets, resolver, logger);
  const stateSecret = await resolver.get(hosted.connect.stateSecret);
  const unsubscribeSecret = await resolver.get(hosted.email.unsubscribeSecret);
  const githubKey = hosted.connect.github && !o.gitHosts ? await resolver.get(hosted.connect.github.privateKey) : '';
  const late: string[] = [];
  let emailConfig: EmailConfig | undefined;
  try {
    emailConfig = hostedEmailConfig(hosted, unsubscribeSecret || 'x'.repeat(32));
  } catch (e) {
    if (e instanceof DeploymentConfigError) late.push(...e.problems);
    else throw e;
  }
  resolver.assertComplete(late);

  // ---- stores
  const tenants = new PgTenantRepository(db);
  const sessionStore = new PgSessionStore(db);
  const accountsStore = new PgAccountsStore({
    db, tenants, sessions: sessionStore, clock,
    // VC_SIGNUP_ALLOWED; operators can always get in, and so can people with an open invitation (the store checks that).
    maySignUp: (email) => signupAllowed(hosted.signupAllowed, email) || hosted.platformAdminEmails.includes(email),
  });
  const emailConsent = new PgEmailConsentStore(db);
  const findings = new PgFindingRepository(db);
  const targets = new PgTargetRepository(db);
  const repoTargets = new TargetRepositoryRepoTargets(targets); // Target.active, read by the worker too
  const gitConnections = new PgGitConnectionStore(db);
  const entitlements = new PgEntitlementService(db);
  const audit: AuditLog = new AnonymousActorAuditLog(new PgAuditLog(db, { logger }));
  const emailStores = pgEmailStores(db);

  // ---- mailer (+ endpoints)
  const mailer: Mailer = o.mailer ?? createMailer(emailConfig!, {
    http: external.http, recipients: accountsRecipientResolver(accountsStore), ...emailStores, clock, logger: logger.child({ component: 'mailer' }),
    // Optional e-mail only after the person opted in.
    consent: emailConsentFrom(emailConsent),
  });
  const emailEndpoints = createEmailEndpoints({
    tokens: new UnsubscribeTokens(emailConfig!.unsubscribe.secrets),
    // One click in a scan-done e-mail (or "all") turns the person's e-mail opt-in off.
    productOptOut: (userId, at) => emailConsent.optOut(userId, at),
    unsubscribes: emailStores.unsubscribes,
    deliverability: emailStores.deliverability,
    clock,
    logger,
    ...(emailConfig!.productName ? { productName: emailConfig!.productName } : {}),
    ...(emailConfig!.provider.provider === 'postmark' && emailConfig!.provider.webhookBasicAuth ? { postmark: { webhookBasicAuth: emailConfig!.provider.webhookBasicAuth } } : {}),
    ...(emailConfig!.provider.provider === 'resend' && emailConfig!.provider.webhookSecret ? { resend: { webhookSecret: emailConfig!.provider.webhookSecret } } : {}),
    ...(emailConfig!.provider.provider === 'ses' ? { ses: { snsTopicArns: emailConfig!.provider.snsTopicArns ?? [], http: external.http } } : {}),
  });

  // One "scan done" e-mail to the person who added a repository / pressed "Try again", when that scan
  // finishes (the add and retry routes record the request; the hosted job below sends it).
  const scanProgress = new PgScanProgressStore(db);
  const triage = new PgTriageStore(db, findings);
  const scanDoneEmails = new ScanDoneEmailService({
    requests: new PgScanDoneRequestStore(db), mailer, consent: emailConsentFrom(emailConsent), appUrl: hosted.appUrl, clock, logger,
    contextFor: (tenantId) => contextFor(tenantId as TenantId),
    scanEnd: (ctx, targetId) => latestScanEnd({ progress: scanProgress }, ctx, targetId),
    report: (ctx, targetId) => repoReportTiles({ findings, triage, targets: repoTargets, progress: scanProgress }, ctx, targetId, clock.now().toISOString()),
  });

  // ---- limits, and what a new workspace starts with
  const limits = new LimitsService({ limits: hosted.limits, targets: repoTargets, accounts: accountsStore, contextFor, entitlements });
  const accounts = new WorkspaceSetupAccounts(accountsStore, (t) => limits.grantProducts(t), logger);

  // ---- WP-141 data rights: export, deletion with the undo window (the worker runs due deletions), receipts
  const dataRights = await composeHostedDataRights({
    db, env: input.env, secrets, resolver, accounts: accountsStore, tenants, logger, clock, apiUrl: hosted.apiUrl,
  });

  // ---- sessions and sign-in
  const sessions = new JwtSessionIssuer({ keys: sessionKeys, store: sessionStore });
  const providers = o.loginProviders ?? loginProvidersFromEnv(input.env, external.http);
  // WP-117 (PR #104 findings A, B): sign-in goes through the web app's origin. Its server forwards /v1 (302 and
  // Set-Cookie included), so the login cookie is sent back on the callback and the session cookie lands where the web
  // app reads it. The e-mailed link opens the web app's landing page, which POSTs the token on a click (link scanners
  // that GET every URL cannot burn it); the web server then calls GET /v1/auth/email/verify server-side.
  const loginFlow = new LoginFlow({ providers, secret: sessionKeys[0]!.secret, callbackUrl: (p) => signInCallbackUrl(hosted, p) });
  const magicLinks = hosted.auth.emailSignIn ? new MagicLinkService({ store: sessionStore, mailer, verifyUrl: magicLinkLandingUrl(hosted) }) : undefined;
  const sessionAuthenticator = new SessionAuthenticator({
    sessions,
    personalRefs,
    ...(input.oidc ? { fallback: input.oidc } : {}),
    publicRoutes: [...AUTH_PUBLIC_ROUTES, ...INVITE_PUBLIC_ROUTES, ...dataRights.publicRoutes],
    sessionScopedRoutes: [
      ...AUTH_SESSION_ROUTES, ...WORKSPACE_SESSION_ROUTES, ...ACCOUNT_EXPORT_SESSION_ROUTES, ...EMAIL_CONSENT_SESSION_ROUTES,
      ...dataRights.sessionRoutes,
    ],
    // Wave 13 integration: the router takes ctx.tenant from the principal, so sessions of every workspace are served.
    allowAnyTenant: true,
    // Anonymous requests (sign-in start, magic-link request) are audited in the deployment tenant's log.
    tenantId: input.tenantId,
    clock,
  });
  // WP-117 (finding F): operators named in VC_PLATFORM_ADMIN_EMAILS (verified sign-in address) hold platform-admin.
  // The read-only insights key (VC_INSIGHTS_KEY_SHA256) is checked first, so a `vcik_` token never reaches the
  // session or OIDC authenticators; it opens GET /v1/admin/insights and nothing else.
  const rateLimiter = new RateLimiter(clock);
  const keyProblems: string[] = [];
  const insightsKeyHashes = parseInsightsKeyHashes(input.env[INSIGHTS_KEY_ENV], keyProblems);
  if (keyProblems.length) throw new DeploymentConfigError(keyProblems);
  const authenticator = tenantRecordingAuthenticator(insightsKeyAuthenticator(platformAdminAuthenticator(sessionAuthenticator, {
    emails: hosted.platformAdminEmails, users: accountsStore, audit, personalRefs, tenantId: input.tenantId, clock,
  }), { hashes: insightsKeyHashes, tenantId: input.tenantId, rateLimiter, trustProxy: hosted.trustProxy }));

  // ---- Git hosts
  const github = hosted.connect.github && !o.gitHosts
    ? new GitHubAppClient({
      appId: hosted.connect.github.appId, privateKeyPem: githubKey, http: external.http, commands: external.commands,
      installations: new ConnectionInstallationLocator(gitConnections, contextFor), clock,
      ...(hosted.connect.github.apiBaseUrl ? { apiBaseUrl: hosted.connect.github.apiBaseUrl } : {}),
    })
    : undefined;
  const gitHosts: GitHostRegistry = o.gitHosts ?? createGitHostRegistry({
    http: external.http, commands: external.commands, secrets, connections: gitConnections, clock,
    ...(github ? { github } : {}),
    ...(hosted.connect.github?.apiBaseUrl ? { githubApiBaseUrl: hosted.connect.github.apiBaseUrl } : {}),
    oauth: registryOAuthConfig(hosted.connect.oauth),
    userAgent: 'cvecatcher',
    generic: { allowPrivateHosts: hosted.allowPrivateGitHosts },
  });

  // ---- uploads (CI): readers only, the detect signal through the uploading tenant's Temporal client
  const sboms = new PgSbomRepository(db);
  const schemes = createSchemeRegistry({ genericFallback: true });
  const adapters = createEcosystemAdapters({ http: external.http, scheme: (e) => schemes.get(e) });
  const uploads = new UploadIngestService({
    source: new UploadInventorySource({ clock, sboms, directory: createReadersOnlyDirectoryInventory({ clock, manifestSources: manifestSourcesFrom(adapters, { readersOnly: true }) }) }),
    sboms,
    pipeline: new TenantUploadPipeline(external.temporal),
  });

  // WP-106 product events (pseudonymous, route patterns only) and in-product feedback. The pepper hashes user ids
  // into actors; it lives in the platform SecretStore (created on first start) or VC_TELEMETRY_PEPPER.
  const telemetryStore = new PgTelemetryStore(db);
  const telemetrySink = new PgEventSink(db, { logger: logger.child({ component: 'telemetry' }) });
  const telemetryActor = actorHasher(await resolver.get({ env: 'VC_TELEMETRY_PEPPER', name: 'telemetry.pepper', autoCreate: true }));

  const deps: ApiDeps = {
    tenantId: input.tenantId,
    region,
    tenantName: input.tenantName,
    logger,
    clock,
    authenticator,
    findings,
    coverageStats: new PgCoverageStatsStore(db),
    checks: new PgCheckHistoryRepository(db),
    scanReports: new PgScanReportRepository(db),
    duePolicies: new PgDuePolicyRepository(db),
    usage: new PgUsageRepository(db),
    teams: new PgTeamRepository(db),
    // People page teams, and the names of the workspace's people for the findings download.
    teamMembers: new PgTeamMemberStore(db),
    people: {
      names: async (ctx) => {
        const out = new Map<string, string>();
        for (const m of await accountsStore.members(ctx.tenantId)) {
          const ref = await personalRefs.ref(ctx.tenantId, 'email', sessionExternalId(m.userId));
          out.set(ref, (await accountsStore.getUser(m.userId))?.displayName ?? 'Member');
        }
        return out;
      },
    },
    ownershipDocs: new SecretStoreOwnershipDocumentStore(secrets),
    entitlements,
    audit,
    personalRefs,
    workflows: new TenantWorkflowSignaler(external.temporal),
    advisories: new PgAdvisoryStore(db),
    targets,
    sboms,
    uploads,
    triage,
    // WP-91 connection and repo routes
    gitConnections,
    gitHosts,
    connectFlows: {
      redirectUri: hosted.connect.redirectUri,
      ...(hosted.connect.github ? { githubAppSlug: hosted.connect.github.slug, githubClientId: hosted.connect.github.clientId } : {}),
      oauth: Object.fromEntries(Object.entries(hosted.connect.oauth).map(([p, a]) => [p, { clientId: a.clientId }])),
      stateSecret,
    },
    connectExchanger: o.connectExchanger ?? new HostConnectExchanger({
      http: external.http, ...(hosted.connect.github ? { github: hosted.connect.github } : {}), oauth: hosted.connect.oauth,
      requireReadOnlyGitHubApp: hosted.githubAppReadOnly,
    }),
    connectionSecrets: secrets,
    repoTargets,
    limitGuard: limits,
    // Scan tracker progress (written by the worker) and per-repository scan settings (includeTestFixtures).
    scanProgress,
    scanDoneRequests: scanDoneEmails,
    scanSettings: new PgRepoScanSettingsStore(db, clock),
    scans: new TemporalScanStarter((ctx) => external.temporal.clientFor(ctx.tenantId)),
    gitUrlProbe: o.gitUrlProbe ?? new HttpGitUrlProbe(external.http),
    ...(o.resolveHost ? { resolveHost: o.resolveHost } : {}),
    selfHosted: hosted.allowPrivateGitHosts,
    // No /codec in the hosted product: the codec server decrypts with one tenant's key and workspace owners hold
    // codec.use; operators decode with the worker's tooling instead.
    readinessChecks: { ...input.readinessChecks },
    corsOrigins: hosted.corsOrigins,
    maxBodyBytes: hosted.maxBodyBytes,
    routeEvents: createRouteEventHook({ sink: telemetrySink, actor: telemetryActor, logger }),
  };

  const common = { accounts, sessions, personalRefs, appUrl: hosted.appUrl, tenants, rateLimiter, trustProxy: hosted.trustProxy };
  const composed = createRouter(deps, [
    ...authRoutes({
      ...common, loginFlow, providers, flags, ...(magicLinks ? { magicLinks } : {}),
    }),
    ...emailConsentRoutes({ store: emailConsent }),
    ...flagRoutes({ flags, tenantExists: async (t) => !!(await tenants.get(t)) }),
    // "Is this finding wrong?" / report thumbs, and the platform-admin insights dashboard (cells < 3 workspaces withheld).
    ...feedbackRoutes({ store: telemetryStore, sink: telemetrySink, actor: telemetryActor }),
    // Signed-in reporting (dashboard, trend, audit export). Feed freshness from the advisory plane's cursors;
    // no ExploitationSource yet, so stored KEV/EPSS factors are used.
    ...reportRoutes({
      coverage: new PgCoverageStatsStore(db),
      targets,
      freshness: {
        freshness: async () => (await db.withPublic((sql) => sql.query<{ source: string; updated_at: Date | string }>(
          'SELECT source, updated_at FROM advisory.feed_cursors ORDER BY source'))).rows
          .map((r) => ({ source: r.source, fetchedAt: new Date(r.updated_at).toISOString() })),
      },
    }),
    ...insightsRoutes({ insights: insightsSource(new InsightsService({ store: telemetryStore, coverage: new PgCoverageStatsStore(db), usage: new PgUsageRepository(db) })) }),
    ...workspaceRoutes({ ...common, mailer, limitGuard: limits }),
    ...accountExportRoutes({ accounts: accountsStore, emailConsent }),
    // Workspace export, deletion requests and undo, access log, signed receipts and their public key.
    ...dataRights.routes,
    // Why a scan stopped (cause code + sentence) and "retry now".
    ...scanRoutes(),
  ]);
  // Every flagged capability answers 404 feature_disabled while its flag is off for the caller's workspace.
  const router = new ApiRouter(gateRoutes(composed.list(), flags, featureGates({ connection: (ctx, id) => gitConnections.get(ctx, id) })));
  const handler = createHostedHandler(createApiHandler(deps, router), emailEndpoints, logger);

  const jobs = hostedJobs({ hosted, sessionStore, emailKeys: emailStores.idempotency, clock, logger, scanDoneEmails });
  return {
    deps, router, handler, jobs,
    modules: {
      accounts, accountsStore, sessions, sessionStore, limits, mailer, gitConnections, gitHosts, repoTargets, providers, flags, telemetry: telemetrySink, emailConsent,
      dataRights: dataRights.service,
    },
  };
}

/** How often the hosted job looks for finished requested scans (the mail should arrive within a couple of minutes). */
export const SCAN_DONE_SWEEP_INTERVAL_MS = 60_000;

/** TODO(contract-change, WP-106 request 3): InsightsReport in contracts; the route's view type has an index signature. */
function insightsSource(svc: InsightsService): InsightsSource {
  return { report: async (q) => (await svc.report(q)) as unknown as InsightsReportView };
}

function hostedJobs(o: {
  hosted: HostedConfig;
  sessionStore: PgSessionStore;
  emailKeys: PgEmailIdempotencyStore;
  clock: Clock;
  logger: Logger;
  scanDoneEmails?: ScanDoneEmailService | undefined;
}): HostedJobs {
  const log = o.logger.child({ component: 'hosted-jobs' });
  const purgeSessions = async () => {
    const now = o.clock.now();
    const sessions = await o.sessionStore.purge(now.toISOString());
    const emailKeys = await o.emailKeys.purge(new Date(now.getTime() - EMAIL_IDEMPOTENCY_RETENTION_DAYS * 86_400_000).toISOString());
    log.info('sessions purged', { sessions, emailKeys });
    return { sessions, emailKeys };
  };
  const guarded = (name: string, fn: () => Promise<unknown>) => () => {
    fn().catch((e: unknown) => log.error('hosted job failed', { job: name, error: e instanceof Error ? e.name : 'unknown' }));
  };
  const scanDoneSweep = async () => (o.scanDoneEmails ? o.scanDoneEmails.sweep() : { checked: 0, sent: 0, dropped: 0, failed: 0 });
  return {
    purgeSessions,
    scanDoneSweep,
    start() {
      if (!o.hosted.jobs.enabled) return () => {};
      const runPurge = guarded('sessions-purge', purgeSessions);
      const runScanDone = guarded('scan-done-emails', scanDoneSweep);
      const timers = [
        setInterval(runPurge, o.hosted.jobs.sessionsPurgeIntervalHours * 3_600_000),
        setTimeout(runPurge, 60_000),
        ...(o.scanDoneEmails ? [setInterval(runScanDone, SCAN_DONE_SWEEP_INTERVAL_MS)] : []),
      ];
      for (const t of timers) t.unref();
      return () => {
        for (const t of timers) clearTimeout(t);
      };
    },
  };
}
