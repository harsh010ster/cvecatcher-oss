/**
 * Factory registries, built once from config. Pure construction: no I/O happens here (clients are lazy).
 */
import {
  CsafFeed,
  EpssFeed,
  GhsaFeed,
  KevFeed,
  NvdFeed,
  OsvFeed,
} from '@cvecatcher/advisory-plane';
import {
  AiReachabilityAnalyzer,
  AiReleaseRiskClassifier,
  createAiProviderRegistry,
  DefaultRedactor,
  isAiEnabled,
  PgAiCallLog,
  PgVerdictCache,
  tenantRepositoryBudget,
  type AiCallDeps,
  type AiProviderRegistry,
  type AiProviderRegistryDeps,
  type AiProvidersConfig,
} from '@cvecatcher/ai';
import {
  FactoryRegistry,
  type AdvisoryFeed,
  type AdvisorySourceKey,
  type AiProvider,
  type Clock,
  type CommandRunner,
  type DependencyTrackClient,
  type Ecosystem,
  type EcosystemAdapter,
  type GitHubClient,
  type HttpClient,
  type InventorySource,
  type InventorySourceKey,
  type Logger,
  type Mailer,
  type TeamRepository,
  type Notifier,
  type NotifierKey,
  type OwnershipSource,
  type OwnershipSourceKey,
  type ReachabilityAnalyzer,
  type ReachabilityKey,
  type ReleaseRiskClassifier,
  type Remediator,
  type RemediatorKey,
  type SecretStore,
  type TenantId,
  type TenantRepository,
  type VersionScheme,
} from '@cvecatcher/contracts';
import {
  createClojureProjectResolver, createEcosystemAdapters, createGradleProjectResolver, createSbtProjectResolver,
} from '@cvecatcher/ecosystems';
import { DockerfileBaseImageRemediator, LockfileEditRemediator, RenovateRemediator } from '@cvecatcher/fix';
import { CdxgenRepoSource, PgSbomRepository, READER_FIRST_ECOSYSTEMS, SyftImageSource, UploadInventorySource, createReadersOnlyDirectoryInventory, manifestSourcesFrom } from '@cvecatcher/inventory';
import { createSchemeRegistry, GenericVersionScheme, type SchemeRegistry } from '@cvecatcher/matching';
import { EmailNotifier, SlackNotifier, type EmailConsent, type EmailLinks, type TeamMemberDirectory } from '@cvecatcher/notify';
import { FileNotifier } from './dev.js';
import { hostAccessResolver, type HostCredentials } from './hosts/credentials.js';
import { HostRoutingInventorySource } from './hosts/inventory.js';
import type { TargetGitRouter } from './hosts/router.js';
import type { AccessLoggedGit } from './hosts/access-log.js';
import {
  CodeownersSource,
  GitHubTeamsSource,
  OwnershipYamlSource,
  repoConfigProvider,
  staticConfigProvider,
  type OwnershipConfigProvider,
} from '@cvecatcher/ownership';
import type { Db, DeploymentConfig } from '@cvecatcher/platform-core';
import { createReachabilityRegistry } from '@cvecatcher/reachability';
import { createOfflineFeeds } from './airgap/offline-feeds.js';
import type { WorkerExtraEnv } from './extra-env.js';

export interface RegistryDeps {
  config: DeploymentConfig;
  extra: WorkerExtraEnv;
  db: Db;
  http: HttpClient;
  runner: CommandRunner;
  secrets: SecretStore;
  tenants: TenantRepository;
  github: GitHubClient;
  clock: Clock;
  logger: Logger;
  /** Test seam for AI SDK clients (passed to createAiProviderRegistry). */
  aiClients?: AiProviderRegistryDeps['clients'];
  /**
   * WP-99 (hosted): every Git host. Inventory, ownership and Fix use the target's own client; GitHub targets keep
   * `github`. Absent (self-hosted) = everything goes through `github`, exactly as before.
   */
  hosts?: {
    router: TargetGitRouter;
    credentials: HostCredentials;
    /** Hosted proof of access: per-purpose routers that log every repository read and refuse reads outside policy. */
    access?: AccessLoggedGit;
  };
  /** WP-99 (hosted): the email notifier (urgent findings right away, the rest in the weekly digest). */
  email?: { mailer: Mailer; members: TeamMemberDirectory; links: EmailLinks; teams: Pick<TeamRepository, 'get'>; consent: EmailConsent };
  /**
   * Hosted: the workspace's `source-analysis` flag. Without it the inventory reads dependency files only (a repo's
   * vendoredScan is ignored) and the WP-132 code scan stays off. Absent (self-hosted): vendoredScan decides, as before.
   */
  sourceAnalysis?: (tenantId: TenantId) => Promise<boolean>;
}

export interface Registries {
  feeds: FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>;
  schemes: SchemeRegistry;
  ecosystems: FactoryRegistry<Ecosystem, EcosystemAdapter>;
  reachability: FactoryRegistry<ReachabilityKey, ReachabilityAnalyzer>;
  aiProviders: AiProviderRegistry;
  /** The deployment's AI provider, or null when AI is off (provider "disabled" or air-gapped). */
  aiProvider: AiProvider | null;
  aiProviderFor(tenantId: TenantId): Promise<AiProvider | null>;
  releaseRisk: ReleaseRiskClassifier;
  notifiers: FactoryRegistry<NotifierKey, Notifier>;
  remediators: FactoryRegistry<RemediatorKey, Remediator>;
  ownershipSources: FactoryRegistry<OwnershipSourceKey, OwnershipSource>;
  inventorySources: FactoryRegistry<InventorySourceKey, InventorySource>;
  /** Shared AI plumbing (redaction, verdict cache, call log); Detect builds its per-tenant AI analyzer from these. */
  aiDeps: AiCallDeps;
}

/** AiProvidersConfig for the configured provider only; `disabled` is always registered by the factory. */
export function aiProvidersConfig(ai: DeploymentConfig['ai']): AiProvidersConfig {
  switch (ai.provider) {
    case 'anthropic-api':
      return { anthropicApi: { apiKey: ai.apiKey } };
    case 'bedrock-eu':
      return { bedrockEu: { awsRegion: ai.bedrockRegion } };
    case 'vertex-eu':
      return { vertexEu: { projectId: ai.vertexProjectId, region: ai.vertexLocation } };
    case 'disabled':
      return {};
  }
}

export function createFeedRegistry(d: Pick<RegistryDeps, 'config' | 'extra' | 'http' | 'clock' | 'logger'>): FactoryRegistry<AdvisorySourceKey, AdvisoryFeed> {
  const reg = new FactoryRegistry<AdvisorySourceKey, AdvisoryFeed>('AdvisoryFeed');
  const logger = d.logger.child({ component: 'feeds' });
  if (d.config.airgap.enabled) {
    // parseDeploymentConfig guarantees feedMirrorDir in air-gapped mode.
    for (const f of createOfflineFeeds(d.config.airgap.feedMirrorDir ?? '', logger)) reg.register(f);
    return reg;
  }
  reg.register(new OsvFeed({ http: d.http, clock: d.clock, logger }));
  reg.register(new GhsaFeed({ http: d.http, logger, ...(d.extra.githubToken ? { token: d.extra.githubToken } : {}) }));
  reg.register(new NvdFeed({ http: d.http, clock: d.clock, logger, ...(d.extra.nvdApiKey ? { apiKey: d.extra.nvdApiKey } : {}) }));
  reg.register(new KevFeed({ http: d.http, logger }));
  reg.register(new EpssFeed({ http: d.http, logger }));
  reg.register(new CsafFeed({ http: d.http, logger }));
  return reg;
}

export function createEcosystemRegistry(http: HttpClient, schemes: SchemeRegistry, logger: Logger): FactoryRegistry<Ecosystem, EcosystemAdapter> {
  const reg = new FactoryRegistry<Ecosystem, EcosystemAdapter>('EcosystemAdapter');
  const scheme = (e: Ecosystem): VersionScheme => (schemes.has(e) ? schemes.get(e) : new GenericVersionScheme(e));
  // Wave 6: the same adapter set as the CLI, built in one place (packages/ecosystems/src/stack.ts).
  for (const a of Object.values(createEcosystemAdapters({ http, scheme, logger }))) reg.register(a);
  return reg;
}

export function createRegistries(d: RegistryDeps): Registries {
  const { config, logger } = d;
  const schemes = createSchemeRegistry();
  const aiProviders = createAiProviderRegistry(aiProvidersConfig(config.ai), { logger, ...(d.aiClients ? { clients: d.aiClients } : {}) });
  const configured = config.airgap.enabled ? null : aiProviders.get(config.ai.provider);
  const aiProvider = isAiEnabled(configured) ? configured : null;

  const aiDeps: AiCallDeps = {
    provider: aiProvider,
    redactor: new DefaultRedactor({ commandRunner: d.runner, logger }),
    cache: new PgVerdictCache(d.db),
    callLog: new PgAiCallLog(d.db),
    budget: tenantRepositoryBudget(d.tenants),
    clock: d.clock,
  };

  const reachability = createReachabilityRegistry({
    runner: d.runner,
    // AI reachability only when AI is enabled; air-gapped/disabled falls back to static analyzers or NEEDS_HUMAN.
    extra: aiProvider ? [new AiReachabilityAnalyzer(aiDeps)] : [],
  });

  const notifiers = new FactoryRegistry<NotifierKey, Notifier>('Notifier').register(
    d.extra.devNotifyFile ? new FileNotifier(d.extra.devNotifyFile, d.clock) : new SlackNotifier({ http: d.http, secrets: d.secrets }),
  );
  if (d.email) notifiers.register(new EmailNotifier({ mailer: d.email.mailer, members: d.email.members, links: d.email.links, teams: d.email.teams, consent: d.email.consent }));

  // Products/fix remediators serve every Git host themselves; hosted mode only adds the connection
  // credentials (HostAccessResolver) and the host clients. GitHub targets take the same path as before.
  const hosts = d.hosts;
  const access = hosts ? { access: hostAccessResolver(hosts.credentials) } : {};
  const remediators = new FactoryRegistry<RemediatorKey, Remediator>('Remediator')
    .register(new RenovateRemediator({ runner: d.runner, secrets: d.secrets, ...access }))
    .register(new DockerfileBaseImageRemediator({ runner: d.runner, secrets: d.secrets, ...access }))
    // After Renovate: only findings Renovate cannot fix (Hackage cabal.project.freeze pins) reach it.
    .register(new LockfileEditRemediator({ runner: d.runner, http: d.http, secrets: d.secrets, ...access, ...(hosts ? { git: hosts.access?.fix ?? hosts.router } : {}) }));

  const ownershipConfig: OwnershipConfigProvider = d.extra.ownershipConfigRepo
    ? repoConfigProvider({ github: d.github, repo: d.extra.ownershipConfigRepo, clock: d.clock })
    : staticConfigProvider(null);
  const git = hosts ? { git: hosts.access?.ownership ?? hosts.router } : {};
  const ownershipSources = new FactoryRegistry<OwnershipSourceKey, OwnershipSource>('OwnershipSource')
    .register(new CodeownersSource({ github: d.github, ...git, config: ownershipConfig, clock: d.clock }))
    .register(new OwnershipYamlSource({ config: ownershipConfig }))
    .register(new GitHubTeamsSource({ github: d.github, ...git, config: ownershipConfig }));

  const ecosystems = createEcosystemRegistry(d.http, schemes, logger);
  const inventorySources = new FactoryRegistry<InventorySourceKey, InventorySource>('InventorySource')
    // Upload-only targets (ref "upload:...") are inventoried from their last CI upload; registered before
    // cdxgen-repo, which supports every repo target (the first source whose supports() matches wins).
    .register(new UploadInventorySource({
      clock: d.clock, sboms: new PgSbomRepository(d.db),
      directory: createReadersOnlyDirectoryInventory({ clock: d.clock, manifestSources: manifestSourcesFrom(Object.fromEntries(ecosystems.list().map((a) => [a.key, a])), { readersOnly: true }) }),
    }))
    // contracts v0.3: reconcile cdxgen's versions with our own manifest parsers (Go replace, Maven, pinned PyPI).
    .register(cdxgenSource(d, schemes, ecosystems, logger))
    // OS packages get ecosystem + distro; digest kept for tag scans; UNKNOWN versions unresolved.
    .register(new SyftImageSource({ runner: d.runner, clock: d.clock }));

  return {
    feeds: createFeedRegistry(d),
    schemes,
    ecosystems,
    reachability,
    aiProviders,
    aiProvider,
    // Single-tenant shape A: the deployment's provider, unless the tenant opted out (provider "disabled" / budget 0).
    async aiProviderFor(tenantId) {
      if (!aiProvider) return null;
      const t = await d.tenants.get(tenantId);
      if (!t || t.aiProvider === 'disabled' || t.aiTokenBudget <= 0) return null;
      return aiProviders.has(t.aiProvider) ? aiProviders.get(t.aiProvider) : null;
    },
    // The watch activity passes `bump` (from the ecosystem's VersionScheme); without it the classifier fails closed.
    releaseRisk: new AiReleaseRiskClassifier(aiDeps),
    notifiers,
    remediators,
    ownershipSources,
    inventorySources,
    aiDeps,
  };
}

/** The repo inventory source; in hosted mode routed per Git host (GitHub targets: this very instance, unchanged). */
function cdxgenSource(d: RegistryDeps, schemes: SchemeRegistry, ecosystems: FactoryRegistry<Ecosystem, EcosystemAdapter>, logger: Logger): InventorySource {
  const options = (github: GitHubClient) => ({ runner: d.runner, github, clock: d.clock, ...(d.extra.inventoryExclude ? { exclude: d.extra.inventoryExclude } : {}),
      ...(d.extra.transitiveResolver
        ? (() => {
            const jvm = { http: d.http, compare: (a: string, b: string) => schemes.get('maven').compare(a, b), logger };
            // Sbt and Clojure resolution share the Gradle/Maven static resolver's opt-in.
            return { gradleResolver: createGradleProjectResolver(jvm), sbtResolver: createSbtProjectResolver(jvm), clojureResolver: createClojureProjectResolver(jvm) };
          })()
        : {}),
      // Wave 6 C: the same reader-first families as the CLI (golden corpus); cdxgen runs only for the others.
      readerEcosystems: READER_FIRST_ECOSYSTEMS,
      // Every scan stage has a time budget scaled by repository size (scan-limits.ts); a stage over budget
      // fails the scan with a plain reason instead of running until the activity's 30-minute timeout and retrying.
      budgetScale: 1,
      // Every gap carries a one-step fix hint ("How to close it").
      gapFixes: true,
      // source code only with the workspace's opt-in; then WP-132 identifies vendored sources,
      // committed binaries and build-script installs too (hash lookups and bundle fetches stay off).
      ...(d.sourceAnalysis ? { sourceAnalysis: d.sourceAnalysis, codeScan: { enabled: true } } : {}),
      manifestSources: manifestSourcesFrom(Object.fromEntries(ecosystems.list().map((a) => [a.key, a])), { readersOnly: READER_FIRST_ECOSYSTEMS }) });
  if (!d.hosts) return new CdxgenRepoSource(options(d.github));
  const access = d.hosts.access;
  const github = new CdxgenRepoSource(options(access?.inventoryGithub ?? d.github));
  return new HostRoutingInventorySource({ github, sourceFor: (client) => new CdxgenRepoSource(options(client)), router: access?.inventory ?? d.hosts.router, clock: d.clock });
}

/** GitHubClient used when no GitHub App is configured: every call fails with a clear, non-secret message. */
export class UnconfiguredGitHubClient implements GitHubClient {
  private fail(): never {
    throw new Error('GitHub App is not configured for this worker (set GITHUB_APP_ID and GITHUB_APP_PRIVATE_KEY)');
  }
  async readFile(): Promise<string | null> { return this.fail(); }
  async listRepoTeams(): Promise<never[]> { return this.fail(); }
  async mergePullRequest(): Promise<void> { this.fail(); }
  async checkout(): Promise<never> { return this.fail(); }
}

/** DependencyTrackClient used when no Dependency-Track URL is configured: uploads and VEX pushes are skipped. */
export class DisabledDependencyTrackClient implements DependencyTrackClient {
  constructor(private readonly logger: Logger) {}
  async uploadSbom(ctx: Parameters<DependencyTrackClient['uploadSbom']>[0]) {
    ctx.logger.debug('dependency-track not configured; sbom upload skipped');
    return { projectUuid: '' };
  }
  async pushVex(ctx: Parameters<DependencyTrackClient['pushVex']>[0]) {
    ctx.logger.debug('dependency-track not configured; vex push skipped');
    this.logger.debug('dependency-track disabled');
  }
}
