import { HOST_WEBHOOK_PATHS } from './hosts/handler.js';
import type { RequestHandler } from './server.js';
import type { Clock, FindingRepository, GitHubClient, Logger, PersonalRefStore, TargetRepository, TenantContext, TenantId } from '@cvecatcher/contracts';
import { GitHubWebhookHandler } from './github.js';
import {
  contextFactory,
  FindingRepositoryBranchLocator,
  FindingRepositoryWatchLocator,
  TargetRepositoryLocator,
  type ChangedPathsReader,
  type FindingBranchLocator,
  type PullRequestReader,
  type TargetLocator,
  type WatchedFindingLocator,
} from './lookups.js';
import { RegistryWebhookHandler, MIGRATION_REGISTRY_ROUTING, type RegistryRoutingMode } from './registry.js';
import type { TenantRouting } from './routing.js';
import { WebhookBridge } from './server.js';
import { SlackInteractionHandler } from './slack.js';
import type { TemporalGateway } from './temporal.js';
import type { SignalRoutes } from './types.js';

export interface BridgeSecrets {
  githubWebhookSecret?: string;
  slackSigningSecret?: string;
  registrySecret?: string;
}

export interface BridgeDeps {
  secrets: BridgeSecrets;
  routing: TenantRouting;
  gateway: TemporalGateway;
  personalRefs: PersonalRefStore;
  logger: Logger;
  clock: Clock;
  /** Either explicit locators, or repositories from which the defaults are built. */
  targets?: TargetLocator;
  branchLocator?: FindingBranchLocator;
  watches?: WatchedFindingLocator;
  repositories?: { targets: TargetRepository; findings: FindingRepository };
  prReader?: PullRequestReader;
  routes?: SignalRoutes;
  ciEvents?: ('check_suite' | 'workflow_run')[];
  /**
   * Wave 13: Git-host handlers from createHostWebhookHandlers(), keyed by provider. Mounted at
   * HOST_WEBHOOK_PATHS; the GitHub one replaces the plain GitHub handler.
   */
  hostHandlers?: Partial<Record<keyof typeof HOST_WEBHOOK_PATHS, RequestHandler>>;
  /** contracts v0.6 push filter (isDependencyFile from @cvecatcher/inventory). Absent: every default-branch push runs the inventory. */
  isDependencyFile?: (path: string) => boolean;
  /** Registry-event routing (default MIGRATION_REGISTRY_ROUTING: daemon + legacy per-finding fix-watches). */
  registryRouting?: RegistryRoutingMode;
  /** contracts v0.6: compare API for incomplete push payloads (see gitHubChangedPathsReader). */
  changedPaths?: ChangedPathsReader;
}

/** Wires the three handlers. A source whose secret is not configured is not mounted (its path answers 404). */
export function createWebhookBridge(deps: BridgeDeps): WebhookBridge {
  const ctx = contextFactory(deps.logger, (t: TenantId) => deps.routing.region(t));
  const targets = deps.targets ?? (deps.repositories ? new TargetRepositoryLocator(deps.repositories.targets, ctx) : undefined);
  const branchLocator = deps.branchLocator ?? (deps.repositories ? new FindingRepositoryBranchLocator(deps.repositories.findings, ctx) : undefined);
  const watches = deps.watches ?? (deps.repositories ? new FindingRepositoryWatchLocator(deps.repositories.findings, ctx) : undefined);
  const common = { routing: deps.routing, gateway: deps.gateway, logger: deps.logger, ...(deps.routes ? { routes: deps.routes } : {}) };
  return new WebhookBridge(
    {
      ...(deps.secrets.githubWebhookSecret
        ? {
            github: new GitHubWebhookHandler({
              ...common,
              webhookSecret: deps.secrets.githubWebhookSecret,
              personalRefs: deps.personalRefs,
              targets: targets ?? { targetIdsForRepo: async () => [] },
              ...(deps.prReader ? { prReader: deps.prReader } : {}),
              ...(branchLocator ? { branchLocator } : {}),
              ...(deps.ciEvents ? { ciEvents: deps.ciEvents } : {}),
              ...(deps.isDependencyFile ? { isDependencyFile: deps.isDependencyFile } : {}),
              ...(deps.changedPaths ? { changedPaths: deps.changedPaths } : {}),
            }),
          }
        : {}),
      ...(deps.secrets.slackSigningSecret
        ? { slack: new SlackInteractionHandler({ ...common, signingSecret: deps.secrets.slackSigningSecret, personalRefs: deps.personalRefs, clock: deps.clock }) }
        : {}),
      ...(deps.secrets.registrySecret && watches
        // WP-77 rollout: signal the tenant's package-watch daemon AND the remaining per-finding fix-watches until the
        // hand-over has run everywhere; then switch to PACKAGE_WATCH_REGISTRY_ROUTING.
        ? { registry: new RegistryWebhookHandler({ ...common, secret: deps.secrets.registrySecret, watches, packageWatch: deps.registryRouting ?? MIGRATION_REGISTRY_ROUTING }) }
        : {}),
      ...(deps.hostHandlers
        ? { hosts: Object.fromEntries(Object.entries(deps.hostHandlers).map(([p, h]) => [HOST_WEBHOOK_PATHS[p as keyof typeof HOST_WEBHOOK_PATHS], h])) }
        : {}),
    },
    deps.logger,
  );
}

/** Adapts the shared GitHubAppClient (platform-core) to PullRequestReader. */
export function gitHubPullRequestReader(
  client: { getPullRequest(ctx: TenantContext, repo: string, prNumber: number): Promise<{ body: string } | null> },
  logger: Logger,
  routing: TenantRouting,
): PullRequestReader {
  const ctx = contextFactory(logger, (t) => routing.region(t));
  return {
    async pullRequestBody(tenantId, repo, prNumber) {
      return (await client.getPullRequest(await ctx(tenantId), repo, prNumber))?.body ?? null;
    },
  };
}

/**
 * Adapts a GitHubClient (contracts v0.6 `changedPaths`, implemented by the shared GitHubAppClient) to ChangedPathsReader.
 * A client without `changedPaths` answers null, which runs the inventory as before.
 */
export function gitHubChangedPathsReader(
  client: Pick<GitHubClient, 'readFile' | 'changedPaths'>,
  logger: Logger,
  routing: TenantRouting,
): ChangedPathsReader {
  const ctx = contextFactory(logger, (t) => routing.region(t));
  return {
    async changedPaths(tenantId, repo, base, head) {
      if (!client.changedPaths) return null;
      return client.changedPaths(await ctx(tenantId), repo, base, head);
    },
  };
}
