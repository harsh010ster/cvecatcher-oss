/**
 * The hosted product's services in the worker (VC_HOSTED=1): Git hosts for every provider, the accounts
 * store, limits, the mailer and the email notifier pieces.
 * No process side effects; composeWorker wires the result.
 */
import { LimitsService } from '@cvecatcher/limits';
import { PgAccountsStore, PgEmailConsentStore } from '@cvecatcher/accounts';
import type {
  Clock, FeatureFlags, CommandRunner, EntitlementService, GitHostRegistry, HttpClient, Logger, Mailer, Region, SecretStore,
  TargetRepository, TenantRepository,
} from '@cvecatcher/contracts';
import {
  accountsRecipientResolver, createMailer, InMemoryDeliverabilityStore, InMemoryEmailIdempotencyStore, InMemoryUnsubscribeStore, emailConsentFrom,
  type DeliverabilityStore, type EmailConsent, type EmailIdempotencyStore, type UnsubscribeStore,
} from '@cvecatcher/notify';
import { createGitHostRegistry, flagDefaultsFromEnv, PgFeatureFlags, PgGitConnectionStore, type Db, type GitHubAppClient } from '@cvecatcher/platform-core';
import { createHostCredentials, type HostCredentials } from '../hosts/credentials.js';
import type { HostedWorkerEnv } from '../extra-env.js';

/** Persistent email stores. TODO(WP-98): the Pg stores land with WP-98 (same wave); until then they are per process. */
export interface HostedEmailStores {
  idempotency: EmailIdempotencyStore;
  deliverability: DeliverabilityStore;
  unsubscribes: UnsubscribeStore;
}

export interface HostedServicesOptions {
  env: HostedWorkerEnv;
  db: Db;
  http: HttpClient;
  runner: CommandRunner;
  secrets: SecretStore;
  tenants: TenantRepository;
  targets: TargetRepository;
  entitlements: EntitlementService;
  region: Region;
  clock: Clock;
  logger: Logger;
  /** The GitHub App client (registry's github provider: listRepos, openPullRequest, commitStatus). */
  githubApp?: GitHubAppClient;
  /** Test seams. */
  mailer?: Mailer;
  emailStores?: Partial<HostedEmailStores>;
  registry?: GitHostRegistry;
  /** WP-105 feature flags Default: PgFeatureFlags with defaults from VC_FLAG_* in process.env. */
  flags?: Pick<FeatureFlags, 'isEnabled'>;
}

export interface HostedServices {
  registry: GitHostRegistry;
  /** Git connections (contracts v0.13: the repository-visibility sync reads each connection's repos). */
  connections: PgGitConnectionStore;
  credentials: HostCredentials;
  accounts: PgAccountsStore;
  limits: LimitsService;
  /** Absent when no VC_EMAIL_* is configured. */
  mailer?: Mailer;
  /** Who opted in to optional e-mail (default off); alerts and digests skip everyone else. */
  emailConsent: EmailConsent;
  /** Feature flags (per-workspace overrides), e.g. source-analysis */
  flags: Pick<FeatureFlags, 'isEnabled'>;
  warnings: string[];
}

export function createHostedServices(o: HostedServicesOptions): HostedServices {
  const connections = new PgGitConnectionStore(o.db);
  const registry = o.registry ?? createGitHostRegistry({
    http: o.http, commands: o.runner, secrets: o.secrets, connections, clock: o.clock, oauth: o.env.gitOAuth,
    ...(o.githubApp ? { github: o.githubApp } : {}),
    ...(o.env.githubApiBaseUrl ? { githubApiBaseUrl: o.env.githubApiBaseUrl } : {}),
    generic: { allowPrivateHosts: o.env.allowPrivateGitHosts === true },
  });
  const credentials = createHostCredentials({ connections, secrets: o.secrets, http: o.http, clock: o.clock, oauth: o.env.gitOAuth });
  const accounts = new PgAccountsStore({ db: o.db, tenants: o.tenants, clock: o.clock });
  const warnings: string[] = [];
  const emailConsent = emailConsentFrom(new PgEmailConsentStore(o.db));

  let mailer = o.mailer;
  if (!mailer && o.env.email) {
    const stores: HostedEmailStores = {
      idempotency: o.emailStores?.idempotency ?? new InMemoryEmailIdempotencyStore(),
      deliverability: o.emailStores?.deliverability ?? new InMemoryDeliverabilityStore(),
      unsubscribes: o.emailStores?.unsubscribes ?? new InMemoryUnsubscribeStore(),
    };
    if (!o.emailStores?.idempotency) warnings.push('hosted: email idempotency/unsubscribe/bounce stores are in memory until the Postgres stores are wired');
    mailer = createMailer(o.env.email, { http: o.http, clock: o.clock, logger: o.logger, recipients: accountsRecipientResolver(accounts), ...stores, consent: emailConsent });
  }
  if (!mailer) warnings.push('hosted: no email configured (VC_EMAIL_PROVIDER): no finding alerts, fix-released emails or digests');

  const flags = o.flags ?? new PgFeatureFlags(o.db, { defaults: flagDefaultsFromEnv(process.env), clock: o.clock, logger: o.logger.child({ component: 'flags' }) });
  const limits = new LimitsService({
    limits: o.env.limits, targets: o.targets, accounts, entitlements: o.entitlements,
    contextFor: (tenantId) => ({ tenantId, region: o.region, logger: o.logger.child({ tenant_id: tenantId }) }),
  });
  return { registry, connections, credentials, accounts, limits, flags, ...(mailer ? { mailer } : {}), emailConsent, warnings };
}
