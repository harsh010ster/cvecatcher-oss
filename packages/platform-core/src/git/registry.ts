import type { GitConnectionStore, GitHostClient, GitHostRegistry, GitProviderKey, SecretStore, Target, CommandRunner, HttpClient, Clock } from '@cvecatcher/contracts';
import type { GitHubAppClient } from '../github/index.js';
import { AzureDevOpsClient } from './azure-devops.js';
import type { GitHostClientOptions } from './base.js';
import { BitbucketClient } from './bitbucket.js';
import type { GitConnectionBinding, OAuthClientConfig } from './credentials.js';
import { GitHostUnsupportedError } from './errors.js';
import { GenericGitClient } from './generic.js';
import { GiteaClient } from './gitea.js';
import { GitHubHostClient } from './github.js';
import { GitLabClient } from './gitlab.js';

/** A client that can be narrowed to one connection / host (every client here except GitHub's). */
export interface BindableGitHostClient extends GitHostClient {
  bind(binding: GitConnectionBinding): GitHostClient;
}

export function isBindable(c: GitHostClient): c is BindableGitHostClient {
  return typeof (c as Partial<BindableGitHostClient>).bind === 'function';
}

/** The target fields forTarget reads. The contract names only `provider`; host and connectionId narrow the client. */
export type GitTargetRef = Pick<Target, 'provider'> & Partial<Pick<Target, 'host' | 'connectionId'>>;

/**
 * GitHostRegistry over a fixed set of clients. forTarget: Target.provider (absent = github) picks the client; a target's
 * connectionId / host bind it, so the call uses that connection. A provider with no client throws
 * GitHostUnsupportedError; a target whose host has no connection fails on the first call with
 * GitConnectionMissingError (both are coverage gaps for the caller, see isGitCoverageGapError).
 */
export class DefaultGitHostRegistry implements GitHostRegistry {
  private readonly clients = new Map<GitProviderKey, GitHostClient>();

  constructor(clients: Iterable<GitHostClient>) {
    for (const c of clients) {
      if (this.clients.has(c.key)) throw new Error(`duplicate GitHostClient for ${c.key}`);
      this.clients.set(c.key, c);
    }
  }

  forProvider(provider: GitProviderKey): GitHostClient {
    const c = this.clients.get(provider);
    if (!c) throw new GitHostUnsupportedError(provider);
    return c;
  }

  forTarget(target: GitTargetRef): GitHostClient {
    const client = this.forProvider(target.provider ?? 'github');
    if ((target.connectionId || target.host) && isBindable(client)) {
      return client.bind({ ...(target.connectionId ? { connectionId: target.connectionId } : {}), ...(target.host ? { host: target.host } : {}) });
    }
    return client;
  }

  providers(): GitProviderKey[] {
    return [...this.clients.keys()].sort();
  }
}

export interface CreateGitHostRegistryOptions {
  http: HttpClient;
  commands: CommandRunner;
  secrets: SecretStore;
  connections: GitConnectionStore;
  clock?: Clock;
  /** GitHub App client; without it the registry has no github client. */
  github?: GitHubAppClient;
  githubApiBaseUrl?: string;
  /** OAuth apps per provider, for refreshing `oauth` connections. */
  oauth?: Partial<Record<'gitlab' | 'bitbucket' | 'azure-devops' | 'gitea', OAuthClientConfig>>;
  /** Shared checkout settings (root and caps). */
  checkout?: Pick<GitHostClientOptions, 'checkoutRoot' | 'maxFileBytes' | 'maxCheckoutBytes' | 'maxApiFiles' | 'blobConcurrency'>;
  userAgent?: string;
  generic?: { allowAnonymous?: boolean; allowPrivateHosts?: boolean };
}

/** Every provider in GIT_PROVIDERS wired from one set of dependencies (apps/worker compose). */
export function createGitHostRegistry(o: CreateGitHostRegistryOptions): DefaultGitHostRegistry {
  const base = (oauth?: OAuthClientConfig): GitHostClientOptions => ({
    http: o.http, commands: o.commands, secrets: o.secrets, connections: o.connections, ...o.checkout,
    ...(o.clock ? { clock: o.clock } : {}), ...(oauth ? { oauth } : {}), ...(o.userAgent ? { userAgent: o.userAgent } : {}),
  });
  const clients: GitHostClient[] = [
    new GitLabClient(base(o.oauth?.gitlab)),
    new BitbucketClient(base(o.oauth?.bitbucket)),
    new AzureDevOpsClient(base(o.oauth?.['azure-devops'])),
    new GiteaClient(base(o.oauth?.gitea)),
    new GenericGitClient({
      commands: o.commands, secrets: o.secrets, connections: o.connections, http: o.http, ...(o.clock ? { clock: o.clock } : {}),
      ...(o.checkout?.checkoutRoot ? { checkoutRoot: o.checkout.checkoutRoot } : {}),
      ...(o.checkout?.maxFileBytes ? { maxFileBytes: o.checkout.maxFileBytes } : {}),
      ...(o.checkout?.maxCheckoutBytes ? { maxCheckoutBytes: o.checkout.maxCheckoutBytes } : {}),
      ...o.generic,
    }),
  ];
  if (o.github) {
    clients.push(new GitHubHostClient({
      app: o.github, http: o.http, secrets: o.secrets, ...(o.clock ? { clock: o.clock } : {}),
      ...(o.githubApiBaseUrl ? { apiBaseUrl: o.githubApiBaseUrl } : {}), ...(o.userAgent ? { userAgent: o.userAgent } : {}),
    }));
  }
  return new DefaultGitHostRegistry(clients);
}
