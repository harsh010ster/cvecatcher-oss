/**
 * A repo target's connection and credential, for the Fix paths that need the raw secret outside a
 * GitHostClient (Renovate's RENOVATE_TOKEN, git push of our own lockfile edits). Resolution, refresh and errors are
 * platform-core's GitConnectionResolver (same rules as the host clients).
 *
 * A self-managed GitLab or Gitea connection refreshes its OAuth token at its own host (connectionOAuth), as
 * the API exchanged the code there; cloud connections and the other providers use the provider-wide settings.
 */
import type { Clock, GitConnection, GitConnectionStore, HttpClient, SecretStore, Target, TenantContext } from '@cvecatcher/contracts';
import type { HostAccessResolver } from '@cvecatcher/fix';
import { GitConnectionResolver, type GitCredential, type OAuthClientConfig } from '@cvecatcher/platform-core';
import { connectionOAuth } from '../hosted/extra-env.js';
import { gitAuthorization, type PrHostProvider } from './platforms.js';

export interface TargetCredential {
  connection: GitConnection;
  credential: GitCredential;
}

export interface HostCredentials {
  forTarget(ctx: TenantContext, provider: PrHostProvider, target: Pick<Target, 'ref' | 'host' | 'connectionId'>): Promise<TargetCredential>;
}

export interface HostCredentialsOptions {
  connections: GitConnectionStore;
  secrets: SecretStore;
  http?: HttpClient;
  clock?: Clock;
  oauth?: Partial<Record<PrHostProvider, OAuthClientConfig>>;
}

export function createHostCredentials(o: HostCredentialsOptions): HostCredentials {
  // One resolver per provider and refresh endpoint (a resolver also de-duplicates concurrent refreshes).
  const resolvers = new Map<string, GitConnectionResolver>();
  const resolver = (provider: PrHostProvider, host?: string) => {
    const base = o.oauth?.[provider];
    const oauth = base ? connectionOAuth(provider, base, host) : undefined;
    const key = `${provider}\0${oauth?.tokenUrl ?? ''}`;
    let r = resolvers.get(key);
    if (!r) {
      r = new GitConnectionResolver({
        provider, connections: o.connections, secrets: o.secrets,
        ...(o.http ? { http: o.http } : {}), ...(o.clock ? { clock: o.clock } : {}), ...(oauth ? { oauth } : {}),
      });
      resolvers.set(key, r);
    }
    return r;
  };
  return {
    async forTarget(ctx, provider, target) {
      const binding = { ...(target.connectionId ? { connectionId: target.connectionId } : {}), ...(target.host ? { host: target.host } : {}) };
      const connection = await resolver(provider).connection(ctx, binding, target.ref);
      return { connection, credential: await resolver(provider, connection.host).credential(ctx, connection) };
    },
  };
}

/** The bearer secret of a credential (token or OAuth access token); basic credentials give their password. */
export function secretOf(cred: GitCredential): string {
  switch (cred.kind) {
    case 'token': return cred.token;
    case 'oauth': return cred.accessToken;
    case 'basic': return cred.password;
    case 'ssh': throw new Error('a deploy key connection cannot open pull requests');
  }
}

/**
 * Products/fix's HostAccessResolver over the connection credentials, so the worker registers RenovateRemediator,
 * DockerfileBaseImageRemediator and LockfileEditRemediator directly (no wrapper). The connection's self-managed host
 * wins over the target's; a Bitbucket app password travels with its username; the git Authorization header is the
 * worker's (OAuth bearer on Azure DevOps; deploy keys refused).
 */
export function hostAccessResolver(credentials: HostCredentials): HostAccessResolver {
  return async (req, provider) => {
    const { connection, credential } = await credentials.forTarget(req.ctx, provider, req.target);
    return {
      token: secretOf(credential),
      ...(connection.host ? { host: connection.host } : {}),
      ...(credential.kind === 'basic' ? { username: credential.username } : {}),
      authorization: gitAuthorization(provider, credential),
    };
  };
}
