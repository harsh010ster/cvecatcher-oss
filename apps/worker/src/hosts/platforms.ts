/**
 * Per-host facts the worker needs outside the GitHostClient. Pure.
 * The Renovate platform, clone URL and PR URL helpers moved to products/fix (remediators/hosts.ts), whose
 * remediators the worker now registers directly; what stays is the connection-credential side: the git
 * Authorization header for a platform-core GitCredential (OAuth and deploy keys included) and the effective host.
 */
import type { GitCredential } from '@cvecatcher/platform-core';
import type { GitConnection, GitProviderKey } from '@cvecatcher/contracts';

/** Hosts that have pull requests (everything but `generic`, which is read-only). */
export type PrHostProvider = Exclude<GitProviderKey, 'github' | 'generic'>;
export const PR_HOST_PROVIDERS: readonly PrHostProvider[] = ['azure-devops', 'bitbucket', 'gitea', 'gitlab'];
export const isPrHostProvider = (p: GitProviderKey): p is PrHostProvider => (PR_HOST_PROVIDERS as readonly string[]).includes(p);

const basic = (user: string, password: string) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;

/** Authorization header for git over HTTPS (same users as platform-core's clients). Deploy keys cannot push. */
export function gitAuthorization(provider: PrHostProvider, cred: GitCredential): string {
  if (cred.kind === 'ssh') throw new Error(`${provider}: a deploy key connection cannot open pull requests`);
  if (cred.kind === 'basic') return basic(cred.username, cred.password);
  const secret = cred.kind === 'token' ? cred.token : cred.accessToken;
  switch (provider) {
    case 'gitlab': return basic('oauth2', secret);
    case 'bitbucket': return basic('x-token-auth', secret);
    case 'azure-devops': return cred.kind === 'oauth' ? `Bearer ${secret}` : basic('', secret);
    case 'gitea': return basic('oauth2', secret);
  }
}

/** The connection's host (self-managed) wins over the target's; both absent = public cloud. */
export const effectiveHost = (connection: Pick<GitConnection, 'host'>, targetHost?: string): string | undefined => connection.host || targetHost || undefined;
