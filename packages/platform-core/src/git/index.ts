// Git hosts behind GitHostClient (contracts v0.8), the GitHostRegistry and the GitConnectionStore.
export { AzureDevOpsClient, type AzureDevOpsClientOptions } from './azure-devops.js';
export { RestGitHostClient, combineStatus, type GitHostClientOptions, type PullRequestSummary, type RepoTeam, type TreeEntry } from './base.js';
export { BitbucketClient, type BitbucketClientOptions } from './bitbucket.js';
export {
  LEGACY_PERSONAL_ACCOUNT, PERSONAL_ACCOUNT_PREFIX, PERSONAL_CONNECTION_PROVIDERS, PgGitConnectionStore, REPO_ROUTE_ACCESS_SQL,
  ensureRepoRouteAccess, isPersonalConnection, personalAccount, repoRoutesPending, storedHost, type GitConnectionStoreOptions, type RepoRoute,
} from './connection-store.js';
export {
  GitConnectionResolver, normalizeHost, parseCredential, serializeCredential,
  type GitConnectionBinding, type GitConnectionResolverOptions, type GitCredential, type OAuthClientConfig,
} from './credentials.js';
export {
  GIT_NON_RETRYABLE, GitConnectionAmbiguousError, GitConnectionMissingError, GitCredentialError, GitHostApiError, GitHostUnsupportedError, isGitCoverageGapError,
} from './errors.js';
export { GenericGitClient, type GenericGitClientOptions } from './generic.js';
export { isPrivateHost, parseGitUrl, type GitFileCheckout, type ParsedGitUrl } from './git.js';
export { GiteaClient, type GiteaClientOptions } from './gitea.js';
export { GitHubHostClient, type GitHubHostClientOptions } from './github.js';
export { GitLabClient, type GitLabClientOptions } from './gitlab.js';
export { sourceLink, type SourceLinkInput } from './links.js';
export {
  DefaultGitHostRegistry, createGitHostRegistry, isBindable, type BindableGitHostClient, type CreateGitHostRegistryOptions, type GitTargetRef,
} from './registry.js';
