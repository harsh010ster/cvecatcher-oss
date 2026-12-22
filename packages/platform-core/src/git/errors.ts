import type { GitProviderKey } from '@cvecatcher/contracts';

/** A Git host REST call failed. `status` is the HTTP status; the message never carries URLs, tokens or bodies. */
export class GitHostApiError extends Error {
  constructor(readonly provider: GitProviderKey, readonly status: number, readonly operation: string) {
    super(`${provider} API ${operation} failed with HTTP ${status}`);
    this.name = 'GitHostApiError';
  }
}

/**
 * The tenant has no connection to the host a target lives on. Not retryable: the caller turns it into a coverage gap
 * ("connect <provider> to scan this repository").
 */
export class GitConnectionMissingError extends Error {
  readonly code = 'git_connection_missing';
  constructor(readonly provider: GitProviderKey, readonly host?: string) {
    super(`No ${provider} connection${host ? ` for ${host}` : ''} is configured for this workspace`);
    this.name = 'GitConnectionMissingError';
  }
}

/** More than one connection could serve a repository and the target does not say which (set Target.connectionId). */
export class GitConnectionAmbiguousError extends Error {
  readonly code = 'git_connection_ambiguous';
  constructor(readonly provider: GitProviderKey, readonly candidates: number) {
    super(`${candidates} ${provider} connections could serve this repository; set the target's connection`);
    this.name = 'GitConnectionAmbiguousError';
  }
}

/** The connection exists but its credential is missing or unreadable in the SecretStore. */
export class GitCredentialError extends Error {
  readonly code = 'git_credential_invalid';
  constructor(readonly provider: GitProviderKey, detail: string) {
    super(`${provider} connection credential is unusable: ${detail}`);
    this.name = 'GitCredentialError';
  }
}

/** No client is registered for a provider (registry), or the provider cannot do the operation. */
export class GitHostUnsupportedError extends Error {
  readonly code = 'git_host_unsupported';
  constructor(readonly provider: GitProviderKey | string, readonly operation?: string) {
    super(operation ? `${provider} does not support ${operation}` : `No Git host client is configured for ${provider}`);
    this.name = 'GitHostUnsupportedError';
  }
}

/**
 * Error names a Temporal activity must not retry. Proposed for NON_RETRYABLE in contracts (see the WP-90 PR); until then
 * pass them in `nonRetryableErrorTypes` next to NON_RETRYABLE.
 */
export const GIT_NON_RETRYABLE = ['GitConnectionMissingError', 'GitConnectionAmbiguousError', 'GitCredentialError', 'GitHostUnsupportedError'] as const;

/** True for errors the caller should turn into a coverage gap instead of failing the scan. */
export function isGitCoverageGapError(e: unknown): e is GitConnectionMissingError | GitConnectionAmbiguousError | GitCredentialError | GitHostUnsupportedError {
  return e instanceof Error && (GIT_NON_RETRYABLE as readonly string[]).includes(e.name);
}
