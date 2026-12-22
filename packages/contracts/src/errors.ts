/** Error types that cross package boundaries. Temporal retries everything except NON_RETRYABLE names. */
export class NotEntitledError extends Error {
  constructor(readonly product: string) {
    super(`Tenant is not entitled to ${product}`);
    this.name = 'NotEntitledError';
  }
}
export class AiBudgetExceededError extends Error {
  constructor() {
    super('AI token budget exceeded for this tenant');
    this.name = 'AiBudgetExceededError';
  }
}
export class RedactionFailedError extends Error {
  constructor(reason: string) {
    super(`Redaction failed: ${reason}`);
    this.name = 'RedactionFailedError';
  }
}
export class TenantIsolationError extends Error {
  constructor(msg = 'Cross-tenant access denied') {
    super(msg);
    this.name = 'TenantIsolationError';
  }
}
export class MissingSecretError extends Error {
  constructor(readonly secretName: string) {
    super(`Required tenant secret "${secretName}" is not configured`);
    this.name = 'MissingSecretError';
  }
}
export class FindingNotFoundError extends Error {
  constructor(readonly findingId: string) {
    super(`Finding not found: ${findingId}`);
    this.name = 'FindingNotFoundError';
  }
}
export class TenantRegionChangeError extends Error {
  constructor(readonly from: string, readonly to: string) {
    super(`Tenant region cannot change (${from} -> ${to}); migrate the tenant instead`);
    this.name = 'TenantRegionChangeError';
  }
}
/** Bad manifest/lockfile content: retrying will not help. */
export class ManifestParseError extends Error {
  constructor(readonly manifestPath: string, detail: string) {
    super(`Cannot parse ${manifestPath}: ${detail}`);
    this.name = 'ManifestParseError';
  }
}
/** Registry unavailable or rate-limited: retryable. */
export class RegistryError extends Error {
  constructor(readonly registry: string, readonly status: number | null, detail: string) {
    super(`${registry} registry error${status !== null ? ` (${status})` : ''}: ${detail}`);
    this.name = 'RegistryError';
  }
}
/** Notifier misconfiguration (missing token, unknown channel): retrying will not help. */
export class NotifierConfigError extends Error {
  constructor(readonly notifier: string, detail: string) {
    super(`${notifier} notifier misconfigured: ${detail}`);
    this.name = 'NotifierConfigError';
  }
}

/** Names Temporal must NOT retry (configure in activity options: nonRetryableErrorTypes). */
export const NON_RETRYABLE = [
  'NotEntitledError',
  'AiBudgetExceededError',
  'RedactionFailedError',
  'TenantIsolationError',
  'InvalidTransitionError',
  'MissingSecretError',
  'FindingNotFoundError',
  'TenantRegionChangeError',
  'ManifestParseError',
  'NotifierConfigError',
  'SlackConfigError',
  // contracts v0.8: a target whose Git host has no usable connection is a coverage gap, never a retry loop.
  'GitConnectionMissingError',
  'GitConnectionAmbiguousError',
  'GitCredentialError',
  'GitHostUnsupportedError',
  'LimitError',
  // contracts v0.11: a repository over the package limit, or a scan stage over its time budget, fails the same way
  // on every attempt (thrown by @cvecatcher/inventory scan-limits.ts).
  'ScanTooLargeError',
  'ScanStageTimeoutError',
] as const;
