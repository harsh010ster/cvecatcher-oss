/**
 * Email errors. Messages never contain addresses, bodies or provider error text (providers echo addresses back);
 * only provider names, HTTP/SMTP status codes and provider error codes.
 */

/** Our configuration is wrong (missing credential, unknown provider, bad sender). Retrying will not help. */
export class EmailConfigError extends Error {
  constructor(detail: string) {
    super(`email misconfigured: ${detail}`);
    this.name = 'EmailConfigError';
  }
}

/** The caller passed template data that does not fit the template. Names the field, never its value. */
export class EmailTemplateDataError extends Error {
  constructor(readonly template: string, readonly field: string, detail: string) {
    super(`email template "${template}": field "${field}" ${detail}`);
    this.name = 'EmailTemplateDataError';
  }
}

/** The provider refused this message for good (invalid or inactive recipient, rejected content). */
export class EmailRejectedError extends Error {
  constructor(readonly provider: string, readonly status: number, readonly code: string) {
    super(`${provider} rejected the message: ${code} (status ${status})`);
    this.name = 'EmailRejectedError';
  }
}

/** Temporary provider failure (rate limit, 5xx, 4xx SMTP reply, network). Retry with backoff. */
export class EmailProviderError extends Error {
  constructor(readonly provider: string, readonly status: number | null, readonly code: string, readonly retryAfterSeconds?: number) {
    super(`${provider} send failed: ${code}${status !== null ? ` (status ${status})` : ''}`);
    this.name = 'EmailProviderError';
  }
}

/** The recipient (user id) does not exist or has no address. */
export class EmailRecipientError extends Error {
  constructor(detail: string) {
    super(`email recipient: ${detail}`);
    this.name = 'EmailRecipientError';
  }
}

/** Error names a Temporal worker should add to `nonRetryableErrorTypes` for activities that send email. */
export const EMAIL_NON_RETRYABLE_ERROR_TYPES = ['EmailConfigError', 'EmailTemplateDataError', 'EmailRejectedError', 'EmailRecipientError'] as const;

/** True when retrying the same send cannot succeed. */
export function isPermanentEmailError(err: unknown): boolean {
  return err instanceof Error && (EMAIL_NON_RETRYABLE_ERROR_TYPES as readonly string[]).includes(err.name);
}
