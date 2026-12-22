import type { AiProviderKey } from '@cvecatcher/contracts';

/** Base class so callers (activities) can map any provider failure to NEEDS_HUMAN with one `instanceof`. */
export class AiProviderError extends Error {
  constructor(readonly provider: AiProviderKey, message: string) {
    super(`${provider}: ${message}`);
    this.name = 'AiProviderError';
  }
}

/** The tenant has AI turned off (or the provider was never configured for this deployment). */
export class AiDisabledError extends AiProviderError {
  constructor(provider: AiProviderKey = 'disabled', reason = 'AI provider disabled') {
    super(provider, reason);
    this.name = 'AiDisabledError';
  }
}

/** The input bundle did not come out of the Redactor. Never retry this. */
export class AiInputNotRedactedError extends AiProviderError {
  constructor(provider: AiProviderKey) {
    super(provider, 'refusing unredacted input (input.__redacted !== true)');
    this.name = 'AiInputNotRedactedError';
  }
}

/** Static misconfiguration: wrong region for an EU provider, missing project id, invalid schema, ... */
export class AiProviderConfigError extends AiProviderError {
  constructor(provider: AiProviderKey, message: string) {
    super(provider, message);
    this.name = 'AiProviderConfigError';
  }
}

/** The model answered, but not with exactly one tool call whose input satisfies `outputSchema`. */
export class AiSchemaViolationError extends AiProviderError {
  /** Ajv-style error locations only (instancePath + keyword); never the model's output. */
  constructor(provider: AiProviderKey, message: string, readonly issues: string[] = []) {
    super(provider, issues.length ? `${message}: ${issues.join('; ')}` : message);
    this.name = 'AiSchemaViolationError';
  }
}

/** The model declined the request (`stop_reason: "refusal"`). */
export class AiRefusalError extends AiProviderError {
  constructor(provider: AiProviderKey, readonly category: string | null) {
    super(provider, `model refused the request${category ? ` (category: ${category})` : ''}`);
    this.name = 'AiRefusalError';
  }
}

/** The output hit `maxOutputTokens` before the tool call was complete. */
export class AiOutputTruncatedError extends AiProviderError {
  constructor(provider: AiProviderKey) {
    super(provider, 'output truncated at maxOutputTokens');
    this.name = 'AiOutputTruncatedError';
  }
}
