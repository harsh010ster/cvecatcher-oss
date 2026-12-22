import Anthropic from '@anthropic-ai/sdk';
import { StructuredClaudeProvider, type MessagesClient, type StructuredProviderOptions } from './structured.js';

export interface AnthropicApiProviderConfig extends Omit<StructuredProviderOptions, 'logger'> {
  /** Omit to let the SDK resolve credentials (ANTHROPIC_API_KEY, profile, WIF). Never logged. */
  apiKey?: string;
  baseURL?: string;
  /** `inference_geo` request parameter (where inference runs), e.g. "eu" when the account supports it. */
  inferenceGeo?: string;
  maxRetries?: number;
  timeoutMs?: number;
}

/** Claude via the first-party Anthropic API (`@anthropic-ai/sdk`). Use under a zero-data-retention agreement. */
export class AnthropicApiProvider extends StructuredClaudeProvider {
  private readonly injected: MessagesClient | undefined;

  constructor(
    private readonly cfg: AnthropicApiProviderConfig,
    deps: { logger?: StructuredProviderOptions['logger']; client?: MessagesClient } = {},
  ) {
    super('anthropic-api', { ...cfg, logger: deps.logger });
    this.injected = deps.client;
  }

  protected createClient(): MessagesClient {
    if (this.injected) return this.injected;
    return new Anthropic({
      ...(this.cfg.apiKey ? { apiKey: this.cfg.apiKey } : {}),
      ...(this.cfg.baseURL ? { baseURL: this.cfg.baseURL } : {}),
      maxRetries: this.cfg.maxRetries ?? 2,
      timeout: this.cfg.timeoutMs ?? 120_000,
    });
  }

  protected override extraParams(): Partial<Anthropic.MessageCreateParamsNonStreaming> {
    return this.cfg.inferenceGeo ? { inference_geo: this.cfg.inferenceGeo } : {};
  }
}
