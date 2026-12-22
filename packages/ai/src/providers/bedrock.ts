import { AnthropicBedrockMantle } from '@anthropic-ai/bedrock-sdk';
import { AiProviderConfigError } from './errors.js';
import { StructuredClaudeProvider, type MessagesClient, type StructuredProviderOptions } from './structured.js';

export interface BedrockProviderConfig extends Omit<StructuredProviderOptions, 'logger'> {
  /** AWS region; must be an EU region (`eu-*`), e.g. `eu-central-1`. No env fallback: residency is explicit. */
  awsRegion: string;
  /** Optional named AWS profile; otherwise the default AWS credential chain (IRSA, instance role, env). */
  awsProfile?: string;
  maxRetries?: number;
  timeoutMs?: number;
}

export const EU_AWS_REGION = /^eu-[a-z]+-\d+$/;

/** Claude on Amazon Bedrock in an EU region, through the Messages-API (Mantle) endpoint of `@anthropic-ai/bedrock-sdk`. */
export class BedrockProvider extends StructuredClaudeProvider {
  private readonly injected: MessagesClient | undefined;

  constructor(
    private readonly cfg: BedrockProviderConfig,
    deps: { logger?: StructuredProviderOptions['logger']; client?: MessagesClient } = {},
  ) {
    super('bedrock-eu', { ...cfg, logger: deps.logger });
    if (!EU_AWS_REGION.test(cfg.awsRegion ?? '')) {
      throw new AiProviderConfigError('bedrock-eu', `awsRegion must be an EU region (eu-*), got "${cfg.awsRegion ?? ''}"`);
    }
    if (!cfg.modelId.startsWith('anthropic.') && !cfg.modelId.startsWith('eu.anthropic.') && !cfg.modelId.startsWith('arn:')) {
      throw new AiProviderConfigError('bedrock-eu', 'Bedrock model ids take an "anthropic." (or "eu.anthropic." / ARN) prefix');
    }
    this.injected = deps.client;
  }

  get region(): string {
    return this.cfg.awsRegion;
  }

  protected createClient(): MessagesClient {
    if (this.injected) return this.injected;
    return new AnthropicBedrockMantle({
      awsRegion: this.cfg.awsRegion,
      ...(this.cfg.awsProfile ? { awsProfile: this.cfg.awsProfile } : {}),
      maxRetries: this.cfg.maxRetries ?? 2,
      timeout: this.cfg.timeoutMs ?? 120_000,
    });
  }
}
