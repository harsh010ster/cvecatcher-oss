import { AnthropicVertex } from '@anthropic-ai/vertex-sdk';
import { AiProviderConfigError } from './errors.js';
import { StructuredClaudeProvider, type MessagesClient, type StructuredProviderOptions } from './structured.js';

export interface VertexProviderConfig extends Omit<StructuredProviderOptions, 'logger'> {
  /** GCP project that has Claude enabled in Model Garden. */
  projectId: string;
  /** EU location: the `eu` multi-region or a `europe-*` region (e.g. `europe-west1`). `global` is NOT allowed. */
  region: string;
  maxRetries?: number;
  timeoutMs?: number;
  /**
   * Optional pre-configured Google auth client (e.g. workload identity / impersonation). When set, the SDK
   * skips Application Default Credentials discovery, which otherwise starts eagerly at client construction.
   */
  authClient?: VertexAuthClient;
}

/** The `authClient` option type of `AnthropicVertex`, without a direct dependency on google-auth-library. */
export type VertexAuthClient = NonNullable<NonNullable<ConstructorParameters<typeof AnthropicVertex>[0]>['authClient']>;

export const EU_GCP_REGION = /^(eu|europe-[a-z]+\d+)$/;

/** Claude on Google Cloud Vertex AI in an EU location (`@anthropic-ai/vertex-sdk`, auth via ADC). */
export class VertexProvider extends StructuredClaudeProvider {
  private readonly injected: MessagesClient | undefined;

  constructor(
    private readonly cfg: VertexProviderConfig,
    deps: { logger?: StructuredProviderOptions['logger']; client?: MessagesClient } = {},
  ) {
    super('vertex-eu', { ...cfg, logger: deps.logger });
    if (!EU_GCP_REGION.test(cfg.region ?? '')) {
      throw new AiProviderConfigError('vertex-eu', `region must be "eu" or a europe-* region, got "${cfg.region ?? ''}"`);
    }
    if (!cfg.projectId) throw new AiProviderConfigError('vertex-eu', 'projectId is required');
    this.injected = deps.client;
  }

  get region(): string {
    return this.cfg.region;
  }

  protected createClient(): MessagesClient {
    if (this.injected) return this.injected;
    return new AnthropicVertex({
      projectId: this.cfg.projectId,
      region: this.cfg.region,
      maxRetries: this.cfg.maxRetries ?? 2,
      timeout: this.cfg.timeoutMs ?? 120_000,
      ...(this.cfg.authClient ? { authClient: this.cfg.authClient } : {}),
    });
  }
}
