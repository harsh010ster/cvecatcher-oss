import { FactoryRegistry, type AiProvider, type AiProviderKey, type Logger } from '@cvecatcher/contracts';
import { AnthropicApiProvider, type AnthropicApiProviderConfig } from './anthropic-api.js';
import { BedrockProvider, type BedrockProviderConfig } from './bedrock.js';
import { DisabledProvider } from './disabled.js';
import type { MessagesClient } from './structured.js';
import { VertexProvider, type VertexProviderConfig } from './vertex.js';

/**
 * Pinned default model ids per platform. Changing one is a deliberate release: it changes the
 * verdict-cache key (which includes modelId) and therefore re-asks every cached question.
 */
export const DEFAULT_MODEL_IDS = {
  'anthropic-api': 'claude-opus-5-5',
  'bedrock-eu': 'anthropic.claude-opus-5-5',
  'vertex-eu': 'claude-opus-5-5',
} as const satisfies Record<Exclude<AiProviderKey, 'disabled'>, string>;

type WithDefaultModel<C> = Omit<C, 'modelId'> & { modelId?: string };

/** Deployment-level config. A provider is registered only if its section is present; `disabled` is always registered. */
export interface AiProvidersConfig {
  anthropicApi?: WithDefaultModel<AnthropicApiProviderConfig>;
  bedrockEu?: WithDefaultModel<BedrockProviderConfig>;
  vertexEu?: WithDefaultModel<VertexProviderConfig>;
}

export interface AiProviderRegistryDeps {
  logger?: Logger;
  /** Test seam: inject (mock) SDK clients per provider instead of constructing real ones. */
  clients?: Partial<Record<Exclude<AiProviderKey, 'disabled'>, MessagesClient>>;
}

export type AiProviderRegistry = FactoryRegistry<AiProviderKey, AiProvider>;

/**
 * Builds the `AiProviderFactory`. Resolve with `registry.get(tenant.aiProvider)`; a key whose section is
 * missing from config throws `UnknownFactoryKeyError` (treat as AI unavailable -> NEEDS_HUMAN).
 * Constructing the registry validates config (EU regions, pinned model ids) but performs no I/O.
 */
export function createAiProviderRegistry(config: AiProvidersConfig, deps: AiProviderRegistryDeps = {}): AiProviderRegistry {
  const registry: AiProviderRegistry = new FactoryRegistry<AiProviderKey, AiProvider>('AiProviderFactory');
  const { logger, clients = {} } = deps;
  if (config.anthropicApi) {
    registry.register(
      new AnthropicApiProvider(
        { ...config.anthropicApi, modelId: config.anthropicApi.modelId ?? DEFAULT_MODEL_IDS['anthropic-api'] },
        { logger, client: clients['anthropic-api'] },
      ),
    );
  }
  if (config.bedrockEu) {
    registry.register(
      new BedrockProvider(
        { ...config.bedrockEu, modelId: config.bedrockEu.modelId ?? DEFAULT_MODEL_IDS['bedrock-eu'] },
        { logger, client: clients['bedrock-eu'] },
      ),
    );
  }
  if (config.vertexEu) {
    registry.register(
      new VertexProvider(
        { ...config.vertexEu, modelId: config.vertexEu.modelId ?? DEFAULT_MODEL_IDS['vertex-eu'] },
        { logger, client: clients['vertex-eu'] },
      ),
    );
  }
  registry.register(new DisabledProvider());
  return registry;
}
