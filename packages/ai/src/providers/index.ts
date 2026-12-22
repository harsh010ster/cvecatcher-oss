// AiProviderFactory (anthropic-api, bedrock-eu, vertex-eu, disabled). See README.md in this folder.
export * from './errors.js';
export { compileSchema, isStrictCompatible, validateAgainstSchema, type SchemaCheck } from './schema.js';
export {
  OUTPUT_INSTRUCTION,
  OUTPUT_TOOL_NAME,
  StructuredClaudeProvider,
  promptHash,
  renderBundle,
  type MessagesClient,
  type StructuredProviderOptions,
  type ToolChoiceMode,
} from './structured.js';
export { AnthropicApiProvider, type AnthropicApiProviderConfig } from './anthropic-api.js';
export { BedrockProvider, EU_AWS_REGION, type BedrockProviderConfig } from './bedrock.js';
export { VertexProvider, EU_GCP_REGION, type VertexProviderConfig, type VertexAuthClient } from './vertex.js';
export { DisabledProvider } from './disabled.js';
export {
  DEFAULT_MODEL_IDS,
  createAiProviderRegistry,
  type AiProviderRegistry,
  type AiProviderRegistryDeps,
  type AiProvidersConfig,
} from './registry.js';
