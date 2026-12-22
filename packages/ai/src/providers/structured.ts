import type Anthropic from '@anthropic-ai/sdk';
import {
  canonicalJson,
  sha256Hex,
  type AiProvider,
  type AiProviderKey,
  type Logger,
  type RedactedBundle,
  type StructuredAiRequest,
  type StructuredAiResponse,
} from '@cvecatcher/contracts';
import {
  AiInputNotRedactedError,
  AiOutputTruncatedError,
  AiProviderConfigError,
  AiRefusalError,
  AiSchemaViolationError,
} from './errors.js';
import { compileSchema, isStrictCompatible, validateAgainstSchema } from './schema.js';

/** The tool the model must call; its input_schema is `req.outputSchema`. */
export const OUTPUT_TOOL_NAME = 'emit_result';

/**
 * The slice of an Anthropic SDK client that providers use. `Anthropic`, `AnthropicBedrockMantle` and
 * `AnthropicVertex` all satisfy it; tests pass a mock.
 */
export interface MessagesClient {
  messages: {
    create(params: Anthropic.MessageCreateParamsNonStreaming): Promise<Anthropic.Message>;
  };
}

/**
 * How the single output tool is requested.
 * - `auto` (default): `tool_choice: auto` + `disable_parallel_tool_use`, the prompt names the tool, and the
 *   output is validated locally. Required for current models (Opus 5.5 / Sonnet 5.5 / Fable 5.1+), which
 *   reject forced tool choice with a 400.
 * - `forced`: `tool_choice: {type: "tool"}`. Only for pinned older models that still accept it.
 */
export type ToolChoiceMode = 'auto' | 'forced';

export interface StructuredProviderOptions {
  /** Pinned model id (platform-specific spelling, e.g. `anthropic.` prefix on Bedrock). */
  modelId: string;
  toolChoice?: ToolChoiceMode;
  /** `output_config.effort`; omitted when unset (model default). */
  effort?: 'low' | 'medium' | 'high' | 'xhigh' | 'max';
  logger?: Logger;
}

export const OUTPUT_INSTRUCTION = `Respond only by calling the ${OUTPUT_TOOL_NAME} tool exactly once. Its input is your complete answer.`;

/** promptHash = sha256Hex(system + promptVersion + canonicalJson(outputSchema)). */
export function promptHash(req: Pick<StructuredAiRequest, 'system' | 'promptVersion' | 'outputSchema'>): string {
  return sha256Hex(req.system + req.promptVersion + canonicalJson(req.outputSchema));
}

/** The user turn: the redacted bundle as canonical JSON (deterministic, byte-identical for identical input). */
export function renderBundle(bundle: RedactedBundle): string {
  const payload = {
    files: bundle.files.map((f) => ({ path: f.path, startLine: f.startLine, content: f.content })),
    notes: [...bundle.notes],
  };
  return `<input>\n${canonicalJson(payload)}\n</input>\n\n${OUTPUT_INSTRUCTION}`;
}

const noopLogger: Logger = { debug() {}, info() {}, warn() {}, error() {}, child: () => noopLogger };

/**
 * Shared implementation for every Claude-backed provider: refuse unredacted input, one schema tool,
 * validate the tool input before returning. Subclasses only decide how the SDK client is built.
 */
export abstract class StructuredClaudeProvider implements AiProvider {
  readonly modelId: string;
  protected readonly toolChoice: ToolChoiceMode;
  protected readonly effort: StructuredProviderOptions['effort'];
  protected readonly logger: Logger;
  private clientPromise: Promise<MessagesClient> | null = null;

  protected constructor(readonly key: AiProviderKey, opts: StructuredProviderOptions) {
    if (!opts.modelId) throw new AiProviderConfigError(key, 'modelId must be pinned in config');
    this.modelId = opts.modelId;
    this.toolChoice = opts.toolChoice ?? 'auto';
    this.effort = opts.effort;
    this.logger = (opts.logger ?? noopLogger).child({ aiProvider: key, modelId: opts.modelId });
  }

  /** Built lazily so registering a provider never needs credentials or network. */
  protected abstract createClient(): MessagesClient | Promise<MessagesClient>;

  private client(): Promise<MessagesClient> {
    this.clientPromise ??= Promise.resolve().then(() => this.createClient());
    return this.clientPromise;
  }

  /** Platform-specific request fields (e.g. `inference_geo` on the Anthropic API). */
  protected extraParams(): Partial<Anthropic.MessageCreateParamsNonStreaming> {
    return {};
  }

  /** Exposed for tests and debugging; contains no secrets. */
  buildParams(req: StructuredAiRequest): Anthropic.MessageCreateParamsNonStreaming {
    const tool: Anthropic.Tool = {
      name: OUTPUT_TOOL_NAME,
      description: 'Return the structured result. Call exactly once; the input must satisfy the schema.',
      input_schema: req.outputSchema as Anthropic.Tool.InputSchema,
    };
    if (isStrictCompatible(req.outputSchema)) tool.strict = true;
    const params: Anthropic.MessageCreateParamsNonStreaming = {
      model: this.modelId,
      max_tokens: req.maxOutputTokens,
      system: req.system,
      tools: [tool],
      tool_choice:
        this.toolChoice === 'forced'
          ? { type: 'tool', name: OUTPUT_TOOL_NAME, disable_parallel_tool_use: true }
          : { type: 'auto', disable_parallel_tool_use: true },
      messages: [{ role: 'user', content: renderBundle(req.input) }],
    };
    if (this.effort) params.output_config = { effort: this.effort };
    return { ...params, ...this.extraParams() };
  }

  async complete<T>(req: StructuredAiRequest): Promise<StructuredAiResponse<T>> {
    if ((req.input as { __redacted?: unknown } | undefined)?.__redacted !== true) throw new AiInputNotRedactedError(this.key);
    this.assertRequestShape(req);
    const hash = promptHash(req);
    const log = this.logger.child({ tenantId: req.tenantId, purpose: req.purpose, promptVersion: req.promptVersion, promptHash: hash });

    const client = await this.client();
    const res = await client.messages.create(this.buildParams(req));
    const inputTokens = res.usage.input_tokens + (res.usage.cache_creation_input_tokens ?? 0) + (res.usage.cache_read_input_tokens ?? 0);
    const outputTokens = res.usage.output_tokens;
    if (res.model && res.model !== this.modelId) log.warn('ai: response model differs from pinned model', { responseModel: res.model });

    if (res.stop_reason === 'refusal') {
      log.warn('ai: refusal', { inputTokens, outputTokens });
      throw new AiRefusalError(this.key, res.stop_details?.category ?? null);
    }
    const calls = res.content.filter((b): b is Anthropic.ToolUseBlock => b.type === 'tool_use' && b.name === OUTPUT_TOOL_NAME);
    if (res.stop_reason === 'max_tokens' && calls.length === 0) throw new AiOutputTruncatedError(this.key);
    if (calls.length !== 1) {
      log.warn('ai: expected exactly one output tool call', { calls: calls.length, stopReason: res.stop_reason });
      throw new AiSchemaViolationError(this.key, `expected exactly one ${OUTPUT_TOOL_NAME} call, got ${calls.length}`);
    }
    const output = calls[0]!.input;
    const check = validateAgainstSchema(req.outputSchema, output);
    if (!check.ok) {
      log.warn('ai: tool input failed schema validation', { issues: check.issues });
      throw new AiSchemaViolationError(this.key, 'tool input does not match outputSchema', check.issues);
    }
    log.info('ai: completed', { inputTokens, outputTokens });
    return { output: output as T, modelId: this.modelId, promptHash: hash, inputTokens, outputTokens };
  }

  private assertRequestShape(req: StructuredAiRequest): void {
    if (!Number.isInteger(req.maxOutputTokens) || req.maxOutputTokens <= 0) {
      throw new AiProviderConfigError(this.key, 'maxOutputTokens must be a positive integer');
    }
    if (req.outputSchema['type'] !== 'object') {
      throw new AiProviderConfigError(this.key, 'outputSchema must be a JSON schema with type "object" (tool input_schema)');
    }
    try {
      compileSchema(req.outputSchema);
    } catch (e) {
      throw new AiProviderConfigError(this.key, `outputSchema does not compile: ${(e as Error).message}`);
    }
  }
}
