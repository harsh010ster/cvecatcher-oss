import { describe, expect, it } from 'vitest';
import type Anthropic from '@anthropic-ai/sdk';
import { AnthropicBedrockMantle } from '@anthropic-ai/bedrock-sdk';
import { AnthropicVertex } from '@anthropic-ai/vertex-sdk';
import { canonicalJson, sha256Hex, UnknownFactoryKeyError, type AiProvider, type RedactedBundle, type StructuredAiRequest } from '@cvecatcher/contracts';
import { FakeRedactor } from '@cvecatcher/contracts/fakes';
import {
  AiDisabledError,
  AiInputNotRedactedError,
  AiOutputTruncatedError,
  AiProviderConfigError,
  AiRefusalError,
  AiSchemaViolationError,
  AnthropicApiProvider,
  BedrockProvider,
  DEFAULT_MODEL_IDS,
  DisabledProvider,
  OUTPUT_TOOL_NAME,
  VertexProvider,
  createAiProviderRegistry,
  isStrictCompatible,
  promptHash,
  type MessagesClient,
  type VertexAuthClient,
} from '../../src/providers/index.js';

// ------------------------------------------------------------------ helpers
const SCHEMA = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict', 'confidence', 'evidence'],
  properties: {
    verdict: { type: 'string', enum: ['affected', 'not_affected', 'unknown'] },
    confidence: { type: 'number', minimum: 0, maximum: 1 },
    evidence: { type: 'array', items: { type: 'string' } },
  },
} as const;

async function redacted(): Promise<RedactedBundle> {
  const res = await new FakeRedactor().redact({ files: [{ path: 'src/a.js', startLine: 10, content: 'merge(obj, userInput)' }], notes: ['CVE-2020-8203'] }, { maxFiles: 5, maxBytes: 10_000 });
  if (!res.ok) throw new Error(res.reason);
  return res.bundle;
}

async function request(over: Partial<StructuredAiRequest> = {}): Promise<StructuredAiRequest> {
  return {
    tenantId: 't-1' as StructuredAiRequest['tenantId'],
    purpose: 'reachability',
    promptVersion: 'reach-v1',
    system: 'You assess reachability.',
    input: await redacted(),
    outputSchema: SCHEMA as unknown as Record<string, unknown>,
    maxOutputTokens: 4096,
    ...over,
  };
}

function message(over: Partial<Anthropic.Message> & { content?: Anthropic.ContentBlock[] } = {}): Anthropic.Message {
  return {
    id: 'msg_1',
    type: 'message',
    role: 'assistant',
    model: 'claude-opus-5-5',
    stop_reason: 'tool_use',
    stop_sequence: null,
    stop_details: null,
    usage: { input_tokens: 120, output_tokens: 30, cache_creation_input_tokens: 0, cache_read_input_tokens: 5 },
    content: [toolUse({ verdict: 'not_affected', confidence: 0.9, evidence: ['src/a.js:10'] })],
    ...over,
  } as unknown as Anthropic.Message;
}

function toolUse(input: unknown, name = OUTPUT_TOOL_NAME): Anthropic.ContentBlock {
  return { type: 'tool_use', id: 'toolu_1', name, input } as unknown as Anthropic.ContentBlock;
}

class MockClient implements MessagesClient {
  readonly calls: Anthropic.MessageCreateParamsNonStreaming[] = [];
  constructor(private readonly reply: (p: Anthropic.MessageCreateParamsNonStreaming) => Anthropic.Message = () => message()) {}
  messages = {
    create: async (params: Anthropic.MessageCreateParamsNonStreaming) => {
      this.calls.push(structuredClone(params));
      return this.reply(params);
    },
  };
}

type Make = (client: MessagesClient) => AiProvider;
const PROVIDERS: [string, Make][] = [
  ['anthropic-api', (client) => new AnthropicApiProvider({ modelId: 'claude-opus-5-5' }, { client })],
  ['bedrock-eu', (client) => new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: 'eu-central-1' }, { client })],
  ['vertex-eu', (client) => new VertexProvider({ modelId: 'claude-opus-5-5', projectId: 'p', region: 'europe-west1' }, { client })],
];

// ------------------------------------------------------------------ shared behaviour, every Claude provider
describe.each(PROVIDERS)('%s provider', (key, make) => {
  it('returns schema-valid tool output with pinned model id, prompt hash and token counts', async () => {
    const client = new MockClient();
    const p = make(client);
    const req = await request();
    const res = await p.complete<{ verdict: string }>(req);
    expect(p.key).toBe(key);
    expect(res.output).toEqual({ verdict: 'not_affected', confidence: 0.9, evidence: ['src/a.js:10'] });
    expect(res.modelId).toBe(p.modelId);
    expect(res.promptHash).toBe(sha256Hex(req.system + req.promptVersion + canonicalJson(req.outputSchema)));
    expect(res.inputTokens).toBe(125);
    expect(res.outputTokens).toBe(30);
  });

  it('sends one schema tool, the system prompt, the pinned model and the redacted bundle', async () => {
    const client = new MockClient();
    const p = make(client);
    const req = await request();
    await p.complete(req);
    expect(client.calls).toHaveLength(1);
    const sent = client.calls[0]!;
    expect(sent.model).toBe(p.modelId);
    expect(sent.max_tokens).toBe(4096);
    expect(sent.system).toBe(req.system);
    expect(sent.tools).toEqual([
      { name: OUTPUT_TOOL_NAME, description: expect.any(String), input_schema: SCHEMA, strict: true },
    ]);
    expect(sent.tool_choice).toEqual({ type: 'auto', disable_parallel_tool_use: true });
    expect(sent).not.toHaveProperty('temperature');
    const userText = sent.messages[0]!.content as string;
    expect(userText).toContain(canonicalJson({ files: req.input.files.map((f) => ({ path: f.path, startLine: f.startLine, content: f.content })), notes: req.input.notes }));
    expect(userText).toContain(OUTPUT_TOOL_NAME);
    expect(userText).not.toContain('__redacted');
  });

  it('refuses input that did not come from the Redactor, without calling the API', async () => {
    const client = new MockClient();
    const p = make(client);
    const raw = { files: [{ path: 'a', startLine: 1, content: 'AKIAABCDEFGHIJKLMNOP' }], notes: [], redactions: [] };
    await expect(p.complete({ ...(await request()), input: raw as unknown as RedactedBundle })).rejects.toBeInstanceOf(AiInputNotRedactedError);
    await expect(p.complete({ ...(await request()), input: { ...raw, __redacted: 'true' } as unknown as RedactedBundle })).rejects.toBeInstanceOf(AiInputNotRedactedError);
    expect(client.calls).toHaveLength(0);
  });

  it('rejects tool input that violates the schema (issues name locations, not values)', async () => {
    const p = make(new MockClient(() => message({ content: [toolUse({ verdict: 'pwned', confidence: 7, evidence: [] })] })));
    const err = await p.complete(await request()).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AiSchemaViolationError);
    expect((err as AiSchemaViolationError).issues).toEqual(['/confidence maximum', '/verdict enum']);
    expect((err as Error).message).not.toContain('pwned');
  });

  it('rejects a response without exactly one output tool call', async () => {
    const none = make(new MockClient(() => message({ stop_reason: 'end_turn', content: [{ type: 'text', text: 'no', citations: null } as Anthropic.ContentBlock] })));
    await expect(none.complete(await request())).rejects.toBeInstanceOf(AiSchemaViolationError);
    const wrongTool = make(new MockClient(() => message({ content: [toolUse({}, 'other_tool')] })));
    await expect(wrongTool.complete(await request())).rejects.toBeInstanceOf(AiSchemaViolationError);
    const two = make(new MockClient(() => message({ content: [toolUse({ verdict: 'unknown', confidence: 0, evidence: [] }), toolUse({ verdict: 'unknown', confidence: 0, evidence: [] })] })));
    await expect(two.complete(await request())).rejects.toBeInstanceOf(AiSchemaViolationError);
  });

  it('ignores thinking blocks before the tool call', async () => {
    const p = make(new MockClient(() => message({ content: [{ type: 'thinking', thinking: '', signature: 's' } as unknown as Anthropic.ContentBlock, toolUse({ verdict: 'affected', confidence: 1, evidence: [] })] })));
    await expect(p.complete(await request())).resolves.toMatchObject({ output: { verdict: 'affected' } });
  });

  it('maps refusals and truncation to typed errors', async () => {
    const refusal = make(new MockClient(() => message({ stop_reason: 'refusal', stop_details: { type: 'refusal', category: 'cyber', explanation: null }, content: [] } as unknown as Partial<Anthropic.Message>)));
    const e = await refusal.complete(await request()).catch((x: unknown) => x);
    expect(e).toBeInstanceOf(AiRefusalError);
    expect((e as AiRefusalError).category).toBe('cyber');
    const truncated = make(new MockClient(() => message({ stop_reason: 'max_tokens', content: [] })));
    await expect(truncated.complete(await request())).rejects.toBeInstanceOf(AiOutputTruncatedError);
  });

  it('rejects malformed requests before calling the API', async () => {
    const client = new MockClient();
    const p = make(client);
    await expect(p.complete(await request({ maxOutputTokens: 0 }))).rejects.toBeInstanceOf(AiProviderConfigError);
    await expect(p.complete(await request({ outputSchema: { type: 'string' } }))).rejects.toBeInstanceOf(AiProviderConfigError);
    await expect(p.complete(await request({ outputSchema: { type: 'object', properties: { a: { type: 'nope' } } } }))).rejects.toBeInstanceOf(AiProviderConfigError);
    expect(client.calls).toHaveLength(0);
  });

  it('propagates SDK errors unchanged (activity retry policy decides)', async () => {
    const boom = new Error('529 overloaded');
    const p = make({ messages: { create: async () => { throw boom; } } });
    await expect(p.complete(await request())).rejects.toBe(boom);
  });
});

// ------------------------------------------------------------------ provider-specific
describe('request shaping', () => {
  it('omits strict for schemas that strict mode would reject, still validating locally', async () => {
    const loose = { type: 'object', required: ['a'], properties: { a: { type: 'string' } } };
    expect(isStrictCompatible(loose)).toBe(false);
    expect(isStrictCompatible(SCHEMA)).toBe(true);
    const client = new MockClient(() => message({ content: [toolUse({ a: 1 })] }));
    const p = new AnthropicApiProvider({ modelId: 'claude-opus-5-5' }, { client });
    await expect(p.complete(await request({ outputSchema: loose }))).rejects.toBeInstanceOf(AiSchemaViolationError);
    expect(client.calls[0]!.tools![0]).not.toHaveProperty('strict');
  });

  it('supports forced tool choice for older pinned models, plus effort and inference_geo', async () => {
    const client = new MockClient();
    const p = new AnthropicApiProvider({ modelId: 'claude-opus-4-8', toolChoice: 'forced', effort: 'high', inferenceGeo: 'eu' }, { client });
    await p.complete(await request());
    expect(client.calls[0]!.tool_choice).toEqual({ type: 'tool', name: OUTPUT_TOOL_NAME, disable_parallel_tool_use: true });
    expect(client.calls[0]!.output_config).toEqual({ effort: 'high' });
    expect(client.calls[0]!.inference_geo).toBe('eu');
  });

  it('is deterministic: identical requests produce byte-identical API params', async () => {
    const a = new MockClient();
    const b = new MockClient();
    await new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: 'eu-west-1' }, { client: a }).complete(await request());
    await new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: 'eu-west-1' }, { client: b }).complete(await request());
    expect(JSON.stringify(a.calls)).toBe(JSON.stringify(b.calls));
  });

  it('promptHash depends on system, promptVersion and the canonical schema only', () => {
    const base = { system: 's', promptVersion: 'v1', outputSchema: { b: 1, a: 2 } };
    expect(promptHash(base)).toBe(promptHash({ ...base, outputSchema: { a: 2, b: 1 } }));
    expect(promptHash(base)).not.toBe(promptHash({ ...base, promptVersion: 'v2' }));
  });
});

describe('region pinning', () => {
  it('Bedrock accepts only EU regions and Bedrock-style model ids', () => {
    expect(() => new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: 'us-east-1' })).toThrow(AiProviderConfigError);
    expect(() => new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: '' })).toThrow(AiProviderConfigError);
    expect(() => new BedrockProvider({ modelId: 'claude-opus-5-5', awsRegion: 'eu-central-1' })).toThrow(AiProviderConfigError);
    expect(new BedrockProvider({ modelId: 'eu.anthropic.claude-opus-5-5', awsRegion: 'eu-west-3' }).region).toBe('eu-west-3');
  });

  it('Vertex accepts only eu / europe-* locations (not global)', () => {
    for (const region of ['global', 'us-east5', 'us', '']) {
      expect(() => new VertexProvider({ modelId: 'claude-opus-5-5', projectId: 'p', region })).toThrow(AiProviderConfigError);
    }
    expect(() => new VertexProvider({ modelId: 'claude-opus-5-5', projectId: '', region: 'eu' })).toThrow(AiProviderConfigError);
    expect(new VertexProvider({ modelId: 'claude-opus-5-5', projectId: 'p', region: 'europe-west4' }).region).toBe('europe-west4');
  });

  it('builds real SDK clients pointed at the configured EU region (no request is sent)', async () => {
    const bedrock = new BedrockProvider({ modelId: 'anthropic.claude-opus-5-5', awsRegion: 'eu-central-1', awsProfile: 'none' });
    const bClient = await (bedrock as unknown as { createClient(): MessagesClient }).createClient();
    expect(bClient).toBeInstanceOf(AnthropicBedrockMantle);
    expect((bClient as AnthropicBedrockMantle).awsRegion).toBe('eu-central-1');

    // A stub authClient keeps the test hermetic: without one the SDK starts ADC discovery at construction.
    const authClient = { getRequestHeaders: async () => new Headers() } as unknown as VertexAuthClient;
    const vertex = new VertexProvider({ modelId: 'claude-opus-5-5', projectId: 'proj', region: 'europe-west1', authClient });
    const vClient = await (vertex as unknown as { createClient(): MessagesClient }).createClient();
    expect(vClient).toBeInstanceOf(AnthropicVertex);
    expect((vClient as AnthropicVertex).region).toBe('europe-west1');
    expect((vClient as AnthropicVertex).baseURL).toContain('europe-west1');
  });
});

describe('DisabledProvider', () => {
  it('always throws, even for redacted input', async () => {
    const p = new DisabledProvider();
    expect(p.key).toBe('disabled');
    await expect(p.complete(await request())).rejects.toBeInstanceOf(AiDisabledError);
  });
});

describe('createAiProviderRegistry', () => {
  it('registers configured providers with pinned default model ids, and always disabled', () => {
    const reg = createAiProviderRegistry({
      anthropicApi: { apiKey: 'sk-ant-test-not-real' },
      bedrockEu: { awsRegion: 'eu-central-1' },
      vertexEu: { projectId: 'p', region: 'eu' },
    });
    expect(reg.list().map((p) => p.key)).toEqual(['anthropic-api', 'bedrock-eu', 'vertex-eu', 'disabled']);
    expect(reg.get('anthropic-api').modelId).toBe(DEFAULT_MODEL_IDS['anthropic-api']);
    expect(reg.get('bedrock-eu').modelId).toBe('anthropic.claude-opus-5-5');
    expect(reg.get('vertex-eu').modelId).toBe('claude-opus-5-5');
  });

  it('omits unconfigured providers (lookup throws UnknownFactoryKeyError)', () => {
    const reg = createAiProviderRegistry({});
    expect(reg.list().map((p) => p.key)).toEqual(['disabled']);
    expect(() => reg.get('bedrock-eu')).toThrow(UnknownFactoryKeyError);
  });

  it('honours a model id override and injected clients', async () => {
    const client = new MockClient();
    const reg = createAiProviderRegistry({ vertexEu: { projectId: 'p', region: 'europe-west1', modelId: 'claude-sonnet-5-5' } }, { clients: { 'vertex-eu': client } });
    const res = await reg.get('vertex-eu').complete(await request());
    expect(res.modelId).toBe('claude-sonnet-5-5');
    expect(client.calls[0]!.model).toBe('claude-sonnet-5-5');
  });

  it('validates EU regions at construction', () => {
    expect(() => createAiProviderRegistry({ bedrockEu: { awsRegion: 'us-west-2' } })).toThrow(AiProviderConfigError);
  });

  it('never logs input content or secrets', async () => {
    const lines: string[] = [];
    const logger = {
      debug: (m: string, f?: object) => lines.push(m + JSON.stringify(f ?? {})),
      info: (m: string, f?: object) => lines.push(m + JSON.stringify(f ?? {})),
      warn: (m: string, f?: object) => lines.push(m + JSON.stringify(f ?? {})),
      error: (m: string, f?: object) => lines.push(m + JSON.stringify(f ?? {})),
      child(f: object) {
        const parent = this;
        return { ...parent, info: (m: string, g?: object) => parent.info(m, { ...f, ...g }), warn: (m: string, g?: object) => parent.warn(m, { ...f, ...g }), child: (g: object) => parent.child({ ...f, ...g }) };
      },
    };
    const reg = createAiProviderRegistry({ anthropicApi: { apiKey: 'sk-ant-secret-key-value' } }, { logger, clients: { 'anthropic-api': new MockClient() } });
    await reg.get('anthropic-api').complete(await request());
    const all = lines.join('\n');
    expect(all).toContain('ai: completed');
    expect(all).not.toContain('merge(obj, userInput)');
    expect(all).not.toContain('sk-ant-secret-key-value');
    expect(all).not.toContain('You assess reachability');
  });
});
