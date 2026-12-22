# `@cvecatcher/ai`: providers + redaction

## Usage

```ts
import { createAiProviderRegistry, DefaultRedactor } from '@cvecatcher/ai';
import { NodeCommandRunner } from '@cvecatcher/platform-core';

const providers = createAiProviderRegistry(
  {
    anthropicApi: { /* apiKey from SecretStore, or SDK default credential chain */ },
    bedrockEu: { awsRegion: 'eu-central-1' },            // modelId defaults to DEFAULT_MODEL_IDS
    vertexEu: { projectId: 'my-gcp-project', region: 'europe-west1' },
  },
  { logger },
);
const redactor = new DefaultRedactor({ commandRunner: new NodeCommandRunner(), gitleaks: 'auto', logger });

// inside an activity
const red = await redactor.redact(snippets, { maxFiles: 5, maxBytes: 32_000 });
if (!red.ok) return needsHuman(red.reason);                 // fail closed
const res = await providers.get(tenant.aiProvider).complete<MyVerdict>({
  tenantId, purpose: 'reachability', promptVersion: 'reach-v1', system, input: red.bundle,
  outputSchema, maxOutputTokens: 4096,
});
```

## Providers

| key | SDK | region rule |
|---|---|---|
| `anthropic-api` | `@anthropic-ai/sdk` `Anthropic` | optional `inferenceGeo`; use under a ZDR agreement |
| `bedrock-eu` | `@anthropic-ai/bedrock-sdk` `AnthropicBedrockMantle` (Messages API endpoint) | `awsRegion` must match `eu-*`; model id needs the `anthropic.` / `eu.anthropic.` prefix |
| `vertex-eu` | `@anthropic-ai/vertex-sdk` `AnthropicVertex` | `region` must be `eu` or `europe-*` (`global` is rejected) |
| `disabled` | none | always throws `AiDisabledError` |

Only configured providers are registered (plus `disabled`). Construction validates config but does no I/O; SDK clients are built on first use.

## Design decisions

- **Pinned model ids.** `DEFAULT_MODEL_IDS` (`claude-opus-5-5`, `anthropic.claude-opus-5-5` on Bedrock), overridable per provider. `StructuredAiResponse.modelId` is always the pinned id; a differing `response.model` is logged as a warning. Changing the pin changes every verdict-cache key, so it's a deliberate release.
- **Structured output via one tool.** The tool is `emit_result`, and its `input_schema` is `req.outputSchema`. The response must contain exactly one `emit_result` call, and its input is validated with Ajv before it's returned. On failure the provider throws `AiSchemaViolationError`, which lists schema locations only and never the model's output. `strict: true` is set when every object in the schema has `additionalProperties: false`, which is what strict mode requires.
- **Tool choice.** The default is `toolChoice: 'auto'` with `disable_parallel_tool_use: true`, plus a prompt line that names the tool. The current pinned models (Claude Opus 5.5, Sonnet 5.5, Fable 5.1 and later) reject a forced `tool_choice` with a 400. Set `toolChoice: 'forced'` only when you pin an older model that still accepts it.
- **Temperature.** Current models reject `temperature` (and API version `2026-10-21` rejects it on every model). The installed SDK (1.14) no longer has the parameter. So no temperature is sent. Determinism comes from the pinned model, the canonical prompt and input rendering, schema validation, and the verdict cache (see the open question in the PR).
- **No server-side refusal fallbacks.** A fallback would answer with a different model, which breaks the pinned-model and cache-key guarantees. A refusal becomes `AiRefusalError`, and the caller routes the finding to NEEDS_HUMAN.
- **Errors.** Every provider failure is an `AiProviderError` subclass. SDK/network errors propagate unchanged so the activity retry policy can decide.
- **promptHash** = `sha256Hex(system + promptVersion + canonicalJson(outputSchema))`.
- **Logging.** Only provider key, model id, tenant id, purpose, prompt version and hash, token counts and error locations are logged. Prompts, input and outputs never are.

## Redactor (`../redaction`)

`DefaultRedactor` is the mandatory pre-AI filter. It works in this order:

1. **Limits.** It checks `maxFiles`, the UTF-8 byte count of paths, content and notes, and rejects NUL/binary content.
2. **gitleaks.** It runs `gitleaks stdin --report-format json --report-path - --exit-code 0 --no-banner --log-level error` through the injected `CommandRunner`, sending content on stdin. Availability is probed once with `gitleaks version`. The modes are `auto` (fall back to the built-in rules), `required` (refuse when gitleaks is missing) and `off`.
3. **Built-in rules, applied in order.** These are private-key blocks, JWTs, the contracts `BasicLogScrubber` patterns (AWS, GitHub, Slack, Anthropic keys and email), bearer/basic credentials, URL userinfo, `password|secret|token|api_key… = "…"` assignments, emails, phone numbers, IPv4, and a high-entropy rule (base64-like strings of 20+ characters at ≥ 4.0 bits/char with a letter and a digit, or hex strings of 32+ characters at ≥ 3.0 bits/char). Matches become `[REDACTED:<rule>]`. Rules apply to file content, paths and notes.
4. **Fail closed.** It returns `ok:false` instead of partially redacted content in any of these cases:
   - gitleaks errors or emits a report it can't parse;
   - a gitleaks finding can't be located in the content;
   - a second pass over the output still finds something;
   - one block needs more than `maxRedactionsPerBlock` (default 50) redactions.

The output is deterministic, and `redactions` counts are reported per kind in a fixed order: secret, token, email, pii, other.
