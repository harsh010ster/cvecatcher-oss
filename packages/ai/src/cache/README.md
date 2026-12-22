# @cvecatcher/ai: AI analyzers

AI is used only where rules cannot decide (reachability fallback, release-note risk). Every call is
**redacted, cached, budgeted, recorded and labelled**. This README covers `src/cache`, `src/prompts`,
`src/reachability` and `src/release-risk`. Providers and the production redactor are WP-12.

## Usage

```ts
import { createPgDb, migrate } from '@cvecatcher/platform-core';
import {
  AI_MIGRATIONS_DIR, PgVerdictCache, PgAiCallLog, tenantRepositoryBudget,
  AiReachabilityAnalyzer, AiReleaseRiskClassifier,
} from '@cvecatcher/ai';

await migrate(db, [/* platform-core dirs */, AI_MIGRATIONS_DIR]);
const deps = {
  provider,                       // AiProvider for the tenant (null or key "disabled" = AI off)
  redactor,                       // Redactor
  cache: new PgVerdictCache(db),
  callLog: new PgAiCallLog(db),
  budget: tenantRepositoryBudget(tenants), // Tenant.aiTokenBudget per month; unknown tenant = 0
  clock,                          // activities only; never call from workflow code
};
reachabilityRegistry.register(new AiReachabilityAnalyzer(deps)); // key "ai-reachability", register last
const classifier = new AiReleaseRiskClassifier({ ...deps, bumpType: (a, b) => npmScheme.bumpType(a, b) });
```

## Flow (`runCachedAiCall`, shared by both analyzers)

1. AI disabled (no provider / `disabled`) → `disabled`, nothing else happens.
2. **Redact** the bundle (limits: reachability 5 files / 20 KB, release notes 1 file / 20 KB).
   Failure → nothing is sent, nothing is recorded.
3. Hash the **redacted** content (`codeHash`) and build the key with
   `verdictCacheKey({ advisoryId, purlOrCpe, codeHash, promptVersion, modelId })`.
4. **Cache hit** → recorded in the call log with `cacheHit: true` and 0 tokens; zero provider calls.
5. **Budget**: `tokensUsedThisMonth + estimate` must fit `Tenant.aiTokenBudget` (UTC calendar month,
   estimate = bytes/4 + maxOutputTokens). Budget 0 = AI disabled for the tenant.
6. **Call** the provider (temperature 0, pinned model, JSON-schema output), **record** the call
   (hashes + token counts only), **validate** the output against the prompt's schema.
7. Schema-valid answers are cached as `{ output, modelId, promptHash }`. Invalid answers are recorded
   but not cached. Provider errors propagate so the Temporal activity retries.

The cache stores the model's answer, not the mapped verdict, so a changed confidence threshold also
applies to cache hits.

## AI reachability (`ai-reachability`)

- `supports()` needs a checkout path, an enabled provider and a package asset.
- Snippet bundle: source files (by extension) that import the package (ecosystem-specific pattern) or
  mention an `advisory.affected[].vulnerableSymbols` term; vendored/build dirs and symlinks are skipped.
  Ranked import+symbol > import > symbol, non-test before test, then path; at most 5 files / 20 KB,
  each file contributing the span around its hits (±8 lines). No matching file → `null` (inconclusive).
- Verdict mapping: `confidence < 0.8`, `unknown`, or `not_affected` without a VEX justification →
  `needs_human`. Every AI-derived verdict has `source: 'ai'`, `modelId`, `promptHash`, `inputHash`.
  Evidence citing files that were not sent is stripped of its file/line.
- Redaction failure or no budget → `needs_human` with `source: 'deterministic'`, `confidence: 0`
  and a note (no AI was involved).

## Release-risk classifier

Returns `{ breaking, areas (sorted, deduped), confidence, source: 'ai', modelId, promptHash }`.
With AI disabled, out of budget, unredactable or empty notes, or malformed output it returns
`{ breaking: bump === 'major', areas: [], confidence: 0, source: 'none' }`, which can never satisfy the
auto-merge policy's confidence threshold. Notes over 20 KB are truncated on a line boundary (and the
model is told so). Unparseable versions count as a major bump.

## Prompts

`src/prompts/<id>.md` + `<id>.schema.json`. `promptVersion` is the file name (`reachability.v1.md`);
`promptHash = sha256(system + canonicalJson(schema))`. A new version is a new pair of files, never an
edit: the version is part of every cache key, so editing in place would serve stale answers.

## Data stored

- `verdict_cache(tenant_id, cache_key, value jsonb)`: RLS (FORCE), app role may SELECT/INSERT/UPDATE.
- `ai_calls`: one row per call or cache hit (`AiCallRecord` fields only). RLS (FORCE), append-only for
  the app role (SELECT/INSERT). No prompt text, source code or raw model text is stored or logged.
