# platform-core / governance

GDPR and audit foundations: a log scrubber, a tamper-evident audit trail, and erasable pseudonymous references to people.
Migration: `migrations/platform_core_0300_governance.sql` (`audit_log`, `personal_refs`, both RLS FORCE).

## Usage

```ts
import { JsonLogger, PgAuditLog, PgPersonalRefStore, ProductionLogScrubber } from '@cvecatcher/platform-core';

const logger = new JsonLogger({ service: 'worker' }, new ProductionLogScrubber());
const audit = new PgAuditLog(db, { logger });
const people = new PgPersonalRefStore(db, { kms, pepper: await loadPepper(), logger });

const who = await people.ref(tenantId, 'github', 'octocat');      // "pr_9f…" (no personal data)
await audit.append({ tenantId, actor: { type: 'human', ref: who }, action: 'finding.transition',
  subject: { type: 'finding', id: findingId }, data: { to: 'NOT_AFFECTED' } });
await audit.verify(tenantId);                                       // { ok: true }
await people.erase(tenantId, who);                                  // GDPR erasure; the audit chain still verifies
```

## ProductionLogScrubber
- A superset of `BasicLogScrubber` (its keys and patterns are reused). It adds:
  - PEM private keys, JWTs, credentials in URLs (`scheme://user:pass@`), secrets in query strings, `Authorization`/`Bearer` values and `password=`-style pairs.
  - Vendor tokens: AWS key ids, GitHub fine-grained PATs, Slack webhooks, Google, Stripe, npm, GitLab and `sk-` keys.
  - Long high-entropy tokens.
- Sensitive keys are matched after normalisation (`apiKey`, `API_KEY` and `x-api-key` are all the same key). Suffix rules also apply (`githubToken`, `userEmail`, `dbPassword`, `fileContent`).
- High-entropy rule: a token of at least 24 chars from `[A-Za-z0-9+/=_-]` is redacted when it mixes letters and digits and has Shannon entropy ≥ 3.5 bits/char. The rule has exceptions:
  - Hex ids (hashes, commit SHAs, UUIDs, `pr_…`) are kept for correlation.
  - Paths made of ordinary segments (`repos/acme/widget/pulls/12`) are kept.
  - Trade-off: a secret that is pure hex is not caught by this rule. It is still caught by the key-name and `key=value` rules.
- It never throws. It handles cycles (`[Circular]`), depth (> 12 levels becomes `[MaxDepth]`), more than 200 entries, throwing getters and Proxies, `Error` (name, message, code and cause only; **no stack**), `Map`, `Set`, `Date`, `bigint` and binary data.
- Strings are bounded before matching and truncated to 4096 chars.

## PgAuditLog
- `hash = auditHash(prevHash, event without hash/prevHash)` from `@cvecatcher/contracts/fakes`. For identical inputs and clock it produces byte-identical events to `InMemoryAuditLog`, and a test checks this.
- `data` is normalised through JSON before hashing (`undefined` is dropped and `Date` becomes an ISO string). `at` is a millisecond ISO timestamp. Both round-trip through JSONB/TIMESTAMPTZ unchanged, so `verify()` recomputes the same hashes.
- `seq` is assigned per tenant, gap-free, inside the insert transaction, under `pg_advisory_xact_lock(hashtext(tenant_id))`.
- `verify()` walks the chain in pages of 1000. It reports the first seq where `prevHash`/`hash` is wrong or a row is missing.
- Append-only, enforced three ways:
  - `vc_app` has only `SELECT, INSERT`.
  - A trigger rejects `UPDATE` for every role.
  - RLS stops writes into another tenant's chain.

  `DELETE` stays possible for the owner/admin, for retention purges of exported prefixes.
- Truncating the tail of the chain cannot be detected from the table alone. The periodic WORM export (architecture: "exported to WORM object storage") is the anchor for that.
- By default, human actors must be `PersonalRefStore` ids (`pr_…`). Pass `requirePersonalRefForHumans: false` to opt out.

## PgPersonalRefStore
- `external_id_ciphertext = Kms.encrypt(tenant, externalId, "personal-ref")`.
- `lookup_hash = HMAC-SHA256(pepper, tenantId|provider|externalId)`. The pepper (at least 16 bytes) is injected through the constructor. Load it from the secret store: without it the table cannot be linked back to people. Rotating the pepper orphans existing lookups, so `ref()` then mints new ids.
- Ref ids are `pr_` + 128 random bits and carry no information about the person.
- `ref()` is idempotent, including under concurrency (`ON CONFLICT … DO NOTHING` on the partial unique index).
- `erase()` nulls the ciphertext and lookup hash and sets `erased_at`. The first erasure time is kept, and erasing an unknown id is a no-op.
  - The ref id stays as a tombstone. Audit events keep it, it no longer resolves, and a later `ref()` for the same person mints a new id.
  - A CHECK constraint keeps erasure all-or-nothing and irreversible. `vc_app` may UPDATE only those three columns and can never DELETE.
- `resolve()` access should be audited by the caller (contract).
