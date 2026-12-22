# platform-core / erasure

Self-service deletion with a signed receipt, the deletion ledger, proof of access, and data export.
Customer-facing description: [docs/trust](../../../../docs/trust/README.md).

```ts
import { DataRightsService, ErasureEngine, PgErasureRequestStore, PgReceiptStore, Ed25519ReceiptSigner,
  PgDeletionLedger, FileDeletionLedger, TeeDeletionLedger, SubjectHasher, PgAccessLog, AccessLoggingGitHostClient,
  PgDisconnectedSources } from '@cvecatcher/platform-core'; // once the barrel exports ./erasure (see the PR)

const engine = new ErasureEngine({ db, logger, workflows: new TemporalWorkflowEraser(temporalErasureApi(client)), keyCaches: [kms] });
const rights = new DataRightsService({
  db, engine, logger, notifier,
  requests: new PgErasureRequestStore(db), receipts: new PgReceiptStore(db),
  signer: new Ed25519ReceiptSigner(env.VC_RECEIPT_SIGNING_KEY),            // PKCS#8 PEM; publish signer.publicKeyPem()
  ledger: new TeeDeletionLedger([new PgDeletionLedger(db), new FileDeletionLedger('/ledger/deletions.jsonl')]),
  hasher: new SubjectHasher(env.VC_ERASURE_PEPPER),
  accounts, accountDeps: { personalRefs, actorHash },
});
await rights.requestWorkspaceDeletion({ tenantId, requestedBy: actorRef, notifyUserId: userId }); // 7-day undo window
await rights.runDue();          // worker, hourly
await rights.reapplyLedger();   // after ANY database restore, before serving traffic
```

## Design
- **One list of stores.** `WORKSPACE_ERASURE_PLAN` (plan.ts) classifies every table: `delete`, `retain` (with reason and
  period, printed in the receipt) or `none` (no workspace data). `test/erasure/coverage.test.ts` applies every
  package's migrations and fails when a table with a `tenant_id` column, a contracts `TABLE_OWNERS` entry, or any
  other table is not classified. Export and verification read the same list. Tables of features not installed
  (telemetry before WP-106) are skipped as `absent`.
- **Order.** Stop Temporal work (schedules deleted, running workflows terminated) -> one transaction deleting every
  `delete` table except `tenant_keys` -> delete workflow histories -> delete `tenant_keys` (crypto-shredding), clear
  key caches, optional external key hook -> verify nothing is left (else `ErasureVerificationError`, the request is
  marked failed and retried by the next sweep, max 10 attempts).
- **Privileges.** The run uses `Db.admin` (owner) with `app.tenant_id` set inside the transaction, so FORCE RLS still
  scopes each statement to the one workspace; vc_app lacks DELETE on several tables (audit-adjacent, keys) by design.
- **Retained:** `audit_log` (immutable, pseudonymous actor ids whose mapping in `personal_refs` is deleted). Listed
  with row counts in the receipt.
- **Requests** (`erasure_requests`, global): one open request per subject (unique index on the subject hash), undo
  only while `now < execute_after`, claim by compare-and-set, ids cleared on completion.
- **Receipts:** Ed25519 over `canonicalJson(body)`; key id = first 16 hex of sha256(public PEM). Stored with a
  download token (sha256 only), kept 400 days. `tools/trust/verify-receipt.mjs` verifies without our code.
- **Ledger:** HMAC-SHA256(pepper, `kind:id`) + time only. The database copy is restored along with backups, so
  production also appends to a `FileDeletionLedger` outside the backups; `TeeDeletionLedger` writes both and reads the
  union. `reapplyLedger` finds tenant ids in `tenants`, `tenant_keys`, `targets`, `findings`, `memberships`,
  `git_connections` and users with an email, and erases those in the ledger again (no new receipt).
- **Account deletion:** sessions, email stores (by user id and address hash), product events/feedback by actor hash,
  `personal_refs` in each workspace, then `AccountsStore.eraseUser`. Public scans are NOT in the product
  database: `deps.publicScans` (`PgPublicScanEraser` over the free scan's own Db) deletes `public_scans`,
  `public_scan_news`, `public_scan_followups`, `public_contact` rows for the address and its mailer's opt-out/bounce
  rows (`public_scan.email_*`); without it the receipt line is `public_scans: not-configured` (receipt status added in
  WP-141), never a claimed deletion. The API refuses while others are in a workspace the person owns alone; a workspace
  the person is alone in is deleted with the account (apps/api data-rights routes).
- **Access log:** `AccessLoggingGitHostClient` wraps a `GitHostClient` per purpose and enforces `ACCESS_POLICY`
  (inventory: dependency files; ownership: CODEOWNERS; fix: dependency files + whole-tree checkout). The
  dependency-file predicate is injected (`isDependencyFile` from packages/inventory). Out-of-policy reads return null /
  throw `AccessDeniedError` and are logged `denied`; `mode: 'record'` logs without refusing (migration aid).
- **Disconnected sources:** `PgDisconnectedSources` records a removed connection with its target ids; `due()` lists
  across workspaces through the `disconnected_sources_due` SECURITY DEFINER function (ids and times only);
  `deleteData` removes the targets' findings, triage, coverage, SBOMs and targets, skipping targets that are active
  again. Default retention 30 days, configurable per instance.
- **Logs** carry ids, counts and table names only.
