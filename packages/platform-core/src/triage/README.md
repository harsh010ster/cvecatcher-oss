# platform-core: finding triage

`PgTriageStore` implements the contracts v0.8 `TriageStore`. It lets people act on a finding: mark it **not affected**
(with an OpenVEX justification), **snooze** it, **accept the risk** until a review date, or **assign** it to a team
and/or a person. Every decision is kept as history. Migration: `migrations/platform_core_0700_triage.sql`.
HTTP routes: `apps/api/src/routes/triage.ts`.

```ts
import { PgTriageStore, applySuppressions } from '@cvecatcher/platform-core'; // after the barrel line is added

const triage = new PgTriageStore(db, findings);           // findings: any FindingRepository (PgFindingRepository in prod)
await triage.suppress(ctx, findingId, { kind: 'not-affected', justification: 'vulnerable_code_not_in_execute_path',
  reason: 'template() is never reached', by: actorRef, at: now });
await triage.suppress(ctx, otherId, { kind: 'snooze', until: '2026-12-15T00:00:00Z', reason: 'vendor patch due', by, at });
await triage.unsuppress(ctx, findingId, by, now);         // not-affected re-opens: NOT_AFFECTED -> NEW
await triage.assign(ctx, findingId, { teamId: 'payments', userId: 'pr_12' }, by, now); // {} = unassign
const events = await triage.history(ctx, findingId, now);

// Findings list / digest (integrator wiring):
const page = await applySuppressions(triage, ctx, findings, now, 'flag');     // adds `suppression` to suppressed ones
const actionable = await applySuppressions(triage, ctx, findings, now, 'exclude');
// After ingest, re-apply not-affected decisions to findings a rescan recreated or re-opened:
await triage.reconcile(ctx, newOrReopenedFindings, now);
```

## Design decisions
- **Keyed on (advisory, package, version, target), not on the finding id** (migration
  `platform_core_1010_triage_version.sql`). The package is `ecosystem (or asset kind):name`; manifest path and owning
  team are left out, so a decision covers every manifest and file of the repo holding that version, and a rescan that
  recreates the finding (re-routed team) keeps it. A version bump is a new question: a decision on yaml@1.0 does not
  hide the advisory on yaml@2.0. Assignments stay keyed on (advisory, package, target). `finding_id` records which
  finding the decision was made on; rows from before 1010 get their version from it (SQL backfill for plaintext
  bodies, `resolveLegacyVersions()` for encrypted ones; '' when the finding is gone: kept as history, covers nothing).
  Re-applying the same open decision through another finding of the key writes no row (the Findings list acts on every
  file of a row); un-suppressing a finding whose key's decision already ended re-opens it if triage had closed it.
- **State goes through the state machine.** The store calls the injected `FindingRepository.transition()`, so `TRANSITIONS`
  applies. not-affected → `NOT_AFFECTED` (refused with `InvalidTransitionError` from PR_OPEN, AUTO_MERGED or FIXED,
  before anything is written). Ending or replacing a not-affected decision → `NEW`. The verdict written is
  `{ verdict: 'not_affected', source: 'human', analyzer: 'triage', justification, actorRef }`, so Comply's OpenVEX and
  CycloneDX builders publish the justification. Evidence is left empty on purpose: the free-text `reason` must never
  reach an `impact_statement` that goes to VEX consumers. If the transition fails after the row was written, the row is
  removed again and the previous decision restored.
- **Time-boxed kinds.** `snooze` and `accepted-risk` both require `until` in the future. A snooze ends at `until`; an
  accepted risk ends at its review date. After that the finding reappears and `history()` shows an `expired` event.
  `not-affected` never expires; it takes a justification and no `until`.
- **One open decision per key** (a partial unique index). A new decision replaces the open one (`ended_reason = 'replaced'`).
  `unsuppress` ends it (`'unsuppressed'`). Rows are never deleted, which gives the history. Assignments are
  append-only: the latest row is the current assignment, and an empty assignee clears it. A `seq` identity column
  orders events with the same timestamp.
- **No dependency on the findings table.** The store reads findings only through the repository, so it works with any
  `FindingRepository`. `suppressionsFor(findings)` / `assignmentsFor(findings)` need one query for a whole page of
  loaded findings. The contract's `suppressions(ids)` loads each finding first.
- **RLS and personal data.** Both tables have RLS (ENABLE + FORCE, `tenant_isolation`) and are granted to `vc_app`. `by`,
  `userId` and `actorRef` are personal_refs ids. The `reason` is stored but never logged or audited (the audit records
  `hasReason`), and never put into VEX output.

## Field encryption
`finding_suppressions.reason` (free text written by a person) is stored as `reason_enc` (AAD
`finding_suppressions|reason|<id>`) when a KMS is configured on the Db. `package_key` stays plaintext: it is a public
package name used by the unique "one open decision per key" index (see the WP-119 PR, open questions).
