# remediationWorkflow

`remediationWorkflow(input: RemediationInput, opts?: RemediationWorkflowOptions): Promise<RemediationResult>`
(Temporal type name `WORKFLOWS.remediation` = `"remediationWorkflow"`, task queue `vc-fix`).

```ts
import { fixWorkflowsPath, createFixActivities } from '@cvecatcher/fix';

await Worker.create({
  taskQueue: TASK_QUEUES.fix,
  workflowsPath: fixWorkflowsPath, // bundle with the repo's .js -> .ts webpack hook (testkit bundleWorkflows)
  // The workflow also calls PlatformActivities (getFinding, transitionFinding, upsertFinding, audit) and
  // NotifyActivities (notifyOwner) on the same queue.
  activities: { ...platformActivities, ...notifyActivities, ...createFixActivities(deps) },
});
await client.workflow.start(WORKFLOWS.remediation, {
  taskQueue: TASK_QUEUES.fix, workflowId: workflowIds.remediation(findingId), args: [{ tenantId, findingId, fix }],
});
```

## Flow
```
FIX_AVAILABLE ─proposeRemediation─┬─ noop ──────────────────────────────────────────────▶ FIXED
                                  ├─ NoRemediatorError ────────────────────────────────▶ (stays FIX_AVAILABLE)
                                  └─ PR ─▶ PR_OPEN ─ wait ciResult(prId) ≤ ciTimeout (else status "timeout")
                                             │  failure + fix.risk.breaking: attemptAiPatch once, wait CI again
                                             ▼
                                      evaluateAutoMerge ─ merge ─▶ mergeRemediation ─▶ AUTO_MERGED
                                             └─ no merge ─▶ AWAITING_REVIEW + notifyOwner ─ wait merged(prId)
```
- **Result.** `AUTO_MERGED`, `AWAITING_REVIEW` (returned once the `merged` signal arrives, or after `reviewTimeout`), `FIXED`
  (noop), or `FIX_AVAILABLE` (no remediator supports the target). Closing an auto-merged or reviewed finding as `FIXED`
  is the next inventory run's job (architecture: "Close"), not this workflow's.
- **AI never merges.** An ai-patched ref is forced to `aiAuthored: true`; the Wave 1 policy refuses it, the activity
  refuses it again, and the workflow overrides any `merge: true` decision for AI-authored refs. `mergeRemediation`
  itself throws the non-retryable `MergeRefusedError` for AI-authored refs.
- **Signals are buffered** per PR id: a `ciResult` that arrives before the workflow starts waiting is kept. After an
  ai-patch is dispatched, results buffered for the pre-patch commit are dropped. A `merged` signal while CI is pending
  means a human took over: the finding goes to `AWAITING_REVIEW` without a notification.
- **Tickets** (`kind: 'ticket'`) have no CI: they are evaluated as CI "timeout", so they always go to review.
- **Failures.** A failing `notifyOwner` is logged and ignored (the dashboard still lists the finding). A failing
  `mergeRemediation` routes the change to review with reason `auto-merge failed: <type>`.
- **Resume.** Started for a finding already in `PR_OPEN` / `AWAITING_REVIEW` (with a remediation), it resumes at the
  matching wait instead of opening another PR. Any other state fails with a non-retryable `InvalidTransitionError`.
- **Queries:** `queries.state`, `queries.finding`. Every transition calls `assertTransition` first.
- **Audit actions:** `remediation.opened`, `remediation.noop`, `remediation.unsupported`, `remediation.ai_patch`
  (actor `ai/ai-patch`), `remediation.awaiting_review`, `pr.auto_merged`, `pr.merged` (actor = the `merged` signal's
  `actorRef` when given).

## Options
| option | default | meaning |
|---|---|---|
| `ciTimeout` | `6 hours` | per CI wait; elapsing yields `{ status: 'timeout' }` |
| `reviewTimeout` | none | stop waiting for `merged` (result is still `AWAITING_REVIEW`) |

## Determinism
`workflows.ts` imports only `@temporalio/workflow`, `@cvecatcher/contracts` (pure modules: `assertTransition`,
`NON_RETRYABLE`, types) and `./options.ts`. No clock reads: `updatedAt` is set by the store's clock in the activity.
`test/workflows/fixtures/remediation-ai-patch.history.json` is a recorded run (red CI → ai-patch → review → merged)
replayed on every test run; regenerate it with `UPDATE_REPLAY_FIXTURES=1` only for an intentional, versioned change.
