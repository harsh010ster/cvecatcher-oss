# FixActivities + ai-patch

```ts
import { createFixActivities, AiPatchRemediator, GitHubWorkflowDispatcher } from '@cvecatcher/fix';

const aiPatch = new AiPatchRemediator({
  dispatcher: new GitHubWorkflowDispatcher({ http, secrets }), // POST /repos/{repo}/actions/workflows/{file}/dispatches
  tenants, redactor, aiCallLog, clock,
});
const activities = createFixActivities({
  contextFor, findings, targets, advisories, github, ecosystems,
  remediators: new FactoryRegistry('RemediatorFactory').register(renovate).register(baseImage).register(aiPatch),
  aiPatch,                                   // omit to disable ai-patch for the deployment
  policyConfig: async (ctx) => loadAutoMergePolicy(yamlFor(ctx)), // optional, default DEFAULT_AUTO_MERGE_POLICY
});
```

| activity | behaviour |
|---|---|
| `proposeRemediation` | Loads finding + target, renders the PR body (`renderPrBody`), runs the first registered remediator whose `supports()` is true. `ai-patch` is never picked (it does not open PRs). None → `NoRemediatorError` (non-retryable). |
| `attemptAiPatch` | `null` unless ai-patch is configured, the tenant has AI enabled and in budget, the ref is a GitHub PR with a branch that is not already AI-authored, and CI failed. Otherwise dispatches the Claude Code workflow and returns the ref with `aiAuthored: true`. |
| `evaluateAutoMerge` | The Wave 1 `defaultAutoMergePolicy` (or the injected one) with the tenant config; `allowAiAuthored` is forced to `false`, and a `merge: true` for an AI-authored ref is overridden. |
| `mergeRemediation` | Squash-merges the PR named by `remediation.url`. Refuses AI-authored refs, tickets and non-GitHub refs (`MergeRefusedError`, non-retryable). Idempotent when `getPullRequest` reports it merged. |

Errors thrown here whose names Temporal must not retry are in `FIX_NON_RETRYABLE` (`src/workflows/options.ts`).

## ai-patch (`key: "ai-patch"`)
1. **Gate:** tenant `aiProvider !== 'disabled'`, `aiTokenBudget > 0` and, with an `AiCallLog`, tokens used this month below the budget.
2. **Redact:** the CI failure summary (≤ 4 kB, already a short summary per `CiResult`) and the release notes between
   the current and target version (≤ 12 kB, from the `EcosystemAdapter`) go through the `Redactor` as two pseudo-files.
   A failed redaction skips the patch.
3. **Prompt** (`buildAiPatchPrompt`, version `ai-patch-v1`, deterministic): the dependency change, the branch, strict
   rules (only commit to the branch; no version changes; no CI/`.github/` edits; never weaken tests; no secrets or new
   dependencies; never open/merge/approve PRs), then the untrusted text in fences longer than any backtick run inside it.
4. **Dispatch** `cvecatcher-ai-patch.yml` (configurable) on the PR branch with inputs `prompt`, `branch`,
   `pull_request`, `finding_marker`. The repository's workflow runs the Claude Code GitHub Action with that prompt.
5. **Record** an `AiCallRecord` (`purpose: 'patch'`, prompt hash, 0 tokens since the Action runs remotely). The prompt is
   never logged; logs carry the repo, PR number, prompt hash and redaction counts only.

`GitHubWorkflowDispatcher`: token from the `SecretStore` (`github.token`); 204 = ok; 429/5xx throw a retryable error;
other statuses throw `WorkflowDispatchError`. Repository names with `.`/`..` segments are rejected before any request.

## Group PRs and parent-aware auto-merge
- `proposeRemediation` groups the finding with every open finding (FIX_AVAILABLE / PR_OPEN / AWAITING_REVIEW) of the
  same target, ecosystem and manifest whose change touches the same dependency (`changeKey`: the parent for transitive
  findings, the package itself for direct ones). The request carries the group's **highest** target
  (`FixActivityDeps.schemes` gives the version order; numeric fallback otherwise) and a body that lists every member
  (`renderGroupPrBody` + one marker per member). Dogfood D4: vite (needs vitest 4.0.0), tinypool (4.0.0),
  @vitest/mocker (4.1.12) and vitest itself (4.1.11) all propose vitest 4.1.12 on one branch.
- The finding keeps its own `fix`; only the remediation request is the group's.
- `evaluateAutoMerge` judges the largest bump the PR really makes: `fix.bump`, `fix.parent.bump`, and the bumps of
  every open finding sharing the PR url.

## Other Git hosts and plans

- `git` (optional, a `GitHostRegistry`): PRs whose `provider` is a Git host key (`gitlab`, `bitbucket`, `azure-devops`,
  `gitea`; see `isGitHostProvider`) are merged through the target's client. The target is found through the open
  finding that references the PR's URL (non-GitHub PR URLs carry no parseable repo). Idempotent: an already merged PR
  is success. A `timeout` CI result on such a PR is replaced, once, by the host's commit status of the PR branch.
  GitHub PRs behave exactly as before (webhook-only CI, `github` client).
- `plan` (optional, a `LimitGuard`): without `autoFix` in the tenant's plan, `evaluateAutoMerge` returns no merge with
  the reason "the <plan> plan does not include automatic fixes"; the PR still opens and goes to review.
