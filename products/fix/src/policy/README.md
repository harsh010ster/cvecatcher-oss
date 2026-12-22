# Auto-merge policy

`defaultAutoMergePolicy` is the `AutoMergePolicy` used by `remediationWorkflow`. It is a pure, synchronous function with no I/O,
so it is safe to call from workflow code. It passes `autoMergePolicyConformance`.

```ts
import { defaultAutoMergePolicy, loadAutoMergePolicy } from '@cvecatcher/fix';
import policyYaml from '…/policy/auto-merge.yaml?raw'; // or read it in an activity

const policy = loadAutoMergePolicy(policyYaml);           // validates; throws AutoMergePolicyError
const decision = defaultAutoMergePolicy({ fix, remediation, ci, policy });
// { merge: false, reasons: ['ci failure', 'no release-risk assessment'] }
```

## Rules (checked in this order, and every failing reason is reported)
1. The remediation must be a PR.
2. **AI-authored changes never merge.** This covers `aiAuthored: true` and any `ai-patch` remediator, whatever the config says.
3. CI must be `success`. `failure` and `timeout` block the merge.
4. The bump must be in `allowedBumps` (default `patch`, `minor`).
5. The target version must have no remaining advisories.
6. When `requireRiskAssessment` is true (the default), a release-risk assessment must exist, and one with `source: 'none'` does not count.
7. The assessment must not report a breaking change.
8. The assessment's confidence must be ≥ `minRiskConfidence` (default 0.8). A NaN confidence or threshold fails this check.

A passing decision returns `reasons: ['all policy checks passed']`.

## `policy/auto-merge.yaml`
The repository default, identical to `DEFAULT_AUTO_MERGE_POLICY`. The loader is strict:
- Missing keys take the defaults, and an empty file gives the defaults.
- Unknown keys, wrong types, `minRiskConfidence` outside [0, 1], duplicate keys and `version` ≠ 1 are rejected,
  so a typo can never loosen the policy without anyone noticing.
- `allowAiAuthored: true` is rejected. The contract types it as the literal `false`.
