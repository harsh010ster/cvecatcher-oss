/**
 * Auto-merge policy: a pure function of (fix, remediation, CI result, policy config).
 * Same input -> same decision and same reasons in the same order. No I/O, workflow-safe.
 */
import type { AutoMergeDecision, AutoMergeInput, AutoMergePolicy, AutoMergePolicyConfig, Bump } from '@cvecatcher/contracts';

export const DEFAULT_AUTO_MERGE_POLICY: Readonly<AutoMergePolicyConfig> = Object.freeze({
  allowedBumps: ['patch', 'minor'] as Bump[],
  minRiskConfidence: 0.8,
  requireRiskAssessment: true,
  allowAiAuthored: false,
});

export const PASS_REASON = 'all policy checks passed';

/**
 * The default (and only) auto-merge policy. Checks, in fixed order:
 * remediation kind, AI authorship, CI, bump level, remaining advisories, risk assessment presence,
 * breaking change, risk confidence.
 * AI authorship blocks merging regardless of `policy.allowAiAuthored` (defence in depth).
 */
export const defaultAutoMergePolicy: AutoMergePolicy = (i: AutoMergeInput): AutoMergeDecision => {
  const reasons: string[] = [];
  const p = i.policy;

  if (i.remediation.kind !== 'pr') reasons.push(`remediation is a ${i.remediation.kind}, not a pull request`);
  if (i.remediation.aiAuthored || i.remediation.remediator === 'ai-patch') reasons.push('ai-authored change requires human review');

  if (i.ci.status !== 'success') reasons.push(`ci ${i.ci.status}`);

  if (!p.allowedBumps.includes(i.fix.bump)) reasons.push(`${i.fix.bump} bump not allowed by policy`);
  if (i.fix.remainingAdvisories.length > 0) {
    reasons.push(`target version still has known advisories: ${[...i.fix.remainingAdvisories].sort().join(', ')}`);
  }

  const risk = i.fix.risk;
  const assessed = !!risk && risk.source !== 'none';
  if (p.requireRiskAssessment && !assessed) reasons.push('no release-risk assessment');
  if (risk?.breaking) reasons.push('release notes indicate a breaking change');
  if (risk && assessed) {
    const threshold = Number.isFinite(p.minRiskConfidence) ? p.minRiskConfidence : 1;
    if (!(risk.confidence >= threshold)) reasons.push(`risk confidence ${risk.confidence} below threshold ${threshold}`);
  }

  return reasons.length === 0 ? { merge: true, reasons: [PASS_REASON] } : { merge: false, reasons };
};
