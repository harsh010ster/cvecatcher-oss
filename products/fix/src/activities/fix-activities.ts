/**
 * FixActivities: the side effects of remediationWorkflow. Inputs/outputs are JSON (tenant id, finding id, refs);
 * the TenantContext is rebuilt per call through the injected ActivityContextFactory.
 */
import {
  FindingNotFoundError,
  type ActivityContextFactory,
  type AdvisoryStore,
  type AutoMergeDecision,
  type AutoMergePolicy,
  type AutoMergePolicyConfig,
  type CiResult,
  type Ecosystem,
  type EcosystemAdapter,
  type FactoryRegistry,
  type Bump,
  type Finding,
  type FindingRepository,
  type FindingState,
  type FixCandidate,
  type GitHostRegistry,
  type GitHubClient,
  type LimitGuard,
  type Target,
  type RemediationOutcome,
  type RemediationRef,
  type RemediationRequest,
  type Remediator,
  type RemediatorKey,
  type TargetRepository,
  type TenantContext,
  type TenantId,
  type VersionScheme,
} from '@cvecatcher/contracts';
import type { FixActivities } from '@cvecatcher/contracts/temporal';
import { DEFAULT_AUTO_MERGE_POLICY, defaultAutoMergePolicy } from '../policy/index.js';
import { findingMarker, remediationChange, renderGroupPrBody, renderPrBody } from '../remediators/index.js';
import { repoFromPrUrl, type AiPatchRemediator } from './ai-patch.js';

// ---------------------------------------------------------------- errors (names listed in FIX_NON_RETRYABLE)
/** No registered remediator supports this finding/target: the workflow leaves it at FIX_AVAILABLE. */
export class NoRemediatorError extends Error {
  constructor(readonly findingId: string) {
    super(`No remediator supports finding ${findingId}`);
    this.name = 'NoRemediatorError';
  }
}
/** Merge refused by a hard rule (AI-authored, not a GitHub PR). Never retried. */
export class MergeRefusedError extends Error {
  constructor(reason: string) {
    super(`Merge refused: ${reason}`);
    this.name = 'MergeRefusedError';
  }
}
export class TargetNotFoundError extends Error {
  constructor(readonly targetId: string) {
    super(`Target not found: ${targetId}`);
    this.name = 'TargetNotFoundError';
  }
}

// ---------------------------------------------------------------- deps
export interface FixActivityDeps {
  contextFor: ActivityContextFactory;
  findings: FindingRepository;
  targets: TargetRepository;
  /** For the PR body (advisory links, CVSS, KEV). */
  advisories: Pick<AdvisoryStore, 'get' | 'findByAlias'>;
  /** Remediators tried in registration order; the first that supports the request proposes. "ai-patch" is never picked here. */
  remediators: FactoryRegistry<RemediatorKey, Remediator>;
  github: GitHubClient;
  /**
   * Git hosts other than GitHub. Pull requests whose `provider` is a Git host key (gitlab, bitbucket,
   * azure-devops, gitea) are merged, read and CI-checked through the target's client. GitHub PRs keep using `github`.
   */
  git?: Pick<GitHostRegistry, 'forTarget'>;
  /** The tenant's plan. Without `autoFix` no change is merged automatically (it goes to review). Absent = no gate. */
  plan?: Pick<LimitGuard, 'limits'>;
  /** Absent = ai-patch disabled for this deployment (attemptAiPatch returns null). */
  aiPatch?: AiPatchRemediator;
  /** Release notes for the ai-patch prompt. Absent = the prompt carries none. */
  ecosystems?: FactoryRegistry<Ecosystem, EcosystemAdapter>;
  /** Default: the Wave 1 defaultAutoMergePolicy. */
  policy?: AutoMergePolicy;
  /** Per-tenant policy config (e.g. loaded from policy/auto-merge.yaml). Default DEFAULT_AUTO_MERGE_POLICY. */
  policyConfig?: (ctx: TenantContext) => Promise<AutoMergePolicyConfig>;
  /**
   * Version order per ecosystem (packages/matching), used to pick a group's highest target. Absent or unknown
   * ecosystem: a numeric dotted comparison (sufficient for npm/Maven release versions).
   */
  schemes?: FactoryRegistry<Ecosystem, VersionScheme> | readonly VersionScheme[];
}

// ---------------------------------------------------------------- grouping

/** Findings whose remediation is still open; a group PR is shared among them. */
const OPEN_STATES: FindingState[] = ['FIX_AVAILABLE', 'PR_OPEN', 'AWAITING_REVIEW'];
const MAX_GROUP_SCAN = 5_000;
const BUMP_RANK: Record<Bump, number> = { patch: 0, minor: 1, major: 2 };
export const maxBump = (bs: Bump[]): Bump => bs.reduce<Bump>((m, b) => (BUMP_RANK[b] > BUMP_RANK[m] ? b : m), 'patch');

const isSchemeList = (x: FactoryRegistry<Ecosystem, VersionScheme> | readonly VersionScheme[]): x is readonly VersionScheme[] => Array.isArray(x);

/** Numeric dotted comparison with a lexical tie-break (fallback when no VersionScheme is injected). */
export function naiveCompare(a: string, b: string): number {
  const pa = a.split(/[^0-9]+/).filter(Boolean).map(Number);
  const pb = b.split(/[^0-9]+/).filter(Boolean).map(Number);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  return a < b ? -1 : a > b ? 1 : 0;
}

export interface ChangeKey {
  /** Dependency the PR changes. */
  name: string;
  from: string;
  version: string;
  bump: Bump;
}

/** The shared change of a finding's remediation, or null when it cannot be shared (relocations). */
export function changeKey(finding: Finding, fix: FixCandidate): ChangeKey | null {
  const c = remediationChange({ finding, fix });
  if (c.kind === 'replacement') return null;
  if (c.kind === 'parent') return { name: c.name, from: c.from, version: c.version, bump: fix.parent!.bump };
  return { name: c.name, from: fix.currentVersion, version: c.version, bump: fix.bump };
}

/** Same repo, ecosystem and manifest, and the same dependency to change. */
function sameGroup(a: Finding, b: Finding, ka: ChangeKey, kb: ChangeKey): boolean {
  return (
    a.asset.location.targetId === b.asset.location.targetId &&
    a.asset.ecosystem === b.asset.ecosystem &&
    (a.asset.location.manifestPath ?? '') === (b.asset.location.manifestPath ?? '') &&
    ka.name === kb.name
  );
}

/** `fix` with its change moved to `version` (the group's highest target). */
export function withGroupTarget(finding: Finding, fix: FixCandidate, version: string, bump: Bump): FixCandidate {
  const c = remediationChange({ finding, fix });
  if (c.kind === 'parent' && fix.parent) return { ...fix, parent: { ...fix.parent, targetVersion: version, bump } };
  if (c.kind === 'upgrade') return { ...fix, targetVersion: version, bump };
  return fix;
}

/**
 * Git hosts other than GitHub whose PRs are merged and CI-checked through GitHostRegistry (contracts v0.9:
 * RemediationRef.provider is any GitProviderKey; the remediators set it from the target, WP-103).
 */
const GIT_HOST_PROVIDERS: ReadonlySet<string> = new Set(['gitlab', 'bitbucket', 'azure-devops', 'gitea']);
export const isGitHostProvider = (p: string): boolean => GIT_HOST_PROVIDERS.has(p);

// ---------------------------------------------------------------- factory
export function createFixActivities(deps: FixActivityDeps): FixActivities {
  const policy = deps.policy ?? defaultAutoMergePolicy;

  const load = async (tenantId: TenantId, findingId: string) => {
    const ctx = await deps.contextFor(tenantId);
    const finding = await deps.findings.get(ctx, findingId);
    if (!finding) throw new FindingNotFoundError(findingId);
    const target = await deps.targets.get(ctx, finding.asset.location.targetId);
    if (!target) throw new TargetNotFoundError(finding.asset.location.targetId);
    return { ctx, finding, target };
  };

  const advisoryOf = async (finding: Finding) =>
    (await deps.advisories.get(finding.advisoryId)) ?? (await deps.advisories.findByAlias(finding.advisoryId));

  const prContext = async (finding: Finding, fix: FixCandidate): Promise<string> => {
    const advisory = await advisoryOf(finding);
    if (advisory) return renderPrBody(finding, fix, advisory);
    return `### Security fix: ${finding.advisoryId}\n\nUpgrade \`${finding.asset.name}\` ${fix.currentVersion} → ${fix.targetVersion} (${fix.bump}).\n`;
  };

  const compareFor = (finding: Finding) => {
    const eco = finding.asset.ecosystem;
    const all = deps.schemes;
    let scheme: VersionScheme | undefined;
    if (all && eco) {
      if (isSchemeList(all)) scheme = all.find((x) => x.ecosystem === eco);
      else if (all.has(eco)) scheme = all.get(eco);
    }
    return (a: string, b: string) => {
      try {
        return scheme ? scheme.compare(a, b) : naiveCompare(a, b);
      } catch {
        return naiveCompare(a, b);
      }
    };
  };

  /** Open findings (with a fix) of the tenant, bounded. */
  const openFindings = async (ctx: TenantContext): Promise<Finding[]> => {
    const out: Finding[] = [];
    let cursor: string | null = null;
    do {
      const page: { items: Finding[]; cursor: string | null } = await deps.findings.listByState(ctx, OPEN_STATES, { limit: 500, ...(cursor ? { cursor } : {}) });
      out.push(...page.items);
      cursor = page.cursor;
    } while (cursor && out.length < MAX_GROUP_SCAN);
    return out;
  };

  /**
   * Findings fixed by the same change (vite, tinypool and @vitest/mocker all fixed by bumping vitest) share one
   * PR: the group's highest target wins, and the PR body lists every member. Each member's run builds the same config.
   */
  const groupFor = async (ctx: TenantContext, finding: Finding, fix: FixCandidate) => {
    const key = changeKey(finding, fix);
    if (!key) return { fix, members: [{ finding, fix }] };
    const members = new Map<string, { finding: Finding; fix: FixCandidate; key: ChangeKey }>([[finding.id, { finding, fix, key }]]);
    for (const f of await openFindings(ctx)) {
      if (f.id === finding.id || !f.fix || f.tenantId !== finding.tenantId) continue;
      const k = changeKey(f, f.fix);
      if (k && sameGroup(finding, f, key, k)) members.set(f.id, { finding: f, fix: f.fix, key: k });
    }
    if (members.size === 1) return { fix, members: [{ finding, fix }] };
    const cmp = compareFor(finding);
    const all = [...members.values()].sort((a, b) => cmp(a.key.version, b.key.version) || (a.finding.id < b.finding.id ? -1 : 1));
    const top = all[all.length - 1]!;
    const version = top.key.version;
    // Members share the parent's current version (same manifest), so the top member's bump is the group's.
    const bump = top.key.from === key.from ? top.key.bump : maxBump([top.key.bump, key.bump]);
    return {
      fix: withGroupTarget(finding, fix, version, bump),
      members: all.map((m) => ({ finding: m.finding, fix: withGroupTarget(m.finding, m.fix, version, bump) })),
      change: { name: key.name, from: key.from, to: version, bump },
    };
  };

  const releaseNotes = async (ctx: TenantContext, finding: Finding, fix: FixCandidate): Promise<string> => {
    const eco = finding.asset.ecosystem;
    if (!eco || !deps.ecosystems?.has(eco)) return '';
    try {
      return await deps.ecosystems.get(eco).releaseNotes(finding.asset.name, fix.currentVersion, fix.targetVersion);
    } catch (err) {
      ctx.logger.warn('release notes unavailable for ai-patch', { finding_id: finding.id, error: err instanceof Error ? err.name : 'unknown' });
      return '';
    }
  };

  /** The repo target of an open finding whose remediation is this PR (non-GitHub refs carry no repo in their URL form). */
  const targetOfRemediation = async (ctx: TenantContext, remediation: RemediationRef): Promise<Target | null> => {
    for (const f of await openFindings(ctx)) {
      if (f.remediation?.url !== remediation.url) continue;
      const t = await deps.targets.get(ctx, f.asset.location.targetId);
      if (t) return t;
    }
    return null;
  };

  /**
   * CI that never signalled (host without CI webhooks, a missed delivery): ask the host for the PR branch's combined
   * commit status once. Only for non-GitHub PRs; GitHub keeps its webhook-only behaviour.
   */
  const ciFromHost = async (ctx: TenantContext, remediation: RemediationRef, ci: CiResult): Promise<CiResult> => {
    if (ci.status !== 'timeout' || remediation.kind !== 'pr' || remediation.provider === 'github' || !remediation.branch || !deps.git) return ci;
    try {
      const target = await targetOfRemediation(ctx, remediation);
      const client = target ? deps.git.forTarget(target) : null;
      if (!target || !client?.commitStatus) return ci;
      const status = await client.commitStatus(ctx, target.ref, remediation.branch);
      if (status.state !== 'success' && status.state !== 'failure') return ci;
      const failed = status.checks.filter((c) => c.state === 'failure').map((c) => c.name).sort();
      ctx.logger.info('ci result read from the git host', { pr_id: remediation.id, state: status.state, checks: status.checks.length });
      return { status: status.state, ...(failed.length ? { summary: `failed: ${failed.join(', ')}`.slice(0, 200) } : {}) };
    } catch (err) {
      ctx.logger.warn('ci status unavailable from the git host', { pr_id: remediation.id, error: err instanceof Error ? err.name : 'unknown' });
      return ci;
    }
  };

  return {
    async proposeRemediation(tenantId: TenantId, findingId: string, fix: FixCandidate): Promise<RemediationOutcome> {
      const { ctx, finding, target } = await load(tenantId, findingId);
      const probe: RemediationRequest = { ctx, finding, target, fix, context: '' };
      const remediator = deps.remediators.list().find((r) => r.key !== 'ai-patch' && r.supports(probe));
      if (!remediator) throw new NoRemediatorError(findingId);

      const group = await groupFor(ctx, finding, fix);
      let context: string;
      if (group.members.length > 1 && 'change' in group && group.change) {
        const members = await Promise.all(group.members.map(async (m) => ({ ...m, advisory: await advisoryOf(m.finding) })));
        const markers = members.map((m) => findingMarker(m.finding.id)).join('\n');
        context = `${renderGroupPrBody(group.change, members)}\n${markers}`;
      } else {
        context = await prContext(finding, fix);
      }
      const req: RemediationRequest = { ctx, finding, target, fix: group.fix, context };
      const outcome = await remediator.propose(req);
      ctx.logger.info('remediation proposed', {
        finding_id: findingId,
        remediator: remediator.key,
        outcome: outcome.kind,
        group_size: group.members.length,
        ...(outcome.kind === 'noop' ? {} : { pr_id: outcome.id }),
      });
      return outcome;
    },

    async attemptAiPatch(tenantId: TenantId, findingId: string, remediation: RemediationRef, ci: CiResult): Promise<RemediationRef | null> {
      if (!deps.aiPatch) return null;
      const { ctx, finding, target } = await load(tenantId, findingId);
      const fix = finding.fix;
      if (!fix) {
        ctx.logger.warn('ai-patch skipped: finding has no fix candidate', { finding_id: findingId });
        return null;
      }
      const res = await deps.aiPatch.attempt({
        ctx, finding, target, fix, context: '', remediation, ci, releaseNotes: await releaseNotes(ctx, finding, fix),
      });
      return res.patched ? res.remediation : null;
    },

    async evaluateAutoMerge(tenantId: TenantId, fix: FixCandidate, remediation: RemediationRef, ciIn: CiResult): Promise<AutoMergeDecision> {
      const ctx = await deps.contextFor(tenantId);
      if (deps.plan) {
        const limits = await deps.plan.limits(tenantId);
        if (!limits.autoFix) return { merge: false, reasons: ['automatic fixes are switched off for this workspace'] };
      }
      const ci = await ciFromHost(ctx, remediation, ciIn);
      const config = deps.policyConfig ? await deps.policyConfig(ctx) : DEFAULT_AUTO_MERGE_POLICY;
      // The PR changes the parent and may be shared by a group: judge the largest bump it actually makes.
      const bumps: Bump[] = [fix.bump, ...(fix.parent ? [fix.parent.bump] : [])];
      if (remediation.kind === 'pr') {
        for (const f of await openFindings(ctx)) {
          if (f.remediation?.url === remediation.url && f.fix) bumps.push(f.fix.bump, ...(f.fix.parent ? [f.fix.parent.bump] : []));
        }
      }
      const effective: FixCandidate = { ...fix, bump: maxBump(bumps) };
      const decision = policy({ fix: effective, remediation, ci, policy: { ...config, allowedBumps: [...config.allowedBumps], allowAiAuthored: false } });
      // Defence in depth: whatever policy is injected, AI-authored changes never merge automatically.
      if (decision.merge && (remediation.aiAuthored || remediation.remediator === 'ai-patch')) {
        return { merge: false, reasons: ['ai-authored change requires human review'] };
      }
      return decision;
    },

    async mergeRemediation(tenantId: TenantId, remediation: RemediationRef): Promise<void> {
      if (remediation.aiAuthored || remediation.remediator === 'ai-patch') throw new MergeRefusedError('ai-authored change requires human review');
      if (remediation.kind === 'pr' && remediation.provider !== 'github' && isGitHostProvider(remediation.provider) && deps.git) {
        const ctx = await deps.contextFor(tenantId);
        const target = await targetOfRemediation(ctx, remediation);
        if (!target) throw new MergeRefusedError('no open finding references this pull request');
        const client = deps.git.forTarget(target);
        const number = Number(remediation.id);
        if (!client.mergePullRequest || !Number.isInteger(number) || number <= 0) throw new MergeRefusedError(`${remediation.provider} pull request cannot be merged`);
        const current = client.getPullRequest ? await client.getPullRequest(ctx, target.ref, number) : null;
        if (current?.merged) return;
        await client.mergePullRequest(ctx, target.ref, number, 'squash');
        ctx.logger.info('remediation merged', { target_id: target.id, provider: remediation.provider, pull_request: number });
        return;
      }
      if (remediation.kind !== 'pr' || remediation.provider !== 'github') throw new MergeRefusedError(`${remediation.provider} ${remediation.kind} cannot be merged`);
      const pr = repoFromPrUrl(remediation.url);
      if (!pr) throw new MergeRefusedError('unrecognised pull request url');
      const ctx = await deps.contextFor(tenantId);
      // Idempotent on retry: a PR that is already merged is success.
      const current = deps.github.getPullRequest ? await deps.github.getPullRequest(ctx, pr.repo, pr.number) : null;
      if (current?.merged) return;
      await deps.github.mergePullRequest(ctx, pr.repo, pr.number, 'squash');
      ctx.logger.info('remediation merged', { repo: pr.repo, pull_request: pr.number });
    },
  };
}
