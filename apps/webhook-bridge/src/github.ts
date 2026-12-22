import { workflowIds, type Logger, type PersonalRefStore, type TenantId } from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS, type CiResultSignal, type InventoryInput, type MergedSignal } from '@cvecatcher/contracts/temporal';
import type { ChangedPathsReader, FindingBranchLocator, PullRequestReader, TargetLocator } from './lookups.js';
import { findingBelongsTo, type TenantRouting } from './routing.js';
import { verifyGitHubSignature } from './signatures.js';
import type { TemporalGateway } from './temporal.js';
import { DEFAULT_SIGNAL_ROUTES, emptyOutcome, json, SIGNAL_NAMES, type BridgeResponse, type InboundRequest, type Outcome, type SignalRoutes } from './types.js';

export interface GitHubWebhookDeps {
  /** The GitHub App's webhook secret. */
  webhookSecret: string;
  routing: TenantRouting;
  gateway: TemporalGateway;
  personalRefs: PersonalRefStore;
  targets: TargetLocator;
  logger: Logger;
  /** Used to read the finding marker of PRs referenced by check_suite / workflow_run events. */
  prReader?: PullRequestReader;
  /** Fallback when a PR has no marker. */
  branchLocator?: FindingBranchLocator;
  routes?: SignalRoutes;
  /** CI events that produce ciResult. Default both; GitHub Actions emits both for one run, so pick one if your workflows don't dedupe. */
  ciEvents?: ('check_suite' | 'workflow_run')[];
  /** Task queue of inventoryWorkflow. Default TASK_QUEUES.detect. */
  inventoryTaskQueue?: string;
  /**
   * contracts v0.6 push filter: "may the inventory read this path" (isDependencyFile from @cvecatcher/inventory).
   * When absent the filter is off and every default-branch push starts an inventory run (previous behaviour).
   */
  isDependencyFile?: (path: string) => boolean;
  /** contracts v0.6: compare API for pushes whose payload does not list every changed path (GitHubClient.changedPaths). */
  changedPaths?: ChangedPathsReader;
}

/** GitHub lists at most this many commits in a push payload. */
export const PUSH_PAYLOAD_MAX_COMMITS = 20;
/** GitHub truncates a commit's added/modified/removed lists; a commit listing this many paths may be incomplete. */
export const PUSH_PAYLOAD_MAX_PATHS_PER_COMMIT = 3000;

interface PushCommit { added?: string[]; modified?: string[]; removed?: string[] }

/**
 * Push filter decision from the payload alone (pure):
 *   - 'skip': the payload provably lists every changed path and none is a dependency file;
 *   - 'run': some listed path is a dependency file;
 *   - 'compare': the payload may be incomplete (more commits than listed, a commit at the path cap, a force push, or
 *     no commit list): ask the provider for the changed paths between `before` and `after`;
 *   - 'unknown': no base commit to compare against (new branch): run as before.
 * `paths` is the number of distinct paths listed (logged as a count only, never the paths themselves).
 */
export function pushFilterDecision(p: { before?: string; forced?: boolean; created?: boolean; size?: number; commits?: PushCommit[] }, isDependencyFile: (path: string) => boolean): { decision: 'skip' | 'run' | 'compare' | 'unknown'; paths: number } {
  const commits = Array.isArray(p.commits) ? p.commits : null;
  const paths = new Set<string>();
  let truncatedCommit = false;
  for (const c of commits ?? []) {
    const listed = [...(c.added ?? []), ...(c.modified ?? []), ...(c.removed ?? [])];
    if (listed.length >= PUSH_PAYLOAD_MAX_PATHS_PER_COMMIT) truncatedCommit = true;
    for (const path of listed) if (typeof path === 'string') paths.add(path);
  }
  if ([...paths].some((path) => isDependencyFile(path))) return { decision: 'run', paths: paths.size };
  const size = typeof p.size === 'number' ? p.size : commits && commits.length < PUSH_PAYLOAD_MAX_COMMITS ? commits.length : undefined;
  const complete = !!commits && commits.length > 0 && size === commits.length && !truncatedCommit && !p.forced;
  if (complete) return { decision: 'skip', paths: paths.size };
  const base = p.before;
  if (p.created || !base || !SHA_RE.test(base) || ZERO_SHA_RE.test(base)) return { decision: 'unknown', paths: paths.size };
  return { decision: 'compare', paths: paths.size };
}

const SHA_RE = /^[0-9a-f]{40,64}$/;
const ZERO_SHA_RE = /^0+$/;

/** `ignored` reason of a push that changed no dependency file. */
export const NO_DEPENDENCY_CHANGE = 'no dependency file changed';

/** Hidden marker the remediators put in PR bodies: <!-- cvecatcher:finding=<id> -->. */
export const FINDING_MARKER_RE = /<!--\s*cvecatcher:finding=(\S+?)\s*-->/;
/** Branch prefixes of remediation PRs ("vulnerabilities/" per WP-17 brief, "cvecatcher/" per the Renovate remediator). */
export const REMEDIATION_BRANCH_PREFIXES = ['vulnerabilities/', 'cvecatcher/'] as const;

export function findingIdFromBody(body: string | null | undefined): string | null {
  return body ? (FINDING_MARKER_RE.exec(body)?.[1] ?? null) : null;
}
export const isRemediationBranch = (ref: string | null | undefined): ref is string =>
  !!ref && REMEDIATION_BRANCH_PREFIXES.some((p) => ref.startsWith(p) && ref.length > p.length);

/** Maps a GitHub check/workflow conclusion to a CiResult status; null = not a final CI outcome. */
export function ciStatus(conclusion: string | null | undefined): CiResultSignal['status'] | null {
  switch (conclusion) {
    case 'success':
    case 'neutral':
    case 'skipped':
      return 'success';
    case 'timed_out':
      return 'timeout';
    case 'failure':
    case 'cancelled':
    case 'action_required':
    case 'stale':
    case 'startup_failure':
      return 'failure';
    default:
      return null;
  }
}

interface PrRef { number?: number; body?: string | null; headRef?: string | null }

// Loose payload shapes: only the fields we read.
interface GhPayload {
  action?: string;
  installation?: { id?: number | string };
  repository?: { full_name?: string; default_branch?: string; private?: boolean };
  ref?: string;
  before?: string;
  after?: string;
  deleted?: boolean;
  forced?: boolean;
  created?: boolean;
  size?: number;
  commits?: PushCommit[];
  pull_request?: { number?: number; body?: string | null; merged?: boolean; head?: { ref?: string }; merged_by?: { login?: string } | null; html_url?: string };
  check_suite?: { conclusion?: string | null; head_branch?: string | null; pull_requests?: { number?: number; head?: { ref?: string } }[] };
  workflow_run?: { name?: string; conclusion?: string | null; html_url?: string; head_branch?: string | null; pull_requests?: { number?: number; head?: { ref?: string } }[] };
}

type Plan =
  | { kind: 'ignore'; reason: string }
  | { kind: 'ci'; repo: string; status: CiResultSignal['status']; url?: string; summary?: string; prs: PrRef[]; headBranch?: string | null }
  | { kind: 'merged'; repo: string; pr: PrRef; mergedBy?: string }
  | { kind: 'push'; repo: string; after: string; before?: string; filter: ReturnType<typeof pushFilterDecision> | null }
  | { kind: 'visibility'; repo: string; isPrivate: boolean };

function plan(event: string, p: GhPayload, ciEvents: Set<string>, isDependencyFile?: (path: string) => boolean): Plan {
  const repo = p.repository?.full_name;
  if (!repo) return { kind: 'ignore', reason: 'no repository' };
  // contracts v0.13: a repo made public or private is counted against the other plan limit from now on.
  if (event === 'repository' && (p.action === 'publicized' || p.action === 'privatized')) return { kind: 'visibility', repo, isPrivate: p.action === 'privatized' };
  if ((event === 'check_suite' || event === 'workflow_run') && !ciEvents.has(event)) return { kind: 'ignore', reason: `${event} disabled` };
  if (event === 'check_suite' && p.action === 'completed' && p.check_suite) {
    const status = ciStatus(p.check_suite.conclusion);
    if (!status) return { kind: 'ignore', reason: 'no conclusion' };
    return { kind: 'ci', repo, status, summary: `check suite ${p.check_suite.conclusion}`, prs: prRefs(p.check_suite.pull_requests), headBranch: p.check_suite.head_branch ?? null };
  }
  if (event === 'workflow_run' && p.action === 'completed' && p.workflow_run) {
    const w = p.workflow_run;
    const status = ciStatus(w.conclusion);
    if (!status) return { kind: 'ignore', reason: 'no conclusion' };
    return { kind: 'ci', repo, status, ...(w.html_url ? { url: w.html_url } : {}), summary: `${w.name ?? 'workflow'} ${w.conclusion}`.slice(0, 200), prs: prRefs(w.pull_requests), headBranch: w.head_branch ?? null };
  }
  if (event === 'pull_request' && p.action === 'closed' && p.pull_request?.merged === true && typeof p.pull_request.number === 'number') {
    const pr = p.pull_request;
    return { kind: 'merged', repo, pr: { number: pr.number, body: pr.body ?? '', headRef: pr.head?.ref ?? null }, ...(pr.merged_by?.login ? { mergedBy: pr.merged_by.login } : {}) };
  }
  if (event === 'push') {
    const def = p.repository?.default_branch;
    if (!def || p.ref !== `refs/heads/${def}`) return { kind: 'ignore', reason: 'not the default branch' };
    if (p.deleted || !p.after || !SHA_RE.test(p.after) || ZERO_SHA_RE.test(p.after)) return { kind: 'ignore', reason: 'no head commit' };
    const filter = isDependencyFile ? pushFilterDecision(p, isDependencyFile) : null;
    return { kind: 'push', repo, after: p.after, ...(p.before ? { before: p.before } : {}), filter };
  }
  return { kind: 'ignore', reason: `unhandled event ${event}${p.action ? `.${p.action}` : ''}` };
}

function prRefs(list: { number?: number; head?: { ref?: string } }[] | undefined): PrRef[] {
  return (list ?? []).filter((x) => typeof x.number === 'number').map((x) => ({ number: x.number!, headRef: x.head?.ref ?? null }));
}

export class GitHubWebhookHandler {
  private readonly routes: SignalRoutes;
  private readonly ciEvents: Set<string>;
  constructor(private readonly deps: GitHubWebhookDeps) {
    this.routes = deps.routes ?? DEFAULT_SIGNAL_ROUTES;
    this.ciEvents = new Set(deps.ciEvents ?? ['check_suite', 'workflow_run']);
  }

  async handle(req: InboundRequest): Promise<BridgeResponse> {
    const log = this.deps.logger.child({ source: 'github', delivery: req.headers['x-github-delivery'] });
    if (!verifyGitHubSignature(this.deps.webhookSecret, req.rawBody, req.headers['x-hub-signature-256'])) {
      log.warn('github webhook rejected: bad signature');
      return json(401, { error: 'invalid signature' });
    }
    const event = req.headers['x-github-event'] ?? '';
    let payload: GhPayload;
    try {
      payload = JSON.parse(req.rawBody.toString('utf8')) as GhPayload;
    } catch {
      return json(400, { error: 'invalid JSON' });
    }
    if (event === 'ping') return json(200, { ok: true, pong: true });

    const p = plan(event, payload, this.ciEvents, this.deps.isDependencyFile);
    if (p.kind === 'ignore') {
      log.debug('github event ignored', { event, reason: p.reason });
      return json(202, { ok: true, ignored: p.reason });
    }
    if (p.kind === 'push' && p.filter?.decision === 'skip') {
      // Nothing to resolve: no tenant lookup, no target lookup, no workflow. Counts only (never paths).
      log.info('push changed no dependency file; no inventory run', { event, paths: p.filter.paths });
      return json(202, { ok: true, ignored: NO_DEPENDENCY_CHANGE });
    }
    const installationId = payload.installation?.id;
    if (installationId === undefined || installationId === null) return json(400, { error: 'missing installation' });
    const tenantId = await this.deps.routing.tenantForGitHubInstallation(String(installationId));
    if (!tenantId) {
      log.warn('github webhook for unknown installation', { event });
      return json(404, { error: 'unknown tenant' });
    }
    const tlog = log.child({ tenant_id: tenantId, event, repo: p.repo });
    const out = emptyOutcome();
    if (p.kind === 'visibility') {
      const changed = await this.setVisibility(tenantId, p.repo, p.isPrivate, tlog);
      return json(200, { ok: true, ...out, visibilityChanged: changed });
    }
    // Every push states the repo's visibility: keep the stored value current (never blocks the push).
    if (p.kind === 'push' && typeof payload.repository?.private === 'boolean') await this.setVisibility(tenantId, p.repo, payload.repository.private, tlog);
    switch (p.kind) {
      case 'ci': {
        const routed = await this.routeCi(tenantId, p.repo, p.prs, p.headBranch, tlog);
        for (const r of routed) {
          const arg: CiResultSignal = { prId: r.prId, status: p.status, ...(p.url ? { url: p.url } : {}), ...(p.summary ? { summary: p.summary } : {}) };
          await this.signal(tenantId, this.routes.ciResult(r.findingId), SIGNAL_NAMES.ciResult, arg, out);
        }
        break;
      }
      case 'merged': {
        const findingId = await this.routePr(tenantId, p.repo, p.pr, tlog);
        if (findingId) {
          const arg: MergedSignal = { prId: String(p.pr.number) };
          if (p.mergedBy) arg.actorRef = await this.deps.personalRefs.ref(tenantId, 'github', p.mergedBy);
          await this.signal(tenantId, this.routes.merged(findingId), SIGNAL_NAMES.merged, arg, out);
        }
        break;
      }
      case 'push': {
        const targetIds = await this.deps.targets.targetIdsForRepo(tenantId, p.repo);
        if (targetIds.length === 0) {
          tlog.info('push to a repository with no inventory target; ignored');
          return json(202, { ok: true, ignored: 'no target for repository' });
        }
        if (p.filter?.decision === 'compare' && p.before && !(await this.dependencyFilesChanged(tenantId, p.repo, p.before, p.after, tlog))) {
          return json(202, { ok: true, ignored: NO_DEPENDENCY_CHANGE });
        }
        const input: InventoryInput = { tenantId, targetIds };
        const r = await this.deps.gateway.start(tenantId, {
          workflowType: WORKFLOWS.inventory,
          // Per-commit id: redeliveries of the same push dedupe; the nightly run (workflowIds.inventory) is untouched.
          workflowId: `${workflowIds.inventory(tenantId)}:push:${p.repo}@${p.after}`,
          taskQueue: this.deps.inventoryTaskQueue ?? TASK_QUEUES.detect,
          args: [input],
        });
        if (r === 'started') out.started++;
        tlog.info('inventory requested by push', { targets: targetIds.length, result: r });
        break;
      }
    }
    return json(200, { ok: true, ...out });
  }

  private async setVisibility(tenantId: TenantId, repo: string, isPrivate: boolean, log: Logger): Promise<number> {
    if (!this.deps.targets.setVisibility) return 0;
    try {
      const n = await this.deps.targets.setVisibility(tenantId, repo, isPrivate);
      if (n) log.info('repository visibility updated', { private: isPrivate, targets: n });
      return n;
    } catch (err) {
      log.warn('repository visibility not updated', { error: err instanceof Error ? err.name : 'unknown' });
      return 0;
    }
  }

  /**
   * Incomplete payload: ask the provider. Anything but a definite "no dependency file changed" runs the inventory
   * (null = provider cannot say, no reader configured, or the call failed).
   */
  private async dependencyFilesChanged(tenantId: TenantId, repo: string, before: string, after: string, log: Logger): Promise<boolean> {
    const isDep = this.deps.isDependencyFile;
    if (!isDep || !this.deps.changedPaths) return true;
    let paths: string[] | null;
    try {
      paths = await this.deps.changedPaths.changedPaths(tenantId, repo, before, after);
    } catch (err) {
      log.warn('changed paths unavailable; running the inventory', { error: err instanceof Error ? err.name : 'unknown' });
      return true;
    }
    if (paths === null) {
      log.info('provider cannot list changed paths; running the inventory');
      return true;
    }
    const changed = paths.some((path) => isDep(path));
    if (!changed) log.info('push changed no dependency file (compare); no inventory run', { paths: paths.length });
    return changed;
  }

  private async signal(tenantId: TenantId, workflowId: string, signalName: string, arg: unknown, out: Outcome) {
    const r = await this.deps.gateway.signal(tenantId, { workflowId, signalName, arg });
    if (r === 'delivered') out.signals++;
    else out.notRunning++;
    this.deps.logger.info('signal sent', { tenant_id: tenantId, workflowId, signal: signalName, result: r });
  }

  /** Marker in the PR body first, then the remediation branch. Never crosses tenants. */
  private async routePr(tenantId: TenantId, repo: string, pr: PrRef, log: Logger): Promise<string | null> {
    let id = findingIdFromBody(pr.body);
    if (!id && pr.body === undefined && typeof pr.number === 'number' && isRemediationBranch(pr.headRef) && this.deps.prReader) {
      id = findingIdFromBody(await this.deps.prReader.pullRequestBody(tenantId, repo, pr.number));
    }
    if (!id && isRemediationBranch(pr.headRef) && this.deps.branchLocator) {
      id = await this.deps.branchLocator.findingForBranch(tenantId, repo, pr.headRef);
    }
    if (!id) return null;
    if (!findingBelongsTo(id, tenantId)) {
      log.warn('finding marker references another tenant; ignored');
      return null;
    }
    return id;
  }

  private async routeCi(tenantId: TenantId, repo: string, prs: PrRef[], headBranch: string | null | undefined, log: Logger) {
    const out: { findingId: string; prId: string }[] = [];
    // PR bodies are only fetched for remediation branches, so ordinary CI runs cost no API calls.
    for (const pr of prs) {
      const findingId = await this.routePr(tenantId, repo, pr, log);
      if (findingId) out.push({ findingId, prId: String(pr.number) });
    }
    if (prs.length === 0 && isRemediationBranch(headBranch) && this.deps.branchLocator) {
      const findingId = await this.deps.branchLocator.findingForBranch(tenantId, repo, headBranch);
      if (findingId && findingBelongsTo(findingId, tenantId)) out.push({ findingId, prId: headBranch });
    }
    return out;
  }
}
