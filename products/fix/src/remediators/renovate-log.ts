/**
 * Parses Renovate's LOG_FORMAT=json (bunyan) output to find the PR it created or updated.
 * Pure: same stdout -> same result.
 */
import { pullRequestUrl, type PrHostKey } from './hosts.js';
import { BRANCH_PREFIX } from './renovate-config.js';

export interface RenovateLogLine {
  level?: number;
  msg?: string;
  repository?: string;
  [k: string]: unknown;
}

export interface RenovatePrResult {
  number: number;
  url: string;
  branch?: string;
  /** Which log record identified the PR (for debugging; never contains secrets). */
  via: 'url-field' | 'branches-info' | 'pr-created' | 'pr-updated' | 'pr-existing';
}

export interface ParseExpectation {
  repo: string;
  depNames: string[];
  targetVersion: string;
  /** Web base URL used when only a PR number is logged, e.g. https://github.com, https://gitlab.example.com */
  webBaseUrl: string;
  /** The Git host; decides the PR URL shape (pullRequestUrl). Default 'github'. */
  provider?: PrHostKey;
  /** Target.ref when Renovate's repository name differs from it (Azure DevOps: Renovate logs "project/repo"). */
  urlRepo?: string;
}

export class RenovateRunError extends Error {
  constructor(message: string, readonly detail: { exitCode?: number; fatal?: string } = {}) {
    super(message);
    this.name = 'RenovateRunError';
  }
}

/** Splits stdout into JSON log records; non-JSON lines (banners, npm warnings) are ignored. */
export function parseRenovateLog(stdout: string): RenovateLogLine[] {
  const out: RenovateLogLine[] = [];
  for (const raw of stdout.split('\n')) {
    const line = raw.trim();
    if (!line.startsWith('{')) continue;
    try {
      const v: unknown = JSON.parse(line);
      if (v && typeof v === 'object' && !Array.isArray(v)) out.push(v as RenovateLogLine);
    } catch {
      // not a log record
    }
  }
  return out;
}

const PR_URL_RE = /^https?:\/\/[^\s/]+\/([^\s/]+\/[^\s/]+)\/pull\/(\d+)$/;

/** Converts a GitHub API endpoint into the web base: https://api.github.com/ -> https://github.com, https://ghe/api/v3 -> https://ghe */
export function webBaseFromEndpoint(endpoint: string | undefined): string {
  if (!endpoint) return 'https://github.com';
  const u = new URL(endpoint);
  if (u.hostname === 'api.github.com') return 'https://github.com';
  return `${u.protocol}//${u.host}`;
}

function asInt(v: unknown): number | null {
  if (typeof v === 'number' && Number.isInteger(v) && v > 0) return v;
  if (typeof v === 'string' && /^\d+$/.test(v) && Number(v) > 0) return Number(v);
  return null;
}

function isOurBranch(b: unknown): b is string {
  return typeof b === 'string' && b.startsWith(BRANCH_PREFIX);
}

interface BranchInfo {
  branchName?: unknown;
  prNo?: unknown;
  upgrades?: { depName?: unknown; packageName?: unknown; newVersion?: unknown; newValue?: unknown }[];
}

/**
 * "Target or newer": Watch only picks a target for which every newer release of the same major is also
 * safe, and Fix raises a group PR to the group's highest target. A branch that moves the dependency to the target or
 * to a newer release of the SAME major therefore fixes this finding (dogfood/sandbox: the @vitest/mocker finding's
 * vitest target was 4.1.11, the group PR #34 is cvecatcher/vitest-4.1.12). Versions are compared numerically on
 * their dotted core; a pre-release or an unparseable version is only accepted when it equals the target exactly.
 */
export function isTargetOrNewer(actual: string, target: string): boolean {
  if (actual === target) return true;
  const a = numericCore(actual);
  const t = numericCore(target);
  if (!a || !t || a[0] !== t[0]) return false;
  for (let i = 0; i < Math.max(a.length, t.length); i++) {
    const d = (a[i] ?? 0) - (t[i] ?? 0);
    if (d !== 0) return d > 0;
  }
  return true;
}

/** [major, minor, patch, ...] of a plain release version ("4.1.12", "v4.1.12"), else null. */
function numericCore(v: string): number[] | null {
  const m = /^v?(\d+(?:\.\d+)*)$/.exec(v.trim());
  return m ? m[1]!.split('.').map(Number) : null;
}

/** Version a Renovate range value pins as its floor ("^4.1.12", "~4.1.12", ">=4.1.12", "4.1.12"), else null. */
function rangeFloor(v: string): string | null {
  const m = /^(?:\^|~|>=|=)?\s*(v?\d+(?:\.\d+)*)$/.exec(v.trim());
  return m ? m[1]! : null;
}

/** True when a branch upgrade moves the dependency to `target` or newer within its major (newVersion, else newValue's floor). */
export function upgradeReachesTarget(u: { newVersion?: unknown; newValue?: unknown }, target: string): boolean {
  if (typeof u.newVersion === 'string' && isTargetOrNewer(u.newVersion, target)) return true;
  if (typeof u.newValue === 'string') {
    if (u.newValue === target) return true;
    const floor = rangeFloor(u.newValue);
    if (floor && isTargetOrNewer(floor, target)) return true;
  }
  return false;
}

/** The "Repository finished" result for this repo (e.g. "done", "forbidden"), if logged. */
export function repositoryResult(lines: RenovateLogLine[], repo: string): string | undefined {
  const l = lines.find((x) => x.msg === 'Repository finished' && (x.repository === undefined || x.repository === repo) && typeof x['result'] === 'string');
  return l ? String(l['result']) : undefined;
}

/** Highest-severity fatal/error message, for error reporting. Only `msg` is kept (no payload fields). */
export function fatalMessage(lines: RenovateLogLine[]): string | undefined {
  const bad = lines.filter((l) => (l.level ?? 0) >= 50 && typeof l.msg === 'string');
  if (!bad.length) {
    // Renovate exits 0 when it skips a repository; the reason is only in "Repository finished" (dogfood D4:
    // GitHub denied GraphQL -> result "forbidden", which was reported as "dependency may already be fixed").
    const result = lines.find((l) => l.msg === 'Repository finished' && typeof l['result'] === 'string' && l['result'] !== 'done')?.['result'];
    return typeof result === 'string' ? `repository ${result}` : undefined;
  }
  const worst = bad.reduce((a, b) => ((b.level ?? 0) > (a.level ?? 0) ? b : a));
  return worst.msg;
}

/**
 * Finds the PR for this remediation. Preference:
 *  1. an explicit pull/merge request URL of this repo on this host (pullRequestUrl shape) in any field of a record for this repo;
 *  2. the "branches info extended" summary entry whose upgrade moves the dep to the target version or newer in the
 *     same major (isTargetOrNewer; a group PR may carry a higher target than this finding's);
 *  3. "PR created" / "PR updated" records (pr number) on a cvecatcher/ branch.
 * Throws RenovateRunError if no PR or more than one distinct PR is found.
 */
export function findPullRequest(lines: RenovateLogLine[], exp: ParseExpectation): RenovatePrResult {
  const forRepo = lines.filter((l) => l.repository === undefined || l.repository === exp.repo);
  const deps = new Set(exp.depNames);
  const provider = exp.provider ?? 'github';
  const urlOf = (n: number) => pullRequestUrl(provider, exp.webBaseUrl, exp.urlRepo ?? exp.repo, n);
  /** PR number of a logged URL that is this repo's PR on this host, else null. GitHub keeps its WP-16 rule. */
  const prNumberOfUrl = (v: string): number | null => {
    if (provider === 'github') {
      const m = PR_URL_RE.exec(v);
      return m && m[1] === exp.repo ? Number(m[2]) : null;
    }
    const m = /(\d+)$/.exec(v);
    if (!m) return null;
    const n = Number(m[1]);
    return n > 0 && v === urlOf(n) ? n : null;
  };
  const found = new Map<number, RenovatePrResult>();
  const add = (r: RenovatePrResult) => {
    const prev = found.get(r.number);
    // keep the strongest evidence, but merge branch info
    if (!prev) found.set(r.number, r);
    else if (!prev.branch && r.branch) found.set(r.number, { ...prev, branch: r.branch });
  };

  // 1. explicit URLs
  for (const l of forRepo) {
    for (const key of Object.keys(l).sort()) {
      const v = l[key];
      if (typeof v !== 'string') continue;
      const n = prNumberOfUrl(v);
      if (n !== null) {
        const branch = isOurBranch(l['branch']) ? l['branch'] : undefined;
        add({ number: n, url: v, ...(branch ? { branch } : {}), via: 'url-field' });
      }
    }
  }
  if (found.size === 0) {
    // 2. branch summary
    for (const l of forRepo) {
      const infos = l['branchesInformation'];
      if (!Array.isArray(infos)) continue;
      for (const raw of infos as BranchInfo[]) {
        if (!isOurBranch(raw.branchName)) continue;
        const n = asInt(raw.prNo);
        if (!n) continue;
        const matches = (raw.upgrades ?? []).some(
          (u) => (deps.has(String(u.depName)) || deps.has(String(u.packageName))) && upgradeReachesTarget(u, exp.targetVersion),
        );
        if (matches) add({ number: n, url: urlOf(n), branch: raw.branchName, via: 'branches-info' });
      }
    }
  }
  if (found.size === 0) {
    // 3. PR created / updated
    for (const l of forRepo) {
      const via = l.msg === 'PR created' ? 'pr-created' : l.msg === 'PR updated' ? 'pr-updated' : null;
      if (!via) continue;
      const n = asInt(l['pr']);
      if (!n) continue;
      if (l['branch'] !== undefined && !isOurBranch(l['branch'])) continue;
      const branch = isOurBranch(l['branch']) ? l['branch'] : undefined;
      add({ number: n, url: urlOf(n), ...(branch ? { branch } : {}), via });
    }
  }

  if (found.size === 0) {
    const fatal = fatalMessage(lines);
    throw new RenovateRunError(
      fatal ? `renovate created no pull request (${fatal})` : 'renovate created no pull request (dependency may already be at the target version)',
      fatal ? { fatal } : {},
    );
  }
  if (found.size > 1) {
    const nums = [...found.keys()].sort((a, b) => a - b).join(', ');
    throw new RenovateRunError(`renovate reported several pull requests (#${nums}); refusing to guess`);
  }
  return [...found.values()][0]!;
}

/**
 * True when Renovate finished with a branch summary that contains no pending upgrade for these deps,
 * i.e. the repository already has the fixed version (the remediation is a no-op).
 * Requires positive evidence of BOTH: Renovate extracted the dependency ("packageFiles with updates", debug log)
 * AND a branchesInformation summary without an upgrade for it. Absence of logs is never treated as no-op.
 * Dogfood bug: a run scoped to a lockfile extracted nothing, reported no branches, and the finding was closed as FIXED.
 */
export function noPendingUpgrade(lines: RenovateLogLine[], exp: Pick<ParseExpectation, 'repo' | 'depNames'>): boolean {
  const deps = new Set(exp.depNames);
  const forRepo = lines.filter((l) => l.repository === undefined || l.repository === exp.repo);
  if (!forRepo.some((l) => l.msg === 'packageFiles with updates' && extractedDeps(l['config']).some((d) => deps.has(d)))) return false;
  const summaries = forRepo.map((l) => l['branchesInformation']).filter((x): x is BranchInfo[] => Array.isArray(x));
  if (summaries.length === 0) return false;
  return summaries.every((infos) =>
    infos.every((b) => !(b.upgrades ?? []).some((u) => deps.has(String(u.depName)) || deps.has(String(u.packageName)))));
}

/** depName/packageName of every dependency in a "packageFiles with updates" config ({ manager: [{ deps: [...] }] }). */
function extractedDeps(config: unknown): string[] {
  const out: string[] = [];
  if (!config || typeof config !== 'object') return out;
  for (const files of Object.values(config as Record<string, unknown>)) {
    if (!Array.isArray(files)) continue;
    for (const f of files) {
      const ds = (f as { deps?: unknown })?.deps;
      if (!Array.isArray(ds)) continue;
      for (const d of ds as { depName?: unknown; packageName?: unknown }[]) {
        if (typeof d?.depName === 'string') out.push(d.depName);
        if (typeof d?.packageName === 'string') out.push(d.packageName);
      }
    }
  }
  return out;
}
