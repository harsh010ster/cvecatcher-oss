/**
 * WP-130 gap (c): OSV GIT ranges (commit-based advisories: C/C++ libraries, git submodules, OSV's "GIT" ecosystem).
 *
 * A component pinned to a commit (submodule gitlinks, CMake FetchContent GIT_TAG, vendored copies identified by
 * fingerprint) is matched against `affected[].ranges[{ type: 'GIT', repo, events }]` of the same repository, with OSV
 * semantics on the commit graph: the commit is affected when it descends from (or is) an `introduced` commit and does
 * not descend from (or is) a `fixed` / `limit` commit, nor strictly from a `last_affected` one.
 *
 * Without the upstream history the graph is unknown, so decisions come from, in order:
 *   1. an injected `GitCommitOracle.affectedBy` answer (OSV `POST /v1/query {commit}` resolves the graph server side);
 *   2. the entry's enumerated `versions` (OSV lists the affected release TAGS) when the component also knows its tag;
 *   3. the range events themselves, with `GitCommitOracle.isAncestor` when provided (a commit equal to an event is
 *      decided without it);
 * and anything left is `unknown`: reported, never silently "not affected", never guessed as affected by default.
 *
 * The repository URL of a GIT range is not in contracts v0.12 `VersionRange` yet (contract-change request in the WP-130
 * PR); the advisory plane keeps it as an extra `repo` field on the range (`GitVersionRange`). Pure and deterministic.
 */
import type { AffectedRange, Asset, VersionRange } from '@cvecatcher/contracts';
import { parsePurl } from './purl.js';
import { purlQualifiers } from './matcher.js';

/** Local extension until contracts carry it: OSV `ranges[].repo` of a GIT range. */
export type GitVersionRange = VersionRange & { repo?: string };

/** What a commit-pinned component is: its repository (canonical URL), the full commit hash, and its tag when known. */
export interface GitRef {
  repo: string;
  commit: string;
  tag?: string;
}

/** Knowledge about upstream histories. Every answer is optional: `undefined` means "do not know". */
export interface GitCommitOracle {
  /** true when `ancestor` is an ancestor of `descendant` in `repo` (a commit is not its own ancestor). */
  isAncestor?(repo: string, ancestor: string, descendant: string): boolean | undefined;
  /**
   * Advisory ids (any id or alias) known to affect `commit`, e.g. from OSV `POST /v1/query {"commit": …}`.
   * A returned set is authoritative for the advisories it was asked about; undefined = not queried.
   */
  affectedBy?(repo: string, commit: string): ReadonlySet<string> | undefined;
}

export type GitVerdict = 'affected' | 'not-affected' | 'unknown';

export interface GitEvaluation {
  verdict: GitVerdict;
  /** How it was decided: 'oracle' (affectedBy), 'tag' (enumerated versions), 'graph' (events), or 'none'. */
  by: 'oracle' | 'tag' | 'graph' | 'none';
}

const SHA1 = /^[0-9a-f]{40}$/;
const SHA256 = /^[0-9a-f]{64}$/;
export const isFullCommitHash = (s: string): boolean => SHA1.test(s) || SHA256.test(s);

/**
 * Canonical repository URL for comparisons: https scheme, lower-case host and path, no credentials, no ".git",
 * no trailing slash. "git@github.com:Org/Repo.git", "git+https://github.com/org/repo", "git://…" all agree.
 * Returns null for anything that is not a URL of a repository.
 */
export function canonicalGitRepo(url: string): string | null {
  let s = url.trim();
  if (!s) return null;
  s = s.replace(/^git\+/, '');
  const scp = /^[\w.-]+@([\w.-]+):(.+)$/.exec(s);
  if (scp) s = `https://${scp[1]}/${scp[2]}`;
  s = s.replace(/^(?:git|ssh|http):\/\//, 'https://');
  let u: URL;
  try { u = new URL(s); } catch { return null; }
  if (u.protocol !== 'https:' || !u.hostname) return null;
  const path = u.pathname.replace(/@[^/]*$/, '').replace(/\/+$/, '').replace(/\.git$/i, '');
  if (!path || path === '/') return null;
  return `https://${u.hostname.toLowerCase()}${path.toLowerCase()}`;
}

const HOSTED: Readonly<Record<string, string>> = { github: 'github.com', gitlab: 'gitlab.com', bitbucket: 'bitbucket.org' };

/**
 * The commit a component is pinned to, from (in order) the purl version or `Asset.version` when it is a full commit
 * hash, or the `vcs_url` qualifier's "@<commit>" suffix; the repository from a github/gitlab/bitbucket purl or the
 * `vcs_url` / `download_url` qualifier; the tag from the `tag` qualifier. null when either is unknown: abbreviated
 * hashes are never expanded (they are ambiguous).
 */
export function assetGitRef(asset: Pick<Asset, 'purl' | 'version'>): GitRef | null {
  if (!asset.purl) return null;
  const p = parsePurl(asset.purl);
  if (!p) return null;
  const q = purlQualifiers(asset.purl);
  const vcs = q.get('vcs_url') ?? q.get('download_url');
  let repo: string | null = null;
  const host = HOSTED[p.type];
  if (host && p.namespace) repo = canonicalGitRepo(`https://${host}/${p.namespace}/${p.name}`);
  if (!repo && vcs) repo = canonicalGitRepo(vcs);
  if (!repo) return null;
  const vcsCommit = vcs ? /@([0-9a-f]{40}|[0-9a-f]{64})$/i.exec(vcs)?.[1]?.toLowerCase() : undefined;
  const commit = [p.version, asset.version, vcsCommit].map((v) => v?.toLowerCase()).find((v): v is string => !!v && isFullCommitHash(v));
  if (!commit) return null;
  const tag = q.get('tag');
  return { repo, commit, ...(tag ? { tag } : {}) };
}

/** GIT ranges of an affected entry for `repo` (canonical URL). */
export function gitRangesFor(aff: AffectedRange, repo: string): GitVersionRange[] {
  return (aff.ranges as GitVersionRange[]).filter((r) => r.type === 'GIT' && r.repo !== undefined && canonicalGitRepo(r.repo) === repo);
}

/** True when the entry has a GIT range with a repository (whatever repository). */
export function hasGitRanges(aff: AffectedRange): boolean {
  return (aff.ranges as GitVersionRange[]).some((r) => r.type === 'GIT' && typeof r.repo === 'string');
}

// Kleene three-valued logic: undefined = unknown.
type K = boolean | undefined;
const kOr = (xs: K[]): K => (xs.some((x) => x === true) ? true : xs.some((x) => x === undefined) ? undefined : false);
const kAnd = (a: K, b: K): K => (a === false || b === false ? false : a === undefined || b === undefined ? undefined : true);
const kNot = (a: K): K => (a === undefined ? undefined : !a);

/** One GIT range on the commit graph (OSV semantics). */
export function evaluateGitRange(ref: GitRef, range: GitVersionRange, oracle: GitCommitOracle = {}): GitVerdict {
  const c = ref.commit;
  const anc = (a: string): K => {
    const x = a.toLowerCase();
    if (x === c) return false;
    return oracle.isAncestor?.(ref.repo, x, c);
  };
  const reachesFrom = (a: string): K => (a.toLowerCase() === c ? true : anc(a));
  const intro: K[] = [], closed: K[] = [];
  for (const e of range.events) {
    if ('introduced' in e) intro.push(e.introduced === '0' ? true : reachesFrom(e.introduced));
    else if ('fixed' in e) closed.push(reachesFrom(e.fixed));
    else if ('limit' in e) closed.push(e.limit === '*' ? false : reachesFrom(e.limit));
    else if ('last_affected' in e) closed.push(anc(e.last_affected));
  }
  const v = kAnd(kOr(intro), kNot(kOr(closed)));
  return v === undefined ? 'unknown' : v ? 'affected' : 'not-affected';
}

/**
 * Evaluates every GIT range of `aff` for the component's repository. `advisoryIds` are the advisory's id and aliases
 * (for the oracle). Returns null when the entry has no GIT range for that repository (not applicable).
 */
export function evaluateGitAffected(ref: GitRef, aff: AffectedRange, advisoryIds: readonly string[], oracle: GitCommitOracle = {}): GitEvaluation | null {
  const ranges = gitRangesFor(aff, ref.repo);
  if (!ranges.length) return null;
  const known = oracle.affectedBy?.(ref.repo, ref.commit);
  if (known) return { verdict: advisoryIds.some((id) => known.has(id)) ? 'affected' : 'not-affected', by: 'oracle' };
  if (ref.tag && aff.versions?.includes(ref.tag)) return { verdict: 'affected', by: 'tag' };
  const verdicts = ranges.map((r) => evaluateGitRange(ref, r, oracle));
  if (verdicts.includes('affected')) return { verdict: 'affected', by: 'graph' };
  if (verdicts.every((v) => v === 'not-affected')) return { verdict: 'not-affected', by: 'graph' };
  // A tag that OSV enumerates for this entry would have matched above; a known tag absent from a non-empty list is not
  // affected (the list is OSV's resolution of the same ranges).
  if (ref.tag && (aff.versions?.length ?? 0) > 0) return { verdict: 'not-affected', by: 'tag' };
  return { verdict: 'unknown', by: 'none' };
}
