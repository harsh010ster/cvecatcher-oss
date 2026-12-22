/**
 * Mock GitHub REST API (api.github.com shapes). Serves repository contents (by default the fixture repos),
 * repo teams, pull requests, merges, comments, labels, commit statuses/check runs and installation tokens.
 */
import { createHash } from 'node:crypto';
import { MockHttpServer, type MockRequest, type MockResponse } from './http-server.js';
import { REPO_FIXTURE_KEYS, repoFiles, repoFixture } from '../repos.js';

export type TeamPermission = 'admin' | 'maintain' | 'push' | 'pull';

export interface MockRepo {
  /** Repo-relative path -> content. */
  files: Record<string, string>;
  defaultBranch?: string;
  teams?: { slug: string; permission: TeamPermission }[];
  private?: boolean;
}

export interface MockPullRequest {
  number: number;
  repo: string;
  title: string;
  body: string;
  head: string;
  base: string;
  state: 'open' | 'closed';
  merged: boolean;
  mergeMethod?: 'merge' | 'squash' | 'rebase';
  labels: string[];
  comments: string[];
  headSha: string;
}

export interface MockGitHubOptions {
  /** "owner/name" -> repo. Defaults to every fixture repo under its target ref (e.g. "acme/monorepo"). */
  repos?: Record<string, MockRepo>;
  /** Require an Authorization header (default true), as the real API does for private repos. */
  requireAuth?: boolean;
}

const DOCS = 'https://docs.github.com/rest';
const sha1 = (s: string) => createHash('sha1').update(s).digest('hex');
/** Git blob SHA, as returned in the contents API. */
export const gitBlobSha = (content: string) => sha1(`blob ${Buffer.byteLength(content)}\0${content}`);

/** Fixture repos with teams derived from their CODEOWNERS ("@acme/payments" -> slug "payments", push). */
export function fixtureGitHubRepos(): Record<string, MockRepo> {
  const out: Record<string, MockRepo> = {};
  for (const key of REPO_FIXTURE_KEYS) {
    const f = repoFixture(key);
    const files = repoFiles(key);
    const owners = [...new Set((files[f.codeownersPath] ?? '').match(/@[\w-]+\/[\w-]+/g) ?? [])];
    out[f.target.ref] = { files, defaultBranch: 'main', teams: owners.map((o) => ({ slug: o.split('/')[1]!, permission: 'push' as const })).sort((a, b) => a.slug.localeCompare(b.slug)) };
  }
  return out;
}

export class MockGitHubServer extends MockHttpServer {
  readonly repos: Map<string, MockRepo>;
  readonly pulls: MockPullRequest[] = [];
  private readonly statuses = new Map<string, 'success' | 'failure' | 'pending' | 'error'>();
  private seq = 0;

  private constructor(private readonly opts: MockGitHubOptions) {
    super('mock-github');
    this.repos = new Map(Object.entries(opts.repos ?? fixtureGitHubRepos()));
    const r = (m: Parameters<MockHttpServer['route']>[0], p: string, h: (req: MockRequest, repo: string) => MockResponse) =>
      this.route(m, p, (req) => this.guard(req, () => h(req, `${req.params['owner']}/${req.params['repo']}`)));

    this.route('GET', '/rate_limit', () => ({ body: { resources: { core: { limit: 5000, used: this.calls.length, remaining: 5000 - this.calls.length, reset: 1767229200 } } } }));
    this.route('POST', '/app/installations/:id/access_tokens', (req) => this.guard(req, () => ({
      status: 201,
      body: { token: `ghs_testkit${String(++this.seq).padStart(28, '0')}`, expires_at: '2026-01-01T01:00:00Z', permissions: { contents: 'write', pull_requests: 'write', metadata: 'read' }, repository_selection: 'all' },
    })));
    r('GET', '/repos/:owner/:repo', (_q, repo) => this.withRepo(repo, (m) => ({ body: this.repoJson(repo, m) })));
    r('GET', '/repos/:owner/:repo/contents', (req, repo) => this.contents(repo, '', req.query['ref']));
    r('GET', '/repos/:owner/:repo/contents/*path', (req, repo) => this.contents(repo, req.params['path'] ?? '', req.query['ref']));
    r('GET', '/repos/:owner/:repo/teams', (_q, repo) => this.withRepo(repo, (m) => ({
      body: (m.teams ?? []).map((t, i) => ({ id: 1000 + i, node_id: `T_${t.slug}`, slug: t.slug, name: t.slug, privacy: 'closed', permission: t.permission, url: `https://api.github.com/teams/${1000 + i}`, html_url: `https://github.com/orgs/${repo.split('/')[0]}/teams/${t.slug}` })),
    })));
    r('POST', '/repos/:owner/:repo/pulls', (req, repo) => this.withRepo(repo, (m) => {
      const b = (req.body ?? {}) as Record<string, unknown>;
      if (!b['head'] || !b['title']) return { status: 422, body: { message: 'Validation Failed', errors: [{ resource: 'PullRequest', code: 'missing_field', field: b['head'] ? 'title' : 'head' }], documentation_url: `${DOCS}/pulls/pulls#create-a-pull-request` } };
      const number = this.pulls.filter((p) => p.repo === repo).length + 1;
      const pr: MockPullRequest = { number, repo, title: String(b['title']), body: String(b['body'] ?? ''), head: String(b['head']), base: String(b['base'] ?? m.defaultBranch ?? 'main'), state: 'open', merged: false, labels: [], comments: [], headSha: sha1(`${repo}#${number}:${String(b['head'])}`) };
      this.pulls.push(pr);
      return { status: 201, body: this.prJson(pr) };
    }));
    r('GET', '/repos/:owner/:repo/pulls/:number', (req, repo) => this.withPr(repo, req, (pr) => ({ body: this.prJson(pr) })));
    r('PUT', '/repos/:owner/:repo/pulls/:number/merge', (req, repo) => this.withPr(repo, req, (pr) => {
      if (pr.merged || pr.state !== 'open') return { status: 405, body: { message: 'Pull Request is not mergeable', documentation_url: `${DOCS}/pulls/pulls#merge-a-pull-request` } };
      const sha = (req.body as Record<string, unknown> | undefined)?.['sha'];
      if (sha && sha !== pr.headSha) return { status: 409, body: { message: 'Head branch was modified. Review and try the merge again.', documentation_url: `${DOCS}/pulls/pulls#merge-a-pull-request` } };
      pr.merged = true;
      pr.state = 'closed';
      pr.mergeMethod = ((req.body as Record<string, unknown> | undefined)?.['merge_method'] as MockPullRequest['mergeMethod']) ?? 'merge';
      return { body: { sha: sha1(`merge:${repo}#${pr.number}`), merged: true, message: 'Pull Request successfully merged' } };
    }));
    r('POST', '/repos/:owner/:repo/issues/:number/comments', (req, repo) => this.withPr(repo, req, (pr) => {
      const body = String(((req.body ?? {}) as Record<string, unknown>)['body'] ?? '');
      pr.comments.push(body);
      const id = 5000 + ++this.seq;
      return { status: 201, body: { id, body, html_url: `https://github.com/${repo}/pull/${pr.number}#issuecomment-${id}`, created_at: '2026-01-01T00:00:00Z' } };
    }));
    r('POST', '/repos/:owner/:repo/issues/:number/labels', (req, repo) => this.withPr(repo, req, (pr) => {
      const b = req.body as { labels?: string[] } | string[] | undefined;
      const labels = Array.isArray(b) ? b : b?.labels ?? [];
      pr.labels = [...new Set([...pr.labels, ...labels])].sort();
      return { body: pr.labels.map((name, i) => ({ id: 700 + i, name, color: 'ededed', default: false })) };
    }));
    r('GET', '/repos/:owner/:repo/commits/:ref/status', (req, repo) => this.withRepo(repo, () => {
      const state = this.statuses.get(`${repo}@${req.params['ref']}`) ?? 'pending';
      return { body: { state, sha: req.params['ref'], total_count: state === 'pending' ? 0 : 1, statuses: state === 'pending' ? [] : [{ state, context: 'ci/test', description: `CI ${state}`, target_url: `https://ci.example/${repo}/${req.params['ref']}` }] } };
    }));
    r('GET', '/repos/:owner/:repo/commits/:ref/check-runs', (req, repo) => this.withRepo(repo, () => {
      const state = this.statuses.get(`${repo}@${req.params['ref']}`) ?? 'pending';
      const run = state === 'pending'
        ? { id: 1, name: 'test', status: 'in_progress', conclusion: null }
        : { id: 1, name: 'test', status: 'completed', conclusion: state === 'success' ? 'success' : 'failure' };
      return { body: { total_count: 1, check_runs: [{ ...run, head_sha: req.params['ref'], html_url: `https://github.com/${repo}/runs/1` }] } };
    }));
  }

  static async start(opts: MockGitHubOptions = {}): Promise<MockGitHubServer> {
    return new MockGitHubServer(opts).start();
  }

  /** Sets the combined status / check-run conclusion for a commit SHA or branch. */
  setCommitStatus(repo: string, ref: string, state: 'success' | 'failure' | 'pending' | 'error'): this {
    this.statuses.set(`${repo}@${ref}`, state);
    return this;
  }

  pull(repo: string, number: number): MockPullRequest | undefined {
    return this.pulls.find((p) => p.repo === repo && p.number === number);
  }

  protected override notFound(): MockResponse {
    return { status: 404, body: { message: 'Not Found', documentation_url: DOCS, status: '404' } };
  }

  private guard(req: MockRequest, fn: () => MockResponse): MockResponse {
    if ((this.opts.requireAuth ?? true) && !req.token) {
      return { status: 401, body: { message: 'Requires authentication', documentation_url: DOCS, status: '401' } };
    }
    const res = fn();
    return { ...res, headers: { 'x-github-request-id': `TESTKIT:${this.calls.length + 1}`, 'x-ratelimit-limit': '5000', 'x-ratelimit-remaining': String(4999 - this.calls.length), 'x-github-api-version-selected': '2022-11-28', ...res.headers } };
  }

  private withRepo(repo: string, fn: (m: MockRepo) => MockResponse): MockResponse {
    const m = this.repos.get(repo);
    return m ? fn(m) : this.notFound();
  }

  private withPr(repo: string, req: MockRequest, fn: (pr: MockPullRequest) => MockResponse): MockResponse {
    return this.withRepo(repo, () => {
      const pr = this.pull(repo, Number(req.params['number']));
      return pr ? fn(pr) : this.notFound();
    });
  }

  private repoJson(repo: string, m: MockRepo) {
    const [owner, name] = repo.split('/') as [string, string];
    return { id: Number.parseInt(sha1(repo).slice(0, 7), 16), node_id: `R_${name}`, name, full_name: repo, private: m.private ?? true, owner: { login: owner, type: 'Organization' }, html_url: `https://github.com/${repo}`, default_branch: m.defaultBranch ?? 'main', archived: false, visibility: m.private === false ? 'public' : 'private' };
  }

  private prJson(pr: MockPullRequest) {
    return {
      id: 9000 + pr.number, number: pr.number, state: pr.state, title: pr.title, body: pr.body, draft: false,
      merged: pr.merged, mergeable: !pr.merged, merge_commit_sha: pr.merged ? sha1(`merge:${pr.repo}#${pr.number}`) : null,
      html_url: `https://github.com/${pr.repo}/pull/${pr.number}`, url: `https://api.github.com/repos/${pr.repo}/pulls/${pr.number}`,
      head: { ref: pr.head, sha: pr.headSha }, base: { ref: pr.base }, labels: pr.labels.map((name) => ({ name })),
    };
  }

  private contents(repo: string, path: string, _ref?: string): MockResponse {
    return this.withRepo(repo, (m) => {
      const clean = path.replace(/^\/+|\/+$/g, '');
      const file = m.files[clean];
      const self = (p: string) => `https://api.github.com/repos/${repo}/contents/${p}`;
      if (file !== undefined) {
        const b64 = Buffer.from(file).toString('base64').replace(/.{60}/g, '$&\n');
        return { body: { type: 'file', encoding: 'base64', size: Buffer.byteLength(file), name: clean.split('/').at(-1), path: clean, content: `${b64}\n`, sha: gitBlobSha(file), url: self(clean), html_url: `https://github.com/${repo}/blob/${m.defaultBranch ?? 'main'}/${clean}`, download_url: `https://raw.githubusercontent.com/${repo}/${m.defaultBranch ?? 'main'}/${clean}` } };
      }
      const prefix = clean ? `${clean}/` : '';
      const children = new Map<string, 'file' | 'dir'>();
      for (const p of Object.keys(m.files)) {
        if (!p.startsWith(prefix)) continue;
        const [head, ...rest] = p.slice(prefix.length).split('/');
        children.set(head!, rest.length ? 'dir' : 'file');
      }
      if (!children.size) return this.notFound();
      return { body: [...children.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([name, type]) => ({ type, name, path: `${prefix}${name}`, url: self(`${prefix}${name}`), ...(type === 'file' ? { size: Buffer.byteLength(m.files[`${prefix}${name}`]!), sha: gitBlobSha(m.files[`${prefix}${name}`]!) } : {}) })) };
    });
  }
}
