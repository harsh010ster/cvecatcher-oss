import { generateKeyPairSync } from 'node:crypto';
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import type { CommandRunner, GitConnection, GitHostClient, GitProviderKey, TenantContext } from '@cvecatcher/contracts';
import { FakeGitConnectionStore, InMemorySecretStore, fixedClock, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import { GitHubAppClient, StaticInstallationLocator, gitBlobSha1 } from '../../src/github/index.js';
import { AzureDevOpsClient, BitbucketClient, GenericGitClient, GiteaClient, GitHubHostClient, GitLabClient } from '../../src/git/index.js';

export type Recordings = ConstructorParameters<typeof RecordedHttpClient>[0];

export const COMMIT = 'c0ffee'.padEnd(40, '0');
export const TOKEN = 'glpat-' + 'x'.repeat(20);
export const PKG = '{"name":"app","dependencies":{"lodash":"4.17.20"}}\n';
export const LOCK = '{"lockfileVersion":3}\n';
export const GOMOD = 'module example.com/svc\n';
export const SECRET_SOURCE = 'export const apiKey = "do-not-fetch";\n';
/** Max file size the conformance suite configures: `big/package.json` is over it. */
export const MAX_FILE = 200;

export interface ModelFile { path: string; content: string; mode?: string }
/** The repository every provider serves in the conformance suite. */
export const MODEL: ModelFile[] = [
  { path: 'package.json', content: PKG },
  { path: 'package-lock.json', content: LOCK },
  { path: 'services/api/go.mod', content: GOMOD },
  { path: 'services/api/main.go', content: SECRET_SOURCE },
  { path: 'big/package.json', content: `{"x":"${'a'.repeat(300)}"}` },
  { path: 'linked/package.json', content: 'package.json', mode: '120000' },
  { path: '../evil/package.json', content: '{}' },
  { path: 'vendor/dup/package.json', content: PKG },
];
export const match = (p: string) => /(^|\/)(package\.json|package-lock\.json|go\.mod)$/.test(p);
export const EXPECTED_FILES = ['package-lock.json', 'package.json', 'services/api/go.mod', 'vendor/dup/package.json'];
export const EXPECTED_SKIPPED = [
  { path: '../evil/package.json', reason: 'unsafe-path' },
  { path: 'big/package.json', reason: 'too-large' },
  { path: 'linked/package.json', reason: 'symlink' },
];

export const enc = (s: string) => new TextEncoder().encode(s);
export const sha = (s: string) => gitBlobSha1(enc(s));
export const b64 = (s: string) => Buffer.from(s).toString('base64');
const dirsOf = (files: ModelFile[]) => [...new Set(files.flatMap((f) => f.path.split('/').slice(0, -1).map((_, i, a) => a.slice(0, i + 1).join('/'))))];

/** Unsorted on purpose, over two pages: listRepos must sort and page. */
export const REPO_PAGES = [['acme/zeta', 'acme/app'], ['acme/beta']];
export const SORTED_REPOS = ['acme/app', 'acme/beta', 'acme/zeta'];

export interface World {
  client: GitHostClient;
  http: RecordedHttpClient;
  ctx: TenantContext;
  connection: GitConnection;
  connections: FakeGitConnectionStore;
  secrets: InMemorySecretStore;
  /** Repo name in this provider's form. */
  repo: string;
  /** listRepos result names in this provider's form, sorted. */
  sortedRepos: string[];
  supportsPullRequests: boolean;
  /** Pass a tiny maxCheckoutBytes to the client. */
  withCaps?: (maxCheckoutBytes: number) => GitHostClient;
}

export interface WorldOptions { maxCheckoutBytes?: number; noConnection?: boolean }

async function baseWorld(provider: GitProviderKey, conn: Partial<GitConnection> = {}, opts: WorldOptions = {}) {
  const ctx = tenantContext('t-acme');
  const connections = new FakeGitConnectionStore();
  const secrets = new InMemorySecretStore();
  await secrets.put('t-acme', 'git.conn', TOKEN);
  const connection = opts.noConnection
    ? ({ id: 'none', tenantId: 't-acme', provider, auth: 'token', account: 'acme', secretRef: 'git.conn', createdAt: '', createdBy: 'u1' } as GitConnection)
    : await connections.create(ctx, { provider, auth: 'token', account: 'acme', secretRef: 'git.conn', createdBy: 'u1', ...conn }, '2026-01-01T00:00:00.000Z');
  return { ctx, connections, secrets, connection };
}

const common = (o: WorldOptions) => ({ maxFileBytes: MAX_FILE, ...(o.maxCheckoutBytes ? { maxCheckoutBytes: o.maxCheckoutBytes } : {}), clock: fixedClock('2026-01-01T00:00:00.000Z') });
const noGit = () => new ScriptedCommandRunner({});

// ------------------------------------------------------------------ GitLab

export function gitlabRecordings(): Recordings {
  const P = 'https://gitlab.com/api/v4/projects/acme%2Fapp';
  const r: Recordings = {
    [`GET ${P}`]: { body: { path_with_namespace: 'acme/app', default_branch: 'main', web_url: 'https://gitlab.com/acme/app', namespace: { kind: 'group', full_path: 'acme' }, shared_with_groups: [{ group_full_path: 'acme/security', group_access_level: 30 }, { group_full_path: 'acme/ops', group_access_level: 40 }] } },
    [`GET ${P}/repository/files/package.json?ref=main`]: { body: { encoding: 'base64', content: b64(PKG) } },
    [`GET ${P}/repository/files/services%2Fapi%2Fgo.mod?ref=v1.0.0`]: { body: { encoding: 'base64', content: b64(GOMOD) } },
    [`GET ${P}/repository/files/nope.txt?ref=main`]: { status: 404, body: { message: '404 File Not Found' } },
    [`GET ${P}/repository/commits/main`]: { body: { id: COMMIT } },
    [`GET ${P}/repository/tree?ref=${COMMIT}&recursive=true&per_page=100&page=1`]: {
      body: [...dirsOf(MODEL).map((d) => ({ id: sha(d), type: 'tree', path: d, mode: '040000' })), ...MODEL.map((f) => ({ id: sha(f.content), type: 'blob', path: f.path, mode: f.mode ?? '100644' }))],
    },
    [`POST ${P}/merge_requests`]: { status: 201, body: { iid: 7, web_url: 'https://gitlab.com/acme/app/-/merge_requests/7' } },
    [`GET ${P}/merge_requests/7`]: { body: { iid: 7, description: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', source_branch: 'vc/fix-lodash', state: 'opened' } },
    [`PUT ${P}/merge_requests/7/merge`]: { body: { iid: 7, state: 'merged' } },
    [`GET ${P}/merge_requests/8`]: { status: 404, body: {} },
  };
  for (const f of MODEL) r[`GET ${P}/repository/blobs/${sha(f.content)}/raw`] = { body: f.content };
  const L = (page: number) => `GET https://gitlab.com/api/v4/groups/acme/projects?include_subgroups=true&order_by=path&sort=asc&per_page=100&page=${page}`;
  REPO_PAGES.forEach((names, i) => {
    r[L(i + 1)] = {
      headers: i + 1 < REPO_PAGES.length ? { 'x-next-page': String(i + 2) } : { 'x-next-page': '' },
      body: names.map((n) => ({ path_with_namespace: n, default_branch: 'main', visibility: n === 'acme/beta' ? 'public' : 'private', archived: n === 'acme/zeta', web_url: `https://gitlab.com/${n}` })),
    };
  });
  return r;
}

export async function gitlabWorld(o: WorldOptions = {}, extra: Recordings = {}): Promise<World> {
  const b = await baseWorld('gitlab', {}, o);
  const http = new RecordedHttpClient({ ...gitlabRecordings(), ...extra });
  const mk = (oo: WorldOptions) => new GitLabClient({ http, commands: noGit(), secrets: b.secrets, connections: b.connections, ...common(oo) });
  return { ...b, http, client: mk(o), repo: 'acme/app', sortedRepos: SORTED_REPOS, supportsPullRequests: true, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }) };
}

// ------------------------------------------------------------------ Bitbucket

export function bitbucketRecordings(): Recordings {
  const R = 'https://api.bitbucket.org/2.0/repositories/acme/app';
  const r: Recordings = {
    [`GET ${R}`]: { body: { full_name: 'acme/app', mainbranch: { name: 'main' } } },
    [`GET ${R}/src/main/package.json`]: { headers: { 'content-type': 'application/json' }, body: PKG },
    [`GET ${R}/src/v1.0.0/services/api/go.mod`]: { headers: { 'content-type': 'text/plain' }, body: GOMOD },
    [`GET ${R}/src/main/nope.txt`]: { status: 404, body: { type: 'error' } },
    [`GET ${R}/src/main/services`]: { headers: { 'content-type': 'application/json' }, body: { pagelen: 10, values: [{ type: 'commit_directory', path: 'services/api' }] } },
    [`GET ${R}/commit/main`]: { body: { hash: COMMIT } },
    [`GET ${R}/src/${COMMIT}/?max_depth=100&pagelen=100`]: {
      body: {
        pagelen: 100,
        values: [
          ...dirsOf(MODEL).map((d) => ({ type: 'commit_directory', path: d })),
          ...MODEL.slice(0, 4).map((f) => ({ type: 'commit_file', path: f.path, size: enc(f.content).byteLength, attributes: [] })),
        ],
        next: `${R}/src/${COMMIT}/?max_depth=100&pagelen=100&page=2`,
      },
    },
    [`GET ${R}/src/${COMMIT}/?max_depth=100&pagelen=100&page=2`]: {
      body: {
        pagelen: 100,
        values: MODEL.slice(4).map((f) => ({ type: 'commit_file', path: f.path, size: enc(f.content).byteLength, attributes: f.mode === '120000' ? ['link'] : [] })),
      },
    },
    [`POST ${R}/pullrequests`]: { status: 201, body: { id: 7, links: { html: { href: 'https://bitbucket.org/acme/app/pull-requests/7' } } } },
    [`GET ${R}/pullrequests/7`]: { body: { id: 7, description: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', state: 'OPEN', source: { branch: { name: 'vc/fix-lodash' } } } },
    [`POST ${R}/pullrequests/7/merge`]: { body: { id: 7, state: 'MERGED' } },
    [`GET ${R}/pullrequests/8`]: { status: 404, body: {} },
  };
  for (const f of MODEL) if (!f.path.startsWith('..')) r[`GET ${R}/src/${COMMIT}/${f.path}`] = { body: f.content };
  const L = 'https://api.bitbucket.org/2.0/repositories/acme?sort=full_name&pagelen=100';
  REPO_PAGES.forEach((names, i) => {
    r[`GET ${i === 0 ? L : `${L}&page=${i + 1}`}`] = {
      body: { values: names.map((n) => ({ full_name: n, is_private: n !== 'acme/beta', mainbranch: { name: 'main' }, links: { html: { href: `https://bitbucket.org/${n}` } } })), ...(i + 1 < REPO_PAGES.length ? { next: `${L}&page=${i + 2}` } : {}) },
    };
  });
  return r;
}

export async function bitbucketWorld(o: WorldOptions = {}, extra: Recordings = {}): Promise<World> {
  const b = await baseWorld('bitbucket', {}, o);
  const http = new RecordedHttpClient({ ...bitbucketRecordings(), ...extra });
  const mk = (oo: WorldOptions) => new BitbucketClient({ http, commands: noGit(), secrets: b.secrets, connections: b.connections, ...common(oo) });
  return { ...b, http, client: mk(o), repo: 'acme/app', sortedRepos: SORTED_REPOS, supportsPullRequests: true, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }) };
}

// ------------------------------------------------------------------ Azure DevOps

export const ADO_REPO = 'acme/Platform Team/app';
export function azureRecordings(): Recordings {
  const R = 'https://dev.azure.com/acme/Platform%20Team/_apis/git/repositories/app';
  const V = 'api-version=7.1';
  const TREE = 'eeee'.padEnd(40, '1');
  const r: Recordings = {
    [`GET ${R}/items?path=%2Fpackage.json&includeContent=true&${V}`]: { body: { gitObjectType: 'blob', content: PKG } },
    [`GET ${R}/items?path=%2Fservices%2Fapi%2Fgo.mod&includeContent=true&versionDescriptor.version=v1.0.0&versionDescriptor.versionType=branch&${V}`]: { body: { gitObjectType: 'blob', content: GOMOD } },
    [`GET ${R}/items?path=%2Fnope.txt&includeContent=true&${V}`]: { status: 404, body: { message: 'TF401174: not found' } },
    [`GET ${R}/refs?filter=heads%2Fmain&peelTags=true&${V}`]: { body: { value: [{ name: 'refs/heads/main', objectId: COMMIT }] } },
    [`GET ${R}/commits/${COMMIT}?${V}`]: { body: { commitId: COMMIT, treeId: TREE } },
    [`GET ${R}/trees/${TREE}?recursive=true&${V}`]: {
      body: {
        treeEntries: [
          ...dirsOf(MODEL).map((d) => ({ relativePath: d, mode: '40000', gitObjectType: 'tree', objectId: sha(d) })),
          ...MODEL.map((f) => ({ relativePath: f.path, mode: f.mode ?? '100644', gitObjectType: 'blob', objectId: sha(f.content), size: enc(f.content).byteLength })),
        ],
      },
    },
    [`POST ${R}/pullrequests?${V}`]: { status: 201, body: { pullRequestId: 7 } },
    [`GET ${R}/pullrequests/7?${V}`]: { body: { pullRequestId: 7, description: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', sourceRefName: 'refs/heads/vc/fix-lodash', status: 'active', lastMergeSourceCommit: { commitId: COMMIT } } },
    [`PATCH ${R}/pullrequests/7?${V}`]: { body: { pullRequestId: 7, status: 'completed' } },
    [`GET ${R}/pullrequests/8?${V}`]: { status: 404, body: {} },
  };
  for (const f of MODEL) r[`GET ${R}/blobs/${sha(f.content)}?$format=octetstream&${V}`] = { body: f.content };
  const L = `https://dev.azure.com/acme/_apis/git/repositories?${V}`;
  REPO_PAGES.forEach((names, i) => {
    r[`GET ${i === 0 ? L : `${L}&continuationToken=tok${i + 1}`}`] = {
      headers: i + 1 < REPO_PAGES.length ? { 'x-ms-continuationtoken': `tok${i + 2}` } : {},
      body: { value: names.map((n) => ({ name: n.split('/')[1], defaultBranch: 'refs/heads/main', isDisabled: n === 'acme/zeta', project: { name: 'Platform Team', visibility: 'private' } })) },
    };
  });
  return r;
}

export async function azureWorld(o: WorldOptions = {}, extra: Recordings = {}): Promise<World> {
  const b = await baseWorld('azure-devops', {}, o);
  const http = new RecordedHttpClient({ ...azureRecordings(), ...extra });
  const mk = (oo: WorldOptions) => new AzureDevOpsClient({ http, commands: noGit(), secrets: b.secrets, connections: b.connections, ...common(oo) });
  return {
    ...b, http, client: mk(o), repo: ADO_REPO, sortedRepos: ['acme/Platform Team/app', 'acme/Platform Team/beta', 'acme/Platform Team/zeta'],
    supportsPullRequests: true, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }),
  };
}

// ------------------------------------------------------------------ Gitea

export function giteaRecordings(host = 'https://codeberg.org'): Recordings {
  const R = `${host}/api/v1/repos/acme/app`;
  const tree = [
    ...dirsOf(MODEL).map((d) => ({ path: d, mode: '040000', type: 'tree', sha: sha(d) })),
    ...MODEL.map((f) => ({ path: f.path, mode: f.mode ?? '100644', type: 'blob', sha: sha(f.content), size: enc(f.content).byteLength })),
  ];
  const r: Recordings = {
    [`GET ${R}/contents/package.json`]: { body: { type: 'file', encoding: 'base64', content: b64(PKG) } },
    [`GET ${R}/contents/services/api/go.mod?ref=v1.0.0`]: { body: { type: 'file', encoding: 'base64', content: b64(GOMOD) } },
    [`GET ${R}/contents/nope.txt`]: { status: 404, body: { message: 'not found' } },
    [`GET ${R}/commits?sha=main&limit=1&stat=false&verification=false&files=false`]: { body: [{ sha: COMMIT }] },
    [`GET ${R}/git/trees/${COMMIT}?recursive=true&per_page=1000&page=1`]: { body: { sha: COMMIT, truncated: true, page: 1, tree: tree.slice(0, 6) } },
    [`GET ${R}/git/trees/${COMMIT}?recursive=true&per_page=1000&page=2`]: { body: { sha: COMMIT, truncated: false, page: 2, tree: tree.slice(6) } },
    [`POST ${R}/pulls`]: { status: 201, body: { number: 7, html_url: `${host}/acme/app/pulls/7` } },
    [`GET ${R}/pulls/7`]: { body: { number: 7, body: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', head: { ref: 'vc/fix-lodash' }, merged: false } },
    [`POST ${R}/pulls/7/merge`]: { body: '' },
    [`GET ${R}/pulls/8`]: { status: 404, body: {} },
  };
  for (const f of MODEL) r[`GET ${R}/git/blobs/${sha(f.content)}`] = { body: { sha: sha(f.content), encoding: 'base64', content: b64(f.content) } };
  const names = [...REPO_PAGES.flat(), ...Array.from({ length: 47 }, (_, i) => `acme/r${String(i).padStart(2, '0')}`)]; // 50 on page 1
  r[`GET ${host}/api/v1/orgs/acme/repos?limit=50&page=1`] = { body: names.slice(0, 50).map((n) => ({ full_name: n, default_branch: 'main', private: true, archived: false, html_url: `${host}/${n}` })) };
  r[`GET ${host}/api/v1/orgs/acme/repos?limit=50&page=2`] = { body: [{ full_name: 'acme/aardvark', default_branch: 'trunk', private: false, archived: true, html_url: `${host}/acme/aardvark` }] };
  return r;
}
export const GITEA_SORTED = ['acme/aardvark', ...[...REPO_PAGES.flat(), ...Array.from({ length: 47 }, (_, i) => `acme/r${String(i).padStart(2, '0')}`)].sort()];

export async function giteaWorld(o: WorldOptions = {}, extra: Recordings = {}): Promise<World> {
  const b = await baseWorld('gitea', { host: 'https://codeberg.org' }, o);
  const http = new RecordedHttpClient({ ...giteaRecordings(), ...extra });
  const mk = (oo: WorldOptions) => new GiteaClient({ http, commands: noGit(), secrets: b.secrets, connections: b.connections, ...common(oo) });
  return { ...b, http, client: mk(o), repo: 'acme/app', sortedRepos: GITEA_SORTED, supportsPullRequests: true, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }) };
}

// ------------------------------------------------------------------ GitHub (adapter over GitHubAppClient)

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
export const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const GH = 'https://api.github.com';
const GH_TOKEN = 'ghs_' + 'b'.repeat(36);

export function githubRecordings(): Recordings {
  const R = `${GH}/repos/acme/app`;
  const r: Recordings = {
    [`POST ${GH}/app/installations/42/access_tokens`]: { status: 201, body: { token: GH_TOKEN, expires_at: '2026-01-01T01:00:00Z' } },
    [`GET ${R}/contents/package.json`]: { body: { type: 'file', encoding: 'base64', content: b64(PKG), sha: sha(PKG) } },
    [`GET ${R}/contents/services/api/go.mod?ref=v1.0.0`]: { body: { type: 'file', encoding: 'base64', content: b64(GOMOD), sha: sha(GOMOD) } },
    [`GET ${R}/contents/nope.txt`]: { status: 404, body: { message: 'Not Found' } },
    [`GET ${R}/commits/main`]: { body: `${COMMIT}\n` },
    [`GET ${R}/git/trees/${COMMIT}?recursive=1`]: {
      body: {
        sha: COMMIT, truncated: false,
        tree: [
          ...dirsOf(MODEL).map((d) => ({ path: d, mode: '040000', type: 'tree', sha: sha(d) })),
          ...MODEL.map((f) => ({ path: f.path, mode: f.mode ?? '100644', type: 'blob', sha: sha(f.content), size: enc(f.content).byteLength })),
        ],
      },
    },
    [`POST ${R}/pulls`]: { status: 201, body: { number: 7, html_url: 'https://github.com/acme/app/pull/7' } },
    [`GET ${R}/pulls/7`]: { body: { number: 7, body: 'Fixes CVE-2026-0001 <!-- vc:f1 -->', head: { ref: 'vc/fix-lodash' }, merged: false, html_url: 'https://github.com/acme/app/pull/7' } },
    [`PUT ${R}/pulls/7/merge`]: { body: { merged: true } },
    [`GET ${R}/pulls/8`]: { status: 404, body: {} },
  };
  for (const f of MODEL) r[`GET ${R}/git/blobs/${sha(f.content)}`] = { body: { sha: sha(f.content), encoding: 'base64', content: b64(f.content) } };
  const names = [...REPO_PAGES.flat(), ...Array.from({ length: 97 }, (_, i) => `acme/r${String(i).padStart(2, '0')}`)]; // 100 on page 1
  r[`GET ${GH}/installation/repositories?per_page=100&page=1`] = { body: { total_count: 101, repositories: names.map((n) => ({ full_name: n, default_branch: 'main', private: true, archived: false, html_url: `https://github.com/${n}` })) } };
  r[`GET ${GH}/installation/repositories?per_page=100&page=2`] = { body: { total_count: 101, repositories: [{ full_name: 'acme/aardvark', default_branch: 'main', private: false, archived: true, html_url: 'https://github.com/acme/aardvark' }] } };
  return r;
}
export const GITHUB_SORTED = ['acme/aardvark', ...[...REPO_PAGES.flat(), ...Array.from({ length: 97 }, (_, i) => `acme/r${String(i).padStart(2, '0')}`)].sort()];

export async function githubWorld(o: WorldOptions = {}, extra: Recordings = {}): Promise<World> {
  const b = await baseWorld('github', { auth: 'app', account: '42' }, o);
  const http = new RecordedHttpClient({ ...githubRecordings(), ...extra });
  const mk = (oo: WorldOptions) => {
    const app = new GitHubAppClient({
      appId: '1234', privateKeyPem: PEM, http, commands: noGit(), installations: new StaticInstallationLocator(o.noConnection ? {} : { 't-acme': '42' }),
      ...common(oo),
    });
    return new GitHubHostClient({ app, http, secrets: b.secrets, clock: fixedClock('2026-01-01T00:00:00.000Z') });
  };
  return { ...b, http, client: mk(o), repo: 'acme/app', sortedRepos: GITHUB_SORTED, supportsPullRequests: true, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }) };
}

// ------------------------------------------------------------------ generic (git through a simulated CommandRunner)

/**
 * A git that serves MODEL for the remote, as the real one would for the commands the generic client issues:
 * init/remote/fetch (recorded), rev-parse, ls-tree -z, checkout <commit> -- <paths> (writes into GIT_WORK_TREE),
 * ls-remote --symref. Records every call and its env (so tests can assert where credentials went).
 */
export class FakeGitRunner implements CommandRunner {
  readonly calls: { args: string[]; env: Record<string, string> }[] = [];
  constructor(private readonly files: ModelFile[] = MODEL, private readonly commit = COMMIT) {}
  async run(cmd: Parameters<CommandRunner['run']>[0]) {
    const env = cmd.env ?? {};
    this.calls.push({ args: cmd.args, env });
    const a = cmd.args.filter((x, i, all) => !(x === '-c' || all[i - 1] === '-c'));
    const ok = (stdout = '') => ({ exitCode: 0, stdout, stderr: '' });
    switch (a[0]) {
      case 'init': case 'remote': case 'fetch': return ok();
      case 'rev-parse': return ok(`${this.commit}\n`);
      case 'ls-tree': return ok(this.files.map((f) => `${f.mode ?? '100644'} blob ${sha(f.content)}\t${f.path}\0`).join(''));
      case 'ls-remote': return ok(`ref: refs/heads/trunk\tHEAD\n${this.commit}\tHEAD\n`);
      case 'checkout': {
        const sep = a.indexOf('--');
        const wt = env.GIT_WORK_TREE ?? cmd.cwd!;
        const paths = sep >= 0 ? a.slice(sep + 1) : this.files.filter((f) => !f.path.startsWith('..')).map((f) => f.path);
        for (const p of paths) {
          const f = this.files.find((x) => x.path === p);
          if (!f) return { exitCode: 1, stdout: '', stderr: `pathspec '${p}' did not match` };
          await mkdir(dirname(join(wt, p)), { recursive: true });
          await writeFile(join(wt, p), f.content);
        }
        return ok();
      }
      default: return { exitCode: 1, stdout: '', stderr: `unexpected git ${a.join(' ')}` };
    }
  }
}

export const GENERIC_URL = 'https://git.example.com/acme/app.git';

export async function genericWorld(o: WorldOptions = {}): Promise<World & { git: FakeGitRunner }> {
  const b = await baseWorld('generic', { host: GENERIC_URL }, o);
  const git = new FakeGitRunner();
  const http = new RecordedHttpClient({});
  const mk = (oo: WorldOptions) => new GenericGitClient({
    commands: git, secrets: b.secrets, connections: b.connections, maxFileBytes: MAX_FILE, allowAnonymous: false,
    ...(oo.maxCheckoutBytes ? { maxCheckoutBytes: oo.maxCheckoutBytes } : {}),
  });
  return { ...b, git, http, client: mk(o), repo: GENERIC_URL, sortedRepos: ['acme/app'], supportsPullRequests: false, withCaps: (m) => mk({ ...o, maxCheckoutBytes: m }) };
}

export const WORLDS: Record<GitProviderKey, (o?: WorldOptions) => Promise<World>> = {
  github: githubWorld, gitlab: gitlabWorld, bitbucket: bitbucketWorld, 'azure-devops': azureWorld, gitea: giteaWorld, generic: genericWorld,
};
