import { describe, expect, it } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { mkdir, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import type { CommandRunner } from '@cvecatcher/contracts';
import { fixedClock, RecordingLogger, tenantContext } from '@cvecatcher/contracts/fakes';
import { RecordedHttpClient } from '../../src/runtime/http.js';
import { ScriptedCommandRunner } from '../../src/runtime/commands.js';
import { GitHubAppClient, GitHubRateLimiter, GitHubRateLimitError, StaticInstallationLocator, gitBlobSha1, isSafeRepoPath } from '../../src/github/index.js';

const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const PEM = privateKey.export({ type: 'pkcs1', format: 'pem' }).toString();
const API = 'https://api.github.com';
const TOKEN = 'ghs_' + 'b'.repeat(36);
const TOKEN_URL = `POST ${API}/app/installations/42/access_tokens`;
const COMMIT = 'c0ffee'.padEnd(40, '0');
const REPO = 'acme/app';

/** Dependency files in these tests: manifests and lockfiles only. */
const match = (p: string) => /(^|\/)(package\.json|package-lock\.json|go\.mod)$/.test(p);

const enc = (s: string) => new TextEncoder().encode(s);
const sha = (s: string) => gitBlobSha1(enc(s));
const PKG = '{"name":"app","dependencies":{"lodash":"4.17.20"}}\n';
const LOCK = '{"lockfileVersion":3}\n';
const GOMOD = 'module example.com/svc\n';
const SECRET_SOURCE = 'export const apiKey = "do-not-fetch";\n';

function tree(entries: { path: string; content?: string; mode?: string; type?: string; sha?: string; size?: number }[], truncated = false) {
  return {
    sha: COMMIT,
    truncated,
    tree: entries.map((e) => ({
      path: e.path, mode: e.mode ?? '100644', type: e.type ?? 'blob',
      sha: e.sha ?? sha(e.content ?? e.path), ...(e.type === 'tree' || e.type === 'commit' ? {} : { size: e.size ?? enc(e.content ?? e.path).byteLength }),
    })),
  };
}
const blob = (content: string) => ({ body: { sha: sha(content), encoding: 'base64', content: Buffer.from(content).toString('base64').replace(/(.{60})/g, '$1\n'), size: enc(content).byteLength } });

function makeClient(recordings: ConstructorParameters<typeof RecordedHttpClient>[0], extra: Partial<ConstructorParameters<typeof GitHubAppClient>[0]> = {}) {
  const http = new RecordedHttpClient({ [TOKEN_URL]: { status: 201, body: { token: TOKEN, expires_at: '2026-01-01T01:00:00Z' } }, ...recordings });
  const client = new GitHubAppClient({
    appId: '1234', privateKeyPem: PEM, http, commands: new ScriptedCommandRunner({}),
    installations: new StaticInstallationLocator({ 't-acme': '42' }), clock: fixedClock('2026-01-01T00:00:00.000Z'), ...extra,
  });
  return { client, http };
}

const resolveRef = (ref = 'main') => ({ [`GET ${API}/repos/${REPO}/commits/${ref}`]: { body: `${COMMIT}\n` } });
const treeUrl = `GET ${API}/repos/${REPO}/git/trees/${COMMIT}?recursive=1`;
const blobUrl = (s: string) => `GET ${API}/repos/${REPO}/git/blobs/${s}`;

function listFiles(dir: string, prefix = ''): string[] {
  return readdirSync(join(dir, prefix), { withFileTypes: true }).flatMap((d) => {
    const rel = prefix ? `${prefix}/${d.name}` : d.name;
    return d.isDirectory() ? listFiles(dir, rel) : [rel];
  }).sort();
}

describe('GitHubAppClient.checkoutFiles (tree API + blobs)', () => {
  it('fetches only matching blobs, once per distinct sha, at their real paths', async () => {
    const { client, http } = makeClient({
      ...resolveRef(),
      [treeUrl]: {
        body: tree([
          { path: 'src', type: 'tree', sha: 'a'.repeat(40) },
          { path: 'src/secret.ts', content: SECRET_SOURCE },
          { path: 'package.json', content: PKG },
          { path: 'package-lock.json', content: LOCK },
          { path: 'services/api/package.json', content: PKG }, // same content as the root: fetched once
          { path: 'services/api/go.mod', content: GOMOD },
          { path: 'third_party/lib', type: 'commit', sha: 'b'.repeat(40) }, // submodule: never fetched
        ]),
      },
      [blobUrl(sha(PKG))]: blob(PKG),
      [blobUrl(sha(LOCK))]: blob(LOCK),
      [blobUrl(sha(GOMOD))]: blob(GOMOD),
    });
    const ctx = tenantContext('t-acme');
    const co = await client.checkoutFiles(ctx, REPO, 'main', match);
    try {
      expect(co.commit).toBe(COMMIT);
      expect(co.via).toBe('api');
      expect(co.files.map((f) => f.path)).toEqual(['package-lock.json', 'package.json', 'services/api/go.mod', 'services/api/package.json']);
      expect(co.files.find((f) => f.path === 'package.json')).toEqual({ path: 'package.json', blobSha: sha(PKG), size: enc(PKG).byteLength });
      expect(listFiles(co.path)).toEqual(['package-lock.json', 'package.json', 'services/api/go.mod', 'services/api/package.json']);
      expect(readFileSync(join(co.path, 'services/api/package.json'), 'utf8')).toBe(PKG);
      // No blob outside `match` is ever requested; identical content is requested once.
      const blobRequests = http.requests.filter((r) => r.includes('/git/blobs/'));
      expect(blobRequests.sort()).toEqual([blobUrl(sha(GOMOD)), blobUrl(sha(LOCK)), blobUrl(sha(PKG))].sort());
      expect(http.requests.some((r) => r.includes(sha(SECRET_SOURCE)))).toBe(false);
      // Logs: counts, never paths or content.
      const logged = JSON.stringify((ctx.logger as RecordingLogger).lines);
      expect(logged).not.toContain('services/api');
      expect(logged).not.toContain(TOKEN);
      expect(logged).toContain('"files":4');
    } finally {
      await co.cleanup();
    }
    expect(existsSync(co.path)).toBe(false);
    await co.cleanup(); // idempotent
  });

  it('never writes symlinks or paths that escape the checkout, and reports them', async () => {
    const evil = '{"name":"evil"}';
    const { client, http } = makeClient({
      ...resolveRef(),
      [treeUrl]: {
        body: tree([
          { path: 'package.json', content: PKG },
          { path: 'linked/package.json', mode: '120000', content: '../../../../etc/passwd' },
          { path: '../outside/package.json', content: evil },
          { path: 'a/../../package.json', content: evil },
          { path: '/abs/package.json', content: evil },
          { path: '.git/hooks/package.json', content: evil },
        ]),
      },
      [blobUrl(sha(PKG))]: blob(PKG),
    });
    const co = await client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', match);
    try {
      expect(listFiles(co.path)).toEqual(['package.json']);
      expect(co.skipped).toEqual([
        { path: '../outside/package.json', reason: 'unsafe-path' },
        { path: '.git/hooks/package.json', reason: 'unsafe-path' },
        { path: '/abs/package.json', reason: 'unsafe-path' },
        { path: 'a/../../package.json', reason: 'unsafe-path' },
        { path: 'linked/package.json', reason: 'symlink' },
      ]);
      expect(http.requests.filter((r) => r.includes('/git/blobs/'))).toEqual([blobUrl(sha(PKG))]);
      expect(existsSync(join(co.path, '..', 'outside'))).toBe(false);
      expect(lstatSync(join(co.path, 'package.json')).isSymbolicLink()).toBe(false);
    } finally {
      await co.cleanup();
    }
  });

  it('skips files over the per-file cap without fetching them', async () => {
    const big = 'x'.repeat(64);
    const { client, http } = makeClient({
      ...resolveRef(),
      [treeUrl]: { body: tree([{ path: 'package.json', content: PKG }, { path: 'big/package-lock.json', content: big }]) },
      [blobUrl(sha(PKG))]: blob(PKG),
    }, { maxFileBytes: 60 });
    const co = await client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', match);
    try {
      expect(co.files.map((f) => f.path)).toEqual(['package.json']);
      expect(co.skipped).toEqual([{ path: 'big/package-lock.json', reason: 'too-large' }]);
      expect(http.requests.some((r) => r.includes(sha(big)))).toBe(false);
    } finally {
      await co.cleanup();
    }
  });

  it('fails (and cleans up) when the files exceed the checkout cap or a blob does not match its sha', async () => {
    const capped = makeClient({ ...resolveRef(), [treeUrl]: { body: tree([{ path: 'package.json', content: PKG }, { path: 'b/package.json', content: LOCK }]) } }, { maxCheckoutBytes: 10, checkoutRoot: undefined });
    await expect(capped.client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', match)).rejects.toThrow(/size cap/);
    const tampered = makeClient({ ...resolveRef(), [treeUrl]: { body: tree([{ path: 'package.json', content: PKG }]) }, [blobUrl(sha(PKG))]: blob(LOCK) });
    await expect(tampered.client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', match)).rejects.toThrow(/does not match its sha/);
  });

  it('validates repo and ref before any request', async () => {
    const { client, http } = makeClient({});
    await expect(client.checkoutFiles(tenantContext('t-acme'), REPO, '--upload-pack=x', match)).rejects.toThrow(/invalid git ref/);
    await expect(client.checkoutFiles(tenantContext('t-acme'), '../x', 'main', match)).rejects.toThrow(/invalid repository/);
    expect(http.requests).toEqual([]);
  });
});

/**
 * Partial-clone path. ScriptedCommandRunner answers the git steps; `checkout` additionally writes the requested paths
 * into GIT_WORK_TREE the way git would (with the content git would fetch for them).
 */
function partialCloneRunner(lsTree: string, contents: Record<string, string>) {
  const scripted = new ScriptedCommandRunner({
    'git init -q': {},
    [`git remote add origin https://github.com/${REPO}.git`]: {},
    [`git fetch -q --filter=blob:none --depth 1 --no-tags origin ${COMMIT}`]: {},
    [`git ls-tree -r -z --full-tree ${COMMIT}`]: { stdout: lsTree },
    [`${PREFETCH} *`]: {},
    [`git checkout -q ${COMMIT} -- *`]: {},
  });
  const envs: Record<string, string>[] = [];
  const runner: CommandRunner & { calls: string[]; envs: Record<string, string>[] } = {
    calls: scripted.calls,
    envs,
    async run(cmd) {
      envs.push(cmd.env ?? {});
      const r = await scripted.run(cmd);
      if (cmd.args[0] === 'init') await mkdir(join(cmd.env!.GIT_DIR!, 'objects'), { recursive: true });
      if (cmd.args[0] === 'checkout') {
        for (const p of cmd.args.slice(cmd.args.indexOf('--') + 1)) {
          await mkdir(join(cmd.env!.GIT_WORK_TREE!, p, '..'), { recursive: true });
          await writeFile(join(cmd.env!.GIT_WORK_TREE!, p), contents[p] ?? '');
        }
      }
      return r;
    },
  };
  return runner;
}
const PREFETCH = 'git -c fetch.negotiationAlgorithm=noop fetch -q --no-tags --no-write-fetch-head --recurse-submodules=no --filter=blob:none origin';
const lsTreeLine = (mode: string, type: string, s: string, path: string) => `${mode} ${type} ${s}\t${path}\0`;

describe('GitHubAppClient.checkoutFiles (blob-less partial clone)', () => {
  const lsTree = [
    lsTreeLine('040000', 'tree', 'a'.repeat(40), 'src'),
    lsTreeLine('100644', 'blob', sha(SECRET_SOURCE), 'src/secret.ts'),
    lsTreeLine('100644', 'blob', sha(PKG), 'package.json'),
    lsTreeLine('100644', 'blob', sha(GOMOD), 'svc/go.mod'),
    lsTreeLine('120000', 'blob', 'd'.repeat(40), 'link/package.json'),
    lsTreeLine('160000', 'commit', 'e'.repeat(40), 'vendor/sub'),
    lsTreeLine('100644', 'blob', sha('x'), 'weird name -- with spaces/package.json'),
  ].join('');

  it('falls back when the tree is truncated and checks out only the matching paths', async () => {
    const runner = partialCloneRunner(lsTree, { 'package.json': PKG, 'svc/go.mod': GOMOD, 'weird name -- with spaces/package.json': 'x' });
    const { client, http } = makeClient({ ...resolveRef(), [treeUrl]: { body: tree([], true) } }, { commands: runner });
    const ctx = tenantContext('t-acme');
    const co = await client.checkoutFiles(ctx, REPO, 'main', match);
    try {
      expect(co.via).toBe('partial-clone');
      expect(co.commit).toBe(COMMIT);
      expect(runner.calls).toEqual([
        'git init -q',
        `git remote add origin https://github.com/${REPO}.git`,
        `git fetch -q --filter=blob:none --depth 1 --no-tags origin ${COMMIT}`,
        `git ls-tree -r -z --full-tree ${COMMIT}`,
        `${PREFETCH} ${[sha(PKG), sha(GOMOD), sha('x')].sort().join(' ')}`,
        `git checkout -q ${COMMIT} -- package.json svc/go.mod weird name -- with spaces/package.json`,
      ]);
      // Only matching paths; the git directory is outside the result and gone.
      expect(listFiles(co.path)).toEqual(['package.json', 'svc/go.mod', 'weird name -- with spaces/package.json']);
      expect(co.files).toEqual([
        { path: 'package.json', blobSha: sha(PKG), size: enc(PKG).byteLength },
        { path: 'svc/go.mod', blobSha: sha(GOMOD), size: enc(GOMOD).byteLength },
        { path: 'weird name -- with spaces/package.json', blobSha: sha('x'), size: 1 },
      ]);
      expect(co.skipped).toEqual([{ path: 'link/package.json', reason: 'symlink' }]);
      expect(existsSync(runner.envs[0]!.GIT_DIR!)).toBe(false);
      // Token: never in argv, only in the env-based extraheader; literal pathspecs.
      expect(runner.calls.join(' ')).not.toContain(TOKEN);
      expect(runner.envs.every((e) => e.GIT_CONFIG_VALUE_0 === `AUTHORIZATION: basic ${Buffer.from(`x-access-token:${TOKEN}`).toString('base64')}` && e.GIT_LITERAL_PATHSPECS === '1')).toBe(true);
      expect(http.requests.some((r) => r.includes('/git/blobs/'))).toBe(false);
      expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain('svc/go.mod');
    } finally {
      await co.cleanup();
    }
  });

  it('falls back when more files match than maxApiFiles', async () => {
    const runner = partialCloneRunner(lsTree, { 'package.json': PKG, 'svc/go.mod': GOMOD });
    const { client, http } = makeClient({
      ...resolveRef(),
      [treeUrl]: { body: tree([{ path: 'package.json', content: PKG }, { path: 'svc/go.mod', content: GOMOD }]) },
    }, { commands: runner, maxApiFiles: 1 });
    const co = await client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', (p) => p === 'package.json' || p === 'svc/go.mod');
    try {
      expect(co.via).toBe('partial-clone');
      expect(co.files.map((f) => f.path)).toEqual(['package.json', 'svc/go.mod']);
      expect(http.requests.some((r) => r.includes('/git/blobs/'))).toBe(false);
    } finally {
      await co.cleanup();
    }
  });

  it('checks out in batches and removes everything when a git step fails', async () => {
    const many = Array.from({ length: 450 }, (_, i) => `m${String(i).padStart(3, '0')}/package.json`);
    const runner = partialCloneRunner(many.map((p) => lsTreeLine('100644', 'blob', sha(p), p)).join(''), {});
    const { client } = makeClient({ ...resolveRef(), [treeUrl]: { body: tree([], true) } }, { commands: runner });
    const co = await client.checkoutFiles(tenantContext('t-acme'), REPO, 'main', match);
    expect(runner.calls.filter((c) => c.startsWith('git checkout'))).toHaveLength(3);
    expect(runner.calls.filter((c) => c.startsWith(PREFETCH))).toHaveLength(1); // every blob in one fetch
    expect(co.files).toHaveLength(450);
    await co.cleanup();

    const failing = new ScriptedCommandRunner({ 'git init -q': {}, 'git remote add *': {}, 'git fetch *': { exitCode: 128, stderr: `fatal: https://x-access-token:${TOKEN}@github.com` } });
    const ctx = tenantContext('t-acme');
    const f = makeClient({ ...resolveRef(), [treeUrl]: { body: tree([], true) } }, { commands: failing });
    await expect(f.client.checkoutFiles(ctx, REPO, 'main', match)).rejects.toThrow(/failed at fetch \(exit 128\)/);
    expect(JSON.stringify((ctx.logger as RecordingLogger).lines)).not.toContain(TOKEN);
  });
});

describe('GitHubAppClient.changedPaths', () => {
  const BASE = '1'.repeat(40);
  const HEAD = '2'.repeat(40);
  const url = `GET ${API}/repos/${REPO}/compare/${BASE}...${HEAD}?per_page=1`;
  const ctx = tenantContext('t-acme');

  it('lists changed paths, including the old path of a rename', async () => {
    const { client } = makeClient({
      [url]: { body: { status: 'ahead', files: [{ filename: 'src/a.ts' }, { filename: 'svc/go.mod', previous_filename: 'go.mod', status: 'renamed' }, { filename: 'package-lock.json' }] } },
    });
    expect(await client.changedPaths(ctx, REPO, BASE, HEAD)).toEqual(['go.mod', 'package-lock.json', 'src/a.ts', 'svc/go.mod']);
  });

  it('returns null when GitHub cannot say exactly', async () => {
    const zeros = makeClient({});
    expect(await zeros.client.changedPaths(ctx, REPO, '0'.repeat(40), HEAD)).toBeNull(); // new branch
    expect(zeros.http.requests).toEqual([]);
    for (const status of [404, 422]) {
      const { client } = makeClient({ [url]: { status, body: { message: 'No common ancestor' } } });
      expect(await client.changedPaths(ctx, REPO, BASE, HEAD)).toBeNull(); // force push
    }
    const diverged = makeClient({ [url]: { body: { status: 'diverged', files: [] } } });
    expect(await diverged.client.changedPaths(ctx, REPO, BASE, HEAD)).toBeNull();
    const capped = makeClient({ [url]: { body: { status: 'ahead', files: Array.from({ length: 300 }, (_, i) => ({ filename: `f${i}` })) } } });
    expect(await capped.client.changedPaths(ctx, REPO, BASE, HEAD)).toBeNull();
    const err = makeClient({ [url]: { status: 500, body: {} } });
    await expect(err.client.changedPaths(ctx, REPO, BASE, HEAD)).rejects.toThrow(/HTTP 500/);
  });
});

describe('rate limits', () => {
  it('waits for retry-after on a secondary rate limit and retries', async () => {
    const slept: number[] = [];
    const clock = fixedClock('2026-01-01T00:00:00.000Z');
    const http = new RecordedHttpClient({ [TOKEN_URL]: { status: 201, body: { token: TOKEN, expires_at: '2026-01-01T01:00:00Z' } } });
    let n = 0;
    const spy = {
      async request(req: Parameters<RecordedHttpClient['request']>[0]) {
        if (req.url.endsWith('/access_tokens')) return http.request(req);
        n++;
        return n === 1
          ? { status: 403, headers: { 'retry-after': '7', 'x-ratelimit-remaining': '4000' }, body: enc('{"message":"secondary rate limit"}') }
          : { status: 200, headers: { 'x-ratelimit-remaining': '3999' }, body: enc(`${COMMIT}\n`) };
      },
    };
    const client = new GitHubAppClient({
      appId: '1', privateKeyPem: PEM, http: spy, commands: new ScriptedCommandRunner({}), installations: new StaticInstallationLocator({ 't-acme': '42' }), clock,
      rateLimit: { sleep: async (ms) => { slept.push(ms); } },
    });
    expect(await client.resolveCommit(tenantContext('t-acme'), REPO, 'main')).toBe(COMMIT);
    expect(n).toBe(2);
    expect(slept).toEqual([7000]);
  });

  it('keeps a reserve of the primary budget and waits for the reset', async () => {
    const clock = fixedClock('2026-01-01T00:00:00.000Z');
    const slept: number[] = [];
    const limiter = new GitHubRateLimiter({ clock, reserve: 10, sleep: async (ms) => { slept.push(ms); clock.set(new Date(clock.now().getTime() + ms).toISOString()); } });
    await limiter.acquire('42');
    const reset = Date.parse('2026-01-01T00:10:00.000Z') / 1000;
    expect(limiter.observe('42', { status: 200, headers: { 'X-RateLimit-Remaining': '10', 'X-RateLimit-Reset': String(reset) } })).toBeNull();
    await limiter.acquire('42');
    expect(slept).toEqual([10 * 60_000]);
    // Another installation is not affected.
    await limiter.acquire('43');
    expect(slept).toHaveLength(1);
  });

  it('spreads bursts with the token bucket and refuses waits beyond the maximum', async () => {
    const clock = fixedClock('2026-01-01T00:00:00.000Z');
    const slept: number[] = [];
    const limiter = new GitHubRateLimiter({ clock, burst: 2, perSecond: 4, sleep: async (ms) => { slept.push(ms); } }); // fixed clock: never hangs
    await Promise.all([1, 2, 3, 4].map(() => limiter.acquire('42')));
    expect(slept).toEqual([250, 250]);
    expect(limiter.observe('42', { status: 403, headers: {} })).toBeNull(); // a permission 403 is not a rate limit
    const strict = new GitHubRateLimiter({ clock, maxWaitMs: 1000, sleep: async () => {} });
    expect(strict.observe('42', { status: 429, headers: { 'retry-after': '120' } })).toBe(120_000);
    await expect(strict.acquire('42')).rejects.toBeInstanceOf(GitHubRateLimitError);
  });
});

describe('isSafeRepoPath', () => {
  it.each([
    ['package.json', true], ['a/b/go.mod', true], ['weird name/package.json', true],
    ['', false], ['/etc/passwd', false], ['../x', false], ['a/../b', false], ['a/./b', false], ['a//b', false], ['a\\b', false], ['.git/config', false], ['a/.GIT/x', false], ['a\0b', false],
  ])('%j -> %s', (p, ok) => expect(isSafeRepoPath(p)).toBe(ok));
});
