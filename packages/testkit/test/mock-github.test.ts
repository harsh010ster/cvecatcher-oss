import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { gitBlobSha, MockGitHubServer, readRepoFile } from '../src/index.js';

let gh: MockGitHubServer;
const TOKEN = 'ghs_testtoken000000000000000000000000';
const api = async (method: string, path: string, body?: unknown, token: string | null = TOKEN) => {
  const res = await fetch(`${gh.url}${path}`, {
    method,
    headers: { accept: 'application/vnd.github+json', ...(token ? { authorization: `Bearer ${token}` } : {}), ...(body ? { 'content-type': 'application/json' } : {}) },
    ...(body ? { body: JSON.stringify(body) } : {}),
  });
  return { status: res.status, headers: res.headers, json: (await res.json()) as Record<string, unknown> & unknown[] };
};

beforeEach(async () => { gh = await MockGitHubServer.start(); });
afterEach(async () => { await gh.close(); });

describe('MockGitHubServer', () => {
  it('serves fixture repo contents as base64 with git blob SHAs', async () => {
    const r = await api('GET', '/repos/acme/monorepo/contents/.github/CODEOWNERS?ref=main');
    expect(r.status).toBe(200);
    expect(r.json).toMatchObject({ type: 'file', encoding: 'base64', path: '.github/CODEOWNERS' });
    const content = readRepoFile('monorepo', '.github/CODEOWNERS');
    expect(Buffer.from(String(r.json['content']), 'base64').toString()).toBe(content);
    expect(r.json['sha']).toBe(gitBlobSha(content));
    expect(r.headers.get('x-github-request-id')).toMatch(/^TESTKIT:/);
  });

  it('lists directories and 404s for unknown paths or repos', async () => {
    const dir = await api('GET', '/repos/acme/monorepo/contents/services');
    expect((dir.json as unknown as { name: string; type: string }[]).map((e) => [e.name, e.type])).toEqual([['payments', 'dir'], ['search', 'dir']]);
    expect((await api('GET', '/repos/acme/monorepo/contents/nope.txt')).status).toBe(404);
    expect((await api('GET', '/repos/acme/unknown')).json).toMatchObject({ message: 'Not Found' });
  });

  it('requires authentication', async () => {
    const r = await api('GET', '/repos/acme/monorepo', undefined, null);
    expect(r.status).toBe(401);
    expect(r.json['message']).toBe('Requires authentication');
    const open = await MockGitHubServer.start({ requireAuth: false, repos: { 'o/r': { files: { 'a.txt': 'x' } } } });
    try {
      expect((await fetch(`${open.url}/repos/o/r`)).status).toBe(200);
    } finally {
      await open.close();
    }
  });

  it('returns repo teams derived from CODEOWNERS', async () => {
    const r = await api('GET', '/repos/acme/monorepo/teams');
    expect((r.json as unknown as { slug: string }[]).map((t) => t.slug)).toEqual(['payments', 'platform', 'search']);
    expect(r.json[0]).toMatchObject({ permission: 'push' });
  });

  it('creates, comments on, labels and merges pull requests', async () => {
    const pr = await api('POST', '/repos/acme/checkout-mailer/pulls', { title: 'fix(deps): update lodash to 4.17.21', head: 'renovate/lodash-4.x', base: 'main', body: 'Fixes CVE-2021-23337' });
    expect(pr.status).toBe(201);
    expect(pr.json).toMatchObject({ number: 1, state: 'open', merged: false, html_url: 'https://github.com/acme/checkout-mailer/pull/1' });
    expect((await api('POST', '/repos/acme/checkout-mailer/pulls', { head: 'x' })).status).toBe(422);

    await api('POST', '/repos/acme/checkout-mailer/issues/1/comments', { body: 'cvecatcher: auto-merge allowed' });
    const labels = await api('POST', '/repos/acme/checkout-mailer/issues/1/labels', { labels: ['security', 'dependencies'] });
    expect((labels.json as unknown as { name: string }[]).map((l) => l.name)).toEqual(['dependencies', 'security']);

    gh.setCommitStatus('acme/checkout-mailer', String((pr.json['head'] as { sha: string }).sha), 'success');
    const status = await api('GET', `/repos/acme/checkout-mailer/commits/${(pr.json['head'] as { sha: string }).sha}/status`);
    expect(status.json['state']).toBe('success');
    const pending = await api('GET', '/repos/acme/checkout-mailer/commits/deadbeef/check-runs');
    expect(pending.json['check_runs']).toMatchObject([{ status: 'in_progress', conclusion: null }]);

    const merge = await api('PUT', '/repos/acme/checkout-mailer/pulls/1/merge', { merge_method: 'squash' });
    expect(merge.json).toMatchObject({ merged: true, message: 'Pull Request successfully merged' });
    expect((await api('PUT', '/repos/acme/checkout-mailer/pulls/1/merge', {})).status).toBe(405);
    expect(gh.pull('acme/checkout-mailer', 1)).toMatchObject({ merged: true, mergeMethod: 'squash', comments: ['cvecatcher: auto-merge allowed'] });
    expect(gh.callsTo('/repos/:owner/:repo/pulls/:number/merge', 'PUT')).toHaveLength(2);
    expect(JSON.stringify(gh.calls)).not.toContain(TOKEN);
  });

  it('issues installation tokens and supports route overrides / failure injection', async () => {
    const tok = await api('POST', '/app/installations/42/access_tokens', {});
    expect(tok.status).toBe(201);
    expect(String(tok.json['token'])).toMatch(/^ghs_/);

    gh.failNext('GET', '/repos/:owner/:repo', { status: 502, body: { message: 'Server Error' } });
    expect((await api('GET', '/repos/acme/greeter')).status).toBe(502);
    expect((await api('GET', '/repos/acme/greeter')).json).toMatchObject({ full_name: 'acme/greeter', default_branch: 'main' });

    gh.route('GET', '/repos/:owner/:repo', (req) => ({ body: { full_name: `${req.params['owner']}/${req.params['repo']}`, archived: true } }));
    expect((await api('GET', '/repos/acme/greeter')).json).toEqual({ full_name: 'acme/greeter', archived: true });
  });
});
