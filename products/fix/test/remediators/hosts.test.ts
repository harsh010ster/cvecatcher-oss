/** One function for every host's PR/MR URL, Renovate platform settings, clone URL; log parsing per host. */
import { describe, expect, it } from 'vitest';
import {
  cloneUrl, findPullRequest, gitAuthorization, hostBase, isPrHost, parseRenovateLog, pullRequestUrl, renovatePlatform,
} from '../../src/remediators/index.js';
import { fixture } from './helpers.js';

describe('pullRequestUrl', () => {
  const cases: [Parameters<typeof pullRequestUrl>, string][] = [
    [['github', undefined, 'acme/payments', 412], 'https://github.com/acme/payments/pull/412'],
    [['github', 'https://ghe.example.com/', 'acme/payments', 4], 'https://ghe.example.com/acme/payments/pull/4'],
    [['gitlab', undefined, 'acme/payments', 7], 'https://gitlab.com/acme/payments/-/merge_requests/7'],
    [['gitlab', undefined, 'group/sub/payments', 7], 'https://gitlab.com/group/sub/payments/-/merge_requests/7'],
    [['gitlab', 'https://git.example.com/gitlab/', 'acme/payments', 7], 'https://git.example.com/gitlab/acme/payments/-/merge_requests/7'],
    [['gitlab', 'https://gitlab.example.com:8443', 'acme/payments', 7], 'https://gitlab.example.com:8443/acme/payments/-/merge_requests/7'],
    [['bitbucket', undefined, 'acme/payments', 3], 'https://bitbucket.org/acme/payments/pull-requests/3'],
    [['azure-devops', undefined, 'acme/Pay Ments/payments', 9], 'https://dev.azure.com/acme/Pay%20Ments/_git/payments/pullrequest/9'],
    [['azure-devops', 'https://tfs.example.com/tfs', 'coll/proj/payments', 9], 'https://tfs.example.com/tfs/coll/proj/_git/payments/pullrequest/9'],
    [['gitea', undefined, 'acme/payments', 2], 'https://gitea.com/acme/payments/pulls/2'],
    [['gitea', 'https://code.example.org/', 'acme/payments', 2], 'https://code.example.org/acme/payments/pulls/2'],
  ];
  for (const [args, url] of cases) it(`${args[0]} ${args[1] ?? '(cloud)'} ${args[2]}`, () => expect(pullRequestUrl(...args)).toBe(url));

  it('rejects malformed input', () => {
    expect(() => pullRequestUrl('gitlab', undefined, 'payments', 1)).toThrow(/2 parts/);
    expect(() => pullRequestUrl('azure-devops', undefined, 'acme/payments', 1)).toThrow(/3 parts/);
    expect(() => pullRequestUrl('github', undefined, 'acme/payments', 0)).toThrow(/invalid/);
    expect(() => pullRequestUrl('gitea', 'ftp://x', 'acme/payments', 1)).toThrow(/http/);
  });

  it('Bitbucket is Cloud only: a host is ignored', () => expect(hostBase('bitbucket', 'https://bb.example.com')).toBe('https://bitbucket.org'));
  it('generic hosts have no pull requests', () => {
    expect(isPrHost('generic')).toBe(false);
    expect(['github', 'gitlab', 'bitbucket', 'azure-devops', 'gitea'].every((p) => isPrHost(p as never))).toBe(true);
  });
});

describe('renovatePlatform / cloneUrl / gitAuthorization', () => {
  it('maps each host to Renovate platform, endpoint and repository name', () => {
    expect(renovatePlatform('gitlab', 'https://gl.example.com/', 'a/b')).toEqual({ platform: 'gitlab', endpoint: 'https://gl.example.com/api/v4/', repository: 'a/b' });
    expect(renovatePlatform('bitbucket', undefined, 'a/b')).toEqual({ platform: 'bitbucket', endpoint: 'https://api.bitbucket.org/2.0/', repository: 'a/b' });
    expect(renovatePlatform('azure-devops', undefined, 'org/proj/repo')).toEqual({ platform: 'azure', endpoint: 'https://dev.azure.com/org/', repository: 'proj/repo' });
    expect(renovatePlatform('gitea', undefined, 'a/b')).toEqual({ platform: 'gitea', endpoint: 'https://gitea.com/api/v1/', repository: 'a/b' });
  });
  it('clone URLs', () => {
    expect(cloneUrl('gitlab', 'https://gl.example.com', 'g/s/p')).toBe('https://gl.example.com/g/s/p.git');
    expect(cloneUrl('azure-devops', undefined, 'org/proj/repo')).toBe('https://dev.azure.com/org/proj/_git/repo');
  });
  it('git Authorization headers', () => {
    const dec = (h: string) => Buffer.from(h.replace(/^Basic /, ''), 'base64').toString();
    expect(dec(gitAuthorization('gitlab', { token: 't' }))).toBe('oauth2:t');
    expect(dec(gitAuthorization('bitbucket', { token: 't' }))).toBe('x-token-auth:t');
    expect(dec(gitAuthorization('bitbucket', { token: 'p', username: 'u' }))).toBe('u:p');
    expect(dec(gitAuthorization('azure-devops', { token: 't' }))).toBe(':t');
    expect(gitAuthorization('gitea', { token: 't', authorization: 'Bearer x' })).toBe('Bearer x');
  });
});

describe('findPullRequest per host (PR #94 finding 2: GitHub-shaped links on GitLab)', () => {
  const base = { depNames: ['lodash'], targetVersion: '4.17.21' };
  const prCreated = (repo: string, extra: Record<string, unknown> = {}) =>
    parseRenovateLog(JSON.stringify({ level: 30, msg: 'PR created', repository: repo, pr: 7, branch: 'cvecatcher/lodash-4.17.21', ...extra }));

  it('GitLab: a logged PR number becomes a merge request link (was https://gitlab.com/acme/payments/pull/7, a 404)', () => {
    const pr = findPullRequest(prCreated('acme/payments'), { ...base, repo: 'acme/payments', webBaseUrl: 'https://gitlab.com', provider: 'gitlab' });
    expect(pr.url).toBe('https://gitlab.com/acme/payments/-/merge_requests/7');
  });

  it('Azure DevOps: Renovate logs "project/repo"; the link uses the full org/project/repo', () => {
    const pr = findPullRequest(prCreated('proj/repo'), { ...base, repo: 'proj/repo', urlRepo: 'org/proj/repo', webBaseUrl: 'https://dev.azure.com', provider: 'azure-devops' });
    expect(pr.url).toBe('https://dev.azure.com/org/proj/_git/repo/pullrequest/7');
  });

  it('branches summary on Gitea and Bitbucket', () => {
    const lines = parseRenovateLog(fixture('pr-created.jsonl'));
    expect(findPullRequest(lines, { ...base, repo: 'acme/payments', webBaseUrl: 'https://gitea.example.org', provider: 'gitea' }).url)
      .toMatch(/^https:\/\/gitea\.example\.org\/acme\/payments\/pulls\/\d+$/);
    expect(findPullRequest(lines, { ...base, repo: 'acme/payments', webBaseUrl: 'https://bitbucket.org', provider: 'bitbucket' }).url)
      .toMatch(/^https:\/\/bitbucket\.org\/acme\/payments\/pull-requests\/\d+$/);
  });

  it('an explicit host URL for this repo is used; another repo\'s or a GitHub-shaped one is not', () => {
    const exp = { ...base, repo: 'acme/payments', webBaseUrl: 'https://gitlab.com', provider: 'gitlab' as const };
    const mine = parseRenovateLog(JSON.stringify({ msg: 'PR info', repository: 'acme/payments', prUrl: 'https://gitlab.com/acme/payments/-/merge_requests/12' }));
    expect(findPullRequest(mine, exp)).toMatchObject({ number: 12, via: 'url-field' });
    const other = parseRenovateLog([
      JSON.stringify({ msg: 'PR info', repository: 'acme/payments', prUrl: 'https://gitlab.com/evil/payments/-/merge_requests/13' }),
      JSON.stringify({ msg: 'PR info', repository: 'acme/payments', prUrl: 'https://github.com/acme/payments/pull/14' }),
    ].join('\n'));
    expect(() => findPullRequest(other, exp)).toThrow(/no pull request/);
  });

  it('GitHub is unchanged (default provider)', () => {
    const pr = findPullRequest(prCreated('acme/payments'), { ...base, repo: 'acme/payments', webBaseUrl: 'https://github.com' });
    expect(pr.url).toBe('https://github.com/acme/payments/pull/7');
  });
});
