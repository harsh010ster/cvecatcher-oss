import { describe, expect, it } from 'vitest';
import { findingMarker, findPullRequest, parseFindingMarker, parseRenovateLog, RenovateRunError, webBaseFromEndpoint } from '../../src/remediators/index.js';
import { fixture } from './helpers.js';

const exp = { repo: 'acme/payments', depNames: ['lodash'], targetVersion: '4.17.21', webBaseUrl: 'https://github.com' };
const line = (o: Record<string, unknown>) => JSON.stringify({ name: 'renovate', level: 30, repository: 'acme/payments', ...o });

describe('Renovate JSON log parsing', () => {
  it('ignores non-JSON lines', () => {
    const lines = parseRenovateLog(`npm WARN something\n${fixture('pr-updated.jsonl')}\n{broken`);
    expect(lines).toHaveLength(4);
  });

  it('prefers the branch summary entry matching dep + version', () => {
    const r = findPullRequest(parseRenovateLog(fixture('pr-created.jsonl')), exp);
    expect(r).toEqual({ number: 412, url: 'https://github.com/acme/payments/pull/412', branch: 'cvecatcher/lodash-4.17.21', via: 'branches-info' });
  });

  it('uses an explicit pull URL when one is logged', () => {
    const r = findPullRequest(parseRenovateLog(line({ msg: 'PR created', prUrl: 'https://github.com/acme/payments/pull/9', branch: 'cvecatcher/lodash-4.17.21' })), exp);
    expect(r).toMatchObject({ number: 9, url: 'https://github.com/acme/payments/pull/9', via: 'url-field' });
  });

  it('ignores PRs for other repositories and other branches', () => {
    const lines = parseRenovateLog(
      [
        line({ msg: 'PR created', pr: 1, repository: 'acme/other', branch: 'cvecatcher/x-1' }),
        line({ msg: 'PR created', pr: 2, branch: 'renovate/lodash-4.x' }),
        line({ msg: 'PR created', pr: 3, branch: 'cvecatcher/lodash-4.17.21' }),
      ].join('\n'),
    );
    expect(findPullRequest(lines, exp).number).toBe(3);
  });

  it('refuses to guess between several PRs', () => {
    const lines = parseRenovateLog([line({ msg: 'PR created', pr: 3 }), line({ msg: 'PR created', pr: 4 })].join('\n'));
    expect(() => findPullRequest(lines, exp)).toThrow(RenovateRunError);
  });

  it('reports the fatal message when no PR is found', () => {
    expect(() => findPullRequest(parseRenovateLog(fixture('auth-failure.jsonl')), exp)).toThrow(/Authentication failure/);
    expect(() => findPullRequest(parseRenovateLog(fixture('no-pr.jsonl')), exp)).toThrow(/no pull request/);
  });

  it('derives web URLs from API endpoints', () => {
    expect(webBaseFromEndpoint(undefined)).toBe('https://github.com');
    expect(webBaseFromEndpoint('https://api.github.com/')).toBe('https://github.com');
    expect(webBaseFromEndpoint('https://ghe.example/api/v3/')).toBe('https://ghe.example');
  });
});

describe('finding marker', () => {
  it('round-trips ordinary and hostile ids', () => {
    for (const id of ['finding:t-acme|CVE-2021-23337|abc|payments', 'finding:t|x--y|a>b|team one|50%']) {
      const m = findingMarker(id);
      expect(m.startsWith('<!-- cvecatcher:finding=')).toBe(true);
      const inner = m.slice('<!-- '.length, -' -->'.length);
      expect(inner).not.toMatch(/--|>|\s/);
      expect(parseFindingMarker(`body\n${m}\nmore`)).toBe(id);
    }
    expect(findingMarker('finding:a|b')).toBe('<!-- cvecatcher:finding=finding:a|b -->');
    expect(parseFindingMarker('no marker')).toBeNull();
  });
});
