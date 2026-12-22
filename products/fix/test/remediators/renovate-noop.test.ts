import { describe, expect, it } from 'vitest';
import { fatalMessage, findPullRequest, noPendingUpgrade } from '../../src/remediators/renovate-log.js';

describe('noPendingUpgrade (contracts v0.2 noop outcome)', () => {
  const exp = { repo: 'acme/payments', depNames: ['lodash'] };
  const extracted = (name: string) => ({
    msg: 'packageFiles with updates', repository: 'acme/payments',
    config: { npm: [{ packageFile: 'package.json', deps: [{ depName: name, lockedVersion: '4.17.21', updates: [] }] }] },
  });
  it('is true only when the dep was extracted and the branch summary has no upgrade for it', () => {
    expect(noPendingUpgrade([extracted('lodash'), { msg: 'branches info extended', repository: 'acme/payments', branchesInformation: [] }], exp)).toBe(true);
    expect(noPendingUpgrade([extracted('lodash'), { msg: 'branches info extended', repository: 'acme/payments', branchesInformation: [{ branchName: 'cvecatcher/express', upgrades: [{ depName: 'express' }] }] }], exp)).toBe(true);
  });
  it('is false when the dep still has an upgrade, or when there is no summary at all', () => {
    expect(noPendingUpgrade([extracted('lodash'), { msg: 'x', repository: 'acme/payments', branchesInformation: [{ branchName: 'cvecatcher/lodash', upgrades: [{ depName: 'lodash' }] }] }], exp)).toBe(false);
    expect(noPendingUpgrade([extracted('lodash'), { msg: 'Repository finished', repository: 'acme/payments' }], exp)).toBe(false);
    expect(noPendingUpgrade([], exp)).toBe(false);
  });
  it('is false when Renovate never extracted the dep (dogfood: run scoped to a lockfile)', () => {
    expect(noPendingUpgrade([{ msg: 'branches info extended', repository: 'acme/payments', branchesInformation: [] }], exp)).toBe(false);
    expect(noPendingUpgrade([extracted('express'), { msg: 'branches info extended', repository: 'acme/payments', branchesInformation: [] }], exp)).toBe(false);
  });
});

describe('skipped repositories (dogfood D4: GitHub GraphQL denied)', () => {
  const lines = [
    { level: 30, msg: 'Repository started', repository: 'acme/payments' },
    { level: 30, msg: 'Repository is forbidden', repository: 'acme/payments' },
    { level: 30, msg: 'Repository finished', repository: 'acme/payments', result: 'forbidden' },
  ];
  it('reports the repository result instead of "dependency may already be at the target version"', () => {
    expect(fatalMessage(lines)).toBe('repository forbidden');
    expect(() => findPullRequest(lines, { repo: 'acme/payments', depNames: ['lodash'], targetVersion: '4.17.21', webBaseUrl: 'https://github.com' }))
      .toThrow(/repository forbidden/);
    expect(fatalMessage([{ msg: 'Repository finished', result: 'done' }])).toBeUndefined();
  });
});
