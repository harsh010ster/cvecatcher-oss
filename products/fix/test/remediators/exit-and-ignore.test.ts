/** Regressions from a real Renovate 45.3.2 run on acme/cvecatcher (integration, WP-40). */
import { describe, expect, it } from 'vitest';
import type { RemediationRequest } from '@cvecatcher/contracts';
import { InMemorySecretStore, RecordingLogger, sampleAsset, sampleFinding, sampleFix, sampleTarget, T, tenantContext } from '@cvecatcher/contracts/fakes';
import { buildPackageConfig, ignorePathsFor, RENOVATE_DEFAULT_IGNORE_PATHS, RenovateRemediator, RenovateRunError } from '../../src/remediators/index.js';
import { globMatch } from '../../src/remediators/renovate-config.js';
import { fixture, RecordingRunner, VERSION_OK } from './helpers.js';

function vitestReq(manifestPath = 'pnpm-lock.yaml'): RemediationRequest {
  const logger = new RecordingLogger();
  return {
    ctx: { ...tenantContext(), logger },
    finding: sampleFinding(sampleAsset('vitest', '2.1.9', 'npm', { location: { targetId: 'tgt-self', manifestPath, direct: true } })),
    target: sampleTarget({ ref: 'acme/cvecatcher', defaultBranch: 'main' }),
    fix: sampleFix({ currentVersion: '2.1.9', targetVersion: '4.1.11', bump: 'major' }),
    context: '',
  };
}

async function remediator(stdout: string) {
  const secrets = new InMemorySecretStore();
  await secrets.put(T, 'github.token', 'ghs_x');
  return new RenovateRemediator({ runner: new RecordingRunner({ ...VERSION_OK, 'renovate acme/cvecatcher': { stdout, exitCode: 1 } }), secrets });
}

describe('non-zero exit after a successful run', () => {
  it('keeps the PR Renovate created (result "done") and warns with the error', async () => {
    const req = vitestReq();
    const out = await (await remediator(fixture('exit1-pr-created.jsonl'))).propose(req);
    expect(out).toMatchObject({ kind: 'pr', id: '34', branch: 'cvecatcher/vitest-4.1.11', aiAuthored: false });
    const logger = req.ctx.logger as RecordingLogger;
    const warn = logger.lines.find((e) => e.msg === 'renovate exited non-zero but created the pull request');
    expect(warn?.fields).toMatchObject({ exit_code: 1, pr: 34, error: 'Unsupported node environment detected. Please update your node version.' });
  });

  it('still fails without a PR or without result "done"', async () => {
    await expect((await remediator(fixture('exit1-no-pr.jsonl'))).propose(vitestReq())).rejects.toBeInstanceOf(RenovateRunError);
    const notDone = fixture('exit1-pr-created.jsonl').replace('"result":"done","status"', '"result":"error","status"');
    await expect((await remediator(notDone)).propose(vitestReq())).rejects.toThrow(/exited with code 1/);
  });
});

describe('ignorePaths', () => {
  it("restates Renovate's defaults and adds the inventory excludes, sorted", () => {
    const c = buildPackageConfig(vitestReq(), { ignorePaths: ['packages/testkit/fixtures/**', ' '] });
    expect(c.ignorePaths).toEqual([...RENOVATE_DEFAULT_IGNORE_PATHS, 'packages/testkit/fixtures/**'].sort());
    // The real PR edited this fixture: it is now ignored.
    expect(c.ignorePaths!.some((g) => globMatch(g, 'packages/ecosystems/test/npm/fixtures/package.json'))).toBe(true);
  });

  it("never ignores the finding's own manifest", () => {
    expect(ignorePathsFor('services/api/test/package.json')).not.toContain('**/test/**');
    expect(ignorePathsFor('services/api/test/package.json')).toContain('**/fixtures/**');
    expect(ignorePathsFor('vendor/x/package.json', ['vendor/**'])).not.toContain('vendor/**');
  });

  it('glob matching', () => {
    expect(globMatch('**/node_modules/**', 'node_modules/a/package.json')).toBe(true);
    expect(globMatch('**/test/**', 'a/b/test/c.json')).toBe(true);
    expect(globMatch('**/test/**', 'a/latest/c.json')).toBe(false);
    expect(globMatch('apps/*/package.json', 'apps/api/package.json')).toBe(true);
    expect(globMatch('apps/*/package.json', 'apps/api/x/package.json')).toBe(false);
  });
});
