import { describe, expect, it } from 'vitest';
import { T } from '@cvecatcher/contracts/fakes';
// The real predicate (the integrator wires it from @cvecatcher/inventory; this app does not depend on it yet).
import { isDependencyFile } from '@cvecatcher/inventory';
import { NO_DEPENDENCY_CHANGE, PUSH_PAYLOAD_MAX_PATHS_PER_COMMIT, pushFilterDecision } from '../src/github.js';
import type { ChangedPathsReader } from '../src/lookups.js';
import { githubRequest, installation, repo, setup } from './helpers.js';

const BEFORE = 'b'.repeat(40);
const AFTER = 'a'.repeat(40);
const commit = (paths: { added?: string[]; modified?: string[]; removed?: string[] }) => ({ id: 'c'.repeat(40), ...paths });
const push = (over: Record<string, unknown>) => ({ ref: 'refs/heads/main', before: BEFORE, after: AFTER, installation: installation(), repository: repo, ...over });

/** Records compare calls; answers from a fixed list (or null / an error). */
function compare(answer: string[] | null | Error) {
  const calls: string[] = [];
  const reader: ChangedPathsReader = {
    async changedPaths(tenantId, r, base, head) {
      calls.push(`${tenantId} ${r} ${base.slice(0, 1)}..${head.slice(0, 1)}`);
      if (answer instanceof Error) throw answer;
      return answer;
    },
  };
  return { reader, calls };
}

async function bridgeWith(answer: string[] | null | Error = []) {
  const c = compare(answer);
  const s = await setup({ extra: { isDependencyFile, changedPaths: c.reader } });
  return { ...s, compareCalls: c.calls };
}

describe('pushFilterDecision (pure)', () => {
  const dep = (p: string) => p.endsWith('package-lock.json');
  it('decides from the payload paths when the payload is complete', () => {
    expect(pushFilterDecision({ before: BEFORE, size: 1, commits: [commit({ modified: ['src/a.ts'] })] }, dep)).toEqual({ decision: 'skip', paths: 1 });
    expect(pushFilterDecision({ before: BEFORE, size: 2, commits: [commit({ modified: ['src/a.ts'] }), commit({ removed: ['package-lock.json'] })] }, dep)).toEqual({ decision: 'run', paths: 2 });
  });
  it('treats more commits than listed, a path-capped commit, a force push or a missing commit list as incomplete', () => {
    expect(pushFilterDecision({ before: BEFORE, size: 25, commits: Array.from({ length: 20 }, () => commit({ modified: ['a.ts'] })) }, dep).decision).toBe('compare');
    expect(pushFilterDecision({ before: BEFORE, commits: Array.from({ length: 20 }, () => commit({ modified: ['a.ts'] })) }, dep).decision).toBe('compare');
    const many = Array.from({ length: PUSH_PAYLOAD_MAX_PATHS_PER_COMMIT }, (_, i) => `src/f${i}.ts`);
    expect(pushFilterDecision({ before: BEFORE, size: 1, commits: [commit({ added: many })] }, dep).decision).toBe('compare');
    expect(pushFilterDecision({ before: BEFORE, size: 1, forced: true, commits: [commit({ modified: ['a.ts'] })] }, dep).decision).toBe('compare');
    expect(pushFilterDecision({ before: BEFORE }, dep).decision).toBe('compare');
    // No usable base commit: cannot compare, run as before.
    expect(pushFilterDecision({ before: '0'.repeat(40), created: true, size: 1, commits: [] }, dep).decision).toBe('unknown');
  });
  it('a dependency path anywhere decides "run" even in an incomplete payload', () => {
    expect(pushFilterDecision({ before: BEFORE, size: 30, forced: true, commits: [commit({ added: ['package-lock.json'] })] }, dep).decision).toBe('run');
  });
});

describe('POST /webhooks/github: push filter', () => {
  it('complete payload with no dependency file: acknowledged, nothing started, no compare call, counts only in logs', async () => {
    const { bridge, gateway, logger, compareCalls } = await bridgeWith();
    const res = await bridge.dispatch(githubRequest('push', push({
      size: 2, commits: [commit({ added: ['src/secret-feature.ts'], modified: ['README.md'] }), commit({ removed: ['docs/old.md'] })],
    })));
    expect(res).toEqual({ status: 202, body: { ok: true, ignored: NO_DEPENDENCY_CHANGE } });
    expect(gateway.starts).toEqual([]);
    expect(compareCalls).toEqual([]);
    const line = logger.lines.find((l) => l.msg.includes('no dependency file'))!;
    expect(line.fields.paths).toBe(3);
    expect(JSON.stringify(logger.lines)).not.toContain('secret-feature');
  });

  it('complete payload touching a lockfile: inventory runs as today', async () => {
    const { bridge, gateway, compareCalls } = await bridgeWith();
    const res = await bridge.dispatch(githubRequest('push', push({ size: 1, commits: [commit({ modified: ['src/index.ts', 'services/api/package-lock.json'] })] })));
    expect(res.status).toBe(200);
    expect(gateway.starts).toHaveLength(1);
    expect(gateway.starts[0]).toMatchObject({ tenantId: T, workflowType: 'inventoryWorkflow', workflowId: `inventory:${T}:push:acme/payments@${AFTER}` });
    expect(compareCalls).toEqual([]);
  });

  it('dependency files in skipped directories (node_modules) do not count', async () => {
    const { bridge, gateway } = await bridgeWith();
    await bridge.dispatch(githubRequest('push', push({ size: 1, commits: [commit({ modified: ['node_modules/x/package.json'] })] })));
    expect(gateway.starts).toEqual([]);
  });

  it('25-commit push (payload lists 20): compares before..after; no dependency change -> nothing started', async () => {
    const { bridge, gateway, compareCalls } = await bridgeWith(['src/a.ts', 'docs/b.md']);
    const commits = Array.from({ length: 20 }, (_, i) => commit({ modified: [`src/f${i}.ts`] }));
    const res = await bridge.dispatch(githubRequest('push', push({ size: 25, commits })));
    expect(res).toEqual({ status: 202, body: { ok: true, ignored: NO_DEPENDENCY_CHANGE } });
    expect(compareCalls).toEqual([`${T} acme/payments b..a`]);
    expect(gateway.starts).toEqual([]);
  });

  it('25-commit push whose compare shows a manifest change: inventory runs', async () => {
    const { bridge, gateway, compareCalls } = await bridgeWith(['src/a.ts', 'go.mod']);
    const commits = Array.from({ length: 20 }, (_, i) => commit({ modified: [`src/f${i}.ts`] }));
    expect((await bridge.dispatch(githubRequest('push', push({ size: 25, commits })))).status).toBe(200);
    expect(compareCalls).toHaveLength(1);
    expect(gateway.starts).toHaveLength(1);
  });

  it('force push: never trusts the payload, compares; null (provider cannot say) runs the inventory', async () => {
    const { bridge, gateway, compareCalls } = await bridgeWith(null);
    const res = await bridge.dispatch(githubRequest('push', push({ forced: true, size: 1, commits: [commit({ modified: ['src/a.ts'] })] })));
    expect(res.status).toBe(200);
    expect(compareCalls).toEqual([`${T} acme/payments b..a`]);
    expect(gateway.starts).toHaveLength(1);
  });

  it('force push with a compare that lists no dependency file: nothing started', async () => {
    const { bridge, gateway } = await bridgeWith(['src/a.ts']);
    const res = await bridge.dispatch(githubRequest('push', push({ forced: true, size: 1, commits: [commit({ modified: ['src/a.ts'] })] })));
    expect(res.status).toBe(202);
    expect(gateway.starts).toEqual([]);
  });

  it('a failing compare call runs the inventory (safe default)', async () => {
    const { bridge, gateway, logger } = await bridgeWith(new Error('boom'));
    await bridge.dispatch(githubRequest('push', push({ size: 25, commits: [commit({ modified: ['a.ts'] })] })));
    expect(gateway.starts).toHaveLength(1);
    expect(logger.lines.some((l) => l.level === 'warn' && l.msg.includes('changed paths unavailable'))).toBe(true);
  });

  it('incomplete payload without a compare reader runs the inventory as today', async () => {
    const { bridge, gateway } = await setup({ extra: { isDependencyFile } });
    await bridge.dispatch(githubRequest('push', push({ size: 25, commits: [commit({ modified: ['a.ts'] })] })));
    expect(gateway.starts).toHaveLength(1);
  });

  it('without the predicate the filter is off (previous behaviour)', async () => {
    const { bridge, gateway } = await setup();
    await bridge.dispatch(githubRequest('push', push({ size: 1, commits: [commit({ modified: ['README.md'] })] })));
    expect(gateway.starts).toHaveLength(1);
  });

  it('deleted branches, tags, non-default branches and unknown repositories keep their handling', async () => {
    const { bridge, gateway, compareCalls } = await bridgeWith(['package.json']);
    expect((await bridge.dispatch(githubRequest('push', push({ ref: 'refs/heads/feature', size: 1, commits: [commit({ modified: ['package.json'] })] })))).body).toMatchObject({ ignored: 'not the default branch' });
    expect((await bridge.dispatch(githubRequest('push', push({ ref: 'refs/tags/v1.0.0', size: 0, commits: [] })))).body).toMatchObject({ ignored: 'not the default branch' });
    expect((await bridge.dispatch(githubRequest('push', push({ after: '0'.repeat(40), deleted: true, size: 0, commits: [] })))).body).toMatchObject({ ignored: 'no head commit' });
    expect((await bridge.dispatch(githubRequest('push', push({ repository: { full_name: 'acme/unknown', default_branch: 'main' }, size: 30, commits: [] })))).body).toMatchObject({ ignored: 'no target for repository' });
    expect(gateway.starts).toEqual([]);
    expect(compareCalls).toEqual([]);
  });
});
