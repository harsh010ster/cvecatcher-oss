/**
 * WP-77 determinism guard for findingLifecycleWorkflow (no server needed): the pre-WP-77 history (fix-watch child,
 * recorded before the patches) still replays on the patched code, and so do the two new paths recorded by
 * lifecycle-package-watch.test.ts (VC_RECORD_HISTORY=1): passive completion and restart with input.fix.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { Worker } from '@temporalio/worker';
import { bundleWorkflows } from '@cvecatcher/testkit';
import { LIFECYCLE_PATCHES } from '../src/workflows/lifecycle.js';

type History = { events: Record<string, unknown>[] };
const load = (url: URL): History => JSON.parse(readFileSync(url, 'utf8')) as History;

const CASES = [
  { name: 'pre-WP-77 fix-watch path (lifecycle-gated)', url: new URL('./fixtures/lifecycle-gated.history.json', import.meta.url), patches: [] as string[] },
  { name: 'passive: handed to the daemon, completes', url: new URL('./lifecycle-passive.history.json', import.meta.url), patches: [LIFECYCLE_PATCHES.packageWatch] },
  { name: 'restart with input.fix: straight to remediation', url: new URL('./lifecycle-fix-input.history.json', import.meta.url), patches: [LIFECYCLE_PATCHES.fixInput] },
];

/** Patch ids of the history's patch markers (payloads are base64 JSON: {"id":..., "deprecated":...}). */
function patchIds(h: History): string[] {
  const ids = new Set<string>();
  for (const e of h.events) {
    const attrs = e['markerRecordedEventAttributes'] as { markerName?: string; details?: Record<string, { payloads?: { data?: string }[] }> } | undefined;
    if (attrs?.markerName !== 'core_patch') continue;
    for (const v of Object.values(attrs.details ?? {})) {
      for (const p of v.payloads ?? []) {
        const decoded = Buffer.from(p.data ?? '', 'base64').toString('utf8');
        const m = /"id"\s*:\s*"([^"]+)"/.exec(decoded) ?? /^"?(wp77-[a-z-]+)"?$/.exec(decoded);
        if (m) ids.add(m[1]!);
      }
    }
  }
  return [...ids].sort();
}

describe('findingLifecycleWorkflow replay (WP-77 patches)', () => {
  for (const c of CASES) {
    it(`replays: ${c.name}`, async () => {
      const history = load(c.url);
      expect(patchIds(history)).toEqual([...c.patches].sort());
      const workflowBundle = await bundleWorkflows('../src/workflows/index.ts', { from: import.meta.url });
      await Worker.runReplayHistory({ workflowBundle }, history, `replay-lifecycle-${c.patches.join('-') || 'old'}`);
    }, 120_000);
  }

  it('the old history starts the fix-watch child; the passive one never does', () => {
    const children = (h: History) => JSON.stringify(h.events).match(/"workflowType":\s*\{\s*"name":\s*"(\w+)"/g)?.join(' ') ?? '';
    expect(children(load(CASES[0]!.url))).toContain('fixWatchWorkflow');
    expect(children(load(CASES[1]!.url))).not.toContain('fixWatchWorkflow');
    expect(children(load(CASES[2]!.url))).toContain('remediationWorkflow');
    expect(children(load(CASES[2]!.url))).not.toContain('triageWorkflow');
  });
});
