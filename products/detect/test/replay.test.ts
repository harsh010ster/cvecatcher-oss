/**
 * Determinism guard: replays recorded histories (test/fixtures/*.history.json, recorded on the time-skipping server
 * with VC_RECORD_HISTORY=1, see workflows.test.ts) against the current workflow code. A change that alters the
 * command sequence of an existing history fails here. Needs no Temporal server.
 *
 * If a change is intentionally incompatible, gate it with `patched()` (workflows already running in production
 * replay these histories too) and re-record the fixtures.
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { Worker } from '@temporalio/worker';
import { bundleWorkflows } from '@cvecatcher/testkit';

const FIXTURES = [
  { file: 'lifecycle-gated.history.json', workflowType: 'findingLifecycleWorkflow' },
  { file: 'triage-needs-human.history.json', workflowType: 'triageWorkflow' },
  { file: 'detect-once.history.json', workflowType: 'detectWorkflow' },
  // Paged matching (patch marker wp41-paged-match); detect-once above predates it and replays the old path.
  { file: 'detect-paged.history.json', workflowType: 'detectWorkflow' },
] as const;

describe('workflow replay (determinism)', () => {
  for (const f of FIXTURES) {
    it(`replays ${f.file}`, async () => {
      const history: unknown = JSON.parse(readFileSync(new URL(`./fixtures/${f.file}`, import.meta.url), 'utf8'));
      const started = (history as { events: { workflowExecutionStartedEventAttributes?: { workflowType?: { name?: string } } }[] }).events[0];
      expect(started?.workflowExecutionStartedEventAttributes?.workflowType?.name).toBe(f.workflowType);
      // Bundle only the production workflows: replay must not depend on the test stand-ins.
      const workflowBundle = await bundleWorkflows('../src/workflows/index.ts', { from: import.meta.url });
      await Worker.runReplayHistory({ workflowBundle }, history, `replay-${f.workflowType}`);
    }, 120_000);
  }
});
