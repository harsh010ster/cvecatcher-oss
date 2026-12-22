/**
 * Temporal side of a workspace deletion (platform-core WorkflowEraser): delete the workspace's Schedules, terminate its
 * running workflows, then delete every workflow execution (history) of the workspace.
 *
 * Which ids belong to a workspace: every schedule id ends in `-<tenantId>` (vc-inventory-, vc-detect-, vc-rescan-,
 * vc-digest-, vc-package-watch-) and every workflow id has `<tenantId>` as a `:`-separated segment, optionally followed by
 * the `-<ISO time>` suffix Schedules append (detect-keepalive:<t>-2026-11-30T10:40:00Z, inventory:<t>:scheduled-…).
 * Histories are encrypted with the tenant key by the payload codec, so whatever Temporal still keeps after this
 * (archival) becomes unreadable when the key is destroyed right after.
 */
import type { Client } from '@temporalio/client';

/** The few Temporal calls deletion needs (an adapter over @temporalio/client; a fake in tests). */
export interface TemporalErasureApi {
  listScheduleIds(): AsyncIterable<string>;
  deleteSchedule(scheduleId: string): Promise<void>;
  /** Executions matching a visibility query ('' = all). */
  listWorkflows(query: string): AsyncIterable<{ workflowId: string; runId: string; running: boolean }>;
  terminate(workflowId: string, runId: string, reason: string): Promise<void>;
  deleteExecution(workflowId: string, runId: string): Promise<void>;
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function scheduleBelongsTo(scheduleId: string, tenantId: string): boolean {
  return scheduleId.endsWith(`-${tenantId}`);
}

export function workflowBelongsTo(workflowId: string, tenantId: string): boolean {
  return new RegExp(`(^|:)${escapeRe(tenantId)}(:|-\\d{4}-\\d{2}-\\d{2}T|$)`).test(workflowId);
}

export class TemporalWorkflowEraser {
  constructor(private readonly api: TemporalErasureApi) {}

  async stop(tenantId: string): Promise<{ schedules: number; terminated: number }> {
    if (!tenantId) throw new Error('tenantId required');
    let schedules = 0;
    const ids: string[] = [];
    for await (const id of this.api.listScheduleIds()) if (scheduleBelongsTo(id, tenantId)) ids.push(id);
    for (const id of ids) { await this.api.deleteSchedule(id); schedules++; }
    let terminated = 0;
    const running: { workflowId: string; runId: string }[] = [];
    for await (const w of this.api.listWorkflows(`ExecutionStatus = 'Running'`)) if (w.running && workflowBelongsTo(w.workflowId, tenantId)) running.push(w);
    for (const w of running) { await this.api.terminate(w.workflowId, w.runId, 'workspace deleted'); terminated++; }
    return { schedules, terminated };
  }

  async purge(tenantId: string): Promise<{ histories: number }> {
    if (!tenantId) throw new Error('tenantId required');
    const all: { workflowId: string; runId: string }[] = [];
    for await (const w of this.api.listWorkflows('')) if (workflowBelongsTo(w.workflowId, tenantId)) all.push(w);
    for (const w of all) await this.api.deleteExecution(w.workflowId, w.runId);
    return { histories: all.length };
  }
}

/** Adapter over a connected @temporalio/client Client. */
export function temporalErasureApi(client: Client): TemporalErasureApi {
  return {
    async *listScheduleIds() {
      for await (const s of client.schedule.list()) yield s.scheduleId;
    },
    async deleteSchedule(id) {
      await client.schedule.getHandle(id).delete();
    },
    async *listWorkflows(query) {
      for await (const w of client.workflow.list(query ? { query } : {})) {
        yield { workflowId: w.workflowId, runId: w.runId, running: w.status.name === 'RUNNING' };
      }
    },
    async terminate(workflowId, runId, reason) {
      await client.workflow.getHandle(workflowId, runId).terminate(reason);
    },
    async deleteExecution(workflowId, runId) {
      await client.workflowService.deleteWorkflowExecution({
        namespace: client.options.namespace,
        workflowExecution: { workflowId, runId },
      });
    },
  };
}
