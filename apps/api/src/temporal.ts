/**
 * The API only ever *signals* running workflows (it never starts them; the worker owns workflow lifecycles).
 * WorkflowSignaler is the seam: TemporalWorkflowSignaler wraps @temporalio/client, InMemoryWorkflowSignaler is the
 * hermetic test double.
 */
import type { SignalDefinition } from '@temporalio/common';

export class WorkflowNotRunningError extends Error {
  constructor(readonly workflowId: string) {
    super(`workflow is not running: ${workflowId}`);
    this.name = 'WorkflowNotRunningError';
  }
}

export interface WorkflowSignaler {
  /** Throws WorkflowNotRunningError when the workflow does not exist or has completed. */
  signal<A>(workflowId: string, def: SignalDefinition<[A]>, arg: A): Promise<void>;
  /** Readiness probe for /readyz. */
  ready?(): Promise<boolean>;
}

/** Narrow view of @temporalio/client's Client so the adapter is testable without a server. */
export interface TemporalClientLike {
  workflow: { getHandle(workflowId: string): { signal<A extends unknown[]>(def: SignalDefinition<A>, ...args: A): Promise<void> } };
}

export class TemporalWorkflowSignaler implements WorkflowSignaler {
  constructor(
    private readonly client: TemporalClientLike,
    private readonly probe?: () => Promise<boolean>,
  ) {}

  async signal<A>(workflowId: string, def: SignalDefinition<[A]>, arg: A): Promise<void> {
    try {
      await this.client.workflow.getHandle(workflowId).signal(def, arg);
    } catch (e) {
      // @temporalio/client throws WorkflowNotFoundError for unknown and already-closed workflows.
      if (e instanceof Error && e.name === 'WorkflowNotFoundError') throw new WorkflowNotRunningError(workflowId);
      throw e;
    }
  }

  async ready(): Promise<boolean> {
    return this.probe ? this.probe() : true;
  }
}

export interface RecordedSignal {
  workflowId: string;
  signal: string;
  arg: unknown;
}

/** In-memory Temporal double: records signals; workflows must be registered as running unless `acceptAll`. */
export class InMemoryWorkflowSignaler implements WorkflowSignaler {
  readonly signals: RecordedSignal[] = [];
  readonly running = new Set<string>();
  constructor(private readonly opts: { acceptAll?: boolean; failWith?: Error } = {}) {}

  start(...workflowIds: string[]): this {
    for (const id of workflowIds) this.running.add(id);
    return this;
  }

  async signal<A>(workflowId: string, def: SignalDefinition<[A]>, arg: A): Promise<void> {
    if (this.opts.failWith) throw this.opts.failWith;
    if (!this.opts.acceptAll && !this.running.has(workflowId)) throw new WorkflowNotRunningError(workflowId);
    this.signals.push({ workflowId, signal: def.name, arg: structuredClone(arg) });
  }

  async ready(): Promise<boolean> {
    return !this.opts.failWith;
  }
}
