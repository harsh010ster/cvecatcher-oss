/**
 * What happens after an uploaded SBOM is stored. A push whose inventory changed ends with the inventory
 * workflow telling the tenant's detect daemon which targets changed (notifyDetect: signal `targetsChanged`, or start
 * detectWorkflow with them). An upload has already produced and stored its SBOM, so it continues at that same point:
 * signal-with-start of the detect daemon with the uploaded target.
 *
 * The integrator wires TemporalUploadPipeline with a @temporalio/client Client (apps/api main.ts); tests use
 * RecordingUploadPipeline.
 */
import { workflowIds, type TenantId } from '@cvecatcher/contracts';
import { TASK_QUEUES, WORKFLOWS, type DetectInput } from '@cvecatcher/contracts/temporal';

export interface UploadedSbomEvent {
  tenantId: TenantId;
  targetId: string;
  sbomId: string;
  sourceRevision: string;
  /** The target's latest SBOM before this upload (null: first inventory, or a re-signal of a duplicate). */
  previousSbomId: string | null;
}

export interface UploadPipeline {
  sbomUploaded(event: UploadedSbomEvent): Promise<void>;
}

/** Signal name of products/detect `targetsChanged` (TODO(contract-change): move the signal into contracts). */
export const TARGETS_CHANGED_SIGNAL = 'targetsChanged';

export interface DetectSignalWithStart {
  workflowType: string;
  workflowId: string;
  taskQueue: string;
  args: [DetectInput];
  signal: typeof TARGETS_CHANGED_SIGNAL;
  signalArgs: [{ targetIds: string[] }];
}

/** The signal-with-start that hands an uploaded target to the tenant's detect daemon (same as notifyDetect). */
export function detectRequestForUpload(e: UploadedSbomEvent): DetectSignalWithStart {
  return {
    workflowType: WORKFLOWS.detect,
    workflowId: workflowIds.detect(e.tenantId),
    taskQueue: TASK_QUEUES.detect,
    // Started fresh: the first batch arrives through the signal, as for an already-running daemon.
    args: [{ tenantId: e.tenantId, targetIds: [], advisoryCursor: null }],
    signal: TARGETS_CHANGED_SIGNAL,
    signalArgs: [{ targetIds: [e.targetId] }],
  };
}

/** Narrow view of @temporalio/client's Client (client.workflow.signalWithStart). */
export interface SignalWithStartClientLike {
  workflow: {
    signalWithStart(
      workflowType: string,
      options: { workflowId: string; taskQueue: string; args: unknown[]; signal: string; signalArgs: unknown[] },
    ): Promise<unknown>;
  };
}

export class TemporalUploadPipeline implements UploadPipeline {
  constructor(private readonly client: SignalWithStartClientLike) {}
  async sbomUploaded(e: UploadedSbomEvent): Promise<void> {
    const r = detectRequestForUpload(e);
    await this.client.workflow.signalWithStart(r.workflowType, { workflowId: r.workflowId, taskQueue: r.taskQueue, args: r.args, signal: r.signal, signalArgs: r.signalArgs });
  }
}

/** Test double: records events (and can fail, to test retries). */
export class RecordingUploadPipeline implements UploadPipeline {
  readonly events: UploadedSbomEvent[] = [];
  failNext = 0;
  async sbomUploaded(e: UploadedSbomEvent): Promise<void> {
    if (this.failNext > 0) {
      this.failNext--;
      throw new Error('pipeline unavailable');
    }
    this.events.push({ ...e });
  }
}
