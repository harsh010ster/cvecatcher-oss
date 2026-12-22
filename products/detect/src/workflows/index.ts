/**
 * Detect workflows, bundled by apps/worker via `detectWorkflowsPath` (see ../index.ts).
 * Deterministic: these modules import only @temporalio/workflow and @cvecatcher/contracts.
 */
export { advisorySyncWorkflow, type AdvisorySyncOptions, type AdvisorySyncResult } from './advisory-sync.js';
export { detectKeepaliveWorkflow, inventoryWorkflow, type InventoryOptions } from './inventory.js';
export { detectWorkflow, signalWithStartLifecycle, type DetectOptions, type DetectResult } from './detect.js';
export { findingLifecycleWorkflow, type LifecycleCarry, type LifecycleOptions } from './lifecycle.js';
export { triageWorkflow, type TriageOptions } from './triage.js';
export { detectStatus, targetsChanged, type DetectStatus, type TargetsChangedSignal } from './signals.js';
