// RemediationWorkflow. The workflow module itself (./workflows.ts) is loaded by the Temporal worker's bundler
// through `fixWorkflowsPath`; it is not re-exported here so importing @cvecatcher/fix never pulls workflow code
// into a non-workflow context.
import { fileURLToPath } from 'node:url';

/** Absolute path of the Fix workflows module, for Worker.create({ workflowsPath }) / bundleWorkflowCode. */
export const fixWorkflowsPath: string = fileURLToPath(new URL('./workflows.ts', import.meta.url));

export { DEFAULT_CI_TIMEOUT, FIX_NON_RETRYABLE, type RemediationWorkflowOptions } from './options.js';
