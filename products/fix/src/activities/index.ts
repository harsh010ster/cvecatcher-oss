// FixActivities + the ai-patch remediator.
export {
  createFixActivities,
  NoRemediatorError,
  MergeRefusedError,
  TargetNotFoundError,
  isGitHostProvider,
  type FixActivityDeps,
} from './fix-activities.js';
export {
  AiPatchRemediator,
  GitHubWorkflowDispatcher,
  WorkflowDispatchError,
  buildAiPatchPrompt,
  isAiPatchRequest,
  repoFromPrUrl,
  AI_PATCH_PROMPT_VERSION,
  AI_PATCH_WORKFLOW,
  type AiPatchPromptInput,
  type AiPatchRemediatorOptions,
  type AiPatchRequest,
  type AiPatchResult,
  type GitHubWorkflowDispatcherOptions,
  type WorkflowDispatcher,
} from './ai-patch.js';
