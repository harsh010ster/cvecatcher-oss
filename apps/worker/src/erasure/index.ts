// Erasure on the worker: Temporal side of deletion, hourly sweep, deletion emails (see ./README.md).
export * from './constants.js';
export { createErasureActivities, type DeletionRunner, type DisconnectedSourcesPort, type ErasureActivitiesDeps, type SourceLifecycle } from './activities.js';
export { MailerErasureNotifier, type ErasureMailOptions, type ErasureTemplate } from './notifier.js';
export { erasureSweepSchedule } from './schedules.js';
export { TemporalWorkflowEraser, scheduleBelongsTo, temporalErasureApi, workflowBelongsTo, type TemporalErasureApi } from './temporal-eraser.js';
export { createWorkerErasure, type WorkerErasure, type WorkerErasureOptions } from './compose.js'; // WP-141
