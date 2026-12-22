# worker / erasure

The worker's part of deletion and data retention:

- `TemporalWorkflowEraser` (platform-core `WorkflowEraser`): deletes a workspace's Schedules (ids ending in
  `-<tenantId>`), terminates its running workflows and deletes all its executions (workflow ids with `<tenantId>` as a
  `:` segment, optionally followed by a Schedule's `-<ISO time>` suffix). `temporalErasureApi(client)` adapts
  `@temporalio/client`. Listing is client-side filtered over all executions; fine for one installation.
- `createErasureActivities(...)`: `erasureRunDue` (DataRightsService.runDue), `erasureSweepSources` (warning email
  7 days before deletion, then delete; never deletes before a warning went out), plus `sourceDisconnected` /
  `sourceReconnected` for the installation/connection-removal handlers (deactivate targets now, record for deletion).
- `erasureSweepWorkflow` (workflows.ts, hourly Schedule `erasureSweepSchedule()` on the `vc-hosted` queue).
- `MailerErasureNotifier`: `deletion-scheduled`, `deletion-completed` (receipt link), `source-data-expiring`.

`compose.ts` `createWorkerErasure` builds `DataRightsService` from the shared erasure pepper and receipt key (env or
platform secrets the API creates), the ledger file (`VC_ERASURE_LEDGER_PATH`), the Temporal eraser over the bound client,
the personal-ref store and the telemetry actor hash.
