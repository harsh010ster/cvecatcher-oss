# Backups and restore

What `deploy/prod` does when backups are configured.

| What | Where | Kept |
|---|---|---|
| Daily database dump, encrypted with `age` before upload | your S3-compatible object storage; use another provider than the server's | **30 days**, then deleted (bucket lifecycle rule + script clean-up) |
| Continuous change log (WAL) and weekly base backup | server volume | last 2 weekly base backups (~2 weeks) |

**Deleted data does not come back from a backup.** Every completed deletion writes an entry to the deletion ledger: a
keyed hash (HMAC-SHA256) of the workspace or user id and the time, nothing else. The ledger is kept in the database
*and* in an append-only file on storage that is not part of the database backups. The restore procedure runs
`DataRightsService.reapplyLedger()` before the restored system serves traffic: every workspace or person in the
restored data whose hash is in the ledger is deleted again. A test simulates exactly this
(`packages/platform-core/test/erasure/erasure.test.ts`, "re-applies the ledger after a simulated backup restore").

**Test your restore.** A backup that was never restored is a guess. Run the restore drill in `deploy/prod/RUNBOOK.md` on a
spare server every few months, including the step that applies the deletion ledger.
