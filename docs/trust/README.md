# Trust: what cvecatcher reads, stores and deletes

How the platform handles code and data, and how to check each claim. The CLI keeps everything on your machine.

| Claim | How you can check it |
|---|---|
| Only dependency files (manifests, lockfiles, and the build, CI and container files that declare dependencies) and `CODEOWNERS` are downloaded from a repository; of other files only the names are seen | `isDependencyFile` (`packages/inventory/src/dependency-files.ts`) decides what is fetched, and `checkoutFiles` (`packages/platform-core/src/github/app-client.ts`) downloads only those files. Reading source code needs the `source-analysis` flag, off by default. `GET /v1/data/access-log` lists every file fetched (repository, path, commit, time, purpose). A read outside this policy is refused and listed as `denied`. Not in the log: the clone that automatic fix pull requests make, a feature that is off by default. See [data-inventory.md](data-inventory.md). |
| Little is stored | `GET /v1/data/export`: one JSON file with everything held for a workspace, table by table. |
| People can delete everything themselves | Settings > Data > Delete workspace (owners) or Delete account. 7 days to undo, then deletion across every store. See [deletion.md](deletion.md). |
| Deletion really happened | A signed receipt (Ed25519) lists every table and how many rows were deleted, what is kept and why. Check it: `node tools/trust/verify-receipt.mjs receipt.json key.pem`. |
| A restored backup does not bring deleted data back | A deletion ledger (keyed hash of the id and the time) lives outside the backups and is applied again after a restore. See [backups.md](backups.md). |
| Data is encrypted with a key of its own per workspace | See [encryption.md](encryption.md), including what this does not protect against. |
| The GitHub App cannot write to repositories | See [github-app-permissions.md](github-app-permissions.md). Every token is requested read-only, and the API refuses an App with a write permission unless you allow it. |
| Nothing is reported back to the project | There is no telemetry to the authors. The usage counts at `/admin/insights` stay in your database. |

Security review and known limits: [../security/README.md](../security/README.md).
