# @cvecatcher/limits

What a workspace may use. Everything is on and unlimited by default. Whoever runs the installation can lower it with one
JSON setting on the API and the worker:

```sh
VC_LIMITS='{"privateRepos": 50, "publicRepos": 100, "members": 25, "packagesPerScan": 20000}'
```

| Field | Default | Meaning |
|---|---|---|
| `privateRepos`, `publicRepos`, `members` | `null` (no limit) | Most of each per workspace. Adding more answers `409 limit_reached`. |
| `rescanIntervalMinutes` | `1440` | Minutes between scheduled rescans. |
| `entitlements` | detect, watch, fix, comply | Products a new workspace gets. |
| `slack`, `sso`, `autoFix` | `true` | Capabilities. `autoFix` also needs the `auto-fix` flag. |
| `packagesPerScan` | `50000` | A bigger repository fails with a plain reason. |
| `historyDays` | `1095` | How long check history is kept. |

Lowering a limit never deletes or pauses anything that already exists.
