# Feature flags

`PgFeatureFlags` implements contracts v0.10 `FeatureFlags`: the Free launch runs with every paid
capability and every Git host / sign-in method beyond GitHub switched off, and the operator turns them on
later, for everyone or for chosen beta workspaces, without a deploy.

```ts
import { PgFeatureFlags, flagDefaultsFromEnv } from '@cvecatcher/platform-core';

const flags = new PgFeatureFlags(db, { defaults: flagDefaultsFromEnv(process.env) });
await flags.isEnabled('billing', tenantId);           // workspace override > global > default
await flags.snapshot(tenantId);                       // every flag, for /v1/me and the web app
await flags.setGlobal('comply', true, actorRef);      // everyone
await flags.setForTenant('auto-fix', tenantId, true, actorRef);  // one beta workspace
await flags.setForTenant('auto-fix', tenantId, null, actorRef);  // clear: follow the global value again
await flags.overview();  await flags.changes({ flag: 'billing' });  // operator page and history
```

## Design

- **Precedence:** workspace override, else the global row, else the configured default. Built-in defaults
  (`BUILT_IN_FLAG_DEFAULTS`): `billing`, `paid-plans`, `auto-fix`, `comply`, `slack`, `sso`, `ai`, every `host-*`,
  `repo-upload` and every `login-*` OFF; `public-scan` and `email-digest` ON.
- **Configuration:** `VC_FLAG_<KEY>=on|off` (e.g. `VC_FLAG_BILLING=on`, `VC_FLAG_HOST_AZURE_DEVOPS=off`) changes what an
  untouched flag means. A stored value still wins, so a deploy never silently undoes an operator's switch. Unknown
  `VC_FLAG_*` names fail start-up (a typo must not leave a flag at its default).
- **Storage:** `feature_flags` (migration `platform_core_0900_feature_flags.sql`): `tenant_id = ''` is the global row,
  any other tenant id a workspace override. Operator configuration, not tenant data, so no RLS; only platform-admin
  routes write it. Flag keys are checked by shape, so a new flag needs no migration.
- **Audit:** every change appends `(flag, scope, old, new, by, at)` to the append-only `feature_flag_changes` in the
  same transaction (no-op writes record nothing). With `audit` + `platformTenantId` it is also written to the
  hash-chained AuditLog (workspace changes in that workspace's log). The API's admin routes also audit through
  `ctx.audit`. `by` is a pseudonymous actor ref, never a name or email.
- **Cache:** all rows (a few dozen) in one in-process snapshot, reloaded after `cacheTtlMs` (default 10 s; 0 = off),
  dropped by `invalidate()` and by every write from this process. Other replicas follow within the TTL. Concurrent
  reloads share one query.
