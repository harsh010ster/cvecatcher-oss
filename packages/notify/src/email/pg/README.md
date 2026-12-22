# Email persistence

Postgres implementations of the three email stores, for `createMailer` and `createEmailEndpoints`:

| Class | Interface | Table |
|---|---|---|
| `PgEmailIdempotencyStore` | `EmailIdempotencyStore` (+ `purge(before)`) | `email_sent` |
| `PgUnsubscribeStore` | `UnsubscribeStore` | `email_unsubscribes` |
| `PgDeliverabilityStore` | `DeliverabilityStore` | `email_undeliverable` |

```ts
import { NOTIFY_MIGRATIONS, pgEmailStores } from '@cvecatcher/notify/src/email/pg/index.js'; // barrel: integrator
await migrate(db, [PLATFORM, ..., NOTIFY_MIGRATIONS]);
const mailer = createMailer(config, { http, recipients, ...pgEmailStores(db), clock, logger });
```

- **Global, not tenant data.** A person or an address spans workspaces (like accounts' `users` and `sessions`), so
  the tables have no `tenant_id` and no RLS; they are granted to `vc_app` and reached through `db.withPublic` only.
- **No addresses in clear.** Recipients are `user:<id>` or `addr:<sha256>`, deliverability is keyed by sha256 of the
  normalised address; CHECK constraints reject anything else.
- **First write wins** (`ON CONFLICT DO NOTHING`), the same semantics as the in-memory stores: the first message id
  answers every retry, the first bounce reason is kept.
- Migration `notify_0001_email_stores.sql` uses the `notify` prefix registered in contracts `MIGRATION_PREFIX`.
- `purge` on the idempotency store: apps/api runs it with the sessions purge (keys older than 30 days).
