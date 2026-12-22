# @cvecatcher/telemetry

Know whether the product works, without collecting anything personal. Three parts:

1. **Measure**: product events (`ProductEvent`, contracts v0.10) through `PgEventSink`.
2. **Ask**: in-product feedback (`FeedbackEntry`) through `POST /v1/feedback`, including suggestions: a
   feature request or a problem report (`kind: "suggestion"`, `topic: "feature" | "problem"`, one short line).
3. **See**: cross-workspace aggregates (`InsightsService`) behind `GET /v1/admin/insights` and the admin page.

## Usage

```ts
import { PgEventSink, PgTelemetryStore, InsightsService, actorHasher, createRouteEventHook, DigestLinkSigner,
  createDigestLinkHandler, TELEMETRY_MIGRATIONS_DIR } from '@cvecatcher/telemetry';

await migrate(db, [..., TELEMETRY_MIGRATIONS_DIR]);
const actor = actorHasher(await secrets.get('telemetry-pepper'));       // >= 32 bytes, from the secret store
const sink = new PgEventSink(db, { logger });                             // buffered; close() on shutdown

// apps/api: router.ts `finally` (route pattern + status only)
const routeEvents = createRouteEventHook({ sink, actor, logger });
routeEvents({ route: routeLabel, status, tenantId: principal?.tenantId, userId: principal?.session?.userId });
// apps/api: routes
feedbackRoutes({ store: new PgTelemetryStore(db), sink, actor });
insightsRoutes({ insights: new InsightsService({ store: new PgTelemetryStore(db), coverage: detectCoverageStats,
  usage: new PgUsageRepository(db), cost: { serverMonthlyPrice: config.serverMonthlyPrice, currency: 'EUR' } }) });
// accounts: sign-up vs sign-in is only known to AccountsStore.signIn
sink.record(accountEvent('signed_up', { tenantId, userId, provider, at }, actor));

// apps/worker (WP-116, wired in compose.ts, hosted mode): activity decorators emit scan_completed /
// first_scan_completed / scan_failed (final attempt only, reason = error class) and fix_pr_opened / _merged /
// _failed_ci; the daily retention runs as the platform schedule vc-telemetry-retention (vc-hosted queue); the sink is
// flushed on shutdown with the meter. See apps/worker/src/telemetry/wiring.ts.

// email: digest links count clicks through a signed redirect (no tracking pixels)
const links = new DigestLinkSigner({ secret, linkBaseUrl: apiPublicUrl, appBaseUrl });
links.link({ tenantId, actor: actor(userId), link: 'report', path: '/findings' });
const handleLink = createDigestLinkHandler({ signer: links, sink });     // mount before the /v1 router: GET /l/<token>
```

## Design decisions

- **Schema, not scrubbing.** `validateEvent` accepts only `ProductEventName`s and a fixed table of prop keys
  (`PROP_SPECS`, plus `components.<ecosystem>` / `gaps.<ecosystem>`), each an enumeration, a count, a duration or a
  boolean. There is no free-text prop, so a name, email, URL, path, repo or package name cannot be stored by mistake.
  A second check (`looksPersonal`) runs on every string anyway, and a test proves no enumerated value trips it.
  Errors name the rule and key, never the value.
- **Never in the request path.** `record()` validates synchronously, queues and returns. A timer or the batch size
  flushes. Invalid events, opted-out workspaces, a full buffer (10 000) and store failures are logged and dropped.
- **Pseudonymous actor.** `actor = HMAC-SHA256(pepper, user id)` truncated to 128 bits. The pepper lives in the
  secret store, not the database, so the table cannot be joined back to users by hashing guesses. The database
  rejects any actor that is not 32 hex characters.
- **RLS per workspace.** Writes go through `db.withTenant`. The app role can insert and select, never delete;
  retention, erasure and the insights read go through `db.admin()`.
- **Small cells are withheld.** Every insights cell needs at least 3 distinct workspaces (`MIN_WORKSPACES_PER_CELL`,
  can be raised, never lowered); withheld cells are `null` and counted in `suppressedCells`. A count of 0 is shown
  (it identifies nobody). The report never carries workspace ids or actors, and comments become theme counts only.
- **Cost for pricing.** `InsightsService` reads WP-78's `usage_daily` aggregates (compute ms, HTTP calls by host
  class, bytes, AI tokens, Temporal actions) and turns them, plus the server price from config and optional unit
  prices, into cost per active workspace / month, per repo / month and per scan. Fewer than 3 active workspaces:
  per-workspace numbers are withheld.
- **Suggestions are counted, not read.** A suggestion is stored like a comment (redacted, 280 characters,
  text cleared after 180 days) plus the topic the person chose. Insights report counts per topic, the comment
  themes, and keywords from a fixed vocabulary (`SUGGESTION_KEYWORDS`: Git hosts, integrations, ecosystems,
  features); a keyword is shown by its vocabulary label only, so nothing a person typed can leave the database
  through it. Suggestions are not counted as comments.
- **Worker events are system events.** They carry no actor. The worker reads the same pepper entry as the API
  (`platform/telemetry.pepper`, or `VC_TELEMETRY_PEPPER`) but never creates it: two processes creating it at once
  could each keep a different pepper. `first_scan_completed` is claimed per workspace from `product_events`; insights
  use each workspace's earliest event, so a rare duplicate from two worker replicas changes no number.
- **Insights read in memory.** The service loads the window's events (default 12 weeks, max 26) and aggregates in
  TypeScript (`computeInsights` is pure and unit-tested). Fine at launch volume; move the heavy parts to SQL when a
  window passes ~1M events.

## Data inventory and retention

| Data | Where | What exactly | Why | Kept |
| --- | --- | --- | --- | --- |
| Product events | `product_events` | event name, workspace id, actor HMAC (or none for system events), time, props: enumerations (provider, Git host, ecosystem, plan, reason, triage state, link, surface, source, trigger), counts (components, gaps, findings, repos), durations (ms), booleans | Activation funnel, weekly active workspaces, retention, scan health, fix PR outcomes, cost per scan | 13 months |
| Feedback | `product_feedback` | workspace id, actor HMAC, kind (finding-wrong, thumbs, comment, suggestion), advisory id + ecosystem (public data), reason, rating, suggestion topic (feature, problem) | False-positive candidates, report usefulness, what to build next | 13 months |
| Feedback comment or suggestion text | `product_feedback.text` | one line, max 280 characters; emails, URLs, paths, tokens and long numbers replaced before storage | Feedback themes, suggestion keywords | 180 days, then cleared |
| Opt-out | `telemetry_settings` | workspace id, opted out yes/no | Respect the workspace's choice | Until the workspace is deleted |

Never collected: names, emails, IP addresses, user agents, repo names, package names, file paths, source code, URLs.

- **Opt out:** per workspace, `PgEventSink.setOptOut(tenantId, true, now)` (the integrator exposes it as a workspace
  setting); events of that workspace are dropped before they reach the database. Explicit feedback is still stored,
  because the person chose to send it. Self-hosted: `enabled: false` turns recording off entirely.
- **Retention:** `PgTelemetryStore.prune(now)`, run daily by the worker (`createTelemetryRetentionActivity`).
- **Erasure:** a person: `eraseActor(actor(userId))`; a workspace: `eraseTenant(tenantId)`.
- **AI:** comment text is never sent to an AI provider without the Redactor (ai-governance rule); insights never
  return it.
