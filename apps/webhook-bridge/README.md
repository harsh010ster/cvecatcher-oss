# @cvecatcher/webhook-bridge

A small `node:http` service (no framework) that turns GitHub, Slack and registry webhooks into Temporal signals.
It is not a workflow and holds no state of its own.

| Endpoint | Auth | Effect |
|---|---|---|
| `POST /webhooks/github` | `X-Hub-Signature-256` (HMAC-SHA256, constant-time compare) | `check_suite` / `workflow_run` **completed** → `ciResult`; `pull_request` **closed + merged** → `merged`; `push` to the default branch → starts `inventoryWorkflow` for that repo's targets |
| `POST /webhooks/slack/interactions` | Slack v0 signature + 5-minute timestamp window | `vc_not_affected` → `humanVerdict` (`not_affected`); `vc_take_it` → `assign` |
| `POST /webhooks/registry` | `X-Cvecatcher-Signature-256` (HMAC-SHA256) | generic release event `{ecosystem, packageName, version, tenantId?}` → `registryReleased` for every finding watching that package |
| `GET /healthz` | none | liveness |

Status codes: `401` bad/stale signature, `404` unknown tenant (no signal is sent), `400` malformed body,
`202` event ignored, `200` processed (`{signals, notRunning, started}`), `500` Temporal error (the delivery can be retried).

## Usage

```ts
import { createWebhookBridge, ConfigTenantRouting, TemporalClientGateway, createTemporalClientFactory } from '@cvecatcher/webhook-bridge';

const routing = await ConfigTenantRouting.fromFile('tenant-routing.json');
const bridge = createWebhookBridge({
  secrets: { githubWebhookSecret, slackSigningSecret, registrySecret }, // a source without a secret is not mounted
  routing,
  gateway: new TemporalClientGateway(createTemporalClientFactory({ address, namespaceFor: (t) => `vc-${t}` })),
  personalRefs,                       // PersonalRefStore
  repositories: { targets, findings }, // TargetRepository, FindingRepository
  prReader,                           // optional: gitHubPullRequestReader(new GitHubAppClient(...), logger, routing)
  logger, clock,
});
bridge.createServer().listen(8080);
```

`tenant-routing.json` (no secrets, only public ids):

```json
{ "tenants": { "t-acme": { "region": "eu", "githubInstallations": ["12345"], "slackTeams": ["T0123"] } } }
```

## Design decisions

- **Testable without a server.** All Temporal access goes through `TemporalGateway`
  (`TemporalClientGateway` in production, one client per tenant namespace; `RecordingTemporalGateway` in tests).
  `WebhookBridge.dispatch()` takes `{method, path, headers, rawBody}`, so tests never open sockets (one loopback test covers `node:http`).
- **Routing a PR to a finding:** first the hidden marker `<!-- cvecatcher:finding=<id> -->` in the PR body; for CI
  events (whose payloads carry only PR numbers) the body is read through `PullRequestReader`, but only for PRs on
  remediation branches (`vulnerabilities/` or `cvecatcher/`), so ordinary CI costs no API calls. If there is no marker,
  `FindingBranchLocator` maps the branch to a finding (default: the `remediation.branch` stored on the finding).
- **Signal targets** (`DEFAULT_SIGNAL_ROUTES`, overridable): `humanVerdict` → `triage:<id>`, `assign` → `lifecycle:<id>`,
  `ciResult`/`merged` → `remediation:<id>`, `registryReleased` → `fixwatch:<id>`. A signal to a workflow that is not
  running (old Slack button, finished run) is a counted no-op, not an error.
- **Tenancy:** the tenant comes only from the authenticated routing ids (GitHub installation id, Slack team id).
  Finding ids embed their tenant, and the bridge refuses any finding id that does not belong to the resolved tenant
  (a PR marker or Slack button cannot reach another tenant's workflows).
- **Personal data:** Slack user ids and GitHub logins go only into `PersonalRefStore.ref()`. Signals and logs carry
  the pseudonymous ref id. Request bodies, signatures and secrets are never logged.
- **Push → inventory:** the workflow id is `inventory:<tenant>:push:<repo>@<sha>`, so a redelivered push does not
  start a second run, and it never collides with the nightly `inventory:<tenant>` run.
- **CI events:** GitHub Actions emits both `check_suite` and `workflow_run` for one run. Both are handled by default;
  set `ciEvents` to one of them if the remediation workflow does not deduplicate `ciResult`.
