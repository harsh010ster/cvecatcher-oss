# Multi-host webhooks

One handler per Git host, exported as a map: `createHostWebhookHandlers(deps)` returns
`{ github?, gitlab?, bitbucket?, 'azure-devops'?, gitea? }`, to be mounted at `HOST_WEBHOOK_PATHS`
(`/webhooks/<provider>`). A host with no secret configured is left out, so its path answers 404.

## Per delivery

1. Parse the JSON body and normalise it to contracts v0.8 `GitHostEvent` (`normalise.ts`, pure).
2. Route `(provider, connectionAccount, host)` to a tenant with `GitConnectionStore.routeByAccount`. GitHub
   installations missing from the store fall back to the static routing file (`ConfigTenantRouting`, self-hosted).
   WP-101: GitLab, Gitea and Bitbucket connections made by a PERSON (OAuth or personal token, account
   `user:<provider user id>`) are not found by account. With `repoRoutes` (`PgGitConnectionStore.routeByRepository`,
   SECURITY DEFINER `git_repo_route_hashed`, ids only) every other workspace with an active target for the repository
   is a candidate too (at most `MAX_REPOSITORY_ROUTES`). WP-121: the store matches a keyed digest of the repository
   name (HMAC under the deployment's routing key); the bridge gets that key from the KMS it already builds on its Db
   (`VC_KMS_MODE` + master key / AWS key ARN, `main.ts` `createKmsFor`), exactly like the api and the worker.
3. Verify each candidate with its own connection's secret (`connectionSecret`; for a repository route, the secrets of
   the connections its targets are read through), or else the provider-wide one (`secrets`). Only verified workspaces
   are acted on; none verified = 401. The scheme per host:

   | host | check |
   |---|---|
   | github | `X-Hub-Signature-256` HMAC (the existing `verifyGitHubSignature`) |
   | gitlab | `X-Gitlab-Token` shared token |
   | bitbucket | `X-Hub-Signature` `sha256=` HMAC |
   | azure-devops | `Authorization: Basic` password = secret |
   | gitea | `X-Gitea-Signature` hex HMAC |

   GitHub is verified first: the App has one secret. For other hosts, a delivery for an unknown account with no
   provider-wide secret is answered 202 `ignored` with no side effect.
4. Replay check on the host's delivery id (`DeliveryLog`; the in-memory default is per replica). Deterministic workflow
   ids give a second layer of dedupe.
5. Act. Every lookup is scoped to the routed tenant:
   - push to the default branch: `inventoryWorkflow` for the repo's targets (same provider and host, and the routed
     connection), with the same push filter as GitHub (listed paths, then `changedPaths`). WP-101: targets that are
     inactive (repo or connection removed) or paused by a policy (`scanPolicy`, an
     optional seam) are left out; when none is left, nothing starts and the answer is 202 `target paused` /
     `target inactive`. GitHub pushes get the same filter. Several workspaces on one repo: each gets its own run (own
     namespace, own deterministic id) and the answer sums them up (`workspaces: n`);
   - merged PR: `merged` signal; final CI status: `ciResult` signal (remediation workflow). The finding comes from the
     PR-body marker, then the host's PR body (`prReader`), then the remediation branch. A marker naming another tenant
     is ignored;
   - GitHub `installation.deleted`: deactivates the connection's targets and removes the connection.
     `installation.created` creates the connection only when the static file names the tenant. In hosted mode the
     connect callback (`POST /v1/connections/callback`) creates it, because only the callback knows which workspace
     started the install. `installation_repositories.removed` deactivates those repos.

GitHub push, PR and CI events are delegated to the existing `GitHubWebhookHandler`, with `ConnectionTenantRouting`
and a GitHub-only target locator.

## Deactivation

`TargetRepositoryConnectionTargets` implements `ConnectionTargets` with `TargetRepository.deactivate` (contracts v0.9),
so a removed installation or repo stops being scheduled, scanned and routed to. It replaces main.ts
`SecretListConnectionTargets` (the `repos.deactivated_targets` SecretStore list the worker never read).

Wiring (main.ts, integrator): `connectionTargets: new TargetRepositoryConnectionTargets(pgTargets)`,
`repoRoutes: pgGitConnectionStore`, `scanPolicy` optional.

## `connectionAccount` convention

This must equal `GitConnection.account` as the connect flow writes it:

| host | account |
|---|---|
| github | installation id |
| gitlab | top-level namespace path |
| bitbucket | workspace slug |
| azure-devops | organization name |
| gitea | owner login |

All are lower-cased except the GitHub id. Person-scoped connections (`user:<id>`, or `*` from before WP-101) never
match an account here; they are routed by repository.
