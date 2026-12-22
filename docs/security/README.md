# Security

**The review behind these pages was done by the people who built cvecatcher. It is not an independent penetration test.**

| Page | What it holds |
|---|---|
| [threat-model.md](threat-model.md) | What is worth protecting, where attackers can reach it, and the controls |
| [resolver-sandbox.md](resolver-sandbox.md) | Design of a sandbox that runs a project's own build tool (not connected yet) |
| [../../SECURITY.md](../../SECURITY.md) | How to report a vulnerability, and how to run the platform safely |

## Known limits

Open points we know about. None of them lets one workspace read another's data.

- **DNS rebinding.** When someone adds a repository or a Git server by address, the API resolves the name and refuses private
  addresses. The later connection check and the worker's clone resolve the name again and follow the first redirect, so a
  hostile name server could answer differently the second time. Block outgoing traffic from the server to your internal
  network and to `169.254.169.254` at the firewall if you let people you do not trust sign up.
- **A sign-in provider you configure is trusted for its verified addresses.** Accounts with the same verified e-mail address
  are linked. Whoever administers a self-managed GitLab that you use for sign-in can therefore sign in as anyone here.
- **Rate limits are counted in memory per API process.** With several replicas the limits are that many times higher.
  Someone can also use up the sign-in e-mails of another address for 15 minutes (3 per 15 minutes).
- **Webhook answers differ** for accounts that are connected (401) and unknown ones (202), so a stranger can find out
  whether a Git account is connected.
- **Registry webhooks have no replay protection.** A repeated delivery only triggers another look for fixes.
- **Outgoing requests read the whole answer into memory.** A hostile server could send a very large one; each service has a
  memory limit and restarts.
- **HSTS is set by Caddy only.** Behind another proxy, set it there.
- **Magic links live 15 minutes**, and the OpenID Connect nonce is sent but not checked (state and PKCE are).

## Attack tests

They run with every package's tests. Each file proves a control.

| Package | Directory | Threats |
|---|---|---|
| apps/api | `apps/api/test/security/` | cross-workspace access over every route, anonymous access, session fixation, CSRF, token replay after sign-out, role escalation, JWT forgery, open redirects, rate limits, secrets in logs and error bodies, headers, server-side request forgery through add-by-URL and connect |
| apps/web | `apps/web/test/security/` | CSP, frame-ancestors, nosniff, referrer policy; path traversal; proxy abuse; magic-link form origin check |
| apps/webhook-bridge | `apps/webhook-bridge/test/security/` | signature forgery, replay and body swaps per Git host, Slack, registry hooks; body caps; secrets in errors and logs |
| apps/worker | `apps/worker/test/security/` | malicious repository content (path traversal, symlinks, zip bombs, huge lockfiles, YAML and XML bombs, deep nesting) |
| packages/platform-core | `packages/platform-core/test/security/` | Git URLs, outbound HTTP client: redirects and credentials across hosts |
| packages/accounts | `packages/accounts/test/security/` | JWT sessions, refresh reuse, magic links, OAuth state and PKCE, account linking |

One package: `pnpm --filter @cvecatcher/api exec vitest run test/security`.

## Scans

Run by hand; they need network.

```sh
tools/security/run-all.sh                    # all three, results in $TMPDIR/cvecatcher-security
node tools/security/secrets-scan.mjs         # full Git history, exit 1 on an unreviewed hit
tools/security/dependency-audit.sh           # cvecatcher on its own pnpm lockfile
tools/security/static-analysis.sh            # Semgrep (pinned) with community rulesets, product code only
```
