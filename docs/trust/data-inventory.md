# Data inventory

What an installation stores, why, and for how long. The authoritative list is `WORKSPACE_ERASURE_PLAN` in
`packages/platform-core/src/erasure/plan.ts`; a test fails when a table that can hold workspace data is missing from it. All
of it is in your Postgres and Temporal. Accounts are not workspace data: deleting an account removes them.

## What is never stored
- **Source code.** The worker lists file names, fetches dependency files only (`package.json`, lockfiles, `go.mod`, `pom.xml`, and
  the build, CI and container files that declare dependencies such as `build.gradle`, `setup.py`, workflows and
  Dockerfiles, plus `CODEOWNERS`), parses them without running them, deletes them after the scan and keeps the resulting list
  of package names and versions (the SBOM). Of every other file it sees only the name (the file list): above 50 matching files git
  downloads the file list and only the matching files (blob-less partial clone), never the rest. Reading source code
  needs the `source-analysis` flag, off by default; with it, a workspace's scans
  download the repositories' full code.
- **Anything sent to an AI provider**, unless you configure one (`VC_AI_PROVIDER`, `disabled` by default) and switch on `ai`.
- Passwords (sign-in is through a Git host, Google, Microsoft or an e-mail link).
- Personal data in product analytics: usage events are pseudonymous (workspace id + keyed hash of the user id), with no
  names, emails, repository or package names.

## What is stored

| Data | Why | Kept |
|---|---|---|
| Your account: email (the verified address of the sign-in provider), display name, sign-in identities (provider + provider's user id, GitHub login, when the GitHub account was created, one-way hashes of your other verified addresses) | sign-in, contacting you about your account, invitations sent to any of your verified addresses | until you delete your account |
| Workspace: name, region, members and roles, pending invites (email until accepted) | the product | until the workspace is deleted |
| Connected repositories and images (name, default branch, provider) | what to scan | until removed + 30 days, or workspace deletion |
| SBOMs and their history (package names and versions, manifest paths) | finding vulnerabilities, "since when" | while the repository is connected (+30 days) |
| Findings, triage decisions, assignments | the product | while the repository is connected (+30 days) |
| Scan coverage (which files could not be read, by file name) | telling you what we could not check | same |
| "What we read" access log (repo, file path, commit, time, purpose) | proof of access | 1 year, or workspace deletion (written on every repository read except fix-PR clones, which are off by default; `GET /v1/data/access-log`) |
| Git host credentials (GitHub App installation id; tokens for other hosts) | reading your dependency files | encrypted with your workspace key; until disconnected |
| Audit log (actions, pseudonymous actor ids) | security; proof of who changed what | kept 1 year after workspace deletion, pseudonymous |
| Product-usage events and feedback | knowing whether the product works | events 13 months; feedback text 180 days |
| Email delivery records (idempotency keys, opt-outs, bounced address hashes) | not emailing twice, honouring unsubscribes | until account deletion |
| Temporal workflow histories (scan and fix jobs) | running background work | encrypted with your workspace key; deleted with the workspace |
| Server logs | operations | rotated by size (5 files of 10 MB per service, `deploy/prod/docker-compose.yml`), no fixed number of days; no secrets, tokens, source code or personal data by construction (scrubbed logger) |
| Backups | disaster recovery | 30 days |
