# Deletion

"Download my data" is `GET /v1/data/account-export` (you as a person: account, sign-in methods, workspaces, feedback, e-mails
sent) plus `GET /v1/data/export` (everything the workspace holds; owners and admins). The worker runs due deletions every hour.

## Delete a workspace (owners)
Settings → Data → Delete workspace, or `POST /v1/data/workspace-deletion` with `{ "confirm": "<workspace name>" }`.
1. **7-day undo window.** You get an email; `DELETE /v1/data/workspace-deletion` (or the Undo button) cancels it.
2. **Deletion run** after the window: background jobs and schedules are stopped; every table holding workspace data is
   emptied in one database transaction (findings, SBOMs and their history, repositories, Git connections and their
   encrypted credentials, triage, members and invites, email records, usage and product events, feedback,
   access log, pseudonymous person mapping); workflow histories are deleted; the workspace encryption key is destroyed
   last. A check confirms nothing is left; otherwise the run is retried.
3. **Receipt.** An email with a link to a signed JSON receipt (also `GET /v1/data/receipts/<id>?token=…`).

**Retained, and why** (listed in every receipt): the audit log (pseudonymous; security and legal obligations; 1 year).
Nothing else.

## Delete your account
Settings → Account → Delete account, or `POST /v1/data/account-deletion` with `{ "confirm": "delete my account" }`.
Same undo window (undo: `DELETE /v1/data/account-deletion`). Deletes your sign-in identities, memberships, sessions,
invites to your address, feedback answers, e-mail opt-out and bounce records, your product events and feedback, and your
pseudonymous person mapping in each workspace; the user record is anonymised.

Workspaces where you are the only member are deleted with your account, in the same window, and come back if you undo.
If other people are in a workspace you own alone, make one of them owner or delete the workspace first.

## Removing a repository or the GitHub App
Refreshing stops at once. The repositories' data is deleted 30 days later unless you reconnect; you get an email 7 days
before.

## Verify a receipt
Receipts are signed with Ed25519. The public key is published at `https://api.<domain>/v1/data/receipt-key` (the
`X-Key-Id` header and the receipt's `verify.keyId` name it).

```sh
node tools/trust/verify-receipt.mjs deletion-receipt.json deletion-receipt-key.pem
```

A receipt contains table names, row counts, times and a keyed hash of the id: no names, emails, repository or package
names.
