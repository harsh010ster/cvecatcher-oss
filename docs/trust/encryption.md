# Encryption

**In transit.** With `deploy/prod` every public address is HTTPS only (TLS 1.2 or newer, certificates from Let's Encrypt via
Caddy). Calls to Git hosts, the mail provider and advisory sources use TLS with certificate verification. Internal traffic
stays on the server's private Docker network.

**At rest, per workspace.** Each workspace gets its own random 256-bit data key. The data key is stored only wrapped
(encrypted) by a master key that lives outside the database (`packages/platform-core/src/kms`): either a
local master key in the server's environment (`VC_KMS_LOCAL_MASTER_KEY`, never in the database or its backups) or AWS KMS,
which also logs every use of the key. Your data is encrypted with your workspace's key
(AES-256-GCM), never with a key shared between workspaces.

## What is encrypted with your workspace key

- **Your code inventory:** the names of your repositories and images, the package lists (SBOMs) of every scan and every
  older version of them, and the changes between scans.
- **Your findings:** the full content of each finding, including which repository and which package it is about, its
  fix branch and pull request, and the verdict.
- **Your triage notes:** the reason a person wrote when snoozing, accepting or dismissing a finding.
- Git host credentials and other secrets; the mapping from pseudonymous ids to people; background-job payloads in the
  workflow engine, so workflow histories are unreadable without the key.

Each encrypted value is bound to its workspace, its table, its column and its row (authenticated data). It cannot be
decrypted for another workspace, and a value copied into another row does not decrypt either.

To find things without decrypting everything, we keep **blind indexes**: keyed hashes (HMAC-SHA256 with a key derived
from your workspace key) of a repository name or a package name. They let us answer "which findings are about this
package?" but cannot be turned back into the name, and they differ between workspaces.

## What is not encrypted, and why

- **Public advisory data** (CVE and GHSA records, affected version ranges, severity scores): it is public, and it is the
  same for everyone.
- **Operational metadata** we need to run the service and to answer queries quickly: workspace, finding, target, SBOM
  and team ids; finding state, priority and timestamps; advisory ids; the package ecosystem (such as "npm"); counts,
  coverage statistics and scan timestamps; the audit log (pseudonymous ids only). Ids are random or derived by hashing;
  some ids you choose yourself (such as a team id) are stored as you chose them.
- **Triage decision keys:** the package name (such as "npm:lodash") a triage decision or assignment applies to. These
  are public package names; the free-text reason is encrypted.
- **Webhook routing:** to route a webhook from a Git host to the right workspace we keep, for each connected
  repository, a **keyed** hash of its lower-cased name: HMAC-SHA256 under a routing key. The routing key is one per
  deployment, not per workspace, because a webhook must find every workspace that scans the same repository. It is
  stored only wrapped by the same master key as the workspace keys, and the hash is computed by the service, never in
  the database. So a copy of the database alone confirms nothing: hashing a guessed repository name gives a value that
  matches no row, and without the master key the routing key cannot be recovered. What the hash still shows to someone
  with a dump: which rows (possibly in different workspaces) are the same repository, and how many repositories there
  are. Someone who also holds the master key, or can run code on the service, can confirm a guessed name, as they can
  read your data anyway (see below). The routing key can be rotated; a background job re-hashes existing rows.
- **Lengths and sizes** of encrypted values (large values are compressed before encryption, so sizes reveal roughly how
  much data there is, not what it is).

## Who can read your data

- **The running service** can, because it must: it decrypts your findings to show them to you, to send alerts and to
  open fix pull requests. It holds your workspace key in memory while it works.
- **Whoever runs the server** (code, environment or master key) can therefore read it too. Encryption at rest does not stop
  that.
- **Nobody else.** A database dump, a backup, a database replica or a stolen disk holds only ciphertext and wrapped keys.
  Without the master key (kept outside the database and outside its backups) they cannot be decrypted.

**The honest limit:** this protects your data against copies of the database leaving the server (dumps, backups,
replicas, stolen disks, a mis-shared snapshot). It does not protect against the operator of the running service,
because the service holds the keys. Run your own
installation if that matters to you.

Encrypting the server's disk is up to you or your provider. Backups are encrypted with `age` before they leave
the server, to a key the server does not hold.

## Deletion (crypto-shredding)

Deleting a workspace deletes all its rows, then destroys its data key last and clears the key from the memory of the
process that ran the deletion (other service processes drop cached keys when they restart). Database backups made
before the deletion still hold the wrapped key until they expire (30 days, `BACKUP_RETENTION_DAYS`); restoring one
would bring the key back. Once the last of them has expired, no copy of the key exists, and any encrypted copy that
might still exist (a replica, a workflow archive) can no longer be decrypted by anyone.

## Passwords and tokens

No passwords are stored. Session refresh secrets, invite tokens, receipt download tokens and email-link secrets are
stored only as SHA-256 hashes.
