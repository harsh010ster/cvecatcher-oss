# Security

## Reporting a vulnerability

Please do not open a public issue. Use [Report a vulnerability](https://github.com/harsh010ster/cvecatcher-oss/security/advisories/new) (private: only
the maintainers see it). Say what you found, how to reproduce it and which version or commit you used.

This is a best-effort open-source project: there is no paid support and no guaranteed response time. If you hear nothing
for 30 days, feel free to publish.

Good to know before you report:

- Test only against your own installation.
- Known limits are listed in [docs/security/README.md](docs/security/README.md#known-limits).
- Vulnerable versions inside `test/` folders are test input. They are never installed or run.

## Supported versions

Only the latest commit on `main`.

## Running it safely

- Put the platform behind HTTPS (`deploy/prod` does this with Caddy) and set `VC_SIGNUP_ALLOWED`, so only your people can
  create accounts.
- Keep `VC_KMS_LOCAL_MASTER_KEY` outside the database and its backups. Without it the stored data cannot be read.
- Keep the GitHub App read-only unless you switch on automatic fix pull requests.
