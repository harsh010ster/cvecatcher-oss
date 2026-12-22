# deploy/local

The platform on your own computer, for trying it out. Start with `deploy/local/up.sh`; the step-by-step guide is
[docs/local-testing.md](../../docs/local-testing.md). For a server that other people use, see
[deploy/prod](../prod/README.md).

## Signing in goes through the web app

Every sign-in uses `http://localhost:3000`, the web app, which forwards `/v1` to the API. That is where the session
cookie is set, as on a server.

- Callback URLs of your own GitHub or Google sign-in app: `http://localhost:3000/v1/auth/github/callback` and
  `http://localhost:3000/v1/auth/google/callback`.
- The e-mail link (in Mailpit, http://localhost:8025) opens `http://localhost:3000/sign-in/email?token=…`. Click **Sign in**
  on that page. Opening the link alone does not sign you in, so mail scanners cannot use it up.

## Opening the operator pages (usage insights, feature flags)

1. Add your own sign-in address to `deploy/local/.env`:
   ```
   VC_PLATFORM_ADMIN_EMAILS=you@example.com
   ```
   For more than one address, separate them with commas.
2. Run `deploy/local/up.sh` again. It keeps your data and restarts the API with the new setting.
3. Sign in at http://localhost:3000 with that address. The e-mail link works, and so do GitHub or Google if that account
   reports the address as verified.
4. Open http://localhost:3000/admin/insights or http://localhost:3000/admin/flags.

Your role in the workspace does not change. Each session that gets operator access is written to the audit log
(`auth.platform_admin_granted`), without the address. To take the access away, remove the line and run `up.sh` again.
