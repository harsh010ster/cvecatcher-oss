# @cvecatcher/web

The web app of the platform: sign in, connect code, read the report, act on findings, manage people and notifications. It
talks only to `apps/api` (`/v1`), through this package's small server.

## Run

```sh
pnpm --filter @cvecatcher/web dev                     # sample data, no backend, http://127.0.0.1:5173
pnpm --filter @cvecatcher/web dev --world=new         # a new workspace: onboarding and a first scan
pnpm --filter @cvecatcher/web dev --signed-out        # starts at the sign-in page
pnpm --filter @cvecatcher/web dev --role=viewer       # another role
pnpm --filter @cvecatcher/web build [outDir]          # static bundle into ./dist
pnpm --filter @cvecatcher/web start                   # production entry (same as the image)
pnpm --filter @cvecatcher/web test                    # no network needed
```

## Pages

| Path | What it does |
|---|---|
| `/` | The overview: what changed, what to fix first, what was checked and what could not be |
| `/findings`, `/findings/<id>` | All findings with filters and bulk actions; one finding with its history |
| `/assigned` | What is assigned to you or your team |
| `/repos`, `/repos/<repo>`, `/repos/add` | Repositories and their scans; the report of one repository; add code by connecting a host, by link or by uploading a file |
| `/reports`, `/reports/audit`, `/exports` | A report per scan, the printable audit report, CSV and JSON downloads |
| `/members`, `/settings`, `/settings/notifications` | People, roles and teams; connections and your data; who is notified and how |
| `/admin/flags`, `/admin/insights` | For the operator (`VC_PLATFORM_ADMIN_EMAILS`): feature flags and usage |
| `/sign-in`, `/sign-in/email`, `/invite/<id>`, `/connect/callback` | Signing in, invitations, and the way back from a Git host |

## Design decisions

- **Small and safe.** Plain TypeScript with a tiny helper (`dom.ts`) that only creates text nodes, never `innerHTML`. No
  framework, strict CSP (no inline scripts or styles, same origin only), links only for http(s).
- **The server** (`src/server.ts`) answers `/healthz` and `/readyz`, forwards `/v1/*` to `VC_API_URL` with a fixed list of
  headers, and serves the bundle. It never follows redirects or repeats a request for the browser. Logs hold the method,
  path and status, no query string.
- **E-mail links survive link scanners.** The link opens a page with a **Sign in** button; the token is used only on the
  click, by a same-origin POST.
- **Gaps are shown, not hidden.** Every report says what could not be read, and that no finding does not mean safe.
- **Errors** (`src/client/errors.ts`): every stable error code of the API maps to one sentence and a next step. Server
  messages are never shown. A test walks every code.
- **Roles.** The API enforces them; the app only avoids offering what would fail.
- **Accessibility.** Native controls, labels, focus handling, live regions, AA contrast in light and dark, reduced motion,
  no sideways scrolling at 390 px.
- **Shared model.** The block between the `BEGIN/END shared action-card model` markers is copied into
  `packages/notify/src/email/digest.ts` for the e-mails; `test/actionModelParity.test.ts` fails when they differ.

## Styles

`src/build.ts` joins `static/styles.css` (base and tokens), `src/client/layout.css` (sidebar and page pieces) and
`src/client/theme.css` (the look). Change how something looks in `theme.css`. For pictures of the main pages:
`pnpm --filter @cvecatcher/web exec tsx test/__screens__/shoot.mts <out-dir>`.

## Mock

`MockApiClient` (`src/api/mock.ts`) is an in-memory API with sample data for every page. `createMockUpstream` serves it over
the real HTTP routes, for `dev`, the demo container and the server tests.
