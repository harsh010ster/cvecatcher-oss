# Email

`Mailer` over Postmark, Resend, Amazon SES or SMTP; eight templates; one-click unsubscribe; bounce/complaint
webhooks; the email `Notifier`; the weekly digest builder. Public API: `./index.ts` (the integrator re-exports it from
`packages/notify/src/index.ts`).

## Usage

```ts
import {
  createMailer, emailConfigFromEnv, accountsRecipientResolver, createEmailEndpoints,
  EmailNotifier, buildDigest, sendWeeklyDigest, EMAIL_NON_RETRYABLE_ERROR_TYPES,
} from '@cvecatcher/notify'; // once the integrator adds `export * from './email/index.js'` to the barrel

const config = emailConfigFromEnv({ ...process.env, ...secrets }); // VC_EMAIL_*; see config.ts for the full list
const mailer = createMailer(config, {
  http: new FetchHttpClient(/* ... */), clock, logger,
  recipients: accountsRecipientResolver(accounts),  // user id -> address, only inside the Mailer
  idempotency, deliverability, unsubscribes,        // Postgres-backed stores (interfaces in stores.ts)
});
await mailer.send({ to: { userId }, template: 'magic-link', data: { url, expiresInMinutes: 15 }, idempotencyKey: `magic:${requestId}` });

// Public endpoints (no session auth): mount on a public prefix or in webhook-bridge.
const endpoints = createEmailEndpoints({
  tokens: mailer.unsubscribeTokens, unsubscribes, deliverability, clock, logger,
  postmark: config.provider.provider === 'postmark' ? config.provider : undefined, /* resend / ses likewise */
});
// GET|POST /email/unsubscribe?token=...   -> endpoints.unsubscribe(req)
// POST /email/webhooks/:provider          -> endpoints.webhook(provider, req)

// Notifications
const notifier = new EmailNotifier({ mailer, members, links, digestInbox, teams });
// Weekly (Temporal schedule): per team
const digest = buildDigest({ period, findings, suppressions, fixes, coverage });
await sendWeeklyDigest(ctx, { mailer, members, links }, { team, workspaceName, digest });
```

Add `EMAIL_NON_RETRYABLE_ERROR_TYPES` to the activity options' `nonRetryableErrorTypes`.

## Design

- **Send path** (`EmailMailer.send`): idempotency store hit, so return the first messageId; then unsubscribed (notification
  templates only), so return `suppressed:unsubscribed`; resolve the address; address known undeliverable, so return
  `suppressed:undeliverable`; render; deliver; store the key. The key is stored only after a successful send, so a
  retry after a failure sends. Resend also gets an `Idempotency-Key` header, and every MIME message gets a
  deterministic `Message-ID` derived from the key, which narrows the window for duplicates when two workers race.
- **Transports** speak each provider's HTTP API through the injected `HttpClient` (SES: v2 SendEmail, raw MIME,
  SigV4 implemented here and checked against the AWS test vector). SMTP is a small client over `node:net`/`node:tls`
  (STARTTLS required unless `requireTls: false`, AUTH PLAIN/LOGIN, dot-stuffing), so no dependency was added. Errors:
  `EmailProviderError` (retry), `EmailRejectedError` / `EmailConfigError` / `EmailTemplateDataError` /
  `EmailRecipientError` (permanent). Provider error text is never copied into errors because providers echo addresses.
- **Undeliverable addresses** are keyed by `addressHash` (sha256 of the normalised address), never stored in clear.
  The webhooks mark hard bounces and complaints (Postmark Basic auth, Resend/Svix HMAC, SES via SNS with the
  certificate fetched from `sns.<region>.amazonaws.com` and signature v1/v2 verified). Soft bounces are ignored. A
  Postmark 406/300 or an SMTP `550 5.1.x` on RCPT also marks the address.
- **Templates** are files in `packages/notify/templates` (`<key>.html`, `<key>.txt`, wrapped in `layout.*`), rendered by
  a strict Mustache subset (a missing variable throws). HTML is table-based with inline CSS only, no remote images or
  fonts, and `color-scheme: light dark`. Body text inherits the client's colour, and the button and footer colours read on
  both backgrounds. Each email has one call to action. Data is validated per template, and links must be https.
- **Unsubscribe**: notification templates (`finding-alert`, `weekly-digest`, `fix-released`) carry `List-Unsubscribe`
  and `List-Unsubscribe-Post: List-Unsubscribe=One-Click` plus a footer link with an HMAC-signed token (recipient key,
  category, expiry; default 180 days; several secrets for rotation). The GET page only asks for confirmation, because mail
  scanners follow links. The POST unsubscribes. Account emails (`magic-link`, `invite`, `trial-ending`,
  `payment-failed`, `public-scan-ready`) have no unsubscribe. Every footer shows the company name and postal address.
- **Notifier**: exploited (KEV/malicious) or critical/high findings mean a `finding-alert` to every member of the owning
  team right away, idempotent per (tenant, finding, user). Everything else goes into the digest (`digestInbox`). `update()`
  sends the alert if a digested finding becomes urgent, and `fix-released` when an alerted finding reaches
  FIX_AVAILABLE. Per-member permanent failures are skipped. A retryable failure is re-thrown after all members were tried.
- **Digest builder** (`buildDigest`) is pure and deterministic. Duplicates are collapsed and input order does not matter.
  It counts open/new/fixed/suppressed/exploited findings, groups findings into actions per (kind, target, package,
  version, fix), sorts exploited first then by score, caps the list at 10 with a `moreActions` count, lists fixes released in the
  period (newest first), and diffs coverage snapshots.
- **Logs** carry template, provider, message id, team/finding ids and a hash of the idempotency key, never an address,
  subject, body or link.

## WP-139 launch e-mails

`launch-welcome`, `launch-report-ready` and `launch-feedback` (bodies in `launch-templates.ts`, the shared layout) go
only to signed-in people (`to: { userId }`, the verified address), each at most once, signed by a person, with no
prices. Their unsubscribe category is `product`: one click stops all three and is stored on the person through
`EmailEndpointDeps.productOptOut` (not in `email_unsubscribes`); an earlier `all` opt-out suppresses them too. When they
are due is decided by `dueLaunchEmails` in `../launch/index.ts`; `LaunchEmailService.sweep()` sends them.
