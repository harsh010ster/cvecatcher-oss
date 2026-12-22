// Email (Mailer over Postmark / Resend / SES / SMTP, templates, unsubscribe, bounce webhooks, email Notifier,
// weekly digest builder). See ./README.md. The integrator re-exports this from packages/notify/src/index.ts.
export * from './errors.js';
export * from './address.js';
export * from './config.js';
export * from './stores.js';
export * from './unsubscribe.js';
export { escapeHtml, parseTemplate, renderTemplate } from './template-engine.js';
export * from './templates.js';
export * from './digest.js';
export * from './mime.js';
export * from './mailer.js';
export * from './webhooks.js';
export * from './notifier.js';
export * from './transports/postmark.js';
export * from './transports/resend.js';
export * from './transports/ses.js';
export * from './transports/smtp.js';
export { signV4, type AwsCredentials, type SignInput } from './transports/sigv4.js';
export * from './pg/index.js'; // WP-98 Postgres stores (integrator)
