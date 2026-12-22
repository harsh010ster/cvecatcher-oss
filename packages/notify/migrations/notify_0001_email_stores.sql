-- WP-98: email persistence (packages/notify/src/email/pg). Global tables (an address or a person spans workspaces),
-- like accounts' users/sessions: no tenant_id, so no tenant RLS; granted to vc_app and reached only through the Pg*
-- stores in this package (db.withPublic). No address is stored in clear: recipients are `user:<id>` or
-- `addr:<sha256>`, deliverability is keyed by sha256 of the normalised address.

-- Idempotency keys of sent emails: a retried send returns the first message id instead of sending again.
CREATE TABLE IF NOT EXISTS email_sent (
  idempotency_key TEXT PRIMARY KEY CHECK (length(idempotency_key) BETWEEN 1 AND 512),
  message_id TEXT NOT NULL,
  sent_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS email_sent_at ON email_sent (sent_at);

-- Per-recipient opt-outs of notification categories (account emails ignore these).
CREATE TABLE IF NOT EXISTS email_unsubscribes (
  recipient_key TEXT NOT NULL CHECK (recipient_key ~ '^(user:.+|addr:[0-9a-f]{64})$'),
  category TEXT NOT NULL CHECK (category IN ('finding-alert', 'weekly-digest', 'fix-released', 'all')),
  unsubscribed_at TIMESTAMPTZ NOT NULL,
  PRIMARY KEY (recipient_key, category)
);

-- Addresses we must stop sending to (hard bounce, spam complaint, provider rejection).
CREATE TABLE IF NOT EXISTS email_undeliverable (
  address_hash TEXT PRIMARY KEY CHECK (address_hash ~ '^[0-9a-f]{64}$'),
  reason TEXT NOT NULL CHECK (reason IN ('hard-bounce', 'complaint', 'rejected')),
  marked_at TIMESTAMPTZ NOT NULL
);

GRANT SELECT, INSERT, DELETE ON email_sent TO vc_app;
GRANT SELECT, INSERT, DELETE ON email_unsubscribes TO vc_app;
GRANT SELECT, INSERT, DELETE ON email_undeliverable TO vc_app;
