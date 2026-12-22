-- Optional e-mail (alerts, the weekly summary) is opt-in per person, default off.
-- Kept on the person: it goes with the account (PgAccountsStore.eraseUser) and is part of the account export.
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_opted_in_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS email_opted_out_at TIMESTAMPTZ;
