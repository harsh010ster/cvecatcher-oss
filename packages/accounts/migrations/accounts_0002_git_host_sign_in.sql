-- What a sign-in through a Git host keeps.
--
-- identities: what the Git host told us at the last sign-in, refreshed every time.
--   login                 the account name (GitHub login)
--   account_created_at    when the account was created at the host, for the optional minimum account age
--   verified_email_hashes emailHash() of every address the host verified, so an invite to any of them can be accepted
--                         (hashes only: the user row keeps the one address we use)
ALTER TABLE identities ADD COLUMN IF NOT EXISTS login TEXT;
ALTER TABLE identities ADD COLUMN IF NOT EXISTS account_created_at TIMESTAMPTZ;
ALTER TABLE identities ADD COLUMN IF NOT EXISTS verified_email_hashes TEXT[] NOT NULL DEFAULT '{}';
