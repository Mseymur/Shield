-- Which Terms each person accepted and when (terms.py). Accounts from before this have none, so they're asked once.
ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_version TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMP;
