-- Random invite tokens, TOTP replay guard, session revocation, Postgres-backed rate limiting
ALTER TABLE chats ADD COLUMN IF NOT EXISTS join_token TEXT UNIQUE;
-- gen_random_uuid() is a CSPRNG (PostgreSQL 13+): invite tokens must be unguessable
UPDATE chats SET join_token = replace(gen_random_uuid()::text, '-', '') WHERE join_token IS NULL;

ALTER TABLE users ADD COLUMN IF NOT EXISTS last_totp_step BIGINT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_epoch INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS rate_limits (
    key TEXT PRIMARY KEY,
    window_start TIMESTAMP NOT NULL,
    count INTEGER NOT NULL
);
