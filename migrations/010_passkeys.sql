-- Passkeys (WebAuthn): phishing-resistant sign-in bound to this site's origin.
-- Each user gets a random handle for authenticators (never the database id or the username).
ALTER TABLE users ADD COLUMN IF NOT EXISTS webauthn_handle TEXT UNIQUE;

CREATE TABLE IF NOT EXISTS passkeys (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,      -- base64url
    public_key TEXT NOT NULL,                -- base64url COSE key
    sign_count BIGINT NOT NULL DEFAULT 0,
    backed_up BOOLEAN NOT NULL DEFAULT FALSE,
    name TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMP
);
CREATE INDEX IF NOT EXISTS passkeys_by_user ON passkeys (user_id);

-- Challenges live here, not in the cookie, so each is usable exactly once: synced passkeys (Apple, Google) keep
-- their signature counter at 0, so the counter can't stop a captured response from being replayed.
CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id TEXT PRIMARY KEY,
    challenge TEXT NOT NULL,                 -- base64url
    purpose TEXT NOT NULL CHECK (purpose IN ('register', 'login')),
    user_id INTEGER REFERENCES users (id) ON DELETE CASCADE,
    expires_at TIMESTAMP NOT NULL
);
