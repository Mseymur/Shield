-- Blocking: a blocked person can't join chats the blocker owns, and their join requests are hidden from the blocker.
-- Both foreign keys cascade, so erasing either account erases the row.
CREATE TABLE IF NOT EXISTS blocks (
    blocker_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    blocked_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (blocker_id, blocked_id),
    CHECK (blocker_id <> blocked_id)
);
CREATE INDEX IF NOT EXISTS blocks_by_blocked ON blocks (blocked_id);  -- for the cascade when they are erased

-- App lock: minutes idle before the client locks (NULL = off); a locked session answers 423 until unlocked
ALTER TABLE users ADD COLUMN IF NOT EXISTS autolock_minutes INTEGER
    CHECK (autolock_minutes IN (1, 5, 15, 60));
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS locked_at TIMESTAMP;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS failed_unlocks INTEGER NOT NULL DEFAULT 0;

-- Erase the account if unused for this many days (NULL = never). last_active_at is written at most once a day.
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_active_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;
ALTER TABLE users ADD COLUMN IF NOT EXISTS inactive_delete_days INTEGER
    CHECK (inactive_delete_days IN (30, 90, 180, 365));
CREATE INDEX IF NOT EXISTS users_expiring ON users (last_active_at) WHERE inactive_delete_days IS NOT NULL;

-- Passkey unlock gets its own single-use challenges
ALTER TABLE webauthn_challenges DROP CONSTRAINT IF EXISTS webauthn_challenges_purpose_check;
ALTER TABLE webauthn_challenges ADD CONSTRAINT webauthn_challenges_purpose_check
    CHECK (purpose IN ('register', 'login', 'unlock'));
