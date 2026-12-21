-- History backup: one blob per person, sealed on their device with a key derived from a recovery key that never
-- reaches the server (frontend/src/e2ee/backup.js). Deleted with the account.
CREATE TABLE IF NOT EXISTS history_backups (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    backup TEXT NOT NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
