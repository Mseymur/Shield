-- Who posted each MLS message, and when a disappearing one expires. The server already learns the sender when it
-- authenticates the upload; keeping it lets a deleted account's ciphertext be erased from other people's chats.
-- No foreign key: commits must outlive their author (every member needs them to reach later epochs).
ALTER TABLE mls_messages ADD COLUMN IF NOT EXISTS sender_user_id INTEGER;
ALTER TABLE mls_messages ADD COLUMN IF NOT EXISTS expires_at TIMESTAMP;
CREATE INDEX IF NOT EXISTS mls_messages_by_sender ON mls_messages (sender_user_id) WHERE kind = 'application';
CREATE INDEX IF NOT EXISTS mls_messages_expiring ON mls_messages (expires_at) WHERE expires_at IS NOT NULL;

-- Deleted accounts, per chat they were in: every member's device removes their messages from its local history.
-- Kept for good (a device offline for months must still purge), and holds nothing but two ids; user ids are never
-- reused, so the row can't come to name someone else.
CREATE TABLE IF NOT EXISTS e2ee_erasures (
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL,
    erased_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (chat_id, user_id)
);
