-- Photos (media.py): ciphertext only, held until every member device that was in the chat at upload has fetched it,
-- or 7 days at most (migrate.housekeeping). The key and the type travel inside the encrypted message.
CREATE TABLE IF NOT EXISTS media_blobs (
    id BIGSERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    uploader_user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    uploader_device_id INTEGER REFERENCES devices (id) ON DELETE SET NULL,
    data BYTEA NOT NULL,
    size INTEGER NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS media_blobs_by_age ON media_blobs (created_at);
CREATE INDEX IF NOT EXISTS media_blobs_by_uploader ON media_blobs (uploader_user_id);

-- The member devices that still have to fetch a blob; the blob goes when none are left
CREATE TABLE IF NOT EXISTS media_pending (
    media_id BIGINT NOT NULL REFERENCES media_blobs (id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    PRIMARY KEY (media_id, device_id)
);
