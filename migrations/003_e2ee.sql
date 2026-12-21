-- MLS end-to-end encryption: the server stores only public keys and opaque ciphertext
ALTER TABLE chats ADD COLUMN IF NOT EXISTS is_e2ee BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE chats ADD COLUMN IF NOT EXISTS mls_epoch BIGINT NOT NULL DEFAULT 0;
ALTER TABLE chats ALTER COLUMN encryption_key DROP NOT NULL;

CREATE TABLE IF NOT EXISTS devices (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    signature_key TEXT NOT NULL UNIQUE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS key_packages (
    id SERIAL PRIMARY KEY,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    data TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS join_requests (
    id SERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (chat_id, device_id)
);

CREATE TABLE IF NOT EXISTS mls_messages (
    id BIGSERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    epoch BIGINT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('commit', 'application')),
    data TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- An MLS group forks if two commits land in one epoch: make that impossible at the storage layer
CREATE UNIQUE INDEX IF NOT EXISTS mls_one_commit_per_epoch ON mls_messages (chat_id, epoch) WHERE kind = 'commit';
CREATE INDEX IF NOT EXISTS mls_messages_by_chat ON mls_messages (chat_id, id);

CREATE TABLE IF NOT EXISTS welcomes (
    id SERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    key_package_id INTEGER NOT NULL,
    commit_id BIGINT NOT NULL,
    data TEXT NOT NULL
);
