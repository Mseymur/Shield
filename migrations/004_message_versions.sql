-- Incremental polling for legacy chats: every insert or delete bumps a version, so a client can ask for
-- "changes since version N" and learn about deletions without refetching the whole history.
CREATE SEQUENCE IF NOT EXISTS messages_version_seq;
ALTER TABLE messages ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT nextval('messages_version_seq');
ALTER TABLE messages ADD COLUMN IF NOT EXISTS deleted BOOLEAN NOT NULL DEFAULT FALSE;
CREATE INDEX IF NOT EXISTS messages_by_chat_version ON messages (chat_id, version);
