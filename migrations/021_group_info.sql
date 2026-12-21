-- A member's new device joins a chat by itself (MLS external commit). Members publish the chat's GroupInfo for the
-- current epoch: public group state (the ratchet tree's public keys, credentials, the external key), never a secret.
ALTER TABLE chats ADD COLUMN IF NOT EXISTS group_info TEXT;
ALTER TABLE chats ADD COLUMN IF NOT EXISTS group_info_epoch BIGINT;
