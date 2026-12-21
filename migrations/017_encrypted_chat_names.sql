-- Chat names are end-to-end encrypted: the server stores AES-GCM ciphertext under a key it never sees (the key
-- travels in the join code after a dot, and between members' devices inside the MLS group). chat_name stays only
-- for older chats created before this.
ALTER TABLE chats ADD COLUMN IF NOT EXISTS name_ct TEXT CHECK (length(name_ct) <= 2048);
