-- A message sent to someone who blocked its sender is stored for the sender alone, so nothing the server answers them
-- gives the block away (e2ee.py VISIBLE). It stays that way after unblocking: the other person never gets it.
ALTER TABLE mls_messages ADD COLUMN IF NOT EXISTS only_for_sender BOOLEAN NOT NULL DEFAULT FALSE;
-- Migration 028's stand-in for this, never used by a released version
ALTER TABLE chats DROP COLUMN IF EXISTS held_at;
ALTER TABLE chats DROP COLUMN IF EXISTS held_sender_id;
