-- Repairing a chat (e2ee.py undo_commit): a member can post a "commit" nobody can apply. The owner's device undoes it;
-- for a few minutes only the owner may change the group, so whoever did it can't simply do it again.
ALTER TABLE chats ADD COLUMN IF NOT EXISTS owner_commits_until TIMESTAMP;
-- The furthest epoch the owner's device was in, by what it posted: only a commit it never got past can be undone
ALTER TABLE chats ADD COLUMN IF NOT EXISTS owner_epoch BIGINT NOT NULL DEFAULT 0;
UPDATE chats c SET owner_epoch = p.epoch FROM (
    SELECT m.chat_id, MAX(m.epoch + CASE WHEN m.kind = 'commit' THEN 1 ELSE 0 END) AS epoch
    FROM mls_messages m JOIN chats o ON o.chat_id = m.chat_id AND o.user1_id = m.sender_user_id
    -- not a device joining from outside (an MLS public message), as in e2ee.py _owner_reached
    -- CASE, because only it promises the order: decoding anything malformed would stop the server from starting
    WHERE CASE WHEN m.kind = 'commit' AND m.data ~ '^[A-Za-z0-9+/]{8}'
               THEN get_byte(decode(left(m.data, 8), 'base64'), 3) <> 1 ELSE TRUE END
    GROUP BY m.chat_id) p
WHERE p.chat_id = c.chat_id;
-- Who a commit let in, so that undoing it takes them off the member list again
ALTER TABLE mls_messages ADD COLUMN IF NOT EXISTS added_user_ids INTEGER[];

-- When a blocked person last wrote in a direct chat. Nothing they wrote is kept; without this, their own chat list
-- would stay still after sending and give the block away. On the chat, so that unblocking doesn't move it back.
ALTER TABLE chats ADD COLUMN IF NOT EXISTS held_at TIMESTAMP;
ALTER TABLE chats ADD COLUMN IF NOT EXISTS held_sender_id INTEGER REFERENCES users (id) ON DELETE SET NULL;
