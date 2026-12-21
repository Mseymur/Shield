-- Removal votes (removal_votes.py): a member proposes removing someone from a group; a non-owner may commit the
-- removal once every other member has signed. The vote's fields are exactly what members' devices signed.
CREATE TABLE IF NOT EXISTS removal_votes (
    id TEXT PRIMARY KEY,                                   -- 32 lowercase hex, chosen by the starter's device
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    target_user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    started_by INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    member_set TEXT NOT NULL,                              -- sorted user ids, comma-separated
    expires_at_ms BIGINT NOT NULL,                         -- as signed: milliseconds since the epoch
    epoch BIGINT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
-- One open vote per person in a chat
CREATE UNIQUE INDEX IF NOT EXISTS removal_votes_one_per_target ON removal_votes (chat_id, target_user_id);

CREATE TABLE IF NOT EXISTS removal_vote_signatures (
    vote_id TEXT NOT NULL REFERENCES removal_votes (id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device_id INTEGER NOT NULL REFERENCES devices (id) ON DELETE CASCADE,
    sig TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (vote_id, user_id)
);
