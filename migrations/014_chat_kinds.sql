-- Two kinds of chat. 'group': someone new comes in only once every member approved them. 'community': only the
-- owner adds and removes people. Fixed at creation: a community's MLS group id ends in "-community", so members'
-- devices enforce its rule too.
ALTER TABLE chats ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'group' CHECK (kind IN ('group', 'community'));

-- Approvals of someone's request to join a group (the member who adds them counts as approving).
CREATE TABLE IF NOT EXISTS join_request_approvals (
    request_id INTEGER NOT NULL REFERENCES join_requests (id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (request_id, user_id)
);
