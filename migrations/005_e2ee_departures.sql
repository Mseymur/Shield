-- Members who left an E2EE chat: the server cut their access at once; the owner's device removes
-- their keys from the MLS group on its next sync and the row is deleted then.
CREATE TABLE IF NOT EXISTS e2ee_departures (
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    PRIMARY KEY (chat_id, user_id)
);
