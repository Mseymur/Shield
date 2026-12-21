-- Friends: add someone with a single-use friend code instead of a chat's join code; both become contacts and get a
-- 'direct' chat of exactly two people. The code never reaches the server: devices send only its SHA-256, so the
-- server can't redeem one itself or forge the friendship proof (an HMAC keyed by the code, checked by the issuer's
-- device). Everything here is deleted with either person's account (ON DELETE CASCADE).

-- A direct chat has exactly two people and no invite code; its kind (and both people) are in its MLS group id
ALTER TABLE chats DROP CONSTRAINT IF EXISTS chats_kind_check;
ALTER TABLE chats ADD CONSTRAINT chats_kind_check CHECK (kind IN ('group', 'community', 'direct'));
ALTER TABLE chats DROP CONSTRAINT IF EXISTS chats_direct_has_no_join_code;
ALTER TABLE chats ADD CONSTRAINT chats_direct_has_no_join_code CHECK (kind <> 'direct' OR join_token IS NULL);

-- One active code per person; a new one replaces the old. Redeeming deletes it, so it works once.
CREATE TABLE IF NOT EXISTS friend_codes (
    user_id INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE CHECK (code_hash ~ '^[0-9a-f]{64}$'),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP NOT NULL
);

-- One row per side, so each person's list is a plain lookup. proof is the redeemer's HMAC, relayed to the issuer.
CREATE TABLE IF NOT EXISTS contacts (
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    peer_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    proof TEXT CHECK (length(proof) <= 64),
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (user_id, peer_id),
    CHECK (user_id <> peer_id)
);
CREATE INDEX IF NOT EXISTS contacts_by_peer ON contacts (peer_id);  -- for the cascade when a peer is erased
