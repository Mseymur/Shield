-- Original schema. IF NOT EXISTS everywhere: existing deployments already have these tables.
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    totp_secret TEXT,
    totp_verified BOOLEAN DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS chats (
    chat_id SERIAL PRIMARY KEY,
    encryption_key TEXT NOT NULL UNIQUE,
    user1_id INTEGER NOT NULL REFERENCES users (id),
    user2_id INTEGER REFERENCES users (id),
    chat_name TEXT,
    is_group BOOLEAN DEFAULT FALSE
);
ALTER TABLE chats ADD COLUMN IF NOT EXISTS created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP;
UPDATE chats SET created_at = CURRENT_TIMESTAMP WHERE created_at IS NULL;

CREATE TABLE IF NOT EXISTS chat_members (
    id SERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users (id),
    joined_at TEXT NOT NULL,
    UNIQUE (chat_id, user_id)
);

CREATE TABLE IF NOT EXISTS messages (
    message_id SERIAL PRIMARY KEY,
    chat_id INTEGER NOT NULL REFERENCES chats (chat_id),
    sender_id INTEGER NOT NULL REFERENCES users (id),
    message TEXT NOT NULL,
    timestamp TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_history (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    ip_address TEXT,
    user_agent TEXT,
    location TEXT,
    success BOOLEAN DEFAULT TRUE
);

CREATE TABLE IF NOT EXISTS temporary_registrations (
    id SERIAL PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMP DEFAULT (CURRENT_TIMESTAMP + INTERVAL '1 hour')
);
