-- Server-side session records: logout, password change and device revocation revoke cookies for real,
-- and every session has an absolute lifetime (cookies alone can only expire when idle).
CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS sessions_by_user ON sessions (user_id);

-- Devices can be revoked (lost or stolen browsers) and are skipped for joins once they go quiet.
ALTER TABLE devices ADD COLUMN IF NOT EXISTS revoked_at TIMESTAMP;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;

-- A join request holds at most one claimed KeyPackage, so repeated claims cannot drain a device's stock.
ALTER TABLE join_requests ADD COLUMN IF NOT EXISTS claimed_key_package_id INTEGER;
ALTER TABLE join_requests ADD COLUMN IF NOT EXISTS claimed_key_package TEXT;
