-- A device that keeps its local data with the person's password unlocks with it too (docs/security/local-store.md):
-- per session, so one device's choice never changes another's lock.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS unlock_by_password BOOLEAN NOT NULL DEFAULT FALSE;
-- New accounts lock after five idle minutes; anyone can change it in Settings
ALTER TABLE users ALTER COLUMN autolock_minutes SET DEFAULT 5;
