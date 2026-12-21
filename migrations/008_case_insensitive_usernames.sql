-- "Alice" and "alice" must not be two accounts (one could impersonate the other in member lists).
-- Guarded: on a database that already holds case-duplicates the index is skipped with a warning, instead of
-- failing the deploy; the application-level check still blocks new duplicates until an admin resolves them.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users GROUP BY lower(username) HAVING COUNT(*) > 1) THEN
        RAISE WARNING 'users has case-insensitive duplicate usernames; unique index on lower(username) not created';
    ELSE
        CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower_unique ON users (lower(username));
    END IF;
    IF EXISTS (SELECT 1 FROM temporary_registrations GROUP BY lower(username) HAVING COUNT(*) > 1) THEN
        RAISE WARNING 'temporary_registrations has case-insensitive duplicates; unique index not created';
    ELSE
        CREATE UNIQUE INDEX IF NOT EXISTS temporary_registrations_username_lower_unique
            ON temporary_registrations (lower(username));
    END IF;
END $$;
