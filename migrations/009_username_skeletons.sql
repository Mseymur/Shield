-- One person per visual identity. Two usernames that look alike ("alice", "a1ice", "aIice", "alice_",
-- "rnary"/"mary") must never be different accounts, and a deleted account's name is never handed to someone else.
-- username_skeleton() is the single definition of "looks alike": Python never reimplements it.
-- Steps: lowercase -> drop separators -> 0/1/i -> o/l/l -> rn/vv/cl -> m/w/d. Visual confusables only, no leetspeak.
-- The single-character step runs first so "cIara" and "c1ara" reach the cl rule just like "clara".
-- Changing it later needs a migration that also rewrites the stored columns below.
CREATE OR REPLACE FUNCTION username_skeleton(name TEXT) RETURNS TEXT
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE AS $$
    SELECT replace(replace(replace(
        translate(regexp_replace(lower(name), '[^a-z0-9]', '', 'g'), '01i', 'oll'),
        'rn', 'm'), 'vv', 'w'), 'cl', 'd')
$$;

ALTER TABLE users ADD COLUMN IF NOT EXISTS username_skeleton TEXT
    GENERATED ALWAYS AS (username_skeleton(username)) STORED;
ALTER TABLE temporary_registrations ADD COLUMN IF NOT EXISTS username_skeleton TEXT
    GENERATED ALWAYS AS (username_skeleton(username)) STORED;

-- Only the skeleton is kept: enough to refuse the name, nothing that identifies the deleted person
CREATE TABLE IF NOT EXISTS retired_usernames (
    skeleton TEXT PRIMARY KEY,
    retired_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Pending signups last at most an hour; dropping them all means none created under the older rules (a reserved or
-- lookalike name) can still complete, and two pending lookalikes can't block the index below. Those users sign up again.
DELETE FROM temporary_registrations;

-- lower() is only locale-independent for ASCII; every username has matched the ASCII pattern since signup checks began
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE username !~ '^[A-Za-z0-9_.-]+$') THEN
        RAISE WARNING 'users has non-ASCII usernames; their skeletons depend on the database locale';
    END IF;
END $$;

-- Guarded like 008: existing lookalike accounts skip the index with a warning instead of failing the deploy; the
-- signup check still refuses new ones until an admin resolves them. Find them with:
--   SELECT username_skeleton, array_agg(username) FROM users GROUP BY 1 HAVING COUNT(*) > 1;
-- The skeleton index supersedes 008's lower() index (lower-equal implies skeleton-equal), so that one is dropped,
-- but only once its replacement exists.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users GROUP BY username_skeleton HAVING COUNT(*) > 1) THEN
        RAISE WARNING 'users has lookalike usernames; unique index on username_skeleton not created';
    ELSE
        CREATE UNIQUE INDEX IF NOT EXISTS users_username_skeleton_unique ON users (username_skeleton);
        DROP INDEX IF EXISTS users_username_lower_unique;
    END IF;
    IF EXISTS (SELECT 1 FROM temporary_registrations GROUP BY username_skeleton HAVING COUNT(*) > 1) THEN
        RAISE WARNING 'temporary_registrations has lookalike usernames; unique index not created';
    ELSE
        CREATE UNIQUE INDEX IF NOT EXISTS temporary_registrations_username_skeleton_unique
            ON temporary_registrations (username_skeleton);
        DROP INDEX IF EXISTS temporary_registrations_username_lower_unique;
    END IF;
END $$;
