-- Account keys (docs/security/account-keys.md). kdf_version 2: `password` holds the hash of `auth`, which devices
-- derive from the password with kdf_salt; the password itself never reaches the server. account_key is the public
-- half of the key that signs the person's devices; account_key_sealed is its private half, sealed on a device with a
-- key the server never has. Version 1 accounts upgrade at their next sign-in.
ALTER TABLE users ADD COLUMN IF NOT EXISTS kdf_version SMALLINT NOT NULL DEFAULT 1 CHECK (kdf_version IN (1, 2));
ALTER TABLE users ADD COLUMN IF NOT EXISTS kdf_salt TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_key TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_key_sealed TEXT;
ALTER TABLE temporary_registrations ADD COLUMN IF NOT EXISTS kdf_version SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE temporary_registrations ADD COLUMN IF NOT EXISTS kdf_salt TEXT;
