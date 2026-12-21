-- KeyPackages carry a 60-day lifetime (client); the server stops handing them out after 50 days and purges them.
ALTER TABLE key_packages ADD COLUMN IF NOT EXISTS created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP;
