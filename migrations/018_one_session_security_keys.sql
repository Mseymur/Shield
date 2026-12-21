-- One signed-in device at a time: a sign-in ends the account's other sessions. An ended row stays (a day at most)
-- only so its device is told why on its next request; then the row is deleted.
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ended_reason TEXT CHECK (ended_reason IN ('signed_in_elsewhere'));
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS ended_at TIMESTAMP;

-- USB / NFC security keys are labelled apart from passkeys (from what the browser reports: a label, not a guarantee)
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS is_security_key BOOLEAN NOT NULL DEFAULT FALSE;
