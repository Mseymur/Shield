-- Each approval names the MLS epoch it was signed in. Only approvals from the current or previous epoch count, so
-- old approvals can't be replayed to re-admit someone who was removed (members' devices check the same rule).
ALTER TABLE join_request_approvals ADD COLUMN IF NOT EXISTS epoch BIGINT;
