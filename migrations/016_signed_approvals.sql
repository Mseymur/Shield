-- Each approval of someone new joining a group is signed by one of the approver's devices over the exact key
-- package being added. The server only stores and relays it; members' devices check the signatures.
ALTER TABLE join_request_approvals ADD COLUMN IF NOT EXISTS device_id INTEGER REFERENCES devices (id) ON DELETE CASCADE;
ALTER TABLE join_request_approvals ADD COLUMN IF NOT EXISTS signature TEXT;
