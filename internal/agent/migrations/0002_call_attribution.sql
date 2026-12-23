-- 0002_call_attribution.sql: Add untrusted conversation and sub-agent observability attribution columns.
-- Existing rows default to empty string; transport session_id remains the primary key of sessions.

ALTER TABLE sessions ADD COLUMN client_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN parent_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN sub_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN sub_agent_role TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN attribution_source TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_sessions_client_session ON sessions (client_session_id, last_active_at DESC);

ALTER TABLE operations ADD COLUMN client_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE operations ADD COLUMN parent_session_id TEXT NOT NULL DEFAULT '';
ALTER TABLE operations ADD COLUMN sub_agent_id TEXT NOT NULL DEFAULT '';
ALTER TABLE operations ADD COLUMN sub_agent_role TEXT NOT NULL DEFAULT '';
ALTER TABLE operations ADD COLUMN attribution_source TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_operations_client_session ON operations (client_session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_operations_parent_session ON operations (parent_session_id, created_at DESC);
