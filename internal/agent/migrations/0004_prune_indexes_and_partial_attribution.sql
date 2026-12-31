-- 0004_prune_indexes_and_partial_attribution.sql: Add retention/capacity prune indexes for
-- file_accesses and agent_incidents, and rebuild call-attribution indexes as partial indexes
-- excluding empty-string sentinels and covering the ORDER BY tie-breaker (PLAN-0055 GL-DB-01/GL-DB-02).

CREATE INDEX IF NOT EXISTS idx_file_accesses_created_id
    ON file_accesses (created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_agent_incidents_occurred_id
    ON agent_incidents (occurred_at ASC, id ASC);

DROP INDEX IF EXISTS idx_sessions_client_session;
CREATE INDEX IF NOT EXISTS idx_sessions_client_session
    ON sessions (client_session_id, last_active_at DESC, session_id DESC)
    WHERE client_session_id <> '';

DROP INDEX IF EXISTS idx_operations_client_session;
CREATE INDEX IF NOT EXISTS idx_operations_client_session
    ON operations (client_session_id, created_at DESC, id DESC)
    WHERE client_session_id <> '';

DROP INDEX IF EXISTS idx_operations_parent_session;
CREATE INDEX IF NOT EXISTS idx_operations_parent_session
    ON operations (parent_session_id, created_at DESC, id DESC)
    WHERE parent_session_id <> '';
