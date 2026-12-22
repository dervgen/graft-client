-- 0005_bg_tasks_retention_index.sql: Composite index supporting bounded terminal
-- background_tasks retention pruning (status <> 'running' AND updated_at < cutoff).

CREATE INDEX IF NOT EXISTS idx_background_tasks_status_updated
    ON background_tasks (status, updated_at);
