-- 0004_fk_indexes.sql: Index foreign-key operation_id columns on child tables so
-- ON DELETE CASCADE / SET NULL during retention pruning avoids O(N*M) full scans.

CREATE INDEX IF NOT EXISTS idx_command_runs_operation_id
    ON command_runs (operation_id);

CREATE INDEX IF NOT EXISTS idx_file_accesses_operation_id
    ON file_accesses (operation_id);

CREATE INDEX IF NOT EXISTS idx_pull_requests_operation_id
    ON pull_requests (operation_id) WHERE operation_id IS NOT NULL;
