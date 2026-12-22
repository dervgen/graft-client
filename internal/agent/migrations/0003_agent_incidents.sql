-- 0003_agent_incidents.sql: Local redacted incident timeline, heartbeat ACK sync state,
-- and background task restart reconciliation (RFC-0019 Wave 1D).

CREATE TABLE IF NOT EXISTS agent_incidents (
    id               TEXT PRIMARY KEY,
    occurred_at      TEXT NOT NULL,
    last_occurred_at TEXT NOT NULL,
    repeat_count     INTEGER NOT NULL DEFAULT 1,
    source           TEXT NOT NULL,
    kind             TEXT NOT NULL,
    severity         TEXT NOT NULL,
    domain           TEXT NOT NULL DEFAULT '',
    error_class      TEXT NOT NULL DEFAULT '',
    summary_code     TEXT NOT NULL DEFAULT '',
    detail_json      TEXT NOT NULL DEFAULT '{}',
    dedup_key        TEXT NOT NULL,
    synced           INTEGER NOT NULL DEFAULT 0,
    synced_at        TEXT NOT NULL DEFAULT ''
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_agent_incidents_dedup
    ON agent_incidents (dedup_key);
CREATE INDEX IF NOT EXISTS idx_agent_incidents_synced_ts
    ON agent_incidents (synced, occurred_at ASC);

CREATE TABLE IF NOT EXISTS background_tasks (
    task_id    TEXT PRIMARY KEY,
    call_id    TEXT NOT NULL DEFAULT '',
    tool       TEXT NOT NULL DEFAULT '',
    status     TEXT NOT NULL,
    started_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    detail     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_background_tasks_status
    ON background_tasks (status);
