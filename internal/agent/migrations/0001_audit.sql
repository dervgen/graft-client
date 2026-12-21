-- 0001_audit.sql: Local SQLite (WAL) audit & index schema for graft-agent.
-- Secrets (agent.token, git-hosts.enc) and raw source repos stay outside this database.

CREATE TABLE IF NOT EXISTS sessions (
    session_id     TEXT PRIMARY KEY,
    agent_id       TEXT NOT NULL DEFAULT '',
    workspace_id   TEXT NOT NULL DEFAULT '',
    repo           TEXT NOT NULL DEFAULT '',
    branch         TEXT NOT NULL DEFAULT '',
    mode           TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT 'active',
    started_at     TEXT NOT NULL,
    last_active_at TEXT NOT NULL,
    ended_at       TEXT NOT NULL DEFAULT '',
    op_count       INTEGER NOT NULL DEFAULT 0,
    cmd_count      INTEGER NOT NULL DEFAULT 0,
    file_count     INTEGER NOT NULL DEFAULT 0,
    pr_count       INTEGER NOT NULL DEFAULT 0,
    last_error     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sessions_last_active ON sessions (last_active_at DESC);
CREATE INDEX IF NOT EXISTS idx_sessions_workspace ON sessions (workspace_id, last_active_at DESC);

CREATE TABLE IF NOT EXISTS operations (
    id                  TEXT PRIMARY KEY,
    session_id          TEXT NOT NULL DEFAULT '',
    call_id             TEXT NOT NULL DEFAULT '',
    agent_id            TEXT NOT NULL DEFAULT '',
    workspace_id        TEXT NOT NULL DEFAULT '',
    repo                TEXT NOT NULL DEFAULT '',
    event               TEXT NOT NULL,
    tool                TEXT NOT NULL DEFAULT '',
    action              TEXT NOT NULL DEFAULT '',
    risk_tier           TEXT NOT NULL DEFAULT '',
    sandbox_tier        TEXT NOT NULL DEFAULT '',
    status              TEXT NOT NULL,
    is_error            INTEGER NOT NULL DEFAULT 0,
    error_code          TEXT NOT NULL DEFAULT '',
    exit_code           INTEGER NOT NULL DEFAULT 0,
    duration_ms         INTEGER NOT NULL DEFAULT 0,
    argv_preview        TEXT NOT NULL DEFAULT '',
    args_preview        TEXT NOT NULL DEFAULT '',
    result_preview      TEXT NOT NULL DEFAULT '',
    accessed_paths_json TEXT NOT NULL DEFAULT '[]',
    created_at          TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_operations_created ON operations (created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_operations_session ON operations (session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_operations_workspace ON operations (workspace_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_operations_tool_status ON operations (tool, status, created_at DESC);

CREATE TABLE IF NOT EXISTS command_runs (
    id             TEXT PRIMARY KEY,
    operation_id   TEXT NOT NULL,
    session_id     TEXT NOT NULL DEFAULT '',
    workspace_id   TEXT NOT NULL DEFAULT '',
    repo           TEXT NOT NULL DEFAULT '',
    runner         TEXT NOT NULL DEFAULT '',
    argv_json      TEXT NOT NULL DEFAULT '[]',
    argv_preview   TEXT NOT NULL DEFAULT '',
    cwd            TEXT NOT NULL DEFAULT '',
    exit_code      INTEGER NOT NULL DEFAULT 0,
    duration_ms    INTEGER NOT NULL DEFAULT 0,
    stdout_preview TEXT NOT NULL DEFAULT '',
    sandbox_tier   TEXT NOT NULL DEFAULT '',
    status         TEXT NOT NULL DEFAULT '',
    started_at     TEXT NOT NULL,
    finished_at    TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_command_runs_created ON command_runs (finished_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_command_runs_session ON command_runs (session_id, finished_at DESC);

CREATE TABLE IF NOT EXISTS file_accesses (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    operation_id TEXT NOT NULL,
    session_id   TEXT NOT NULL DEFAULT '',
    workspace_id TEXT NOT NULL DEFAULT '',
    repo         TEXT NOT NULL DEFAULT '',
    path         TEXT NOT NULL,
    access_kind  TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations (id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_file_accesses_path ON file_accesses (path, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_file_accesses_session ON file_accesses (session_id, access_kind, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_file_accesses_workspace ON file_accesses (workspace_id, created_at DESC);

CREATE TABLE IF NOT EXISTS pull_requests (
    id           TEXT PRIMARY KEY,
    operation_id TEXT NULL,
    session_id   TEXT NOT NULL DEFAULT '',
    workspace_id TEXT NOT NULL DEFAULT '',
    repo         TEXT NOT NULL DEFAULT '',
    provider     TEXT NOT NULL DEFAULT 'github',
    branch       TEXT NOT NULL DEFAULT '',
    base_branch  TEXT NOT NULL DEFAULT '',
    pr_number    INTEGER NOT NULL DEFAULT 0,
    pr_url       TEXT NOT NULL DEFAULT '',
    title        TEXT NOT NULL DEFAULT '',
    head_sha     TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'submitted',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL,
    FOREIGN KEY (operation_id) REFERENCES operations (id) ON DELETE SET NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pull_requests_repo_num
    ON pull_requests (repo, provider, pr_number) WHERE pr_number > 0;
CREATE INDEX IF NOT EXISTS idx_pull_requests_session ON pull_requests (session_id, updated_at DESC);
CREATE INDEX IF NOT EXISTS idx_pull_requests_updated ON pull_requests (updated_at DESC);
