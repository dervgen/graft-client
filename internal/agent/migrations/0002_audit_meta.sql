-- 0002_audit_meta.sql: Persistent key-value metadata for SQLite audit store (e.g., legacy backfill marker).

CREATE TABLE IF NOT EXISTS audit_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
