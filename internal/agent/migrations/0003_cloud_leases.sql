-- 0003_cloud_leases.sql: Unified local cloud resource lease ledger for GCP and Colab (RFC-0030 §6.3).

CREATE TABLE IF NOT EXISTS cloud_leases (
    lease_id               TEXT PRIMARY KEY,
    provider               TEXT NOT NULL CHECK (provider IN ('gcp', 'colab')),
    resource_ref           TEXT NOT NULL,
    owner_session_id       TEXT DEFAULT NULL,
    workspace_id           TEXT DEFAULT NULL,
    accelerator_or_machine TEXT DEFAULT NULL,
    created_at             TEXT NOT NULL,
    last_used_at           TEXT NOT NULL,
    ttl_expires_at         TEXT NOT NULL,
    idle_expires_at        TEXT NOT NULL,
    status                 TEXT NOT NULL CHECK (status IN ('active', 'reaping', 'released', 'reap_failed')),
    reap_attempts          INTEGER NOT NULL DEFAULT 0 CHECK (reap_attempts >= 0),
    last_error             TEXT DEFAULT NULL
);

CREATE INDEX IF NOT EXISTS idx_cloud_leases_due
    ON cloud_leases (status, ttl_expires_at, idle_expires_at);

CREATE INDEX IF NOT EXISTS idx_cloud_leases_reuse
    ON cloud_leases (provider, owner_session_id, workspace_id, status);
