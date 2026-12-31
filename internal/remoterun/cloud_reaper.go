package remoterun

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/solum/core/clock"
	_ "modernc.org/sqlite" // Pure-Go CGO_ENABLED=0 SQLite driver.
)

const (
	// CloudProviderGCP identifies Google Cloud Compute Engine leases.
	CloudProviderGCP = "gcp"
	// CloudProviderColab identifies Google Colab runtime leases.
	CloudProviderColab = "colab"

	// CloudLeaseStatusActive marks a live cloud resource lease.
	CloudLeaseStatusActive = "active"
	// CloudLeaseStatusReaping marks a lease currently being torn down.
	CloudLeaseStatusReaping = "reaping"
	// CloudLeaseStatusReleased marks a lease confirmed stopped or released.
	CloudLeaseStatusReleased = "released"
	// CloudLeaseStatusReapFailed marks a lease whose teardown failed and awaits backoff retry.
	CloudLeaseStatusReapFailed = "reap_failed"

	// HealthCloudReapFailed is the heartbeat health warning code emitted when reap retries exceed threshold.
	HealthCloudReapFailed = "cloud_reap_failed"

	// ManagedByLabelKey is the required GCP instance label key proving graft-agent ownership.
	ManagedByLabelKey = "managed-by"
	// ManagedByLabelValue is the required GCP instance label value proving graft-agent ownership.
	ManagedByLabelValue = "graft-agent"

	defaultCloudReapSweepInterval = 60 * time.Second
	cloudReapWarnAttemptThreshold = 3
	staleReapingLeaseThreshold    = 5 * time.Minute
	cloudLeaseTimeFormat          = "2006-01-02T15:04:05.000000000Z"
)

var cloudReapBackoffSteps = []time.Duration{
	1 * time.Minute,
	5 * time.Minute,
	15 * time.Minute,
}

// CloudLease represents one row in SQLite `cloud_leases` (RFC-0030 §6.3).
type CloudLease struct {
	CreatedAt            time.Time `json:"created_at"`
	LastUsedAt           time.Time `json:"last_used_at"`
	TTLExpiresAt         time.Time `json:"ttl_expires_at"`
	IdleExpiresAt        time.Time `json:"idle_expires_at"`
	LeaseID              string    `json:"lease_id"`
	Provider             string    `json:"provider"`
	ResourceRef          string    `json:"resource_ref"`
	OwnerSessionID       string    `json:"owner_session_id,omitempty"`
	WorkspaceID          string    `json:"workspace_id,omitempty"`
	AcceleratorOrMachine string    `json:"accelerator_or_machine,omitempty"`
	Status               string    `json:"status"`
	LastError            string    `json:"last_error,omitempty"`
	ReapAttempts         int       `json:"reap_attempts"`
}

// CloudLeaseLedger abstracts persistence of unified GCP/Colab cloud_leases records.
type CloudLeaseLedger interface {
	UpsertCloudLease(ctx context.Context, lease CloudLease) error
	TouchCloudLease(ctx context.Context, leaseID string, now time.Time, idleTTL time.Duration) error
	FindReusableCloudLease(ctx context.Context, provider, ownerSessionID, workspaceID, acceleratorOrMachine string, now time.Time) (CloudLease, bool, error)
	GetCloudLease(ctx context.Context, leaseID string) (CloudLease, bool, error)
	ClaimCloudLeaseForReap(ctx context.Context, leaseID string, now time.Time) (bool, error)
	MarkCloudLeaseStatus(ctx context.Context, leaseID, status, lastErr string, attempts int) error
	ListDueCloudLeases(ctx context.Context, now time.Time) ([]CloudLease, error)
	ListActiveCloudLeases(ctx context.Context, now time.Time) ([]CloudLease, error)
}

// CloudReapProvider executes an idempotent provider-specific teardown for one expired or released lease.
type CloudReapProvider interface {
	ReapCloudLease(ctx context.Context, lease CloudLease) error
}

// CloudReapFunc adapts a plain function to CloudReapProvider.
type CloudReapFunc func(ctx context.Context, lease CloudLease) error

// ReapCloudLease invokes f.
func (f CloudReapFunc) ReapCloudLease(ctx context.Context, lease CloudLease) error {
	return f(ctx, lease)
}

// SQLiteCloudLeaseStore persists cloud_leases in `<DataDir>/logs/agent.db`.
type SQLiteCloudLeaseStore struct {
	db     *sql.DB
	mu     sync.Mutex
	ownsDB bool
	closed bool
}

const ensureCloudLeasesTableSQL = `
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
`

func buildCloudLeaseSQLiteDSN(dbPath string) string {
	uriPath := filepath.ToSlash(dbPath)
	if len(uriPath) >= 2 && ((uriPath[0] >= 'A' && uriPath[0] <= 'Z') || (uriPath[0] >= 'a' && uriPath[0] <= 'z')) && uriPath[1] == ':' && !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + strings.ReplaceAll(uriPath, `\`, "/")
	}
	u := url.URL{
		Scheme: "file",
		Path:   uriPath,
		RawQuery: strings.Join([]string{
			"_pragma=journal_mode(WAL)",
			"_pragma=busy_timeout(5000)",
			"_pragma=synchronous(NORMAL)",
			"_pragma=secure_delete(ON)",
		}, "&"),
	}
	return u.String()
}

// OpenSQLiteCloudLeaseStore opens `<dbPath>` and ensures the `cloud_leases` schema exists.
func OpenSQLiteCloudLeaseStore(dbPath string) (*SQLiteCloudLeaseStore, error) {
	if strings.TrimSpace(dbPath) == "" {
		return nil, errors.New("remoterun: sqlite dbPath is required")
	}
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, fmt.Errorf("remoterun: mkdir cloud lease db dir: %w", err)
	}
	db, err := sql.Open("sqlite", buildCloudLeaseSQLiteDSN(dbPath))
	if err != nil {
		return nil, fmt.Errorf("remoterun: open cloud lease sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, ensureCloudLeasesTableSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("remoterun: ensure cloud_leases table: %w", err)
	}
	st := &SQLiteCloudLeaseStore{db: db, ownsDB: true}
	_, _ = st.RecoverStaleReapingLeases(ctx, time.Now().UTC(), staleReapingLeaseThreshold)
	return st, nil
}

// NewSQLiteCloudLeaseStoreFromDB wraps an already-open *sql.DB (caller retains ownership).
func NewSQLiteCloudLeaseStoreFromDB(db *sql.DB) (*SQLiteCloudLeaseStore, error) {
	if db == nil {
		return nil, errors.New("remoterun: db is nil")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, ensureCloudLeasesTableSQL); err != nil {
		return nil, fmt.Errorf("remoterun: ensure cloud_leases table: %w", err)
	}
	st := &SQLiteCloudLeaseStore{db: db, ownsDB: false}
	_, _ = st.RecoverStaleReapingLeases(ctx, time.Now().UTC(), staleReapingLeaseThreshold)
	return st, nil
}

// DB returns the underlying *sql.DB handle (or nil if closed).
func (s *SQLiteCloudLeaseStore) DB() *sql.DB {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.db
}

// OwnsDB reports whether Close will close the underlying *sql.DB handle.
func (s *SQLiteCloudLeaseStore) OwnsDB() bool {
	if s == nil {
		return false
	}
	return s.ownsDB
}

// Close closes the database handle when owned by this store.
func (s *SQLiteCloudLeaseStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.ownsDB && s.db != nil {
		return s.db.Close()
	}
	return nil
}

func formatCloudTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(cloudLeaseTimeFormat)
}

func parseCloudTime(raw string) time.Time {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(cloudLeaseTimeFormat, s); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t.UTC()
	}
	return time.Time{}
}

func nullIfEmptyString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func (s *SQLiteCloudLeaseStore) recoverStaleReapingLocked(ctx context.Context, now time.Time, staleAfter time.Duration) (int64, error) {
	if s.closed || s.db == nil {
		return 0, errors.New("remoterun: cloud lease store closed")
	}
	if staleAfter <= 0 {
		staleAfter = staleReapingLeaseThreshold
	}
	cutoff := formatCloudTime(now.UTC().Add(-staleAfter))
	res, err := s.db.ExecContext(ctx, `
UPDATE cloud_leases
SET status = ?,
    last_error = CASE WHEN last_error IS NULL OR last_error = '' THEN 'recovered stale reaping lease' ELSE last_error END
WHERE status = ?
  AND last_used_at <= ?`,
		CloudLeaseStatusReapFailed, CloudLeaseStatusReaping, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// RecoverStaleReapingLeases transitions leases stuck in status='reaping' longer than staleAfter
// back to 'reap_failed' so a SIGKILL mid-teardown never permanently strands cloud VMs.
func (s *SQLiteCloudLeaseStore) RecoverStaleReapingLeases(ctx context.Context, now time.Time, staleAfter time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.recoverStaleReapingLocked(ctx, now, staleAfter)
}

// UpsertCloudLease inserts or updates a cloud_leases record.
func (s *SQLiteCloudLeaseStore) UpsertCloudLease(ctx context.Context, lease CloudLease) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return errors.New("remoterun: cloud lease store closed")
	}
	if strings.TrimSpace(lease.LeaseID) == "" || strings.TrimSpace(lease.Provider) == "" {
		return errors.New("remoterun: lease_id and provider are required")
	}
	if lease.Status == "" {
		lease.Status = CloudLeaseStatusActive
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO cloud_leases (
    lease_id, provider, resource_ref, owner_session_id, workspace_id,
    accelerator_or_machine, created_at, last_used_at, ttl_expires_at,
    idle_expires_at, status, reap_attempts, last_error
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(lease_id) DO UPDATE SET
    provider = excluded.provider,
    resource_ref = excluded.resource_ref,
    owner_session_id = excluded.owner_session_id,
    workspace_id = excluded.workspace_id,
    accelerator_or_machine = excluded.accelerator_or_machine,
    last_used_at = excluded.last_used_at,
    ttl_expires_at = excluded.ttl_expires_at,
    idle_expires_at = excluded.idle_expires_at,
    status = excluded.status,
    reap_attempts = excluded.reap_attempts,
    last_error = excluded.last_error`,
		lease.LeaseID,
		strings.ToLower(strings.TrimSpace(lease.Provider)),
		lease.ResourceRef,
		nullIfEmptyString(lease.OwnerSessionID),
		nullIfEmptyString(lease.WorkspaceID),
		nullIfEmptyString(lease.AcceleratorOrMachine),
		formatCloudTime(lease.CreatedAt),
		formatCloudTime(lease.LastUsedAt),
		formatCloudTime(lease.TTLExpiresAt),
		formatCloudTime(lease.IdleExpiresAt),
		lease.Status,
		lease.ReapAttempts,
		nullIfEmptyString(lease.LastError),
	)
	return err
}

// TouchCloudLease updates last_used_at and extends idle_expires_at (capped at ttl_expires_at).
func (s *SQLiteCloudLeaseStore) TouchCloudLease(ctx context.Context, leaseID string, now time.Time, idleTTL time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return errors.New("remoterun: cloud lease store closed")
	}
	var ttlRaw string
	if err := s.db.QueryRowContext(ctx, `SELECT ttl_expires_at FROM cloud_leases WHERE lease_id = ?`, leaseID).Scan(&ttlRaw); err != nil {
		return err
	}
	ttlExp := parseCloudTime(ttlRaw)
	nextIdle := now.UTC()
	if idleTTL > 0 {
		nextIdle = nextIdle.Add(idleTTL)
	}
	if !ttlExp.IsZero() && nextIdle.After(ttlExp) {
		nextIdle = ttlExp
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE cloud_leases
SET last_used_at = ?, idle_expires_at = ?
WHERE lease_id = ? AND status = ?`,
		formatCloudTime(now), formatCloudTime(nextIdle), leaseID, CloudLeaseStatusActive)
	return err
}

func scanCloudLeaseRow(scanner interface{ Scan(...any) error }) (CloudLease, error) {
	var (
		l                                 CloudLease
		ownerNS, wsNS, accelNS, lastErrNS sql.NullString
		createdS, lastUsedS, ttlS, idleS  string
	)
	err := scanner.Scan(
		&l.LeaseID, &l.Provider, &l.ResourceRef, &ownerNS, &wsNS,
		&accelNS, &createdS, &lastUsedS, &ttlS, &idleS,
		&l.Status, &l.ReapAttempts, &lastErrNS,
	)
	if err != nil {
		return CloudLease{}, err
	}
	l.OwnerSessionID = ownerNS.String
	l.WorkspaceID = wsNS.String
	l.AcceleratorOrMachine = accelNS.String
	l.LastError = lastErrNS.String
	l.CreatedAt = parseCloudTime(createdS)
	l.LastUsedAt = parseCloudTime(lastUsedS)
	l.TTLExpiresAt = parseCloudTime(ttlS)
	l.IdleExpiresAt = parseCloudTime(idleS)
	return l, nil
}

// FindReusableCloudLease locates a healthy active unexpired lease matching provider, scope, and machine/accelerator spec.
func (s *SQLiteCloudLeaseStore) FindReusableCloudLease(ctx context.Context, provider, ownerSessionID, workspaceID, acceleratorOrMachine string, now time.Time) (CloudLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return CloudLease{}, false, errors.New("remoterun: cloud lease store closed")
	}
	nowStr := formatCloudTime(now)
	row := s.db.QueryRowContext(ctx, `
SELECT lease_id, provider, resource_ref, owner_session_id, workspace_id,
       accelerator_or_machine, created_at, last_used_at, ttl_expires_at,
       idle_expires_at, status, reap_attempts, last_error
FROM cloud_leases
WHERE provider = ?
  AND status = ?
  AND (? = '' OR COALESCE(owner_session_id, '') = ?)
  AND (? = '' OR COALESCE(workspace_id, '') = ?)
  AND (? = '' OR COALESCE(accelerator_or_machine, '') = ?)
  AND ttl_expires_at > ?
  AND idle_expires_at > ?
ORDER BY last_used_at DESC, lease_id ASC
LIMIT 1`,
		strings.ToLower(strings.TrimSpace(provider)),
		CloudLeaseStatusActive,
		ownerSessionID, ownerSessionID,
		workspaceID, workspaceID,
		acceleratorOrMachine, acceleratorOrMachine,
		nowStr, nowStr,
	)
	l, err := scanCloudLeaseRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CloudLease{}, false, nil
	}
	if err != nil {
		return CloudLease{}, false, err
	}
	return l, true, nil
}

// GetCloudLease retrieves a single cloud_leases record by lease_id.
func (s *SQLiteCloudLeaseStore) GetCloudLease(ctx context.Context, leaseID string) (CloudLease, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return CloudLease{}, false, errors.New("remoterun: cloud lease store closed")
	}
	row := s.db.QueryRowContext(ctx, `
SELECT lease_id, provider, resource_ref, owner_session_id, workspace_id,
       accelerator_or_machine, created_at, last_used_at, ttl_expires_at,
       idle_expires_at, status, reap_attempts, last_error
FROM cloud_leases
WHERE lease_id = ?`, leaseID)
	l, err := scanCloudLeaseRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return CloudLease{}, false, nil
	}
	if err != nil {
		return CloudLease{}, false, err
	}
	return l, true, nil
}

// ClaimCloudLeaseForReap atomically transitions leaseID from active/reap_failed to reaping
// using SQL CAS so cross-process plugin-serve and daemon reaper never double-reap.
func (s *SQLiteCloudLeaseStore) ClaimCloudLeaseForReap(ctx context.Context, leaseID string, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return false, errors.New("remoterun: cloud lease store closed")
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE cloud_leases
SET status = ?, last_used_at = ?
WHERE lease_id = ?
  AND status IN (?, ?)`,
		CloudLeaseStatusReaping, formatCloudTime(now), leaseID, CloudLeaseStatusActive, CloudLeaseStatusReapFailed)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}

// MarkCloudLeaseStatus updates status, last_error, and reap_attempts for leaseID.
func (s *SQLiteCloudLeaseStore) MarkCloudLeaseStatus(ctx context.Context, leaseID, status, lastErr string, attempts int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return errors.New("remoterun: cloud lease store closed")
	}
	_, err := s.db.ExecContext(ctx, `
UPDATE cloud_leases
SET status = ?, last_error = ?, reap_attempts = ?
WHERE lease_id = ?`, status, nullIfEmptyString(lastErr), attempts, leaseID)
	return err
}

// ListDueCloudLeases recovers stale reaping rows (>5m) and lists all active or reap_failed
// leases past ttl_expires_at or idle_expires_at.
func (s *SQLiteCloudLeaseStore) ListDueCloudLeases(ctx context.Context, now time.Time) ([]CloudLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return nil, errors.New("remoterun: cloud lease store closed")
	}
	_, _ = s.recoverStaleReapingLocked(ctx, now, staleReapingLeaseThreshold)
	nowStr := formatCloudTime(now)
	rows, err := s.db.QueryContext(ctx, `
SELECT lease_id, provider, resource_ref, owner_session_id, workspace_id,
       accelerator_or_machine, created_at, last_used_at, ttl_expires_at,
       idle_expires_at, status, reap_attempts, last_error
FROM cloud_leases
WHERE status IN (?, ?)
  AND (ttl_expires_at <= ? OR idle_expires_at <= ?)
ORDER BY ttl_expires_at ASC, lease_id ASC`,
		CloudLeaseStatusActive, CloudLeaseStatusReapFailed, nowStr, nowStr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CloudLease
	for rows.Next() {
		l, scanErr := scanCloudLeaseRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// ListActiveCloudLeases recovers stale reaping rows (>5m relative to now) and lists all non-released leases (active or reap_failed).
func (s *SQLiteCloudLeaseStore) ListActiveCloudLeases(ctx context.Context, now time.Time) ([]CloudLease, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.db == nil {
		return nil, errors.New("remoterun: cloud lease store closed")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, _ = s.recoverStaleReapingLocked(ctx, now, staleReapingLeaseThreshold)
	rows, err := s.db.QueryContext(ctx, `
SELECT lease_id, provider, resource_ref, owner_session_id, workspace_id,
       accelerator_or_machine, created_at, last_used_at, ttl_expires_at,
       idle_expires_at, status, reap_attempts, last_error
FROM cloud_leases
WHERE status IN (?, ?)
ORDER BY created_at ASC, lease_id ASC`, CloudLeaseStatusActive, CloudLeaseStatusReapFailed)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CloudLease
	for rows.Next() {
		l, scanErr := scanCloudLeaseRow(rows)
		if scanErr != nil {
			return nil, scanErr
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// CloudLeaseReaperConfig configures the local daemon cloud lease auto-reaper (RFC-0030 §6.3).
type CloudLeaseReaperConfig struct {
	Ledger          CloudLeaseLedger
	Providers       map[string]CloudReapProvider
	Clock           clock.Clock
	Logger          *slog.Logger
	OnHealthWarning func(code string, active bool)
	SweepInterval   time.Duration
	ReapOnShutdown  bool
}

type refCountedLeaseLock struct {
	mu   sync.Mutex
	refs int
}

// CloudLeaseReaper periodically sweeps expired/idle GCP and Colab leases with exponential backoff
// (1m -> 5m -> 15m), concurrency-safe single-execution release locking, and shutdown teardown.
type CloudLeaseReaper struct {
	ledger          CloudLeaseLedger
	providers       map[string]CloudReapProvider
	clk             clock.Clock
	logger          *slog.Logger
	onHealthWarning func(code string, active bool)
	nextRetryAt     map[string]time.Time
	leaseLocks      map[string]*refCountedLeaseLock
	sweepInterval   time.Duration
	reapOnShutdown  bool
	mu              sync.Mutex
}

// NewCloudLeaseReaper creates a CloudLeaseReaper with injectable clock and providers.
func NewCloudLeaseReaper(cfg CloudLeaseReaperConfig) *CloudLeaseReaper {
	clk := cfg.Clock
	if clk == nil {
		clk = clock.Real()
	}
	interval := cfg.SweepInterval
	if interval <= 0 {
		interval = defaultCloudReapSweepInterval
	}
	providers := make(map[string]CloudReapProvider, len(cfg.Providers))
	for k, v := range cfg.Providers {
		if v != nil {
			providers[strings.ToLower(strings.TrimSpace(k))] = v
		}
	}
	return &CloudLeaseReaper{
		ledger:          cfg.Ledger,
		providers:       providers,
		clk:             clk,
		logger:          cfg.Logger,
		onHealthWarning: cfg.OnHealthWarning,
		nextRetryAt:     make(map[string]time.Time),
		leaseLocks:      make(map[string]*refCountedLeaseLock),
		sweepInterval:   interval,
		reapOnShutdown:  cfg.ReapOnShutdown,
	}
}

func (r *CloudLeaseReaper) lockLease(leaseID string) func() {
	r.mu.Lock()
	entry, ok := r.leaseLocks[leaseID]
	if !ok {
		entry = &refCountedLeaseLock{}
		r.leaseLocks[leaseID] = entry
	}
	entry.refs++
	r.mu.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		r.mu.Lock()
		entry.refs--
		if entry.refs == 0 && r.leaseLocks[leaseID] == entry {
			delete(r.leaseLocks, leaseID)
		}
		r.mu.Unlock()
	}
}

// ReapBackoffDelay returns the exponential backoff duration (1m -> 5m -> 15m) for attempt >= 1.
func ReapBackoffDelay(attempt int) time.Duration {
	if attempt <= 1 {
		return cloudReapBackoffSteps[0]
	}
	idx := attempt - 1
	if idx >= len(cloudReapBackoffSteps) {
		idx = len(cloudReapBackoffSteps) - 1
	}
	return cloudReapBackoffSteps[idx]
}

// ReleaseLease performs a concurrency-safe, idempotent teardown for leaseID, ensuring that
// concurrent user release and background reaper sweep execute provider teardown at most once.
func (r *CloudLeaseReaper) ReleaseLease(ctx context.Context, leaseID string) (released bool, err error) {
	if r == nil || r.ledger == nil {
		return false, nil
	}
	unlock := r.lockLease(leaseID)
	defer unlock()

	lease, ok, err := r.ledger.GetCloudLease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	if !ok || lease.Status == CloudLeaseStatusReleased {
		return false, nil
	}
	prov := r.providers[strings.ToLower(strings.TrimSpace(lease.Provider))]
	if prov == nil {
		return false, fmt.Errorf("remoterun: no reap provider registered for %q", lease.Provider)
	}
	// P0-5: Atomic SQL CAS claim ensures cross-process plugin-serve and daemon reaper never double-reap.
	claimed, err := r.ledger.ClaimCloudLeaseForReap(ctx, leaseID, r.clk.Now().UTC())
	if err != nil {
		return false, err
	}
	if !claimed {
		return false, nil
	}
	if err := prov.ReapCloudLease(ctx, lease); err != nil {
		attempts := lease.ReapAttempts + 1
		errMsg := strings.TrimSpace(err.Error())
		if len(errMsg) > 512 {
			errMsg = errMsg[:512]
		}
		_ = r.ledger.MarkCloudLeaseStatus(ctx, leaseID, CloudLeaseStatusReapFailed, errMsg, attempts)
		delay := ReapBackoffDelay(attempts)
		r.mu.Lock()
		r.nextRetryAt[leaseID] = r.clk.Now().UTC().Add(delay)
		r.mu.Unlock()
		if attempts >= cloudReapWarnAttemptThreshold && r.onHealthWarning != nil {
			r.onHealthWarning(HealthCloudReapFailed, true)
		}
		if r.logger != nil {
			r.logger.Warn("cloud lease reap failed; scheduled backoff retry",
				"lease_id", leaseID,
				"provider", lease.Provider,
				"attempts", attempts,
				"next_retry_in", delay.String(),
				"error", errMsg,
			)
		}
		return false, err
	}

	if err := r.ledger.MarkCloudLeaseStatus(ctx, leaseID, CloudLeaseStatusReleased, "", lease.ReapAttempts); err != nil {
		return false, err
	}
	r.mu.Lock()
	delete(r.nextRetryAt, leaseID)
	r.mu.Unlock()
	r.refreshHealthWarning(ctx)
	return true, nil
}

func (r *CloudLeaseReaper) refreshHealthWarning(ctx context.Context) {
	if r == nil || r.onHealthWarning == nil || r.ledger == nil {
		return
	}
	active, err := r.ledger.ListActiveCloudLeases(ctx, r.clk.Now().UTC())
	if err != nil {
		return
	}
	hasFailed := false
	for _, l := range active {
		if l.Status == CloudLeaseStatusReapFailed && l.ReapAttempts >= cloudReapWarnAttemptThreshold {
			hasFailed = true
			break
		}
	}
	r.onHealthWarning(HealthCloudReapFailed, hasFailed)
}

// SweepOnce scans for due TTL/IdleTTL leases and attempts idempotent teardown respecting backoff windows.
func (r *CloudLeaseReaper) SweepOnce(ctx context.Context) (reaped, failed int) {
	if r == nil || r.ledger == nil {
		return 0, 0
	}
	now := r.clk.Now().UTC()
	due, err := r.ledger.ListDueCloudLeases(ctx, now)
	if err != nil {
		if r.logger != nil {
			r.logger.Warn("cloud lease reaper query failed", "error", err)
		}
		return 0, 0
	}
	for _, lease := range due {
		if ctx.Err() != nil {
			break
		}
		r.mu.Lock()
		retryAt := r.nextRetryAt[lease.LeaseID]
		r.mu.Unlock()
		if !retryAt.IsZero() && now.Before(retryAt) {
			continue
		}
		ok, relErr := r.ReleaseLease(ctx, lease.LeaseID)
		if relErr != nil {
			failed++
		} else if ok {
			reaped++
		}
	}
	return reaped, failed
}

// ReapAllOnShutdown attempts to release all active/failed temporary leases on graceful daemon shutdown.
func (r *CloudLeaseReaper) ReapAllOnShutdown(ctx context.Context) int {
	if r == nil || r.ledger == nil {
		return 0
	}
	active, err := r.ledger.ListActiveCloudLeases(ctx, r.clk.Now().UTC())
	if err != nil {
		return 0
	}
	reaped := 0
	for _, lease := range active {
		if ctx.Err() != nil {
			break
		}
		if ok, relErr := r.ReleaseLease(ctx, lease.LeaseID); relErr == nil && ok {
			reaped++
		}
	}
	return reaped
}

// Run loops on the configured SweepInterval until ctx is canceled.
func (r *CloudLeaseReaper) Run(ctx context.Context) {
	if r == nil || r.ledger == nil {
		return
	}
	ticker := r.clk.NewTicker(r.sweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if r.reapOnShutdown {
				shutCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
				r.ReapAllOnShutdown(shutCtx)
				cancel()
			}
			return
		case <-ticker.C():
			r.SweepOnce(ctx)
		}
	}
}

// NewGCPCloudReapProvider returns a CloudReapProvider that double-checks `managed-by=graft-agent`
// before issuing `gcloud compute instances stop` on resourceRef (`<project>/<zone>/<instance>` or `<zone>/<instance>`).
func NewGCPCloudReapProvider(runCmd func(ctx context.Context, name string, args ...string) ([]byte, []byte, error)) CloudReapProvider {
	if runCmd == nil {
		runCmd = func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
			cmd := exec.CommandContext(ctx, name, args...)
			out, err := cmd.Output()
			var stderr []byte
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				stderr = ee.Stderr
			}
			return out, stderr, err
		}
	}
	return CloudReapFunc(func(ctx context.Context, lease CloudLease) error {
		project, zone, instance, err := parseGCPResourceRef(lease.ResourceRef)
		if err != nil {
			return err
		}
		descArgs := []string{"compute", "instances", "describe", instance, "--zone=" + zone, "--format=json"}
		if project != "" {
			descArgs = append(descArgs, "--project="+project)
		}
		out, stderr, err := runCmd(ctx, "gcloud", descArgs...)
		if err != nil {
			if strings.Contains(strings.ToLower(string(stderr)), "was not found") {
				return nil
			}
			return fmt.Errorf("gcloud describe %s: %w (%s)", instance, err, strings.TrimSpace(string(stderr)))
		}
		var meta struct {
			Labels map[string]string `json:"labels"`
			Status string            `json:"status"`
		}
		if jErr := json.Unmarshal(out, &meta); jErr != nil {
			return fmt.Errorf("parse gcloud describe %s: %w", instance, jErr)
		}
		if meta.Labels[ManagedByLabelKey] != ManagedByLabelValue {
			return fmt.Errorf("refusing to reap GCP instance %q: missing required label %s=%s", instance, ManagedByLabelKey, ManagedByLabelValue)
		}
		if strings.EqualFold(meta.Status, "TERMINATED") || strings.EqualFold(meta.Status, "STOPPED") {
			return nil
		}
		stopArgs := []string{"compute", "instances", "stop", instance, "--zone=" + zone, "--quiet"}
		if project != "" {
			stopArgs = append(stopArgs, "--project="+project)
		}
		if _, stopErrOut, sErr := runCmd(ctx, "gcloud", stopArgs...); sErr != nil {
			return fmt.Errorf("gcloud stop %s: %w (%s)", instance, sErr, strings.TrimSpace(string(stopErrOut)))
		}
		return nil
	})
}

func parseGCPResourceRef(ref string) (project, zone, instance string, err error) {
	parts := strings.Split(strings.TrimSpace(ref), "/")
	switch len(parts) {
	case 2:
		if parts[0] == "" || parts[1] == "" {
			return "", "", "", fmt.Errorf("invalid GCP resource_ref %q", ref)
		}
		return "", parts[0], parts[1], nil
	case 3:
		if parts[1] == "" || parts[2] == "" {
			return "", "", "", fmt.Errorf("invalid GCP resource_ref %q", ref)
		}
		return parts[0], parts[1], parts[2], nil
	default:
		return "", "", "", fmt.Errorf("invalid GCP resource_ref %q (expected zone/instance or project/zone/instance)", ref)
	}
}
