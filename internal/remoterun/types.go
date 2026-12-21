package remoterun

import (
	"errors"
	"time"
)

const (
	// StatusUnverified marks a runner target or account that has not been probed yet.
	StatusUnverified = "unverified"
	// StatusVerified marks a runner target or account whose last verification succeeded.
	StatusVerified = "verified"
	// StatusError marks a runner target or account whose last probe failed.
	StatusError = "error"

	// LeaseActive indicates an active allocated Colab runtime.
	LeaseActive = "active"
	// LeaseReleasing indicates a Colab runtime currently stopping.
	LeaseReleasing = "releasing"
	// LeaseReleased indicates a Colab runtime confirmed stopped.
	LeaseReleased = "released"
	// LeaseError indicates a lease whose teardown encountered an error.
	LeaseError = "error"

	// DefaultSSHPort is the standard SSH port.
	DefaultSSHPort = 22
	// DefaultLinuxWorkRoot isolates synced workspace trees on remote POSIX targets.
	DefaultLinuxWorkRoot = "/tmp/graft-runs"
	// DefaultWindowsWorkRoot isolates synced workspace trees on remote Windows targets.
	DefaultWindowsWorkRoot = `C:\graft-runs`

	// DefaultColabTTL bounds a Colab lease lifetime unless released earlier.
	DefaultColabTTL = time.Hour
	// MaxColabTTL caps the longest explicit Colab lease duration.
	MaxColabTTL = 4 * time.Hour
	// DefaultColabIdleTTL automatically stops forgotten idle Colab leases.
	DefaultColabIdleTTL = 15 * time.Minute

	maxStoredSSHTargets   = 64
	maxStoredColabAccs    = 32
	maxSSHPrivateKeyBytes = 32 * 1024
	maxColabCredBytes     = 32 * 1024
	maxRemoteRODeps       = 4
	remoteVaultHKDFInfo   = "graft-remote-runners-v1"
	remoteVaultVersion    = 1
)

var (
	// ErrInvalidInput indicates invalid SSH target, Colab account, lease, or command parameters.
	ErrInvalidInput = errors.New("remoterun: invalid input")
	// ErrNotFound indicates a referenced SSH target, Colab account, or lease does not exist.
	ErrNotFound = errors.New("remoterun: resource not found")
	// ErrForbidden indicates security policy rejection (disallowed command, metadata IP, or host key mismatch).
	ErrForbidden = errors.New("remoterun: permission denied")
	// ErrUnavailable indicates missing host ssh/colab binary or no eligible accounts.
	ErrUnavailable = errors.New("remoterun: runner unavailable")
	// ErrConfirmRequired indicates an expensive Colab GPU tier was requested without confirm=true.
	ErrConfirmRequired = errors.New("remoterun: explicit confirmation required")
	// ErrQuotaExceeded indicates Colab capacity, lease limit, or CU reserve exhaustion.
	ErrQuotaExceeded = errors.New("remoterun: quota or capacity exceeded")
	// ErrBusy indicates a conflicting concurrent operation on a lease or workspace.
	ErrBusy = errors.New("remoterun: busy")
	// ErrMasterKeyRequired indicates encrypted writes require GRAFT_KEY_ENCRYPTION_KEY on non-loopback hosts.
	ErrMasterKeyRequired = errors.New("remoterun: GRAFT_KEY_ENCRYPTION_KEY is required in non-loopback mode")
)

// SSHTargetSummary describes a configured remote SSH test machine without exposing secrets.
type SSHTargetSummary struct {
	ID                 string            `json:"id"`
	Name               string            `json:"name"`
	Host               string            `json:"host"`
	Port               int               `json:"port"`
	User               string            `json:"user"`
	OS                 string            `json:"os"`
	WorkRoot           string            `json:"work_root"`
	HasPrivateKey      bool              `json:"has_private_key"`
	HasPassphrase      bool              `json:"has_passphrase"`
	MaskedKeyHint      string            `json:"masked_key_hint,omitempty"`
	HasHostKey         bool              `json:"has_host_key"`
	HostKeyFingerprint string            `json:"host_key_fingerprint,omitempty"`
	AllowedCommands    []string          `json:"allowed_commands,omitempty"`
	Labels             map[string]string `json:"labels,omitempty"`
	IsDefault          bool              `json:"is_default"`
	Status             string            `json:"status"`
	HostInfo           string            `json:"host_info,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
	LastVerifiedAt     time.Time         `json:"last_verified_at,omitzero"`
	CreatedAt          time.Time         `json:"created_at"`
	UpdatedAt          time.Time         `json:"updated_at"`
}

// AddSSHTargetInput carries parameters to create an encrypted remote SSH target.
type AddSSHTargetInput struct {
	ID              string            `json:"id,omitempty"`
	Name            string            `json:"name"`
	Host            string            `json:"host"`
	Port            int               `json:"port,omitempty"`
	User            string            `json:"user"`
	OS              string            `json:"os,omitempty"`
	WorkRoot        string            `json:"work_root,omitempty"`
	HostKey         string            `json:"host_key,omitempty"`
	PrivateKeyPEM   string            `json:"private_key_pem"`
	Passphrase      string            `json:"passphrase,omitempty"`
	AllowedCommands []string          `json:"allowed_commands,omitempty"`
	Labels          map[string]string `json:"labels,omitempty"`
	IsDefault       bool              `json:"is_default"`
}

// UpdateSSHTargetInput carries mutable updates for an existing SSH target.
type UpdateSSHTargetInput struct {
	Name            *string            `json:"name,omitempty"`
	Host            *string            `json:"host,omitempty"`
	Port            *int               `json:"port,omitempty"`
	User            *string            `json:"user,omitempty"`
	OS              *string            `json:"os,omitempty"`
	WorkRoot        *string            `json:"work_root,omitempty"`
	HostKey         *string            `json:"host_key,omitempty"`
	PrivateKeyPEM   *string            `json:"private_key_pem,omitempty"`
	Passphrase      *string            `json:"passphrase,omitempty"`
	AllowedCommands *[]string          `json:"allowed_commands,omitempty"`
	Labels          *map[string]string `json:"labels,omitempty"`
	IsDefault       *bool              `json:"is_default,omitempty"`
}

// SSHVerifyResult summarizes an SSH handshake & host-probe check.
type SSHVerifyResult struct {
	Target        SSHTargetSummary `json:"target"`
	HostInfo      string           `json:"host_info,omitempty"`
	PinnedHostKey bool             `json:"pinned_host_key"`
	CheckedAt     time.Time        `json:"checked_at"`
}

// ColabAccountSummary describes an isolated Google Colab credential slot without secrets.
type ColabAccountSummary struct {
	ID               string    `json:"id"`
	Alias            string    `json:"alias"`
	AuthMode         string    `json:"auth_mode"`
	MaskedHint       string    `json:"masked_hint,omitempty"`
	Priority         int       `json:"priority"`
	AllowedGPUs      []string  `json:"allowed_gpus"`
	MaxSameGPU       int       `json:"max_same_gpu"`
	MaxTotalSessions int       `json:"max_total_sessions"`
	MinCUReserve     float64   `json:"min_cu_reserve"`
	IsDefault        bool      `json:"is_default"`
	Status           string    `json:"status"`
	CUBalance        *float64  `json:"cu_balance,omitempty"`
	ActiveSessions   []string  `json:"active_sessions,omitempty"`
	LastError        string    `json:"last_error,omitempty"`
	LastVerifiedAt   time.Time `json:"last_verified_at,omitzero"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// AddColabAccountInput carries parameters to enroll an encrypted Colab ADC credential slot.
type AddColabAccountInput struct {
	Alias            string   `json:"alias"`
	AuthMode         string   `json:"auth_mode,omitempty"`
	CredentialsJSON  string   `json:"credentials_json"`
	Priority         int      `json:"priority,omitempty"`
	AllowedGPUs      []string `json:"allowed_gpus,omitempty"`
	MaxSameGPU       int      `json:"max_same_gpu,omitempty"`
	MaxTotalSessions int      `json:"max_total_sessions,omitempty"`
	MinCUReserve     *float64 `json:"min_cu_reserve,omitempty"`
	IsDefault        bool     `json:"is_default"`
}

// UpdateColabAccountInput updates mutable metadata or credentials on a Colab account slot.
type UpdateColabAccountInput struct {
	Priority         *int      `json:"priority,omitempty"`
	AllowedGPUs      *[]string `json:"allowed_gpus,omitempty"`
	MaxSameGPU       *int      `json:"max_same_gpu,omitempty"`
	MaxTotalSessions *int      `json:"max_total_sessions,omitempty"`
	MinCUReserve     *float64  `json:"min_cu_reserve,omitempty"`
	CredentialsJSON  *string   `json:"credentials_json,omitempty"`
	IsDefault        *bool     `json:"is_default,omitempty"`
}

// ColabVerifyResult reports live `colab sessions` and `colab usage` probe state.
type ColabVerifyResult struct {
	Account        ColabAccountSummary `json:"account"`
	ActiveSessions []string            `json:"active_sessions,omitempty"`
	CUBalance      *float64            `json:"cu_balance,omitempty"`
	CheckedAt      time.Time           `json:"checked_at"`
}

// ColabLease records one provisioned Google Colab VM lease owned by graft.
type ColabLease struct {
	ID             string    `json:"id"`
	AccountID      string    `json:"account_id"`
	AccountAlias   string    `json:"account_alias"`
	SessionName    string    `json:"session_name"`
	Accelerator    string    `json:"accelerator"`
	Purpose        string    `json:"purpose,omitempty"`
	WorkspaceID    string    `json:"workspace_id,omitempty"`
	Endpoint       string    `json:"endpoint,omitempty"`
	Status         string    `json:"status"`
	LastError      string    `json:"last_error,omitempty"`
	TTLSeconds     int64     `json:"ttl_seconds"`
	IdleTTLSeconds int64     `json:"idle_ttl_seconds"`
	CreatedAt      time.Time `json:"created_at"`
	LastActiveAt   time.Time `json:"last_active_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	ReleasedAt     time.Time `json:"released_at,omitzero"`
}

// ApplyColabInput configures allocating a new Google Colab runtime lease.
type ApplyColabInput struct {
	AccountID    string   `json:"account_id,omitempty"`
	Accelerator  string   `json:"accelerator,omitempty"`
	FallbackGPUs []string `json:"fallback_gpus,omitempty"`
	Purpose      string   `json:"purpose,omitempty"`
	WorkspaceID  string   `json:"workspace_id,omitempty"`
	TTL          string   `json:"ttl,omitempty"`
	IdleTTL      string   `json:"idle_ttl,omitempty"`
	Confirm      bool     `json:"confirm,omitempty"`
}

// ReleaseColabResult summarizes stopping and verifying teardown of a Colab lease.
type ReleaseColabResult struct {
	Lease           ColabLease `json:"lease"`
	VerifiedStopped bool       `json:"verified_stopped"`
	Retried         bool       `json:"retried"`
	Message         string     `json:"message"`
}

// ListColabResult reports host colab CLI status, enrolled accounts, and active/recent leases.
type ListColabResult struct {
	ColabAvailable bool                  `json:"colab_available"`
	ColabBinary    string                `json:"colab_binary,omitempty"`
	Accounts       []ColabAccountSummary `json:"accounts"`
	Leases         []ColabLease          `json:"leases"`
}

// SyncSource identifies a local workspace tree staged into a remote runner.
type SyncSource struct {
	WorkspaceID string
	MountName   string
	Root        string
}
