package remoterun

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/atomicfile"
	"github.com/dervgen/solum/core/envelope"
	"github.com/dervgen/solum/core/netguard"
)

var (
	targetIDPattern  = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)
	colabIDPattern   = regexp.MustCompile(`^ca_[a-f0-9]{16}$`)
	leaseIDPattern   = regexp.MustCompile(`^cl_[a-f0-9]{16}$`)
	colabAliasRegex  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,23}$`)
	sshUserPattern   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,31}$`)
	sshHostPattern   = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,253}$`)
	cmdNamePattern   = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	wsSegSafePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,63}$`)

	baseAllowedCmds = []string{
		"go", "gofmt", "golangci-lint", "staticcheck",
		"just", "make", "cmake", "ninja", "ctest",
		"bazel", "bazelisk", "clang", "clang++", "clang-format", "clang-tidy", "ccache",
		"pytest", "python3", "python", "ruff", "mypy", "pyright", "uv",
		"cargo", "rustfmt", "clippy-driver",
		"node", "npm", "pnpm", "tsc", "eslint", "prettier", "vitest",
	}

	defaultRemoteAllowedCmds = append(slices.Clone(baseAllowedCmds), "nvidia-smi", "vulkaninfo", "nvcc")

	defaultColabAllowedGPUs = []string{"CPU", "CPU --high-mem", "T4", "T4 --high-mem", "L4"}
)

type sshTargetRecord struct {
	PrivateKeyPEM string           `json:"private_key_pem,omitempty"`
	Passphrase    string           `json:"passphrase,omitempty"`
	HostKey       string           `json:"host_key,omitempty"`
	Summary       SSHTargetSummary `json:"summary"`
}

type colabAccountRecord struct {
	CredentialsJSON string              `json:"credentials_json,omitempty"`
	Summary         ColabAccountSummary `json:"summary"`
}

type remoteVaultPayload struct {
	SSHTargets    []sshTargetRecord    `json:"ssh_targets"`
	ColabAccounts []colabAccountRecord `json:"colab_accounts"`
	Version       int                  `json:"version"`
}

type colabLeasesPayload struct {
	Leases  []ColabLease `json:"leases"`
	Version int          `json:"version"`
}

// StoreConfig configures encrypted SSH target + Colab account persistence and runner execution.
type StoreConfig struct {
	LookupIP            func(ctx context.Context, host string) ([]net.IPAddr, error)
	OnLeaseCountChanged func(active int)
	OnSecret            func(secret string)
	Now                 func() time.Time
	Logger              *slog.Logger
	CommandRunner       CommandRunnerFunc
	LockSources         func(ids []string) func()
	PrevMasterKey       string
	MasterKey           string
	SSHBinary           string
	ColabBinary         string
	VaultPath           string
	LeasesPath          string
	KnownHostsPath      string
	MasterKeyFilePath   string
	DataDir             string
	DefaultColabIdleTTL time.Duration
	MaxColabTTL         time.Duration
	DeferRotationCommit bool
	AllowAutoKeyFile    bool
	AllowLoopbackSSH    bool
}

// CommandRunnerFunc executes an external CLI command for testing or host operations.
type CommandRunnerFunc func(ctx context.Context, env []string, stdin []byte, name string, args ...string) (stdout, stderr []byte, exitCode int, err error)

type refCountedMutex struct {
	mu   sync.Mutex
	refs int
}

// Store manages encrypted SSH targets, Colab accounts, active Colab leases, and host-mediated execution.
type Store struct {
	sshTargets               map[string]sshTargetRecord
	onLeaseCountChanged      func(active int)
	colabAccounts            map[string]colabAccountRecord
	sshTargetInFlight        map[string]int
	sshBusyTargetWS          map[string]bool
	colabInFlightByAcc       map[string]int
	colabExecInFlightByAcc   map[string]int
	colabAccLocks            map[string]*refCountedMutex
	colabLeases              map[string]ColabLease
	colabReleasing           map[string]bool
	now                      func() time.Time
	leaseRetryCount          map[string]int
	leaseRetryAfter          map[string]time.Time
	lookupIP                 func(ctx context.Context, host string) ([]net.IPAddr, error)
	lockSources              func(ids []string) func()
	runner                   CommandRunnerFunc
	onSecret                 func(secret string)
	logger                   *slog.Logger
	colabExecInFlightByLease map[string]int
	sshBinary                string
	dataDir                  string
	colabBinary              string
	masterKeyFilePath        string
	prevKeyID                string
	keySource                string
	knownHostsPath           string
	leasesPath               string
	vaultPath                string
	tmpDir                   string
	masterKey                []byte
	prevMasterKey            []byte
	maxColabTTL              time.Duration
	defaultColabIdleTTL      time.Duration
	mu                       sync.Mutex
	rotationPending          bool
	deferRotationCommit      bool
	customRunner             bool
	allowLoopbackSSH         bool
	allowAutoKeyFile         bool
}

// NewStore opens or initializes encrypted remote SSH & Colab runner state.
func NewStore(cfg StoreConfig) (*Store, error) {
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		return nil, fmt.Errorf("%w: DataDir is required", ErrInvalidInput)
	}
	stateDir := filepath.Join(dataDir, "state")
	vaultPath := strings.TrimSpace(cfg.VaultPath)
	if vaultPath == "" {
		vaultPath = filepath.Join(stateDir, "remote-runners.enc")
	}
	leasesPath := strings.TrimSpace(cfg.LeasesPath)
	if leasesPath == "" {
		leasesPath = filepath.Join(stateDir, "colab-leases.json")
	}
	knownHostsPath := strings.TrimSpace(cfg.KnownHostsPath)
	if knownHostsPath == "" {
		knownHostsPath = filepath.Join(stateDir, "ssh_known_hosts")
	}
	keyFile := strings.TrimSpace(cfg.MasterKeyFilePath)
	if keyFile == "" {
		keyFile = filepath.Join(filepath.Dir(vaultPath), "master.key")
	}

	masterKey, keySource, err := envelope.ResolveMasterKey(cfg.MasterKey, keyFile, cfg.AllowAutoKeyFile)
	if err != nil {
		if errors.Is(err, envelope.ErrInvalidMasterKey) {
			return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
		}
		return nil, err
	}

	maxTTL := cfg.MaxColabTTL
	if maxTTL <= 0 {
		maxTTL = MaxColabTTL
	}
	idleTTL := cfg.DefaultColabIdleTTL
	if idleTTL <= 0 {
		idleTTL = DefaultColabIdleTTL
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	runnerFn := cfg.CommandRunner
	customRunner := runnerFn != nil
	if runnerFn == nil {
		runnerFn = defaultExecRunner
	}
	lookupIPFn := cfg.LookupIP
	if lookupIPFn == nil {
		lookupIPFn = net.DefaultResolver.LookupIPAddr
	}

	s := &Store{
		dataDir:                  dataDir,
		tmpDir:                   filepath.Join(dataDir, ".tmp"),
		vaultPath:                vaultPath,
		leasesPath:               leasesPath,
		knownHostsPath:           knownHostsPath,
		masterKeyFilePath:        keyFile,
		allowAutoKeyFile:         cfg.AllowAutoKeyFile,
		sshBinary:                resolveBinary(cfg.SSHBinary, "ssh", "/usr/bin/ssh", "/bin/ssh"),
		colabBinary:              ResolveColabBinary(dataDir, cfg.ColabBinary),
		maxColabTTL:              maxTTL,
		defaultColabIdleTTL:      idleTTL,
		allowLoopbackSSH:         cfg.AllowLoopbackSSH,
		lookupIP:                 lookupIPFn,
		lockSources:              cfg.LockSources,
		runner:                   runnerFn,
		customRunner:             customRunner,
		logger:                   cfg.Logger,
		now:                      nowFn,
		onSecret:                 cfg.OnSecret,
		onLeaseCountChanged:      cfg.OnLeaseCountChanged,
		masterKey:                masterKey,
		deferRotationCommit:      cfg.DeferRotationCommit,
		keySource:                keySource,
		sshTargets:               make(map[string]sshTargetRecord),
		sshBusyTargetWS:          make(map[string]bool),
		sshTargetInFlight:        make(map[string]int),
		colabAccounts:            make(map[string]colabAccountRecord),
		colabLeases:              make(map[string]ColabLease),
		colabInFlightByAcc:       make(map[string]int),
		colabExecInFlightByAcc:   make(map[string]int),
		colabExecInFlightByLease: make(map[string]int),
		colabReleasing:           make(map[string]bool),
		leaseRetryAfter:          make(map[string]time.Time),
		leaseRetryCount:          make(map[string]int),
		colabAccLocks:            make(map[string]*refCountedMutex),
	}

	if prevRaw := strings.TrimSpace(cfg.PrevMasterKey); prevRaw != "" {
		prevKey, pErr := envelope.DecodeMasterKey(prevRaw)
		if pErr != nil {
			clear(masterKey)
			return nil, fmt.Errorf("%w: invalid prev master key: %w", ErrInvalidInput, pErr)
		}
		s.prevMasterKey = prevKey
	}

	if err := s.loadVaultIfExists(); err != nil {
		clear(s.masterKey)
		clear(s.prevMasterKey)
		return nil, err
	}
	clear(s.prevMasterKey)
	s.prevMasterKey = nil
	if err := s.loadLeasesIfExists(); err != nil {
		clear(s.masterKey)
		return nil, err
	}
	if s.rotationPending && !s.deferRotationCommit {
		if err := s.CommitKeyRotation(); err != nil {
			clear(s.masterKey)
			return nil, err
		}
	}
	s.sweepOrphanedTempFiles()
	s.registerAllSecrets()
	return s, nil
}

func (s *Store) sweepOrphanedTempFiles() {
	if s == nil || s.tmpDir == "" {
		return
	}
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return
	}
	prefixes := []string{
		".graft-sshkey-",
		".graft-askpass-",
		".graft-adc-",
		".graft-kh-",
		".graft-colab-exec-",
		".graft-colab-src-",
		".graft-colab-clean-",
		"graft-ssh-sync-",
	}
	for _, ent := range entries {
		name := ent.Name()
		if name == "jobs" && ent.IsDir() {
			_ = os.RemoveAll(filepath.Join(s.tmpDir, name))
			continue
		}
		for _, pfx := range prefixes {
			if strings.HasPrefix(name, pfx) {
				_ = os.RemoveAll(filepath.Join(s.tmpDir, name))
				break
			}
		}
	}
}

// buildArchiveLocked acquires any configured source-workspace locks in sorted order for the duration of archive creation.
func (s *Store) buildArchiveLocked(ctx context.Context, dstPath string, sources []SyncSource, multiRepoLayout bool) (SyncManifest, error) {
	if s != nil && s.lockSources != nil && len(sources) > 0 {
		ids := make([]string, 0, len(sources))
		for _, src := range sources {
			if id := strings.TrimSpace(src.WorkspaceID); id != "" {
				ids = append(ids, id)
			}
		}
		if len(ids) > 0 {
			sort.Strings(ids)
			unlock := s.lockSources(ids)
			if unlock != nil {
				defer unlock()
			}
		}
	}
	return BuildWorkspaceArchive(ctx, dstPath, sources, multiRepoLayout)
}

// Close zeros in-memory master key material held by the remote runner store.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	clear(s.masterKey)
	s.masterKey = nil
	clear(s.prevMasterKey)
	s.prevMasterKey = nil
	s.mu.Unlock()
}

// KeySource reports where the encryption key comes from ("env", "local_file", or "unconfigured").
func (s *Store) KeySource() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.keySource
}

// SSHBinary returns the resolved OpenSSH client path if available.
func (s *Store) SSHBinary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sshBinary
}

// ColabBinary returns the resolved google-colab-cli path if available.
func (s *Store) ColabBinary() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.colabBinary
}

// DataDir returns the configured data directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

func (s *Store) ensureMasterKeyLocked() error {
	if len(s.masterKey) == 32 {
		return nil
	}
	raw, src, err := envelope.EnsureAutoMasterKey(s.masterKeyFilePath, s.allowAutoKeyFile)
	if err != nil {
		if errors.Is(err, envelope.ErrMasterKeyRequired) {
			return ErrMasterKeyRequired
		}
		return err
	}
	s.masterKey = raw
	s.keySource = src
	return nil
}

func (s *Store) loadVaultIfExists() error {
	raw, err := atomicfile.ReadFileNoFollow(s.vaultPath, 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read remote vault: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return atomicfile.ErrEmptyStateFile(s.vaultPath)
	}
	plain, usedPrev, err := envelope.OpenEnvelopeWithPrev(s.masterKey, s.prevMasterKey, remoteVaultHKDFInfo, raw)
	if err != nil {
		if errors.Is(err, envelope.ErrMasterKeyRequired) {
			return ErrMasterKeyRequired
		}
		return err
	}
	defer clear(plain)

	var payload remoteVaultPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return fmt.Errorf("decode remote vault payload: %w", err)
	}
	if payload.Version != 0 && payload.Version != remoteVaultVersion {
		return fmt.Errorf("unsupported remote vault version %d", payload.Version)
	}
	for _, t := range payload.SSHTargets {
		s.sshTargets[t.Summary.ID] = t
	}
	for _, a := range payload.ColabAccounts {
		s.colabAccounts[a.Summary.ID] = a
	}
	if usedPrev {
		s.prevKeyID = envelope.KeyID(s.prevMasterKey)
		s.rotationPending = true
	}
	return nil
}

// NeedsKeyRotation reports whether the remote runner vault was decrypted with PrevMasterKey and awaits commit under MasterKey.
func (s *Store) NeedsKeyRotation() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rotationPending
}

// RotationKeyIDs returns the previous and current non-secret key identifiers for rotation logging.
func (s *Store) RotationKeyIDs() (oldKeyID, newKeyID string) {
	if s == nil {
		return "", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.prevKeyID, envelope.KeyID(s.masterKey)
}

// CommitKeyRotation re-encrypts the remote runner vault with the active MasterKey.
func (s *Store) CommitKeyRotation() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rotationPending {
		return nil
	}
	if err := s.saveVaultLocked(); err != nil {
		return fmt.Errorf("re-encrypt remote vault with new master key: %w", err)
	}
	s.rotationPending = false
	return nil
}

func (s *Store) saveVaultLocked() error {
	if err := s.ensureMasterKeyLocked(); err != nil {
		return err
	}
	targets := make([]sshTargetRecord, 0, len(s.sshTargets))
	for _, rec := range s.sshTargets {
		targets = append(targets, rec)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Summary.ID < targets[j].Summary.ID })

	accounts := make([]colabAccountRecord, 0, len(s.colabAccounts))
	for _, rec := range s.colabAccounts {
		accounts = append(accounts, rec)
	}
	sort.Slice(accounts, func(i, j int) bool { return accounts[i].Summary.ID < accounts[j].Summary.ID })

	plain, err := json.Marshal(remoteVaultPayload{
		Version:       remoteVaultVersion,
		SSHTargets:    targets,
		ColabAccounts: accounts,
	})
	if err != nil {
		return fmt.Errorf("marshal remote vault: %w", err)
	}
	defer clear(plain)

	envBytes, err := envelope.SealEnvelope(s.masterKey, remoteVaultHKDFInfo, plain)
	if err != nil {
		return err
	}
	return atomicfile.WriteFile0600(s.vaultPath, envBytes)
}

func (s *Store) loadLeasesIfExists() error {
	raw, err := atomicfile.ReadFileNoFollow(s.leasesPath, 8<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read colab leases: %w", err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return atomicfile.ErrEmptyStateFile(s.leasesPath)
	}
	var payload colabLeasesPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return fmt.Errorf("decode colab leases: %w", err)
	}
	if payload.Version != 0 && payload.Version != remoteVaultVersion {
		return fmt.Errorf("unsupported colab leases version %d", payload.Version)
	}
	for _, l := range payload.Leases {
		s.colabLeases[l.ID] = l
	}
	return nil
}

func (s *Store) saveLeasesLocked() error {
	leases := make([]ColabLease, 0, len(s.colabLeases))
	for _, l := range s.colabLeases {
		leases = append(leases, l)
	}
	sort.Slice(leases, func(i, j int) bool { return leases[i].CreatedAt.Before(leases[j].CreatedAt) })
	raw, err := json.MarshalIndent(colabLeasesPayload{
		Version: remoteVaultVersion,
		Leases:  leases,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal colab leases: %w", err)
	}
	raw = append(raw, '\n')
	return atomicfile.WriteFile0600(s.leasesPath, raw)
}

func (s *Store) registerAllSecrets() {
	if s.onSecret == nil {
		return
	}
	for _, t := range s.sshTargets {
		registerSSHSecrets(s.onSecret, t.PrivateKeyPEM, t.Passphrase)
	}
	for _, a := range s.colabAccounts {
		registerColabSecrets(s.onSecret, a.CredentialsJSON)
	}
}

func registerSSHSecrets(fn func(string), keyPEM, passphrase string) {
	if fn == nil {
		return
	}
	if strings.TrimSpace(keyPEM) != "" {
		fn(keyPEM)
	}
	if strings.TrimSpace(passphrase) != "" {
		fn(passphrase)
	}
}

func (s *Store) acquireColabAccountMutex(alias string) func() {
	s.mu.Lock()
	if s.colabAccLocks == nil {
		s.colabAccLocks = make(map[string]*refCountedMutex)
	}
	entry, ok := s.colabAccLocks[alias]
	if !ok {
		entry = &refCountedMutex{}
		s.colabAccLocks[alias] = entry
	}
	entry.refs++
	s.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			s.mu.Lock()
			entry.refs--
			if entry.refs <= 0 {
				if s.colabAccLocks[alias] == entry {
					delete(s.colabAccLocks, alias)
				}
			}
			s.mu.Unlock()
		})
	}
}

func extractColabSecretVariants(credJSON string) []string {
	if strings.TrimSpace(credJSON) == "" {
		return nil
	}
	out := []string{credJSON}
	var parsed struct {
		RefreshToken string `json:"refresh_token"`
		ClientSecret string `json:"client_secret"`
		AccessToken  string `json:"access_token"`
		PrivateKey   string `json:"private_key"`
		PrivateKeyID string `json:"private_key_id"`
	}
	if err := json.Unmarshal([]byte(credJSON), &parsed); err == nil {
		for _, field := range []string{parsed.RefreshToken, parsed.ClientSecret, parsed.AccessToken, parsed.PrivateKey, parsed.PrivateKeyID} {
			if strings.TrimSpace(field) != "" {
				out = append(out, field)
			}
		}
	}
	return out
}

func registerColabSecrets(fn func(string), credJSON string) {
	if fn == nil {
		return
	}
	for _, sec := range extractColabSecretVariants(credJSON) {
		fn(sec)
	}
}

func defaultExecRunner(ctx context.Context, env []string, stdin []byte, name string, args ...string) ([]byte, []byte, int, error) {
	var r io.Reader
	if stdin != nil {
		r = bytes.NewReader(stdin)
	}
	return defaultExecStreamRunner(ctx, env, r, name, args...)
}

func defaultExecStreamRunner(ctx context.Context, env []string, stdin io.Reader, name string, args ...string) ([]byte, []byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	if len(env) > 0 {
		cmd.Env = env
	}
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var outBuf, errBuf limitedBuffer
	outBuf.max = 2 << 20
	errBuf.max = 1 << 20
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	exitCode := extractExitCode(err)
	return outBuf.Bytes(), errBuf.Bytes(), exitCode, err
}

func extractExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// sanitizedSubprocessEnv builds a clean host environment for ssh/colab child processes
// using an explicit allowlist so host tokens, preload hooks, or cloud credentials cannot leak.
func sanitizedSubprocessEnv() []string {
	allowedExact := map[string]bool{
		"PATH":               true,
		"HOME":               true,
		"USER":               true,
		"LOGNAME":            true,
		"TMPDIR":             true,
		"TEMP":               true,
		"TMP":                true,
		"LANG":               true,
		"TZ":                 true,
		"TERM":               true,
		"SYSTEMROOT":         true,
		"HTTP_PROXY":         true,
		"HTTPS_PROXY":        true,
		"ALL_PROXY":          true,
		"NO_PROXY":           true,
		"SSL_CERT_FILE":      true,
		"SSL_CERT_DIR":       true,
		"REQUESTS_CA_BUNDLE": true,
		"CURL_CA_BUNDLE":     true,
		"XDG_CONFIG_HOME":    true,
		"XDG_CACHE_HOME":     true,
	}
	raw := os.Environ()
	out := make([]string, 0, len(allowedExact))
	for _, entry := range raw {
		k, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		if allowedExact[upper] || strings.HasPrefix(upper, "LC_") {
			out = append(out, entry)
		}
	}
	return out
}

func truncateRunesUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

func tailRunesUTF8(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	total := utf8.RuneCountInString(s)
	if total <= maxRunes {
		return s
	}
	skip := total - maxRunes
	n := 0
	for i := range s {
		if n == skip {
			return s[i:]
		}
		n++
	}
	return s
}

type limitedBuffer struct {
	buf []byte
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	n := len(p)
	if b.max <= 0 {
		b.buf = append(b.buf, p...)
		return n, nil
	}
	rem := b.max - len(b.buf)
	if rem > 0 {
		if len(p) > rem {
			b.buf = append(b.buf, p[:rem]...)
		} else {
			b.buf = append(b.buf, p...)
		}
	}
	return n, nil
}

func (b *limitedBuffer) Bytes() []byte {
	return b.buf
}

// ResolveColabBinary returns an explicit google-colab-cli path or searches PATH and DataDir toolchains.
func ResolveColabBinary(dataDir, explicit string) string {
	fallbacks := []string{"/usr/local/bin/colab"}
	if strings.TrimSpace(dataDir) != "" {
		fallbacks = append(fallbacks, filepath.Join(dataDir, "toolchains", "bin", "colab"))
	}
	return resolveBinary(explicit, "colab", fallbacks...)
}

func resolveBinary(explicit, name string, fallbacks ...string) string {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		return trimmed
	}
	if p, err := exec.LookPath(name); err == nil && p != "" {
		return p
	}
	for _, fb := range fallbacks {
		if info, err := os.Stat(fb); err == nil && !info.IsDir() {
			return fb
		}
	}
	return ""
}

func randomHexID(prefix string) (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(buf), nil
}

// resolveAndValidateSSHHost validates host syntax, resolves DNS fail-closed, verifies all
// resolved IPs against SSRF/metadata/loopback policies, and returns (cleanHost, connectIP, err).
// For IP literals, connectIP is empty (caller connects directly to cleanHost); for hostnames,
// connectIP carries a validated IP to pin OpenSSH via -o HostName to defeat DNS rebinding.
func (s *Store) resolveAndValidateSSHHost(ctx context.Context, rawHost string) (string, string, error) {
	host := strings.TrimSpace(rawHost)
	if host == "" || strings.HasPrefix(host, "-") || strings.ContainsAny(host, " \t\r\n\x00/@") {
		return "", "", fmt.Errorf("%w: invalid ssh host %q", ErrInvalidInput, rawHost)
	}
	// Strip optional IPv6 brackets when checking syntax / IP.
	bare := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if bare == "" || !sshHostPattern.MatchString(bare) {
		return "", "", fmt.Errorf("%w: invalid ssh host %q", ErrInvalidInput, rawHost)
	}
	if ip := net.ParseIP(bare); ip != nil {
		if err := validateTargetIP(ip, s.allowLoopbackSSH); err != nil {
			return "", "", err
		}
		return bare, "", nil
	}
	if strings.EqualFold(bare, "localhost") {
		if !s.allowLoopbackSSH {
			return "", "", fmt.Errorf("%w: loopback host %q is disabled", ErrForbidden, bare)
		}
		lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := s.lookupIP(lookupCtx, bare)
		cancel()
		if err == nil && len(ips) > 0 {
			chosen := ""
			for _, ipAddr := range ips {
				if vErr := validateTargetIP(ipAddr.IP, s.allowLoopbackSSH); vErr != nil {
					return "", "", vErr
				}
				if chosen == "" || (ipAddr.IP.To4() != nil && net.ParseIP(chosen).To4() == nil) {
					chosen = ipAddr.IP.String()
				}
			}
			if chosen != "" {
				return bare, chosen, nil
			}
		}
		return bare, "127.0.0.1", nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	ips, err := s.lookupIP(lookupCtx, bare)
	cancel()
	if err != nil {
		return "", "", fmt.Errorf("%w: failed to resolve ssh host %q: %w", ErrForbidden, bare, err)
	}
	if len(ips) == 0 {
		return "", "", fmt.Errorf("%w: ssh host %q resolved to no IP addresses", ErrForbidden, bare)
	}
	chosen := ""
	for _, ipAddr := range ips {
		if vErr := validateTargetIP(ipAddr.IP, s.allowLoopbackSSH); vErr != nil {
			return "", "", vErr
		}
		if chosen == "" || (ipAddr.IP.To4() != nil && net.ParseIP(chosen).To4() == nil) {
			chosen = ipAddr.IP.String()
		}
	}
	return bare, chosen, nil
}

func validateTargetIP(ip net.IP, allowLoopback bool) error {
	if ip == nil {
		return fmt.Errorf("%w: nil IP", ErrInvalidInput)
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok || netguard.IsMetadataOrSpecialAddr(addr) {
		return fmt.Errorf("%w: target IP %s is restricted (metadata/multicast/unspecified)", ErrForbidden, ip.String())
	}
	if ip.IsLoopback() && !allowLoopback {
		return fmt.Errorf("%w: loopback target IP %s is restricted", ErrForbidden, ip.String())
	}
	return nil
}

func normalizeTargetOS(raw string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(raw))
	if v == "" {
		return "linux", nil
	}
	switch v {
	case "linux", "windows", "darwin":
		return v, nil
	default:
		return "", fmt.Errorf("%w: unsupported target os %q (expected linux, windows, or darwin)", ErrInvalidInput, raw)
	}
}

func normalizeWorkRoot(raw, osName string) (string, error) {
	w := strings.TrimSpace(raw)
	if w == "" {
		if osName == "windows" {
			return DefaultWindowsWorkRoot, nil
		}
		return DefaultLinuxWorkRoot, nil
	}
	if strings.ContainsAny(w, "\r\n\x00;|&$`<>'\"") {
		return "", fmt.Errorf("%w: invalid characters in work_root", ErrInvalidInput)
	}
	if osName == "windows" {
		isDriveLetter := len(w) >= 1 && ((w[0] >= 'A' && w[0] <= 'Z') || (w[0] >= 'a' && w[0] <= 'z'))
		if len(w) < 4 || !isDriveLetter || w[1] != ':' || (w[2] != '\\' && w[2] != '/') {
			return "", fmt.Errorf("%w: windows work_root must be a non-root absolute drive path (e.g. C:\\graft-runs)", ErrInvalidInput)
		}
		trimmed := strings.TrimRight(w, `\/`)
		if len(trimmed) <= 3 {
			return "", fmt.Errorf("%w: windows work_root must not be a bare drive root (e.g. C:\\graft-runs)", ErrInvalidInput)
		}
		slashRel := strings.ReplaceAll(trimmed[3:], `\`, "/")
		for seg := range strings.SplitSeq(slashRel, "/") {
			if seg == ".." {
				return "", fmt.Errorf("%w: windows work_root must not contain '..' segments", ErrInvalidInput)
			}
		}
		return trimmed, nil
	}
	clean := filepath.ToSlash(filepath.Clean(w))
	if !strings.HasPrefix(clean, "/") || clean == "/" {
		return "", fmt.Errorf("%w: posix work_root must be a non-root absolute path", ErrInvalidInput)
	}
	return strings.TrimRight(clean, "/"), nil
}

func normalizeAllowedCommands(cmds []string) ([]string, error) {
	if len(cmds) == 0 {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, raw := range cmds {
		c := strings.TrimSpace(raw)
		if c == "" {
			continue
		}
		if !cmdNamePattern.MatchString(c) {
			return nil, fmt.Errorf("%w: invalid allowed command name %q", ErrInvalidInput, raw)
		}
		low := strings.ToLower(c)
		if !seen[low] {
			seen[low] = true
			out = append(out, c)
		}
	}
	return out, nil
}

func normalizeLabels(raw map[string]string) map[string]string {
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		ck := strings.TrimSpace(k)
		cv := strings.TrimSpace(v)
		if ck == "" || len(ck) > 64 || len(cv) > 256 || strings.ContainsAny(ck+cv, "\r\n\x00") {
			continue
		}
		out[ck] = cv
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func maskPrivateKey(pem string) string {
	trimmed := strings.TrimSpace(pem)
	if trimmed == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(trimmed))
	first := strings.SplitN(trimmed, "\n", 2)[0]
	keyType := "key"
	switch {
	case strings.Contains(first, "OPENSSH PRIVATE KEY"):
		keyType = "openssh"
	case strings.Contains(first, "EC PRIVATE KEY"):
		keyType = "ecdsa"
	case strings.Contains(first, "RSA PRIVATE KEY"):
		keyType = "rsa"
	case strings.Contains(first, "PRIVATE KEY"):
		keyType = "pkcs8"
	}
	return fmt.Sprintf("%s:sha256-%s", keyType, hex.EncodeToString(sum[:4]))
}

func hostKeyFingerprint(hostKey string) string {
	parts := strings.Fields(strings.TrimSpace(hostKey))
	if len(parts) < 3 {
		return ""
	}
	raw, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(raw)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

var allowedHostKeyTypes = map[string]bool{
	"ssh-ed25519":                        true,
	"ssh-rsa":                            true,
	"ecdsa-sha2-nistp256":                true,
	"ecdsa-sha2-nistp384":                true,
	"ecdsa-sha2-nistp521":                true,
	"sk-ssh-ed25519@openssh.com":         true,
	"sk-ecdsa-sha2-nistp256@openssh.com": true,
}

func validateHostKeyLine(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("%w: host_key must be a single known_hosts line", ErrInvalidInput)
	}
	fields := strings.Fields(trimmed)
	if len(fields) < 3 || strings.HasPrefix(fields[0], "-") || strings.HasPrefix(fields[0], "#") || strings.HasPrefix(fields[0], "@") {
		return "", fmt.Errorf("%w: invalid host_key format (expected '<host> <keytype> <base64>')", ErrInvalidInput)
	}
	if strings.ContainsAny(fields[0], "*?,!") {
		return "", fmt.Errorf("%w: host_key pattern must be a single host without wildcards, commas, or negations", ErrInvalidInput)
	}
	if !allowedHostKeyTypes[fields[1]] {
		return "", fmt.Errorf("%w: unsupported host_key algorithm %q", ErrInvalidInput, fields[1])
	}
	decoded, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil || len(decoded) == 0 {
		return "", fmt.Errorf("%w: invalid base64 host public key", ErrInvalidInput)
	}
	return strings.Join(fields[:min(len(fields), 4)], " "), nil
}

func cloneSSHSummary(s SSHTargetSummary) SSHTargetSummary {
	s.AllowedCommands = slices.Clone(s.AllowedCommands)
	if s.Labels != nil {
		s.Labels = maps.Clone(s.Labels)
	}
	return s
}

func cloneColabSummary(s ColabAccountSummary) ColabAccountSummary {
	s.AllowedGPUs = slices.Clone(s.AllowedGPUs)
	s.ActiveSessions = slices.Clone(s.ActiveSessions)
	if s.CUBalance != nil {
		v := *s.CUBalance
		s.CUBalance = &v
	}
	return s
}

// BaseAllowedCommands returns the 33 shared build, test, and lint binaries permitted
// by both local bwrap sandboxes and remote SSH/Colab runners.
func BaseAllowedCommands() []string {
	return slices.Clone(baseAllowedCmds)
}

// DefaultRemoteAllowedCommands returns safe build/test/GPU inspection binaries allowed on SSH & Colab targets.
func DefaultRemoteAllowedCommands() []string {
	return slices.Clone(defaultRemoteAllowedCmds)
}

// DefaultColabGPUs returns the default cheap-first accelerator tiers for Colab accounts.
func DefaultColabGPUs() []string {
	return slices.Clone(defaultColabAllowedGPUs)
}

// ValidateRemoteCommandArgv checks that argv is non-empty and argv[0] is allowlisted without shell traversal.
func ValidateRemoteCommandArgv(argv, targetAllowed []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("%w: argv must not be empty", ErrInvalidInput)
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" || bin != argv[0] {
		return fmt.Errorf("%w: argv[0] must be non-empty without surrounding whitespace", ErrInvalidInput)
	}
	if strings.ContainsAny(bin, `/\`) || strings.ContainsRune(bin, '\x00') {
		return fmt.Errorf("%w: argv[0] %q must be a bare binary name without path separators", ErrInvalidInput, bin)
	}
	for _, a := range argv[1:] {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("%w: argv contains null byte", ErrInvalidInput)
		}
	}
	allowed := targetAllowed
	if len(allowed) == 0 {
		allowed = defaultRemoteAllowedCmds
	}
	normBin := strings.ToLower(bin)
	normBin = strings.TrimSuffix(normBin, ".exe")
	for _, entry := range allowed {
		if strings.EqualFold(normBin, strings.TrimSpace(entry)) {
			return nil
		}
	}
	return fmt.Errorf("%w: command %q is not in remote target allowlist", ErrForbidden, bin)
}
