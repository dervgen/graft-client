package remoterun

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/dervgen/graft-common/workspace"
)

// ListSSHTargets returns masked summaries of all registered remote SSH targets.
func (s *Store) ListSSHTargets() ([]SSHTargetSummary, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]SSHTargetSummary, 0, len(s.sshTargets))
	for _, rec := range s.sshTargets {
		out = append(out, cloneSSHSummary(rec.Summary))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, s.keySource
}

// GetSSHTarget returns one masked SSH target summary by ID.
func (s *Store) GetSSHTarget(id string) (SSHTargetSummary, error) {
	cleanID := strings.TrimSpace(id)
	if !targetIDPattern.MatchString(cleanID) {
		return SSHTargetSummary{}, fmt.Errorf("%w: invalid ssh target id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sshTargets[cleanID]
	if !ok {
		return SSHTargetSummary{}, fmt.Errorf("%w: ssh target %q", ErrNotFound, cleanID)
	}
	return cloneSSHSummary(rec.Summary), nil
}

// AddSSHTarget validates, encrypts, and stores a remote SSH target and private key.
func (s *Store) AddSSHTarget(ctx context.Context, in AddSSHTargetInput) (SSHTargetSummary, error) {
	name := strings.TrimSpace(in.Name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
		return SSHTargetSummary{}, fmt.Errorf("%w: name must be 1-64 printable characters", ErrInvalidInput)
	}
	host, _, err := s.resolveAndValidateSSHHost(ctx, in.Host)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	port := in.Port
	if port == 0 {
		port = DefaultSSHPort
	}
	if port < 1 || port > 65535 {
		return SSHTargetSummary{}, fmt.Errorf("%w: port must be 1..65535", ErrInvalidInput)
	}
	user := strings.TrimSpace(in.User)
	if !sshUserPattern.MatchString(user) {
		return SSHTargetSummary{}, fmt.Errorf("%w: invalid ssh user %q", ErrInvalidInput, in.User)
	}
	targetOS, err := normalizeTargetOS(in.OS)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	workRoot, err := normalizeWorkRoot(in.WorkRoot, targetOS)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	hostKey, err := validateHostKeyLine(in.HostKey)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	keyPEM := strings.ReplaceAll(strings.TrimSpace(in.PrivateKeyPEM), "\r\n", "\n")
	if keyPEM == "" || len(keyPEM) > maxSSHPrivateKeyBytes || strings.ContainsRune(keyPEM, '\x00') {
		return SSHTargetSummary{}, fmt.Errorf("%w: private_key_pem is required (max %d bytes)", ErrInvalidInput, maxSSHPrivateKeyBytes)
	}
	if !strings.HasSuffix(keyPEM, "\n") {
		keyPEM += "\n"
	}
	if strings.ContainsAny(in.Passphrase, "\r\n\x00") {
		return SSHTargetSummary{}, fmt.Errorf("%w: passphrase must not contain control characters", ErrInvalidInput)
	}
	allowedCmds, err := normalizeAllowedCommands(in.AllowedCommands)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	labels := normalizeLabels(in.Labels)

	s.mu.Lock()
	if len(s.sshTargets) >= maxStoredSSHTargets {
		s.mu.Unlock()
		return SSHTargetSummary{}, fmt.Errorf("%w: maximum SSH target limit (%d) reached", ErrQuotaExceeded, maxStoredSSHTargets)
	}
	id := strings.ToLower(strings.TrimSpace(in.ID))
	if id == "" {
		id, err = randomHexID("ssh_")
		if err != nil {
			s.mu.Unlock()
			return SSHTargetSummary{}, err
		}
	} else {
		if !targetIDPattern.MatchString(id) {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: invalid ssh target id %q", ErrInvalidInput, in.ID)
		}
		if _, exists := s.sshTargets[id]; exists {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: ssh target %q already exists", ErrInvalidInput, id)
		}
	}

	now := s.now().UTC()
	isDefault := in.IsDefault || len(s.sshTargets) == 0
	prev := cloneSSHTargetsMap(s.sshTargets)
	if isDefault {
		for k, rec := range s.sshTargets {
			rec.Summary.IsDefault = false
			s.sshTargets[k] = rec
		}
	}

	rec := sshTargetRecord{
		Summary: SSHTargetSummary{
			ID:                 id,
			Name:               name,
			Host:               host,
			Port:               port,
			User:               user,
			OS:                 targetOS,
			WorkRoot:           workRoot,
			HasPrivateKey:      true,
			HasPassphrase:      in.Passphrase != "",
			MaskedKeyHint:      maskPrivateKey(keyPEM),
			HasHostKey:         hostKey != "",
			HostKeyFingerprint: hostKeyFingerprint(hostKey),
			AllowedCommands:    allowedCmds,
			Labels:             labels,
			IsDefault:          isDefault,
			Status:             StatusUnverified,
			CreatedAt:          now,
			UpdatedAt:          now,
		},
		PrivateKeyPEM: keyPEM,
		Passphrase:    in.Passphrase,
		HostKey:       hostKey,
	}
	s.sshTargets[id] = rec
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.sshTargets = prev
		s.mu.Unlock()
		return SSHTargetSummary{}, saveErr
	}
	onSecret := s.onSecret
	summary := cloneSSHSummary(rec.Summary)
	s.mu.Unlock()

	registerSSHSecrets(onSecret, keyPEM, in.Passphrase)
	return summary, nil
}

// UpdateSSHTarget updates mutable configuration or rotates credentials for an SSH target.
func (s *Store) UpdateSSHTarget(ctx context.Context, id string, in UpdateSSHTargetInput) (SSHTargetSummary, error) {
	cleanID := strings.TrimSpace(id)
	if !targetIDPattern.MatchString(cleanID) {
		return SSHTargetSummary{}, fmt.Errorf("%w: invalid ssh target id %q", ErrInvalidInput, id)
	}

	var validatedHost string
	if in.Host != nil {
		var hostErr error
		validatedHost, _, hostErr = s.resolveAndValidateSSHHost(ctx, *in.Host)
		if hostErr != nil {
			return SSHTargetSummary{}, hostErr
		}
	}

	s.mu.Lock()
	rec, ok := s.sshTargets[cleanID]
	if !ok {
		s.mu.Unlock()
		return SSHTargetSummary{}, fmt.Errorf("%w: ssh target %q", ErrNotFound, cleanID)
	}
	if s.sshTargetInFlight[cleanID] > 0 &&
		(in.Host != nil || in.Port != nil || in.User != nil || in.OS != nil ||
			in.WorkRoot != nil || in.HostKey != nil || in.AllowedCommands != nil) {
		s.mu.Unlock()
		return SSHTargetSummary{}, fmt.Errorf("%w: ssh target %q has an active execution in progress; retry shortly", ErrBusy, cleanID)
	}
	prev := cloneSSHTargetsMap(s.sshTargets)

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" || len(name) > 64 || strings.ContainsAny(name, "\r\n\x00") {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: name must be 1-64 printable characters", ErrInvalidInput)
		}
		rec.Summary.Name = name
	}
	endpointChanged := false
	if in.Host != nil {
		if validatedHost != rec.Summary.Host {
			endpointChanged = true
		}
		rec.Summary.Host = validatedHost
	}
	if in.Port != nil {
		if *in.Port < 1 || *in.Port > 65535 {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: port must be 1..65535", ErrInvalidInput)
		}
		if *in.Port != rec.Summary.Port {
			endpointChanged = true
		}
		rec.Summary.Port = *in.Port
	}
	if endpointChanged && in.HostKey == nil {
		// Invalidate previously pinned host key when host or port changes so stale keys are never reused.
		rec.HostKey = ""
		rec.Summary.HasHostKey = false
		rec.Summary.HostKeyFingerprint = ""
		rec.Summary.Status = StatusUnverified
	}
	if in.User != nil {
		user := strings.TrimSpace(*in.User)
		if !sshUserPattern.MatchString(user) {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: invalid ssh user %q", ErrInvalidInput, *in.User)
		}
		rec.Summary.User = user
	}
	if in.OS != nil {
		osName, err := normalizeTargetOS(*in.OS)
		if err != nil {
			s.mu.Unlock()
			return SSHTargetSummary{}, err
		}
		rec.Summary.OS = osName
		if in.WorkRoot == nil {
			wr, wErr := normalizeWorkRoot(rec.Summary.WorkRoot, osName)
			if wErr != nil {
				s.mu.Unlock()
				return SSHTargetSummary{}, wErr
			}
			rec.Summary.WorkRoot = wr
		}
	}
	if in.WorkRoot != nil {
		wr, err := normalizeWorkRoot(*in.WorkRoot, rec.Summary.OS)
		if err != nil {
			s.mu.Unlock()
			return SSHTargetSummary{}, err
		}
		rec.Summary.WorkRoot = wr
	}
	if in.HostKey != nil {
		hk, err := validateHostKeyLine(*in.HostKey)
		if err != nil {
			s.mu.Unlock()
			return SSHTargetSummary{}, err
		}
		rec.HostKey = hk
		rec.Summary.HasHostKey = hk != ""
		rec.Summary.HostKeyFingerprint = hostKeyFingerprint(hk)
		if hk == "" {
			rec.Summary.Status = StatusUnverified
		}
	}
	if in.PrivateKeyPEM != nil {
		keyPEM := strings.ReplaceAll(strings.TrimSpace(*in.PrivateKeyPEM), "\r\n", "\n")
		if keyPEM == "" || len(keyPEM) > maxSSHPrivateKeyBytes || strings.ContainsRune(keyPEM, '\x00') {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: private_key_pem must be non-empty (max %d bytes)", ErrInvalidInput, maxSSHPrivateKeyBytes)
		}
		if !strings.HasSuffix(keyPEM, "\n") {
			keyPEM += "\n"
		}
		rec.PrivateKeyPEM = keyPEM
		rec.Summary.MaskedKeyHint = maskPrivateKey(keyPEM)
		rec.Summary.HasPrivateKey = true
	}
	if in.Passphrase != nil {
		if strings.ContainsAny(*in.Passphrase, "\r\n\x00") {
			s.mu.Unlock()
			return SSHTargetSummary{}, fmt.Errorf("%w: passphrase must not contain control characters", ErrInvalidInput)
		}
		rec.Passphrase = *in.Passphrase
		rec.Summary.HasPassphrase = *in.Passphrase != ""
	}
	if in.AllowedCommands != nil {
		cmds, err := normalizeAllowedCommands(*in.AllowedCommands)
		if err != nil {
			s.mu.Unlock()
			return SSHTargetSummary{}, err
		}
		rec.Summary.AllowedCommands = cmds
	}
	if in.Labels != nil {
		rec.Summary.Labels = normalizeLabels(*in.Labels)
	}
	if in.IsDefault != nil {
		if *in.IsDefault {
			for k, other := range s.sshTargets {
				other.Summary.IsDefault = false
				s.sshTargets[k] = other
			}
			rec.Summary.IsDefault = true
		} else {
			rec.Summary.IsDefault = false
		}
	}

	rec.Summary.UpdatedAt = s.now().UTC()
	s.sshTargets[cleanID] = rec
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.sshTargets = prev
		s.mu.Unlock()
		return SSHTargetSummary{}, saveErr
	}
	onSecret := s.onSecret
	summary := cloneSSHSummary(rec.Summary)
	keyPEM, passphrase := rec.PrivateKeyPEM, rec.Passphrase
	s.mu.Unlock()

	registerSSHSecrets(onSecret, keyPEM, passphrase)
	return summary, nil
}

// DeleteSSHTarget removes an SSH target and its encrypted credentials.
func (s *Store) DeleteSSHTarget(id string) error {
	cleanID := strings.TrimSpace(id)
	if !targetIDPattern.MatchString(cleanID) {
		return fmt.Errorf("%w: invalid ssh target id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sshTargets[cleanID]; !ok {
		return fmt.Errorf("%w: ssh target %q", ErrNotFound, cleanID)
	}
	if s.sshTargetInFlight[cleanID] > 0 {
		return fmt.Errorf("%w: ssh target %q has an active execution in progress; retry shortly", ErrBusy, cleanID)
	}
	prev := cloneSSHTargetsMap(s.sshTargets)
	delete(s.sshTargets, cleanID)
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.sshTargets = prev
		return saveErr
	}
	return nil
}

// VerifySSHTarget checks live SSH connectivity, pins the remote host key on first trust, and captures host metadata.
func (s *Store) VerifySSHTarget(ctx context.Context, id string) (SSHVerifyResult, error) {
	rec, err := s.resolveSSHTargetRecord(id)
	if err != nil {
		return SSHVerifyResult{}, err
	}
	sshBin := s.SSHBinary()
	if sshBin == "" {
		return SSHVerifyResult{}, fmt.Errorf("%w: ssh binary not found on host", ErrUnavailable)
	}

	var knownHostsOverride string
	if rec.HostKey == "" {
		// Probe into a dedicated temporary known_hosts file so we can read back and pin the exact host key.
		if mkErr := os.MkdirAll(s.tmpDir, 0o700); mkErr != nil {
			return SSHVerifyResult{}, mkErr
		}
		tmpKH, khErr := os.CreateTemp(s.tmpDir, ".graft-kh-*")
		if khErr != nil {
			return SSHVerifyResult{}, khErr
		}
		knownHostsOverride = tmpKH.Name()
		_ = tmpKH.Close()
		defer func() { _ = os.Remove(knownHostsOverride) }()
	}

	_, connectIP, hostErr := s.resolveAndValidateSSHHost(ctx, rec.Summary.Host)
	if hostErr != nil {
		return SSHVerifyResult{}, hostErr
	}

	args, env, cleanup, err := s.prepareSSHInvocation(rec, true, knownHostsOverride, connectIP)
	if err != nil {
		return SSHVerifyResult{}, err
	}
	defer cleanup()

	probeCmd := "echo __GRAFT_SSH_OK__; uname -srm; (nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 1)"
	if rec.Summary.OS == "windows" {
		probeCmd = encodePowerShellCommand("Write-Output '__GRAFT_SSH_OK__'; [System.Environment]::OSVersion.VersionString; [System.Environment]::ProcessorCount")
	}

	origHost := rec.Summary.Host
	origPort := rec.Summary.Port
	origUser := rec.Summary.User
	origHostKey := rec.HostKey
	origUpdatedAt := rec.Summary.UpdatedAt
	fullArgs := append(slices.Clone(args), rec.Summary.User+"@"+rec.Summary.Host, probeCmd)
	stdout, stderr, exitCode, runErr := s.runner(ctx, env, nil, sshBin, fullArgs...)
	checkedAt := s.now().UTC()
	combined := sanitizeSecrets(strings.TrimSpace(string(stdout)+"\n"+string(stderr)), rec.PrivateKeyPEM, rec.Passphrase)

	var pinnedKey string
	var pinnedNew bool
	if runErr == nil && exitCode == 0 {
		if knownHostsOverride != "" {
			if rawKH, readErr := os.ReadFile(knownHostsOverride); readErr == nil {
				for _, line := range strings.Split(string(rawKH), "\n") {
					if valid, vErr := validateHostKeyLine(line); vErr == nil && valid != "" {
						pinnedKey = valid
						pinnedNew = true
						break
					}
				}
			}
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.sshTargets[rec.Summary.ID]
	if !ok {
		return SSHVerifyResult{}, fmt.Errorf("%w: ssh target %q", ErrNotFound, rec.Summary.ID)
	}
	if cur.Summary.Host != origHost || cur.Summary.Port != origPort || cur.Summary.User != origUser || cur.HostKey != origHostKey || !cur.Summary.UpdatedAt.Equal(origUpdatedAt) {
		return SSHVerifyResult{}, fmt.Errorf("%w: ssh target %q configuration changed during verification; please retry", ErrBusy, rec.Summary.ID)
	}
	prev := cloneSSHTargetsMap(s.sshTargets)
	cur.Summary.LastVerifiedAt = checkedAt
	cur.Summary.UpdatedAt = checkedAt
	missingHostKeyErr := ""
	missingMarkerErr := ""
	if runErr != nil || exitCode != 0 {
		cur.Summary.Status = StatusError
		if combined == "" && runErr != nil {
			combined = sanitizeSecrets(runErr.Error(), rec.PrivateKeyPEM, rec.Passphrase)
		}
		combined = truncateRunesUTF8(combined, 300)
		cur.Summary.LastError = combined
	} else if !strings.Contains(string(stdout), "__GRAFT_SSH_OK__") {
		missingMarkerErr = "ssh handshake succeeded without expected __GRAFT_SSH_OK__ probe marker"
		cur.Summary.Status = StatusError
		cur.Summary.LastError = missingMarkerErr
	} else {
		infoLines := parseSSHVerifyHostInfo(string(stdout))
		if infoLines != "" {
			cur.Summary.HostInfo = infoLines
		}
		if pinnedKey != "" && (cur.HostKey == "" || cur.HostKey == origHostKey) {
			cur.HostKey = pinnedKey
			cur.Summary.HasHostKey = true
			cur.Summary.HostKeyFingerprint = hostKeyFingerprint(pinnedKey)
		}
		if cur.HostKey == "" {
			missingHostKeyErr = "ssh handshake succeeded but no valid host key was captured to pin"
			cur.Summary.Status = StatusError
			cur.Summary.LastError = missingHostKeyErr
		} else {
			cur.Summary.Status = StatusVerified
			cur.Summary.LastError = ""
		}
	}
	s.sshTargets[cur.Summary.ID] = cur
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.sshTargets = prev
		return SSHVerifyResult{}, saveErr
	}

	res := SSHVerifyResult{
		Target:        cloneSSHSummary(cur.Summary),
		HostInfo:      cur.Summary.HostInfo,
		PinnedHostKey: pinnedNew,
		CheckedAt:     checkedAt,
	}
	if runErr != nil || exitCode != 0 {
		if runErr != nil {
			return res, fmt.Errorf("verify ssh target (%s): %w", cur.Summary.LastError, runErr)
		}
		return res, fmt.Errorf("verify ssh target (exit %d): %s", exitCode, cur.Summary.LastError)
	}
	if missingMarkerErr != "" {
		return res, fmt.Errorf("verify ssh target: %s", missingMarkerErr)
	}
	if missingHostKeyErr != "" {
		return res, fmt.Errorf("verify ssh target: %s", missingHostKeyErr)
	}
	return res, nil
}

// ValidateSSHExec checks target resolution, host allowlist, and command allowlist before syncing/executing.
func (s *Store) ValidateSSHExec(targetID string, argv []string) (SSHTargetSummary, error) {
	rec, err := s.resolveSSHTargetRecord(targetID)
	if err != nil {
		return SSHTargetSummary{}, err
	}
	if err := ValidateRemoteCommandArgv(argv, rec.Summary.AllowedCommands); err != nil {
		return SSHTargetSummary{}, err
	}
	return cloneSSHSummary(rec.Summary), nil
}

// TryLockSSHTargetWS acquires a non-blocking exclusive lock on (targetID, wsID) and marks targetID in-flight.
func (s *Store) TryLockSSHTargetWS(targetID, wsID string) (func(), bool) {
	if s == nil {
		return func() {}, true
	}
	rec, err := s.resolveSSHTargetRecord(targetID)
	if err != nil {
		return func() {}, true
	}
	unlock, _, ok := s.tryLockSSHTargetWSRecord(rec.Summary.ID, wsID)
	return unlock, ok
}

func (s *Store) tryLockSSHTargetWSRecord(targetID, wsID string) (func(), sshTargetRecord, bool) {
	s.mu.Lock()
	rec, ok := s.sshTargets[targetID]
	if !ok {
		s.mu.Unlock()
		return nil, sshTargetRecord{}, false
	}
	key := targetID + "\x00" + wsID
	if s.sshBusyTargetWS[key] {
		s.mu.Unlock()
		return nil, sshTargetRecord{}, false
	}
	if s.sshBusyTargetWS == nil {
		s.sshBusyTargetWS = make(map[string]bool)
	}
	if s.sshTargetInFlight == nil {
		s.sshTargetInFlight = make(map[string]int)
	}
	s.sshBusyTargetWS[key] = true
	s.sshTargetInFlight[targetID]++
	s.mu.Unlock()

	var once sync.Once
	unlock := func() {
		once.Do(func() {
			s.mu.Lock()
			delete(s.sshBusyTargetWS, key)
			if s.sshTargetInFlight[targetID] > 1 {
				s.sshTargetInFlight[targetID]--
			} else {
				delete(s.sshTargetInFlight, targetID)
			}
			s.mu.Unlock()
		})
	}
	return unlock, rec, true
}

func (s *Store) pinSSHTargetInFlight(targetID string) (func(), sshTargetRecord, error) {
	s.mu.Lock()
	rec, ok := s.sshTargets[targetID]
	if !ok {
		s.mu.Unlock()
		return nil, sshTargetRecord{}, fmt.Errorf("%w: ssh target %q", ErrNotFound, targetID)
	}
	if s.sshTargetInFlight == nil {
		s.sshTargetInFlight = make(map[string]int)
	}
	s.sshTargetInFlight[targetID]++
	s.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			s.mu.Lock()
			if s.sshTargetInFlight[targetID] > 1 {
				s.sshTargetInFlight[targetID]--
			} else {
				delete(s.sshTargetInFlight, targetID)
			}
			s.mu.Unlock()
		})
	}
	return release, rec, nil
}

// SyncWorkspaceToSSH packages sanitized workspace sources and unpacks them into an isolated remote directory.
func (s *Store) SyncWorkspaceToSSH(ctx context.Context, targetID, wsID string, sources []SyncSource, multiRepoLayout bool) (string, SyncManifest, error) {
	if !wsSegSafePattern.MatchString(wsID) {
		return "", SyncManifest{}, fmt.Errorf("%w: invalid workspace id %q for remote sync", ErrInvalidInput, wsID)
	}
	rec, err := s.resolveSSHTargetRecord(targetID)
	if err != nil {
		return "", SyncManifest{}, err
	}
	return s.syncWorkspaceToSSHRecord(ctx, rec, wsID, sources, multiRepoLayout)
}

func (s *Store) syncWorkspaceToSSHRecord(ctx context.Context, rec sshTargetRecord, wsID string, sources []SyncSource, multiRepoLayout bool) (string, SyncManifest, error) {
	sshBin := s.SSHBinary()
	if sshBin == "" {
		return "", SyncManifest{}, fmt.Errorf("%w: ssh binary not found on host", ErrUnavailable)
	}

	if mkErr := os.MkdirAll(s.tmpDir, 0o700); mkErr != nil {
		return "", SyncManifest{}, mkErr
	}
	archiveFile, err := os.CreateTemp(s.tmpDir, "graft-ssh-sync-*.tar.gz")
	if err != nil {
		return "", SyncManifest{}, err
	}
	archivePath := archiveFile.Name()
	_ = archiveFile.Close()
	defer func() { _ = os.Remove(archivePath) }()

	manifest, err := s.buildArchiveLocked(ctx, archivePath, sources, multiRepoLayout)
	if err != nil {
		return "", SyncManifest{}, err
	}

	remoteDir := RemoteWorkspaceDir(rec.Summary, wsID)
	remoteCmd, cmdErr := buildRemoteSyncCommand(rec.Summary.OS, rec.Summary.WorkRoot, remoteDir)
	if cmdErr != nil {
		return "", SyncManifest{}, cmdErr
	}

	if rec.HostKey == "" {
		return "", SyncManifest{}, fmt.Errorf("%w: ssh target %q host key is not pinned; verify target in Console -> SSH & Colab or configure host_key first", ErrForbidden, rec.Summary.ID)
	}
	_, connectIP, hostErr := s.resolveAndValidateSSHHost(ctx, rec.Summary.Host)
	if hostErr != nil {
		return "", SyncManifest{}, hostErr
	}
	args, env, cleanup, err := s.prepareSSHInvocation(rec, false, "", connectIP)
	if err != nil {
		return "", SyncManifest{}, err
	}
	defer cleanup()

	fullArgs := append(slices.Clone(args), rec.Summary.User+"@"+rec.Summary.Host, remoteCmd)
	var stdout, stderr []byte
	var exitCode int
	var runErr error
	if s.customRunner {
		archiveBytes, readErr := os.ReadFile(archivePath)
		if readErr != nil {
			return "", SyncManifest{}, readErr
		}
		stdout, stderr, exitCode, runErr = s.runner(ctx, env, archiveBytes, sshBin, fullArgs...)
	} else {
		f, openErr := os.Open(archivePath)
		if openErr != nil {
			return "", SyncManifest{}, openErr
		}
		stdout, stderr, exitCode, runErr = defaultExecStreamRunner(ctx, env, f, sshBin, fullArgs...)
		_ = f.Close()
	}
	if runErr != nil || exitCode != 0 {
		msg := sanitizeSecrets(strings.TrimSpace(string(stdout)+"\n"+string(stderr)), rec.PrivateKeyPEM, rec.Passphrase)
		if msg == "" && runErr != nil {
			msg = sanitizeSecrets(runErr.Error(), rec.PrivateKeyPEM, rec.Passphrase)
		}
		if runErr != nil {
			return "", SyncManifest{}, fmt.Errorf("ssh sync failed (exit %d): %s: %w", exitCode, msg, runErr)
		}
		return "", SyncManifest{}, fmt.Errorf("ssh sync failed (exit %d): %s", exitCode, msg)
	}
	return remoteDir, manifest, nil
}

// PrepareSSHExecCmd prepares an os/exec.Cmd ready for streaming execution (used with Executor task buffers).
func (s *Store) PrepareSSHExecCmd(ctx context.Context, targetID, wsID, subdir string, multiRepoPrimary string, argv []string) (*exec.Cmd, func(), error) {
	if !wsSegSafePattern.MatchString(wsID) {
		return nil, nil, fmt.Errorf("%w: invalid workspace id %q", ErrInvalidInput, wsID)
	}
	rec, err := s.resolveSSHTargetRecord(targetID)
	if err != nil {
		return nil, nil, err
	}
	return s.prepareSSHExecCmdRecord(ctx, rec, wsID, subdir, multiRepoPrimary, argv)
}

func (s *Store) prepareSSHExecCmdRecord(ctx context.Context, rec sshTargetRecord, wsID, subdir string, multiRepoPrimary string, argv []string) (*exec.Cmd, func(), error) {
	if err := ValidateRemoteCommandArgv(argv, rec.Summary.AllowedCommands); err != nil {
		return nil, nil, err
	}
	sshBin := s.SSHBinary()
	if sshBin == "" {
		return nil, nil, fmt.Errorf("%w: ssh binary not found on host", ErrUnavailable)
	}

	remoteDir := RemoteWorkspaceDir(rec.Summary, wsID)
	workCwd, err := resolveRemoteSubdir(rec.Summary.OS, remoteDir, multiRepoPrimary, subdir)
	if err != nil {
		return nil, nil, err
	}

	if rec.HostKey == "" {
		return nil, nil, fmt.Errorf("%w: ssh target %q host key is not pinned; verify target in Console -> SSH & Colab or configure host_key first", ErrForbidden, rec.Summary.ID)
	}
	_, connectIP, hostErr := s.resolveAndValidateSSHHost(ctx, rec.Summary.Host)
	if hostErr != nil {
		return nil, nil, hostErr
	}
	remoteCmd := buildRemoteSSHExecString(rec.Summary.OS, workCwd, argv)
	args, env, cleanup, err := s.prepareSSHInvocation(rec, false, "", connectIP)
	if err != nil {
		return nil, nil, err
	}

	fullArgs := append(slices.Clone(args), rec.Summary.User+"@"+rec.Summary.Host, remoteCmd)
	cmd := exec.CommandContext(ctx, sshBin, fullArgs...)
	cmd.Env = env
	return cmd, cleanup, nil
}

// runSSHScriptToWriter executes a server-generated POSIX script on rec while streaming stdout to out.
// Reuses strict HostKey verification, DNS IP pinning, askpass handling, and secret redaction.
func (s *Store) runSSHScriptToWriter(ctx context.Context, rec sshTargetRecord, script string, stdin io.Reader, out io.Writer) (stderr []byte, exitCode int, err error) {
	sshBin := s.SSHBinary()
	if sshBin == "" {
		return nil, -1, fmt.Errorf("%w: ssh binary not found on host", ErrUnavailable)
	}
	if rec.HostKey == "" {
		return nil, -1, fmt.Errorf("%w: ssh target %q host key is not pinned; verify target in Console -> SSH & Colab or configure host_key first", ErrForbidden, rec.Summary.ID)
	}
	_, connectIP, hostErr := s.resolveAndValidateSSHHost(ctx, rec.Summary.Host)
	if hostErr != nil {
		return nil, -1, hostErr
	}
	args, env, cleanup, prepErr := s.prepareSSHInvocation(rec, false, "", connectIP)
	if prepErr != nil {
		return nil, -1, prepErr
	}
	defer cleanup()

	fullArgs := append(slices.Clone(args), rec.Summary.User+"@"+rec.Summary.Host, script)
	if s.customRunner {
		var stdinBytes []byte
		if stdin != nil {
			var readErr error
			stdinBytes, readErr = io.ReadAll(io.LimitReader(stdin, maxSingleArtifactBytes+1))
			if readErr != nil {
				return nil, -1, readErr
			}
			if int64(len(stdinBytes)) > maxSingleArtifactBytes {
				return nil, -1, fmt.Errorf("%w: ssh script stdin exceeds %d byte limit", ErrQuotaExceeded, maxSingleArtifactBytes)
			}
		}
		var stdout []byte
		stdout, stderr, exitCode, err = s.runner(ctx, env, stdinBytes, sshBin, fullArgs...)
		if out != nil && len(stdout) > 0 {
			if _, wErr := out.Write(stdout); wErr != nil && err == nil {
				err = wErr
			}
		}
		return stderr, exitCode, err
	}

	cmd := exec.CommandContext(ctx, sshBin, fullArgs...)
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = stdin
	}
	var errBuf limitedBuffer
	errBuf.max = 1 << 20
	cmd.Stdout = out
	cmd.Stderr = &errBuf
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	err = cmd.Run()
	return errBuf.Bytes(), extractExitCode(err), err
}

func (s *Store) runSSHFileInput(ctx context.Context, rec sshTargetRecord, script, inputPath string) (stdout, stderr []byte, exitCode int, err error) {
	f, openErr := openReadFileNoFollow(inputPath)
	if openErr != nil {
		return nil, nil, -1, openErr
	}
	defer func() { _ = f.Close() }()
	info, statErr := f.Stat()
	if statErr != nil {
		return nil, nil, -1, statErr
	}
	if !info.Mode().IsRegular() {
		return nil, nil, -1, fmt.Errorf("%w: input archive is not a regular file", ErrInvalidInput)
	}
	var outBuf limitedBuffer
	outBuf.max = 2 << 20
	stderr, exitCode, err = s.runSSHScriptToWriter(ctx, rec, script, f, &outBuf)
	return outBuf.Bytes(), stderr, exitCode, err
}

// RemoteWorkspaceDir returns the isolated target staging directory for workspace wsID.
func RemoteWorkspaceDir(target SSHTargetSummary, wsID string) string {
	if target.OS == "windows" {
		return strings.TrimRight(target.WorkRoot, `\/`) + `\` + wsID
	}
	return strings.TrimRight(target.WorkRoot, "/") + "/" + wsID
}

// buildRemoteSyncCommand generates an atomic stage-and-swap unpack command so files deleted
// locally never linger in the remote workspace directory, while preserving the old workspace
// if streaming tar extraction fails mid-transfer.
func buildRemoteSyncCommand(osName, workRoot, remoteDir string) (string, error) {
	if osName == "windows" {
		cleanRoot := strings.TrimRight(strings.TrimSpace(workRoot), `\/`)
		cleanDst := strings.TrimRight(strings.TrimSpace(remoteDir), `\/`)
		if cleanRoot == "" || cleanDst == "" || cleanDst == cleanRoot || !strings.HasPrefix(cleanDst, cleanRoot+`\`) {
			return "", fmt.Errorf("%w: unsafe remote sync path %q under %q", ErrInvalidInput, remoteDir, workRoot)
		}
		psScript := fmt.Sprintf(
			"$parent = %s; $dst = %s; $stage = $dst + '.graft-stage-' + $PID; $old = $dst + '.graft-old-' + $PID; "+
				"New-Item -ItemType Directory -Force -Path $parent -ErrorAction Stop | Out-Null; "+
				"if (Test-Path -LiteralPath $stage) { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction Stop }; "+
				"if (Test-Path -LiteralPath $old) { Remove-Item -Recurse -Force -LiteralPath $old -ErrorAction Stop }; "+
				"New-Item -ItemType Directory -Force -Path $stage -ErrorAction Stop | Out-Null; "+
				"$global:LASTEXITCODE = $null; "+
				"tar -xzf - -C $stage; "+
				"if ($null -eq $LASTEXITCODE -or $LASTEXITCODE -ne 0) { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue; if ($null -eq $LASTEXITCODE) { exit 1 } else { exit $LASTEXITCODE } }; "+
				"$hadOld = Test-Path -LiteralPath $dst; "+
				"if ($hadOld) { try { Move-Item -LiteralPath $dst -Destination $old -ErrorAction Stop } catch { Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue; throw } }; "+
				"try { Move-Item -LiteralPath $stage -Destination $dst -ErrorAction Stop } "+
				"catch { if ($hadOld -and (Test-Path -LiteralPath $old)) { Move-Item -LiteralPath $old -Destination $dst -ErrorAction SilentlyContinue }; Remove-Item -Recurse -Force -LiteralPath $stage -ErrorAction SilentlyContinue; throw }; "+
				"if ($hadOld -and (Test-Path -LiteralPath $old)) { Remove-Item -Recurse -Force -LiteralPath $old -ErrorAction SilentlyContinue }",
			pwshSingleQuote(cleanRoot),
			pwshSingleQuote(cleanDst),
		)
		return encodePowerShellCommand(psScript), nil
	}

	cleanRoot := strings.TrimRight(strings.TrimSpace(workRoot), "/")
	cleanDst := strings.TrimRight(strings.TrimSpace(remoteDir), "/")
	if cleanRoot == "" || cleanRoot == "/" || cleanDst == "" || cleanDst == "/" || cleanDst == cleanRoot || !strings.HasPrefix(cleanDst, cleanRoot+"/") {
		return "", fmt.Errorf("%w: unsafe remote sync path %q under %q", ErrInvalidInput, remoteDir, workRoot)
	}
	return fmt.Sprintf(
		"stage=%s\"$$\" && old=%s\"$$\" && mkdir -p %s && rm -rf \"$stage\" \"$old\" && mkdir -p \"$stage\" && (tar -xzf - -C \"$stage\" || { rm -rf \"$stage\"; exit 1; }) && had_old=0 && { if [ -e %s ] || [ -L %s ]; then mv %s \"$old\" && had_old=1; fi; } && (mv \"$stage\" %s || { if [ \"$had_old\" = 1 ] && { [ -e \"$old\" ] || [ -L \"$old\" ]; }; then mv \"$old\" %s; fi; rm -rf \"$stage\"; exit 1; }) && rm -rf \"$old\"",
		posixShellQuote(cleanDst+".graft-stage."),
		posixShellQuote(cleanDst+".graft-old."),
		posixShellQuote(cleanRoot),
		posixShellQuote(cleanDst),
		posixShellQuote(cleanDst),
		posixShellQuote(cleanDst),
		posixShellQuote(cleanDst),
		posixShellQuote(cleanDst),
	), nil
}

func resolveRemoteSubdir(osName, remoteDir, multiRepoPrimary, subdir string) (string, error) {
	base := remoteDir
	if cleanPrimary := strings.Trim(strings.TrimSpace(multiRepoPrimary), `/\`); cleanPrimary != "" {
		if strings.ContainsAny(cleanPrimary, `/\`) || strings.ContainsAny(cleanPrimary, "\r\n\x00") || cleanPrimary == "." || cleanPrimary == ".." {
			return "", fmt.Errorf("%w: invalid primary repo segment %q", ErrInvalidInput, multiRepoPrimary)
		}
		if osName == "windows" {
			base = base + `\` + cleanPrimary
		} else {
			base = base + "/" + cleanPrimary
		}
	}
	trimmed := strings.TrimSpace(subdir)
	if trimmed == "" || trimmed == "." {
		return base, nil
	}
	if strings.ContainsAny(trimmed, "\r\n\x00") ||
		strings.HasPrefix(trimmed, "/") ||
		strings.HasPrefix(trimmed, `\`) ||
		(osName == "windows" && len(trimmed) >= 2 && trimmed[1] == ':') {
		return "", fmt.Errorf("%w: invalid relative subdir %q", ErrInvalidInput, subdir)
	}
	normalized := trimmed
	if osName == "windows" {
		// On Linux hosts filepath.ToSlash does not convert '\'; normalize explicitly before path.Clean.
		normalized = strings.ReplaceAll(normalized, `\`, "/")
	} else {
		normalized = filepath.ToSlash(normalized)
	}
	cleanRel := path.Clean(normalized)
	if path.IsAbs(cleanRel) || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", fmt.Errorf("%w: invalid relative subdir %q", ErrInvalidInput, subdir)
	}
	if cleanRel == "." {
		return base, nil
	}
	if osName == "windows" {
		return base + `\` + strings.ReplaceAll(cleanRel, "/", `\`), nil
	}
	return base + "/" + cleanRel, nil
}

func buildRemoteSSHExecString(osName, cwd string, argv []string) string {
	if osName == "windows" {
		quoted := make([]string, 0, len(argv))
		for _, a := range argv {
			quoted = append(quoted, pwshSingleQuote(a))
		}
		var ps strings.Builder
		fmt.Fprintf(&ps, "try { Set-Location -LiteralPath %s -ErrorAction Stop; $global:LASTEXITCODE = $null; & %s", pwshSingleQuote(cwd), quoted[0])
		for _, arg := range quoted[1:] {
			ps.WriteByte(' ')
			ps.WriteString(arg)
		}
		ps.WriteString("; if ($null -eq $LASTEXITCODE) { if ($?) { exit 0 } else { exit 1 } }; exit $LASTEXITCODE } catch { Write-Error $_; exit 1 }")
		return encodePowerShellCommand(ps.String())
	}
	quoted := make([]string, 0, len(argv))
	for _, a := range argv {
		quoted = append(quoted, posixShellQuote(a))
	}
	return fmt.Sprintf("cd %s && exec %s", posixShellQuote(cwd), strings.Join(quoted, " "))
}

func posixShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func pwshSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func encodePowerShellCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v & 0xff)
		raw[i*2+1] = byte(v >> 8)
	}
	return "powershell -NoProfile -NonInteractive -EncodedCommand " + base64.StdEncoding.EncodeToString(raw)
}

func (s *Store) resolveSSHTargetRecord(targetID string) (sshTargetRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleanID := strings.TrimSpace(targetID)
	if cleanID != "" {
		if !targetIDPattern.MatchString(cleanID) {
			return sshTargetRecord{}, fmt.Errorf("%w: invalid ssh target id %q", ErrInvalidInput, targetID)
		}
		rec, ok := s.sshTargets[cleanID]
		if !ok {
			return sshTargetRecord{}, fmt.Errorf("%w: ssh target %q", ErrNotFound, cleanID)
		}
		return rec, nil
	}
	if len(s.sshTargets) == 0 {
		return sshTargetRecord{}, fmt.Errorf("%w: no SSH targets configured; ask an operator to add one in Console SSH & Colab", ErrNotFound)
	}
	var defaults []sshTargetRecord
	var all []sshTargetRecord
	for _, rec := range s.sshTargets {
		all = append(all, rec)
		if rec.Summary.IsDefault {
			defaults = append(defaults, rec)
		}
	}
	if len(defaults) == 1 {
		return defaults[0], nil
	}
	if len(all) == 1 {
		return all[0], nil
	}
	return sshTargetRecord{}, fmt.Errorf("%w: multiple SSH targets configured; specify target_id explicitly", ErrInvalidInput)
}

func (s *Store) prepareSSHInvocation(rec sshTargetRecord, allowAcceptNew bool, knownHostsOverride, connectIP string) ([]string, []string, func(), error) {
	if err := os.MkdirAll(s.tmpDir, 0o700); err != nil {
		return nil, nil, nil, fmt.Errorf("mkdir ssh tmp dir: %w", err)
	}
	var tempFiles []string
	cleanup := func() {
		for _, p := range tempFiles {
			_ = os.Remove(p)
		}
	}

	keyFile, err := os.CreateTemp(s.tmpDir, ".graft-sshkey-*")
	if err != nil {
		return nil, nil, nil, err
	}
	keyPath := keyFile.Name()
	tempFiles = append(tempFiles, keyPath)
	if _, wErr := keyFile.WriteString(rec.PrivateKeyPEM); wErr != nil {
		_ = keyFile.Close()
		cleanup()
		return nil, nil, nil, wErr
	}
	if cErr := keyFile.Close(); cErr != nil {
		cleanup()
		return nil, nil, nil, cErr
	}
	if chErr := os.Chmod(keyPath, 0o600); chErr != nil {
		cleanup()
		return nil, nil, nil, chErr
	}

	khPath := knownHostsOverride
	strictMode := "yes"
	if khPath == "" && rec.HostKey != "" {
		khFile, khErr := os.CreateTemp(s.tmpDir, ".graft-kh-*")
		if khErr != nil {
			cleanup()
			return nil, nil, nil, khErr
		}
		khPath = khFile.Name()
		tempFiles = append(tempFiles, khPath)
		if _, wErr := khFile.WriteString(rec.HostKey + "\n"); wErr != nil {
			_ = khFile.Close()
			cleanup()
			return nil, nil, nil, wErr
		}
		if cErr := khFile.Close(); cErr != nil {
			cleanup()
			return nil, nil, nil, cErr
		}
		if chErr := os.Chmod(khPath, 0o600); chErr != nil {
			cleanup()
			return nil, nil, nil, chErr
		}
	} else if khPath == "" {
		if err := os.MkdirAll(filepath.Dir(s.knownHostsPath), 0o700); err != nil {
			cleanup()
			return nil, nil, nil, err
		}
		if f, err := os.OpenFile(s.knownHostsPath, os.O_CREATE|os.O_RDWR, 0o600); err == nil {
			_ = f.Close()
		}
		khPath = s.knownHostsPath
		if allowAcceptNew {
			strictMode = "accept-new"
		}
	} else if allowAcceptNew {
		strictMode = "accept-new"
	}

	env := sanitizedSubprocessEnv()
	batchMode := "yes"
	if rec.Passphrase != "" {
		var askPath string
		if runtime.GOOS == "windows" {
			// Write the passphrase verbatim to a 0600 temp file and emit a .cmd helper that
			// prints it via `type`, avoiding POSIX #!/bin/sh failures and cmd.exe escaping issues.
			passFile, passErr := os.CreateTemp(s.tmpDir, ".graft-pass-*")
			if passErr != nil {
				cleanup()
				return nil, nil, nil, passErr
			}
			passPath := passFile.Name()
			tempFiles = append(tempFiles, passPath)
			if _, wErr := passFile.WriteString(rec.Passphrase + "\r\n"); wErr != nil {
				_ = passFile.Close()
				cleanup()
				return nil, nil, nil, wErr
			}
			if cErr := passFile.Close(); cErr != nil {
				cleanup()
				return nil, nil, nil, cErr
			}
			_ = os.Chmod(passPath, 0o600)

			askFile, askErr := os.CreateTemp(s.tmpDir, ".graft-askpass-*.cmd")
			if askErr != nil {
				cleanup()
				return nil, nil, nil, askErr
			}
			askPath = askFile.Name()
			tempFiles = append(tempFiles, askPath)
			script := fmt.Sprintf("@echo off\r\ntype %q\r\n", passPath)
			if _, wErr := askFile.WriteString(script); wErr != nil {
				_ = askFile.Close()
				cleanup()
				return nil, nil, nil, wErr
			}
			if cErr := askFile.Close(); cErr != nil {
				cleanup()
				return nil, nil, nil, cErr
			}
			_ = os.Chmod(askPath, 0o700) //nolint:gosec // SSH_ASKPASS helper script requires owner-only execute permission (0700)
		} else {
			askFile, askErr := os.CreateTemp(s.tmpDir, ".graft-askpass-*")
			if askErr != nil {
				cleanup()
				return nil, nil, nil, askErr
			}
			askPath = askFile.Name()
			tempFiles = append(tempFiles, askPath)
			script := fmt.Sprintf("#!/bin/sh\nprintf '%%s\\n' %s\n", posixShellQuote(rec.Passphrase))
			if _, wErr := askFile.WriteString(script); wErr != nil {
				_ = askFile.Close()
				cleanup()
				return nil, nil, nil, wErr
			}
			if cErr := askFile.Close(); cErr != nil {
				cleanup()
				return nil, nil, nil, cErr
			}
			if chErr := os.Chmod(askPath, 0o700); chErr != nil { //nolint:gosec // SSH_ASKPASS helper script requires owner-only execute permission (0700)
				cleanup()
				return nil, nil, nil, chErr
			}
		}
		batchMode = "no"
		env = append(env,
			"SSH_ASKPASS="+askPath,
			"SSH_ASKPASS_REQUIRE=force",
			"DISPLAY=graft:0",
		)
	}

	args := []string{
		"-F", "/dev/null",
		"-o", "BatchMode=" + batchMode,
		"-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=" + strictMode,
		"-o", "UserKnownHostsFile=" + khPath,
		"-o", "ConnectTimeout=15",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		"-p", strconv.Itoa(rec.Summary.Port),
		"-i", keyPath,
	}
	if connectIP != "" {
		// Pin the TCP dial target to the validated IP while preserving HostKeyAlias for known_hosts verification.
		args = append(args,
			"-o", "HostName="+connectIP,
			"-o", "HostKeyAlias="+rec.Summary.Host,
		)
	}
	return args, env, cleanup, nil
}

func parseSSHVerifyHostInfo(stdout string) string {
	var lines []string
	seenMarker := false
	for _, raw := range strings.Split(stdout, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if line == "__GRAFT_SSH_OK__" {
			seenMarker = true
			continue
		}
		if seenMarker {
			lines = append(lines, line)
		}
	}
	return strings.Join(lines, " · ")
}

func sanitizeSecrets(msg string, secrets ...string) string {
	out := msg
	for _, sec := range secrets {
		for _, variant := range expandSecretVariants(sec) {
			out = strings.ReplaceAll(out, variant, "***")
		}
	}
	return out
}

func expandSecretVariants(sec string) []string {
	if strings.TrimSpace(sec) == "" {
		return nil
	}
	candidates := []string{sec}
	trimmed := strings.TrimSpace(sec)
	if trimmed != sec {
		candidates = append(candidates, trimmed)
	}
	noTrail := strings.TrimSuffix(sec, "\n")
	if noTrail != sec && noTrail != trimmed && noTrail != "" {
		candidates = append(candidates, noTrail)
	}
	if strings.Contains(trimmed, "\n") {
		candidates = append(candidates,
			strings.ReplaceAll(trimmed, "\n", `\n`),
			strings.ReplaceAll(trimmed, "\n", " "),
		)
	}
	return candidates
}

func cloneSSHTargetsMap(src map[string]sshTargetRecord) map[string]sshTargetRecord {
	out := make(map[string]sshTargetRecord, len(src))
	for k, v := range src {
		v.Summary = cloneSSHSummary(v.Summary)
		out[k] = v
	}
	return out
}

// SanitizeByteError strips secrets from captured command bytes without allocating on empty secrets.
func SanitizeByteError(raw []byte, secrets ...string) string {
	if len(raw) == 0 {
		return ""
	}
	return string(bytes.TrimSpace([]byte(sanitizeSecrets(string(raw), secrets...))))
}
