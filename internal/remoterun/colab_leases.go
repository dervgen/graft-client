package remoterun

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ApplyColabLease allocates a new Google Colab runtime lease across enrolled accounts with quota failover.
func (s *Store) ApplyColabLease(ctx context.Context, in ApplyColabInput) (ColabLease, error) {
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return ColabLease{}, fmt.Errorf("%w: google-colab-cli (colab) binary not found on host", ErrUnavailable)
	}

	primaryTier, err := NormalizeColabAccelerator(in.Accelerator)
	if err != nil {
		return ColabLease{}, err
	}
	tiers := []string{primaryTier}
	for _, rawFB := range in.FallbackGPUs {
		fb, fbErr := NormalizeColabAccelerator(rawFB)
		if fbErr != nil {
			return ColabLease{}, fbErr
		}
		if !slices.Contains(tiers, fb) {
			tiers = append(tiers, fb)
		}
	}
	for _, tier := range tiers {
		if IsExpensiveColabGPU(tier) && !in.Confirm {
			return ColabLease{}, fmt.Errorf("%w: accelerator %q uses higher Compute Units; re-run with confirm=true after verifying budget", ErrConfirmRequired, tier)
		}
	}

	ttl, err := parseColabDurationBounded(in.TTL, DefaultColabTTL, s.maxColabTTL, "ttl")
	if err != nil {
		return ColabLease{}, err
	}
	idleTTL, err := parseColabDurationBounded(in.IdleTTL, s.defaultColabIdleTTL, ttl, "idle_ttl")
	if err != nil {
		return ColabLease{}, err
	}

	candidates, err := s.selectCandidateColabAccounts(in.AccountID)
	if err != nil {
		return ColabLease{}, err
	}

	var attemptsErr []string
	skipAccount := make(map[string]bool)
	skipAccountModel := make(map[string]bool)
	for _, tier := range tiers {
		baseModel := ColabGPUBaseModel(tier)
		for _, rec := range candidates {
			if err := ctx.Err(); err != nil {
				return ColabLease{}, err
			}
			if skipAccount[rec.Summary.ID] || skipAccountModel[rec.Summary.ID+":"+baseModel] {
				continue
			}
			if !slices.Contains(rec.Summary.AllowedGPUs, tier) {
				continue
			}
			lease, allocated, attemptErr, quotaHit, skipAcc, fatalErr := s.tryAllocateColabOnAccount(ctx, colabBin, rec, tier, baseModel, in, ttl, idleTTL)
			if fatalErr != nil {
				return ColabLease{}, fatalErr
			}
			if allocated {
				return lease, nil
			}
			if quotaHit {
				skipAccountModel[rec.Summary.ID+":"+baseModel] = true
			}
			if skipAcc {
				skipAccount[rec.Summary.ID] = true
			}
			if attemptErr != "" {
				attemptsErr = append(attemptsErr, attemptErr)
			}
		}
	}

	return ColabLease{}, fmt.Errorf("%w: unable to allocate Colab runtime (%s)", ErrQuotaExceeded, strings.Join(attemptsErr, "; "))
}

// tryAllocateColabOnAccount holds the account mutex across probe, quota/CU check, and `colab new`
// so concurrent allocations on the same account cannot overshoot limits or double-count sessions.
// Every lock, temp credential file, and in-flight counter is released via defer.
func (s *Store) tryAllocateColabOnAccount(
	ctx context.Context,
	colabBin string,
	rec colabAccountRecord,
	tier, baseModel string,
	in ApplyColabInput,
	ttl, idleTTL time.Duration,
) (lease ColabLease, allocated bool, attemptErr string, quotaHit bool, skipAcc bool, fatalErr error) {
	releaseAcc := s.acquireColabAccountMutex(rec.Summary.Alias)
	defer releaseAcc()

	s.mu.Lock()
	fresh, exists := s.colabAccounts[rec.Summary.ID]
	if !exists {
		s.mu.Unlock()
		return ColabLease{}, false, fmt.Sprintf("%s/%s: account deleted during allocation", rec.Summary.Alias, tier), false, true, nil
	}
	rec = fresh
	if !slices.Contains(rec.Summary.AllowedGPUs, tier) {
		s.mu.Unlock()
		return ColabLease{}, false, fmt.Sprintf("%s/%s: accelerator disallowed after account update", rec.Summary.Alias, tier), true, false, nil
	}
	s.colabInFlightByAcc[rec.Summary.ID]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if n := s.colabInFlightByAcc[rec.Summary.ID] - 1; n <= 0 {
			delete(s.colabInFlightByAcc, rec.Summary.ID)
		} else {
			s.colabInFlightByAcc[rec.Summary.ID] = n
		}
		s.mu.Unlock()
	}()

	env, prefixArgs, cleanup, pErr := s.prepareColabCLI(rec)
	if pErr != nil {
		return ColabLease{}, false, fmt.Sprintf("%s/%s: %v", rec.Summary.Alias, tier, pErr), false, true, nil
	}
	defer cleanup()

	sOut, sErrOut, sRC, sErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, append(slices.Clone(prefixArgs), "sessions")...)
	if sErr != nil || sRC != 0 {
		msg := sanitizeSecrets(strings.TrimSpace(string(sOut)+"\n"+string(sErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)
		if msg == "" && sErr != nil {
			msg = sanitizeSecrets(sErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
		}
		if ctx.Err() != nil {
			return ColabLease{}, false, "", false, false, ctx.Err()
		}
		return ColabLease{}, false, fmt.Sprintf("%s probe: %s", rec.Summary.Alias, msg), false, true, nil
	}
	sessions, reliable := parseColabSessionsVerified(string(sOut))
	if !reliable {
		return ColabLease{}, false, fmt.Sprintf("%s: unable to parse colab sessions output (fail-closed)", rec.Summary.Alias), false, true, nil
	}
	totalCount := len(sessions)
	gpuCounts := make(map[string]int)
	for _, ps := range sessions {
		gpuCounts[ps.BaseModel]++
	}
	var cuBalance *float64
	uOut, _, uRC, uErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, append(slices.Clone(prefixArgs), "usage")...)
	if uErr == nil && uRC == 0 {
		cuBalance = ParseColabUsageCU(string(uOut))
	}
	if rec.Summary.MinCUReserve > 0 && cuBalance == nil {
		if ctx.Err() != nil {
			return ColabLease{}, false, "", false, false, ctx.Err()
		}
		return ColabLease{}, false, fmt.Sprintf("%s: unable to verify CU balance against min_cu_reserve %.2f (fail-closed)", rec.Summary.Alias, rec.Summary.MinCUReserve), false, true, nil
	}
	if cuBalance != nil && *cuBalance < rec.Summary.MinCUReserve {
		return ColabLease{}, false, fmt.Sprintf("%s: low CU balance %.2f < %.2f", rec.Summary.Alias, *cuBalance, rec.Summary.MinCUReserve), false, true, nil
	}
	if totalCount >= rec.Summary.MaxTotalSessions || gpuCounts[baseModel]+gpuCounts["UNKNOWN"] >= rec.Summary.MaxSameGPU {
		return ColabLease{}, false, fmt.Sprintf("%s/%s: session limit reached", rec.Summary.Alias, tier), true, false, nil
	}

	leaseID, idErr := randomHexID("cl_")
	if idErr != nil {
		return ColabLease{}, false, "", false, false, idErr
	}
	sessionName := "graft-" + rec.Summary.Alias + "-" + leaseID[3:9]
	newArgs := []string{"new", "-s", sessionName}
	switch tier {
	case "CPU":
	case "CPU --high-mem":
		newArgs = append(newArgs, "--high-mem")
	default:
		parts := strings.Fields(tier)
		newArgs = append(newArgs, "--gpu", parts[0])
		if len(parts) > 1 {
			newArgs = append(newArgs, parts[1:]...)
		}
	}

	nCtx, cancel := context.WithTimeout(ctx, 75*time.Second)
	nOut, nErrOut, nRC, nErr := s.runner(nCtx, env, nil, colabBin, append(slices.Clone(prefixArgs), newArgs...)...)
	cancel()
	combined := sanitizeSecrets(strings.TrimSpace(string(nOut)+"\n"+string(nErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)

	if nErr == nil && nRC == 0 {
		now := s.now().UTC()
		created := ColabLease{
			ID:             leaseID,
			AccountID:      rec.Summary.ID,
			AccountAlias:   rec.Summary.Alias,
			SessionName:    sessionName,
			Accelerator:    tier,
			Purpose:        sanitizeLeasePurpose(in.Purpose),
			WorkspaceID:    strings.TrimSpace(in.WorkspaceID),
			Status:         LeaseActive,
			TTLSeconds:     int64(ttl.Seconds()),
			IdleTTLSeconds: int64(idleTTL.Seconds()),
			CreatedAt:      now,
			LastActiveAt:   now,
			ExpiresAt:      now.Add(ttl),
		}
		s.mu.Lock()
		s.pruneReleasedLeasesLocked(now)
		s.colabLeases[created.ID] = created
		saveErr := s.saveLeasesLocked()
		if saveErr != nil {
			delete(s.colabLeases, created.ID)
		}
		activeCount := s.activeColabLeaseCountLocked()
		s.mu.Unlock()
		if saveErr != nil {
			stopErr := s.stopColabSessionBestEffort(context.Background(), rec, sessionName)
			if stopErr != nil {
				created.Status = LeaseError
				created.LastError = sanitizeSecrets(fmt.Sprintf("lease persist failed (%v) and compensating stop failed (%v)", saveErr, stopErr), extractColabSecretVariants(rec.CredentialsJSON)...)
				s.mu.Lock()
				s.colabLeases[created.ID] = created
				s.scheduleLeaseRetryLocked(created.ID, s.now().UTC())
				if retrySaveErr := s.saveLeasesLocked(); retrySaveErr != nil && s.logger != nil {
					s.logger.Error("failed to persist retained colab LeaseError after compensating stop failure", "lease_id", created.ID, "error", retrySaveErr)
				}
				activeCount = s.activeColabLeaseCountLocked()
				s.mu.Unlock()
				if s.logger != nil {
					s.logger.Error("colab lease persist and compensating stop both failed; retained for reaper retry", "lease_id", created.ID, "alias", created.AccountAlias, "session", created.SessionName, "error", created.LastError)
				}
				s.notifyLeaseCount(activeCount)
			}
			return ColabLease{}, false, "", false, false, saveErr
		}
		s.notifyLeaseCount(activeCount)
		return created, true, "", false, false, nil
	}

	// Best-effort cleanup of failed/timed-out allocation attempt; if stop fails, retain a LeaseError
	// so ReapExpiredLeases retries tearing down any potentially billed server-side VM.
	if stopErr := s.stopColabSessionBestEffort(context.Background(), rec, sessionName); stopErr != nil {
		now := s.now().UTC()
		failedLease := ColabLease{
			ID:             leaseID,
			AccountID:      rec.Summary.ID,
			AccountAlias:   rec.Summary.Alias,
			SessionName:    sessionName,
			Accelerator:    tier,
			Purpose:        sanitizeLeasePurpose(in.Purpose),
			WorkspaceID:    strings.TrimSpace(in.WorkspaceID),
			Status:         LeaseError,
			LastError:      sanitizeSecrets(fmt.Sprintf("colab new failed (rc=%d) and compensating stop failed (%v)", nRC, stopErr), extractColabSecretVariants(rec.CredentialsJSON)...),
			TTLSeconds:     int64(ttl.Seconds()),
			IdleTTLSeconds: int64(idleTTL.Seconds()),
			CreatedAt:      now,
			LastActiveAt:   now,
			ExpiresAt:      now.Add(ttl),
		}
		s.mu.Lock()
		s.pruneReleasedLeasesLocked(now)
		s.colabLeases[failedLease.ID] = failedLease
		s.scheduleLeaseRetryLocked(failedLease.ID, now)
		if persistErr := s.saveLeasesLocked(); persistErr != nil && s.logger != nil {
			s.logger.Error("failed to persist colab LeaseError after failed new + stop", "lease_id", failedLease.ID, "error", persistErr)
		}
		activeCount := s.activeColabLeaseCountLocked()
		s.mu.Unlock()
		if s.logger != nil {
			s.logger.Error("colab new and compensating stop both failed; retained for reaper retry", "lease_id", failedLease.ID, "alias", failedLease.AccountAlias, "session", failedLease.SessionName, "error", failedLease.LastError)
		}
		s.notifyLeaseCount(activeCount)
	}
	if combined == "" && nErr != nil {
		combined = sanitizeSecrets(nErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
	}
	if ctx.Err() != nil {
		return ColabLease{}, false, "", false, false, ctx.Err()
	}
	quota := isColabQuotaError(combined)
	combined = tailRunesUTF8(combined, 220)
	return ColabLease{}, false, fmt.Sprintf("%s/%s: rc=%d %s", rec.Summary.Alias, tier, nRC, combined), quota, false, nil
}

// SyncAndPrepareColabExec packages optional workspace sources, uploads them to the leased Colab VM,
// and returns an os/exec.Cmd executing an allowlisted command via `colab exec -f` with GRAFT_EXIT_CODE sentinel.
func (s *Store) SyncAndPrepareColabExec(ctx context.Context, leaseID string, sources []SyncSource, multiRepoLayout bool, subdir, pythonEnv string, argv []string, timeout time.Duration) (*exec.Cmd, func(), error) {
	return s.SyncAndPrepareColabExecWithArtifacts(ctx, leaseID, sources, multiRepoLayout, subdir, pythonEnv, "", argv, timeout)
}

// SyncAndPrepareColabExecWithArtifacts behaves like SyncAndPrepareColabExec and optionally uploads
// a verified prebuilt artifact tarball (e.g. built on an Ubuntu dev machine) into the Colab run directory.
func (s *Store) SyncAndPrepareColabExecWithArtifacts(ctx context.Context, leaseID string, sources []SyncSource, multiRepoLayout bool, subdir, pythonEnv, artifactTarPath string, argv []string, timeout time.Duration) (*exec.Cmd, func(), error) {
	cleanID := strings.TrimSpace(leaseID)
	if !leaseIDPattern.MatchString(cleanID) {
		return nil, nil, fmt.Errorf("%w: invalid colab lease_id %q", ErrInvalidInput, leaseID)
	}
	if err := ValidateRemoteCommandArgv(argv, nil); err != nil {
		return nil, nil, err
	}
	cleanSubdir, err := validateRelativeSubdir(subdir)
	if err != nil {
		return nil, nil, err
	}
	cleanArtifactPath := strings.TrimSpace(artifactTarPath)
	if cleanArtifactPath != "" {
		info, lErr := os.Lstat(cleanArtifactPath)
		if lErr != nil || !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("%w: prebuilt artifact archive is missing or not a regular file", ErrInvalidInput)
		}
		if info.Size() > MaxSyncArchiveBytes {
			return nil, nil, fmt.Errorf("%w: prebuilt artifact archive exceeds %d byte limit", ErrQuotaExceeded, MaxSyncArchiveBytes)
		}
	}
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return nil, nil, fmt.Errorf("%w: google-colab-cli (colab) binary not found on host", ErrUnavailable)
	}

	now := s.now().UTC()
	// Re-verify lease and account under lock; defer LastActiveAt persistence until after upload.
	s.mu.Lock()
	lease, ok := s.colabLeases[cleanID]
	if !ok {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: colab lease %q", ErrNotFound, cleanID)
	}
	if lease.Status != LeaseActive {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: colab lease %q is %s", ErrInvalidInput, cleanID, lease.Status)
	}
	if !lease.ExpiresAt.IsZero() && !now.Before(lease.ExpiresAt) {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: colab lease %q has expired at %s", ErrInvalidInput, cleanID, lease.ExpiresAt.Format(time.RFC3339))
	}
	rec, accOK := s.colabAccounts[lease.AccountID]
	if !accOK {
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%w: owning colab account %q no longer exists", ErrNotFound, lease.AccountID)
	}
	s.mu.Unlock()

	runID, err := randomHexID("run_")
	if err != nil {
		return nil, nil, err
	}
	if mkErr := os.MkdirAll(s.tmpDir, 0o700); mkErr != nil {
		return nil, nil, mkErr
	}

	// Build and write wrapper script BEFORE uploading archive so local failures never leak /tmp/graft_<runID>.tar.gz on Colab.
	hasArchive := len(sources) > 0
	hasArtifacts := cleanArtifactPath != ""
	remoteTarPath := fmt.Sprintf("/tmp/graft_%s.tar.gz", runID)
	remoteArtPath := fmt.Sprintf("/tmp/graft_artifacts_%s.tar.gz", runID)
	primaryMount := ""
	if multiRepoLayout && len(sources) > 0 {
		primaryMount = sources[0].MountName
	}
	runnerPy, err := buildColabWrapperScriptWithArtifacts(runID, hasArchive, remoteTarPath, hasArtifacts, remoteArtPath, primaryMount, cleanSubdir, pythonEnv, argv)
	if err != nil {
		return nil, nil, err
	}
	scriptFile, sErr := os.CreateTemp(s.tmpDir, fmt.Sprintf(".graft-colab-exec-%s-*.py", runID))
	if sErr != nil {
		return nil, nil, sErr
	}
	scriptPath := scriptFile.Name()
	if _, wErr := scriptFile.WriteString(runnerPy); wErr != nil {
		_ = scriptFile.Close()
		_ = os.Remove(scriptPath)
		return nil, nil, wErr
	}
	if cErr := scriptFile.Close(); cErr != nil {
		_ = os.Remove(scriptPath)
		return nil, nil, cErr
	}
	if chErr := os.Chmod(scriptPath, 0o600); chErr != nil {
		_ = os.Remove(scriptPath)
		return nil, nil, chErr
	}

	var (
		env        []string
		prefixArgs []string
		envCleanup func()
		committed  bool
	)
	defer func() {
		if !committed {
			if envCleanup != nil {
				envCleanup()
			}
			_ = os.Remove(scriptPath)
		}
	}()
	if syncErr := func() error {
		releaseSyncAcc := s.acquireColabAccountMutex(rec.Summary.Alias)
		defer releaseSyncAcc()

		// Re-verify lease and refresh account record under the account mutex so concurrent
		// release or credential rotation cannot upload into a stopped VM or use stale creds.
		checkNow := s.now().UTC()
		s.mu.Lock()
		freshLease, lOK := s.colabLeases[cleanID]
		if !lOK {
			s.mu.Unlock()
			return fmt.Errorf("%w: colab lease %q", ErrNotFound, cleanID)
		}
		if freshLease.Status != LeaseActive || s.colabReleasing[cleanID] {
			s.mu.Unlock()
			return fmt.Errorf("%w: colab lease %q is %s", ErrInvalidInput, cleanID, freshLease.Status)
		}
		if !freshLease.ExpiresAt.IsZero() && !checkNow.Before(freshLease.ExpiresAt) {
			s.mu.Unlock()
			return fmt.Errorf("%w: colab lease %q has expired at %s", ErrInvalidInput, cleanID, freshLease.ExpiresAt.Format(time.RFC3339))
		}
		freshRec, rOK := s.colabAccounts[freshLease.AccountID]
		if !rOK {
			s.mu.Unlock()
			return fmt.Errorf("%w: owning colab account %q no longer exists", ErrNotFound, freshLease.AccountID)
		}
		lease = freshLease
		rec = freshRec
		s.mu.Unlock()

		var pErr error
		env, prefixArgs, envCleanup, pErr = s.prepareColabCLI(rec)
		if pErr != nil {
			return pErr
		}
		if hasArchive {
			tarFile, tErr := os.CreateTemp(s.tmpDir, ".graft-colab-src-*.tar.gz")
			if tErr != nil {
				return tErr
			}
			tarPath := tarFile.Name()
			_ = tarFile.Close()
			defer func() { _ = os.Remove(tarPath) }()

			if _, aErr := s.buildArchiveLocked(ctx, tarPath, sources, multiRepoLayout); aErr != nil {
				return aErr
			}
			upCtx, upCancel := context.WithTimeout(ctx, 3*time.Minute)
			upArgs := append(slices.Clone(prefixArgs), "upload", "-s", lease.SessionName, tarPath, remoteTarPath)
			uOut, uErrOut, uRC, uErr := s.runner(upCtx, env, nil, colabBin, upArgs...)
			upCancel()
			if uErr != nil || uRC != 0 {
				if hasArchive {
					s.cleanupColabRemotePathsBestEffort(ctx, env, prefixArgs, colabBin, lease.SessionName, remoteTarPath)
				}
				msg := sanitizeSecrets(strings.TrimSpace(string(uOut)+"\n"+string(uErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)
				if msg == "" && uErr != nil {
					msg = sanitizeSecrets(uErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
				}
				return fmt.Errorf("colab upload failed (exit %d): %s", uRC, msg)
			}
		}
		if hasArtifacts {
			upCtx, upCancel := context.WithTimeout(ctx, 5*time.Minute)
			upArgs := append(slices.Clone(prefixArgs), "upload", "-s", lease.SessionName, cleanArtifactPath, remoteArtPath)
			uOut, uErrOut, uRC, uErr := s.runner(upCtx, env, nil, colabBin, upArgs...)
			upCancel()
			if uErr != nil || uRC != 0 {
				var toClean []string
				if hasArchive {
					toClean = append(toClean, remoteTarPath)
				}
				toClean = append(toClean, remoteArtPath)
				s.cleanupColabRemotePathsBestEffort(ctx, env, prefixArgs, colabBin, lease.SessionName, toClean...)
				msg := sanitizeSecrets(strings.TrimSpace(string(uOut)+"\n"+string(uErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)
				if msg == "" && uErr != nil {
					msg = sanitizeSecrets(uErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
				}
				return fmt.Errorf("colab artifact upload failed (exit %d): %s", uRC, msg)
			}
		}
		s.mu.Lock()
		cur, ok := s.colabLeases[cleanID]
		if !ok || cur.Status != LeaseActive || s.colabReleasing[cleanID] {
			s.mu.Unlock()
			var toClean []string
			if hasArchive {
				toClean = append(toClean, remoteTarPath)
			}
			if hasArtifacts {
				toClean = append(toClean, remoteArtPath)
			}
			if ok && cur.Status != LeaseReleased {
				s.cleanupColabRemotePathsBestEffort(ctx, env, prefixArgs, colabBin, lease.SessionName, toClean...)
			}
			if !ok {
				return fmt.Errorf("%w: colab lease %q not found", ErrNotFound, cleanID)
			}
			if cur.Status == LeaseReleased {
				return fmt.Errorf("%w: colab lease %q has been released", ErrInvalidInput, cleanID)
			}
			return fmt.Errorf("%w: colab lease %q is no longer active (%s)", ErrBusy, cleanID, cur.Status)
		}
		prev := cur.LastActiveAt
		cur.LastActiveAt = s.now().UTC()
		s.colabLeases[cleanID] = cur
		if saveErr := s.saveLeasesLocked(); saveErr != nil {
			cur.LastActiveAt = prev
			s.colabLeases[cleanID] = cur
			s.mu.Unlock()
			var toClean []string
			if hasArchive {
				toClean = append(toClean, remoteTarPath)
			}
			if hasArtifacts {
				toClean = append(toClean, remoteArtPath)
			}
			s.cleanupColabRemotePathsBestEffort(ctx, env, prefixArgs, colabBin, lease.SessionName, toClean...)
			return saveErr
		}
		if s.colabExecInFlightByAcc == nil {
			s.colabExecInFlightByAcc = make(map[string]int)
		}
		if s.colabExecInFlightByLease == nil {
			s.colabExecInFlightByLease = make(map[string]int)
		}
		s.colabExecInFlightByAcc[rec.Summary.ID]++
		s.colabExecInFlightByLease[cleanID]++
		s.mu.Unlock()
		return nil
	}(); syncErr != nil {
		return nil, nil, syncErr
	}
	committed = true

	var cleanupOnce sync.Once
	execAccID := rec.Summary.ID
	cleanup := func() {
		cleanupOnce.Do(func() {
			s.mu.Lock()
			if s.colabExecInFlightByAcc[execAccID] > 1 {
				s.colabExecInFlightByAcc[execAccID]--
			} else {
				delete(s.colabExecInFlightByAcc, execAccID)
			}
			if s.colabExecInFlightByLease[cleanID] > 1 {
				s.colabExecInFlightByLease[cleanID]--
			} else {
				delete(s.colabExecInFlightByLease, cleanID)
			}
			if cur, ok := s.colabLeases[cleanID]; ok && cur.Status == LeaseActive {
				cur.LastActiveAt = s.now().UTC()
				s.colabLeases[cleanID] = cur
			}
			s.mu.Unlock()
			_ = os.Remove(scriptPath)
			envCleanup()
		})
	}

	timeoutSecs := int(timeout.Seconds())
	if timeout > 0 && timeout < time.Second {
		timeoutSecs = 1
	} else if timeoutSecs <= 0 {
		timeoutSecs = 300
	}
	execArgs := append(slices.Clone(prefixArgs), "exec", "-s", lease.SessionName, "--timeout", strconv.Itoa(timeoutSecs), "-f", scriptPath)
	cmd := exec.CommandContext(ctx, colabBin, execArgs...)
	cmd.Env = env
	return cmd, cleanup, nil
}

// ReleaseColabLease stops an active Colab VM, verifies disappearance from `colab sessions`, and retries once if lingering.
func (s *Store) ReleaseColabLease(ctx context.Context, leaseID string) (ReleaseColabResult, error) {
	cleanID := strings.TrimSpace(leaseID)
	if !leaseIDPattern.MatchString(cleanID) {
		return ReleaseColabResult{}, fmt.Errorf("%w: invalid colab lease_id %q", ErrInvalidInput, leaseID)
	}
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return ReleaseColabResult{}, fmt.Errorf("%w: google-colab-cli (colab) binary not found on host", ErrUnavailable)
	}

	s.mu.Lock()
	lease, ok := s.colabLeases[cleanID]
	if !ok {
		s.mu.Unlock()
		return ReleaseColabResult{}, fmt.Errorf("%w: colab lease %q", ErrNotFound, cleanID)
	}
	if lease.Status == LeaseReleased {
		s.mu.Unlock()
		return ReleaseColabResult{
			Lease:           lease,
			VerifiedStopped: true,
			Message:         "lease already released",
		}, nil
	}
	if s.colabReleasing[cleanID] {
		s.mu.Unlock()
		return ReleaseColabResult{}, fmt.Errorf("%w: colab lease %q release already in progress", ErrBusy, cleanID)
	}
	rec, accOK := s.colabAccounts[lease.AccountID]
	if !accOK {
		lease.Status = LeaseError
		lease.LastError = fmt.Sprintf("owning colab account %q not found (manual cleanup required)", lease.AccountID)
		s.colabLeases[cleanID] = lease
		delete(s.leaseRetryAfter, cleanID)
		delete(s.leaseRetryCount, cleanID)
		saveErr := s.saveLeasesLocked()
		activeCount := s.activeColabLeaseCountLocked()
		s.mu.Unlock()
		s.notifyLeaseCount(activeCount)
		if saveErr != nil {
			if s.logger != nil {
				s.logger.Warn("failed to persist colab missing-account error state", "lease_id", cleanID, "error", saveErr)
			}
			return ReleaseColabResult{Lease: lease, Message: lease.LastError}, fmt.Errorf("%w: owning colab account %q not found (persist error: %w)", ErrNotFound, lease.AccountID, saveErr)
		}
		return ReleaseColabResult{Lease: lease, Message: lease.LastError}, fmt.Errorf("%w: owning colab account %q not found", ErrNotFound, lease.AccountID)
	}
	prevStatus := lease.Status
	lease.Status = LeaseReleasing
	s.colabLeases[cleanID] = lease
	if saveErr := s.saveLeasesLocked(); saveErr != nil {
		// Never abort teardown when leasesPath is unwritable (full disk / RO fs);
		// otherwise retained LeaseError entries can never stop billed Colab VMs.
		if s.logger != nil {
			s.logger.Warn("failed to persist colab LeaseReleasing transition; proceeding with best-effort teardown", "lease_id", cleanID, "prev_status", prevStatus, "error", saveErr)
		}
	}
	if s.colabReleasing == nil {
		s.colabReleasing = make(map[string]bool)
	}
	s.colabReleasing[cleanID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.colabReleasing, cleanID)
		s.mu.Unlock()
	}()

	releaseAcc := s.acquireColabAccountMutex(rec.Summary.Alias)
	defer releaseAcc()

	s.mu.Lock()
	if freshRec, rOK := s.colabAccounts[lease.AccountID]; rOK {
		rec = freshRec
	} else {
		var activeCount int
		if cur, exists := s.colabLeases[cleanID]; exists && cur.Status == LeaseReleasing {
			cur.Status = LeaseError
			cur.LastError = fmt.Sprintf("owning colab account %q disappeared during release (manual cleanup required)", lease.AccountID)
			s.colabLeases[cleanID] = cur
			delete(s.leaseRetryAfter, cleanID)
			delete(s.leaseRetryCount, cleanID)
			if saveErr := s.saveLeasesLocked(); saveErr != nil && s.logger != nil {
				s.logger.Warn("failed to persist colab lease error state", "lease_id", cleanID, "error", saveErr)
			}
		}
		activeCount = s.activeColabLeaseCountLocked()
		s.mu.Unlock()
		s.notifyLeaseCount(activeCount)
		return ReleaseColabResult{}, fmt.Errorf("%w: owning colab account %q not found", ErrNotFound, lease.AccountID)
	}
	s.mu.Unlock()

	env, prefixArgs, cleanup, err := s.prepareColabCLI(rec)
	if err != nil {
		s.mu.Lock()
		if cur, exists := s.colabLeases[cleanID]; exists && cur.Status == LeaseReleasing {
			cur.Status = LeaseError
			cur.LastError = sanitizeSecrets(err.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
			s.colabLeases[cleanID] = cur
			s.scheduleLeaseRetryLocked(cleanID, s.now().UTC())
			if saveErr := s.saveLeasesLocked(); saveErr != nil && s.logger != nil {
				s.logger.Warn("failed to persist colab lease error state", "lease_id", cleanID, "error", saveErr)
			}
		}
		activeCount := s.activeColabLeaseCountLocked()
		s.mu.Unlock()
		s.notifyLeaseCount(activeCount)
		return ReleaseColabResult{}, err
	}
	defer cleanup()

	stopArgs := append(slices.Clone(prefixArgs), "stop", "-s", lease.SessionName)
	stOut, stErrOut, stRC, stErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, stopArgs...)
	stopErrMsg := sanitizeSecrets(strings.TrimSpace(string(stOut)+"\n"+string(stErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)

	verified := false
	retried := false
	stillActiveAfterCheck := false
	sessArgs := append(slices.Clone(prefixArgs), "sessions")
	checkStopped := func() (isVerified, isReliable, isStillActive bool) {
		sOut, _, sRC, sErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, sessArgs...)
		if sErr != nil || sRC != 0 {
			return false, false, false
		}
		sessions, reliable := parseColabSessionsVerified(string(sOut))
		active := false
		for _, ps := range sessions {
			if ps.Name == lease.SessionName {
				active = true
				break
			}
		}
		return reliable && !active, reliable, active
	}
	if ok, _, active := checkStopped(); ok {
		verified = true
	} else {
		stillActiveAfterCheck = active
		retried = true
		canceled := false
		retryTimer := time.NewTimer(3 * time.Second)
		select {
		case <-ctx.Done():
			retryTimer.Stop()
			canceled = true
		case <-retryTimer.C:
		}
		if !canceled && ctx.Err() == nil {
			_, _, _, _ = s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, stopArgs...)
			ok2, reliable2, active2 := checkStopped()
			verified = ok2
			if reliable2 {
				stillActiveAfterCheck = active2
			} else if active2 {
				stillActiveAfterCheck = true
			}
		}
	}

	now := s.now().UTC()
	s.mu.Lock()
	cur := s.colabLeases[cleanID]
	if verified {
		cur.Status = LeaseReleased
		cur.ReleasedAt = now
		cur.LastError = ""
		delete(s.leaseRetryAfter, cleanID)
		delete(s.leaseRetryCount, cleanID)
		s.pruneReleasedLeasesLocked(now)
	} else {
		cur.Status = LeaseError
		if stillActiveAfterCheck {
			stopErrMsg = fmt.Sprintf("colab session %s still appears active after stop/retry", cur.SessionName)
		} else if stopErrMsg == "" && stErr != nil {
			stopErrMsg = sanitizeSecrets(stErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
		} else if stopErrMsg == "" && stRC == 0 {
			stopErrMsg = "colab stop exited 0 but session teardown could not be verified via colab sessions"
		} else if stopErrMsg == "" {
			stopErrMsg = fmt.Sprintf("colab stop exited %d with empty output", stRC)
		}
		cur.LastError = stopErrMsg
		// Always schedule bounded exponential backoff even on canceled ctx to prevent tight retry loops.
		s.scheduleLeaseRetryLocked(cleanID, now)
	}
	s.colabLeases[cleanID] = cur
	saveErr := s.saveLeasesLocked()
	activeCount := s.activeColabLeaseCountLocked()
	s.mu.Unlock()
	s.notifyLeaseCount(activeCount)

	if cur.Status == LeaseError {
		if saveErr != nil {
			return ReleaseColabResult{Lease: cur, VerifiedStopped: verified, Retried: retried, Message: cur.LastError}, fmt.Errorf("release colab lease: %s (persist error: %w)", cur.LastError, saveErr)
		}
		return ReleaseColabResult{Lease: cur, VerifiedStopped: verified, Retried: retried, Message: cur.LastError}, fmt.Errorf("release colab lease: %s", cur.LastError)
	}
	if saveErr != nil {
		return ReleaseColabResult{Lease: cur, VerifiedStopped: verified, Retried: retried, Message: fmt.Sprintf("released Colab session %s on %s", cur.SessionName, cur.AccountAlias)}, saveErr
	}
	return ReleaseColabResult{
		Lease:           cur,
		VerifiedStopped: verified,
		Retried:         retried,
		Message:         fmt.Sprintf("released Colab session %s on %s", cur.SessionName, cur.AccountAlias),
	}, nil
}

// ActiveColabLeaseCount returns the number of leases currently occupying or awaiting teardown (active, releasing, or error).
func (s *Store) ActiveColabLeaseCount() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.activeColabLeaseCountLocked()
}

func (s *Store) activeColabLeaseCountLocked() int {
	count := 0
	for _, lease := range s.colabLeases {
		if lease.Status == LeaseActive || lease.Status == LeaseReleasing || lease.Status == LeaseError {
			count++
		}
	}
	return count
}

// ErrorColabLeaseCount returns the number of leases stuck in LeaseError state awaiting cleanup.
func (s *Store) ErrorColabLeaseCount() int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, lease := range s.colabLeases {
		if lease.Status == LeaseError {
			count++
		}
	}
	return count
}

func (s *Store) notifyLeaseCount(active int) {
	if s != nil && s.onLeaseCountChanged != nil {
		s.onLeaseCountChanged(active)
	}
}

// CleanupColabRunArtifacts performs best-effort removal of uploaded temporary tarballs for runID.
func (s *Store) CleanupColabRunArtifacts(ctx context.Context, leaseID, runID string) {
	cleanID := strings.TrimSpace(leaseID)
	cleanRun := strings.TrimSpace(runID)
	if s == nil || !leaseIDPattern.MatchString(cleanID) || !colabRunIDValidRe.MatchString(cleanRun) {
		return
	}
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return
	}
	s.mu.Lock()
	lease, lOK := s.colabLeases[cleanID]
	if !lOK || lease.Status != LeaseActive || s.colabReleasing[cleanID] {
		s.mu.Unlock()
		return
	}
	rec, aOK := s.colabAccounts[lease.AccountID]
	s.mu.Unlock()
	if !aOK {
		return
	}
	unlockAcc := s.acquireColabAccountMutex(rec.Summary.Alias)
	defer unlockAcc()
	s.mu.Lock()
	lease, lOK = s.colabLeases[cleanID]
	if !lOK || lease.Status != LeaseActive || s.colabReleasing[cleanID] {
		s.mu.Unlock()
		return
	}
	rec, aOK = s.colabAccounts[lease.AccountID]
	if !aOK {
		s.mu.Unlock()
		return
	}
	if s.colabExecInFlightByAcc == nil {
		s.colabExecInFlightByAcc = make(map[string]int)
	}
	execAccID := rec.Summary.ID
	s.colabExecInFlightByAcc[execAccID]++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.colabExecInFlightByAcc[execAccID] > 1 {
			s.colabExecInFlightByAcc[execAccID]--
		} else {
			delete(s.colabExecInFlightByAcc, execAccID)
		}
		s.mu.Unlock()
	}()
	env, prefixArgs, envCleanup, err := s.prepareColabCLI(rec)
	if err != nil {
		return
	}
	defer envCleanup()
	s.cleanupColabRemotePathsBestEffort(
		ctx, env, prefixArgs, colabBin, lease.SessionName,
		"/tmp/graft_"+cleanRun+".tar.gz",
		"/tmp/graft_artifacts_"+cleanRun+".tar.gz",
	)
}

func (s *Store) cleanupColabRemotePathsBestEffort(ctx context.Context, env, prefixArgs []string, colabBin, sessionName string, paths ...string) {
	if len(paths) == 0 || colabBin == "" || sessionName == "" {
		return
	}
	pathsJSON, err := json.Marshal(paths)
	if err != nil {
		return
	}
	script := fmt.Sprintf("import json, pathlib\nfor _p in json.loads(%q):\n    try:\n        pathlib.Path(_p).unlink(missing_ok=True)\n    except Exception:\n        pass\n", string(pathsJSON))
	if err := os.MkdirAll(s.tmpDir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(s.tmpDir, ".graft-colab-clean-*.py")
	if err != nil {
		return
	}
	scriptPath := f.Name()
	defer func() { _ = os.Remove(scriptPath) }()
	if _, wErr := f.WriteString(script); wErr != nil {
		_ = f.Close()
		return
	}
	if cErr := f.Close(); cErr != nil {
		return
	}
	baseCtx := ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	} else if baseCtx.Err() != nil {
		// Still perform bounded best-effort remote tarball cleanup after caller cancellation.
		baseCtx = context.WithoutCancel(baseCtx)
	}
	cleanCtx, cancel := context.WithTimeout(baseCtx, 15*time.Second)
	defer cancel()
	args := append(slices.Clone(prefixArgs), "exec", "-s", sessionName, "--timeout", "15", "-f", scriptPath)
	if _, _, rc, rErr := s.runner(cleanCtx, env, nil, colabBin, args...); (rErr != nil || rc != 0) && s.logger != nil {
		s.logger.Warn("best-effort colab remote artifact cleanup failed", "session", sessionName, "exit_code", rc, "error", rErr)
	}
}

// ReapExpiredLeases stops any active Colab leases past their absolute ExpiresAt or IdleTTL deadline,
// and retries LeaseError teardowns with exponential backoff so transient failures never leak billed VMs.
// Leases are grouped by account alias and processed in parallel across distinct accounts (max 4 workers).
func (s *Store) ReapExpiredLeases(ctx context.Context) int {
	if s.ColabBinary() == "" {
		return 0
	}
	now := s.now().UTC()
	s.mu.Lock()
	byAccount := make(map[string][]string)
	for _, lease := range s.colabLeases {
		if s.colabReleasing[lease.ID] {
			continue
		}
		queue := false
		switch lease.Status {
		case LeaseError:
			if _, accOK := s.colabAccounts[lease.AccountID]; !accOK {
				continue
			}
			if nextAt, ok := s.leaseRetryAfter[lease.ID]; ok && now.Before(nextAt) {
				continue
			}
			queue = true
		case LeaseReleasing:
			// Retry orphaned LeaseReleasing records left behind by a prior process crash immediately.
			queue = true
		case LeaseActive:
			if !lease.ExpiresAt.IsZero() && !now.Before(lease.ExpiresAt) {
				queue = true
			} else if lease.IdleTTLSeconds > 0 && s.colabExecInFlightByLease[lease.ID] == 0 {
				idleDeadline := lease.LastActiveAt.Add(time.Duration(lease.IdleTTLSeconds) * time.Second)
				if !now.Before(idleDeadline) {
					queue = true
				}
			}
		}
		if queue {
			acctKey := lease.AccountAlias
			if acctKey == "" {
				acctKey = lease.AccountID
			}
			byAccount[acctKey] = append(byAccount[acctKey], lease.ID)
		}
	}
	s.mu.Unlock()

	if len(byAccount) == 0 {
		return 0
	}
	workCh := make(chan []string, len(byAccount))
	for _, ids := range byAccount {
		workCh <- ids
	}
	close(workCh)

	workers := len(byAccount)
	if workers > 4 {
		workers = 4
	}
	var released atomic.Int64
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ids := range workCh {
				for _, id := range ids {
					if ctx.Err() != nil {
						return
					}
					if _, err := s.ReleaseColabLease(ctx, id); err == nil {
						released.Add(1)
					} else if s.logger != nil {
						s.logger.Warn("failed to reap expired colab lease", "lease_id", id, "error", err)
					}
				}
			}
		}()
	}
	wg.Wait()
	return int(released.Load())
}

func (s *Store) scheduleLeaseRetryLocked(leaseID string, now time.Time) {
	if s.leaseRetryAfter == nil {
		s.leaseRetryAfter = make(map[string]time.Time)
	}
	if s.leaseRetryCount == nil {
		s.leaseRetryCount = make(map[string]int)
	}
	attempts := s.leaseRetryCount[leaseID] + 1
	s.leaseRetryCount[leaseID] = attempts
	backoff := leaseRetryBaseBackoff
	for i := 1; i < attempts && backoff < leaseRetryMaxBackoff; i++ {
		backoff *= 2
		if backoff > leaseRetryMaxBackoff {
			backoff = leaseRetryMaxBackoff
		}
	}
	s.leaseRetryAfter[leaseID] = now.Add(backoff)
}

func (s *Store) pruneReleasedLeasesLocked(now time.Time) {
	cutoff := now.Add(-releasedLeaseRetention)
	var released []ColabLease
	for id, lease := range s.colabLeases {
		if lease.Status != LeaseReleased {
			continue
		}
		if !lease.ReleasedAt.IsZero() && lease.ReleasedAt.Before(cutoff) {
			delete(s.colabLeases, id)
			delete(s.leaseRetryAfter, id)
			delete(s.leaseRetryCount, id)
			continue
		}
		released = append(released, lease)
	}
	if len(released) <= maxRetainedReleasedLeases {
		return
	}
	sort.Slice(released, func(i, j int) bool { return released[i].ReleasedAt.Before(released[j].ReleasedAt) })
	for i := 0; i < len(released)-maxRetainedReleasedLeases; i++ {
		id := released[i].ID
		delete(s.colabLeases, id)
		delete(s.leaseRetryAfter, id)
		delete(s.leaseRetryCount, id)
	}
}
