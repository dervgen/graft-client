package agent

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/deviceauth"
	"github.com/dervgen/graft-common/toolspec"
)

// UpdateStatus returns the latest supervisor auto-update status snapshot (if enabled).
func (s *Supervisor) UpdateStatus() *UpdateStatusSnapshot {
	if s.updater == nil {
		return nil
	}
	snap := s.updater.Status()
	return &snap
}

func (s *Supervisor) pushUpdateStatus(snap UpdateStatusSnapshot) {
	s.mu.Lock()
	ipc := s.activeIPC
	s.mu.Unlock()
	if ipc != nil {
		cp := snap
		_ = ipc.Send(WorkerFrame{Type: "update_status", UpdateStatus: &cp})
	}
}

func (s *Supervisor) finishSwapWait() {
	s.restarting.Store(false)
	s.mu.Lock()
	ch := s.swapDoneCh
	s.swapDoneCh = nil
	s.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (s *Supervisor) beginSwapWait() {
	s.mu.Lock()
	if s.swapDoneCh == nil {
		s.swapDoneCh = make(chan struct{})
	}
	s.mu.Unlock()
	s.restarting.Store(true)
}

func (s *Supervisor) drainActiveWorker(ctx context.Context, toVersion string, timeout time.Duration) error {
	s.mu.Lock()
	ipc := s.activeIPC
	exitCh := s.workerExitCh
	if ipc == nil {
		s.mu.Unlock()
		return nil
	}
	seq := s.drainSeqGen.Add(1)
	ch := make(chan WorkerFrame, 1)
	s.drainWaiters[seq] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.drainWaiters, seq)
		s.mu.Unlock()
	}()

	// Arm swap wait BEFORE sending drain_req so a fast worker exiting 0 immediately after
	// receiving drain_req cannot race Supervisor.Run into shutting down the daemon.
	s.beginSwapWait()
	deadline := s.now().Add(timeout)
	if err := ipc.Send(WorkerFrame{
		Type:       "drain_req",
		Seq:        seq,
		ToVersion:  toVersion,
		DeadlineMS: deadline.UnixMilli(),
	}); err != nil {
		s.finishSwapWait()
		return err
	}
	waitExit := func() error {
		waitDeadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(waitDeadline) {
			s.mu.Lock()
			stillRunning := s.activeCmd != nil
			s.mu.Unlock()
			if !stillRunning {
				return nil
			}
			time.Sleep(25 * time.Millisecond)
		}
		s.finishSwapWait()
		return errors.New("supervisor: worker acknowledged drain but did not exit in time")
	}
	timer := time.NewTimer(timeout + 5*time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		s.finishSwapWait()
		_ = ipc.Send(WorkerFrame{Type: "drain_abort", Seq: seq})
		return ctx.Err()
	case ack := <-ch:
		if !ack.OK {
			s.finishSwapWait()
			return fmt.Errorf("%w: active_calls=%d running_tasks=%d", ErrUpdateBusy, ack.ActiveCalls, ack.RunningTasks)
		}
		// Worker confirmed idle and is exiting cleanly; wait for process exit before swap.
		return waitExit()
	case <-exitCh:
		// Worker exited before wait completed: prefer buffered drain_ack if it already arrived.
		select {
		case ack := <-ch:
			if ack.OK {
				return waitExit()
			}
			s.finishSwapWait()
			return fmt.Errorf("%w: active_calls=%d running_tasks=%d", ErrUpdateBusy, ack.ActiveCalls, ack.RunningTasks)
		default:
			s.finishSwapWait()
			return errors.New("supervisor: worker exited during update drain before acknowledging idle")
		}
	case <-timer.C:
		s.finishSwapWait()
		_ = ipc.Send(WorkerFrame{Type: "drain_abort", Seq: seq})
		return fmt.Errorf("%w: drain timed out after %s", ErrUpdateBusy, timeout)
	}
}

func (s *Supervisor) maybeConfirmPendingVerify(ctx context.Context, workerSHA string) {
	if s.cfg.StateDir == "" {
		return
	}
	st, err := LoadUpdateState(s.cfg.StateDir)
	if err != nil || st.Phase != "pending_verify" {
		return
	}
	if s.cfg.BinarySHA != "" && workerSHA != "" && s.cfg.BinarySHA != workerSHA {
		return
	}
	s.mu.Lock()
	if s.verifyCancel != nil {
		s.mu.Unlock()
		return
	}
	vCtx, cancel := context.WithCancel(ctx)
	s.verifyCancel = cancel
	s.mu.Unlock()

	safeGo("update_verify_stability", s.cfg.Logger, nil, func() {
		defer func() {
			s.mu.Lock()
			s.verifyCancel = nil
			s.mu.Unlock()
		}()
		timer := time.NewTimer(s.cfg.UpdateVerifyStability)
		defer timer.Stop()
		select {
		case <-vCtx.Done():
			return
		case <-timer.C:
		}
		cur, lErr := LoadUpdateState(s.cfg.StateDir)
		if lErr != nil || cur.Phase != "pending_verify" {
			return
		}
		cur.Phase = "verified"
		cur.LastGoodVersion = cur.ToVersion
		cur.LastStatus = "verified"
		cur.LastError = ""
		cur.CrashCount = 0
		backup := cur.BackupPath
		cur.BackupPath = ""
		if sErr := SaveUpdateState(s.cfg.StateDir, cur); sErr != nil {
			if s.cfg.Logger != nil {
				s.cfg.Logger.Warn("updater: failed to persist verified update state", "error", sErr)
			}
			return
		}
		if backup != "" {
			_ = os.Remove(backup)
		} else if s.cfg.Executable != "" {
			CleanupOldBinary(s.cfg.Executable)
		}
		if s.cfg.Logger != nil {
			s.cfg.Logger.Info("updater: verified updated binary after stability window", "version", cur.ToVersion)
		}
		if s.updater != nil {
			s.updater.SyncFromState(cur)
		}
	})
}

func (s *Supervisor) cancelPendingVerifyTimer() {
	s.mu.Lock()
	fn := s.verifyCancel
	s.verifyCancel = nil
	s.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (s *Supervisor) handleVerifyCrashOrDeadline(exitCode int) (rolledBack bool, err error) {
	if s.cfg.StateDir == "" {
		return false, nil
	}
	// External auth/quota failures are not binary regressions; never roll back or blacklist a release for them.
	if exitCode == ExitCodeAuthFatal || exitCode == ExitCodeQuotaExceeded {
		return false, nil
	}
	st, lErr := LoadUpdateState(s.cfg.StateDir)
	if lErr != nil || st.Phase != "pending_verify" {
		return false, nil
	}
	s.cancelPendingVerifyTimer()
	st.CrashCount++
	deadlinePassed := !st.VerifyDeadline.IsZero() && !s.now().Before(st.VerifyDeadline)
	shouldRollback := exitCode == ExitCodeConfigInvalid || st.CrashCount >= maxVerifyCrashCount || deadlinePassed
	if !shouldRollback {
		if sErr := SaveUpdateState(s.cfg.StateDir, st); sErr != nil && s.cfg.Logger != nil {
			s.cfg.Logger.Warn("updater: failed to persist pending_verify crash count", "error", sErr)
		}
		return false, nil
	}
	targetPath, rErr := ResolveUpdateTargetPath(s.cfg.Executable)
	if rErr != nil {
		return false, rErr
	}
	if rbErr := RollbackFromBackup(st.BackupPath, targetPath); rbErr != nil {
		st.LastStatus = "error"
		st.LastError = fmt.Sprintf("rollback failed after %d crashes: %v", st.CrashCount, rbErr)
		if sErr := SaveUpdateState(s.cfg.StateDir, st); sErr != nil && s.cfg.Logger != nil {
			s.cfg.Logger.Error("updater: failed to persist rollback error state", "error", sErr)
		}
		s.recordIncident("self_update_rollback", "error", toolspec.ErrClassUnknown, "update_rollback_failed", map[string]any{
			"from_version": st.FromVersion,
			"to_version":   st.ToVersion,
			"exit_code":    exitCode,
			"error":        rbErr.Error(),
		})
		if s.updater != nil {
			s.updater.SyncFromState(st)
		}
		return false, rbErr
	}
	st.Phase = "rolled_back"
	st.LastStatus = "rolled_back"
	st.LastError = fmt.Sprintf("rolled back %s -> %s after crash_count=%d exit_code=%d", st.ToVersion, st.FromVersion, st.CrashCount, exitCode)
	st.RecordFailedVersion(st.ToVersion)
	st.BackupPath = ""
	if sErr := SaveUpdateState(s.cfg.StateDir, st); sErr != nil {
		s.recordIncident("self_update_rollback", "error", toolspec.ErrClassUnknown, "update_state_save_failed", map[string]any{
			"to_version": st.ToVersion,
			"error":      sErr.Error(),
		})
		if s.cfg.Logger != nil {
			s.cfg.Logger.Error("updater: failed to persist rolled_back state; release blacklist may be lost", "error", sErr)
		}
	}
	if s.updater != nil {
		s.updater.SyncFromState(st)
	}
	s.recordIncident("self_update_rollback", "warn", toolspec.ErrClassWorkerCrashLoop, "update_rolled_back", map[string]any{
		"from_version": st.FromVersion,
		"to_version":   st.ToVersion,
		"crash_count":  st.CrashCount,
		"exit_code":    exitCode,
	})
	if s.cfg.Logger != nil {
		s.cfg.Logger.Error("updater: rolled back unhealthy release",
			"from_version", st.FromVersion,
			"to_version", st.ToVersion,
			"crash_count", st.CrashCount,
			"exit_code", exitCode,
		)
	}
	restartFn := s.cfg.UpdateRestartFn
	if restartFn == nil {
		restartFn = RestartSelf
	}
	if err := restartFn(targetPath, s.cfg.ProcessArgs); err != nil {
		return true, err
	}
	return true, nil
}

// runDegradedBeaconUntilSignal sends low-frequency beacon_mode=true HTTP POST heartbeats
// while core is halted (crash_loop/auth_required/quota_exceeded), stopping immediately on
// fatal auth errors and exiting as soon as RestartWorker() or ctx.Done() fires.
func (s *Supervisor) runDegradedBeaconUntilSignal(ctx context.Context, runState protocol.AgentRunState) {
	if s.cfg.ConsoleURL == "" || s.cfg.TokenFile == "" {
		select {
		case <-ctx.Done():
		case <-s.restartC:
		}
		return
	}
	s.beaconOn.Store(true)
	defer s.beaconOn.Store(false)

	send := func() bool {
		tok, err := LoadToken(s.cfg.TokenFile)
		if err != nil {
			return false
		}
		var recent []protocol.AgentIncident
		if s.cfg.StateDir != "" {
			all := ReadIncidentRing(filepath.Join(s.cfg.StateDir, incidentFallbackFileName), protocol.MaxIncidentsPerHeartbeat*4)
			s.mu.Lock()
			for _, inc := range all {
				if len(recent) >= protocol.MaxIncidentsPerHeartbeat {
					break
				}
				if !s.beaconAcked[inc.ID] {
					recent = append(recent, inc)
				}
			}
			s.mu.Unlock()
		}
		var healthCodes []string
		if runState == protocol.RunStateCrashLoop {
			healthCodes = []string{protocol.HealthWorkerCrashLoop}
		}
		ws := s.WorkerStatus()
		defaultTrack := protocol.DefaultUpdateTrack
		if s.cfg.AutoUpdate != nil && strings.TrimSpace(s.cfg.AutoUpdate.Track) != "" {
			defaultTrack = s.cfg.AutoUpdate.Track
		}
		hb := protocol.AgentHeartbeatRequest{
			Version:         s.cfg.Version,
			CapVer:          protocol.CapVerCurrent,
			BeaconMode:      true,
			RunState:        runState,
			HealthCodes:     healthCodes,
			WorkerStatus:    &ws,
			RecentIncidents: recent,
		}
		if s.cfg.ConfigPath != "" {
			if cfg, err := LoadConfig(s.cfg.ConfigPath); err == nil {
				hb.Name = cfg.AgentName
				hb.Labels = cfg.Labels
				hb.NodeLabels = cloneStringMap(cfg.NodeLabels)
				if s.cfg.AutoUpdate == nil {
					defaultTrack = cfg.EffectiveAutoUpdate().Track
				}
			}
		}
		hb.UpdateStatus = loadUpdateStatusSummary(s.cfg.StateDir, "", defaultTrack)
		bCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		var resp protocol.AgentHeartbeatResponse
		if err := doJSON(bCtx, s.httpCli, http.MethodPost, strings.TrimRight(s.cfg.ConsoleURL, "/")+"/api/v1/agent/heartbeat", tok, hb, &resp); err != nil {
			if deviceauth.IsFatalAuthError(err) {
				return false
			}
		} else if len(resp.AckedIncidentIDs) > 0 {
			s.mu.Lock()
			for _, id := range resp.AckedIncidentIDs {
				s.beaconAcked[id] = true
			}
			s.mu.Unlock()
		}
		return true
	}

	if !send() {
		select {
		case <-ctx.Done():
		case <-s.restartC:
		}
		return
	}
	ticker := time.NewTicker(s.cfg.BeaconInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.restartC:
			return
		case <-ticker.C:
			if !send() {
				// Stop polling on fatal auth error; wait for manual restart or shutdown.
				select {
				case <-ctx.Done():
				case <-s.restartC:
				}
				return
			}
		}
	}
}
