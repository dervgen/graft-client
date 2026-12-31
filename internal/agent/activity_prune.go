package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/dervgen/solum/core/atomicfile"
)

// UpdateLoggingConfig updates active retention/payload settings (clamping retention_days to 1..3)
// and immediately runs expiration pruning.
func (s *ActivityStore) UpdateLoggingConfig(cfg LoggingConfig) {
	if s == nil {
		return
	}
	next := normalizeLoggingConfig(cfg)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.cfg = next
	warnings := s.pruneExpiredAllLocked()
	s.mu.Unlock()
	emitPruneWarnings(warnings)
}

// PruneExpired immediately removes expired SQLite audit records, rotated backups, and aged active JSONL lines.
func (s *ActivityStore) PruneExpired() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	warnings := s.pruneExpiredAllLocked()
	s.mu.Unlock()
	emitPruneWarnings(warnings)
}

// RunPeriodicPrune prunes expired records at interval until ctx is canceled.
func (s *ActivityStore) RunPeriodicPrune(ctx context.Context, interval time.Duration) {
	if s == nil {
		return
	}
	if interval <= 0 {
		interval = defaultActivityPruneEvery
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.PruneExpired()
		}
	}
}

func emitPruneWarnings(warnings []string) {
	for _, msg := range warnings {
		slog.Warn("agent: activity prune warning", "detail", msg)
	}
}

func (s *ActivityStore) pruneExpiredAllLocked() []string {
	warnings, hasMore := s.pruneExpiredLockedWithBudget(defaultAuditPruneMaxBatch)
	if hasMore && !s.closed {
		s.lastPrunedAt = time.Time{}
		s.scheduleAsyncPruneLocked()
	}
	return warnings
}

func (s *ActivityStore) pruneExpiredOnce() bool {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return false
	}
	warnings, hasMore := s.pruneExpiredLockedWithBudget(defaultAuditPruneMaxBatch)
	s.mu.Unlock()
	emitPruneWarnings(warnings)
	return hasMore
}

func (s *ActivityStore) pruneExpiredLockedWithBudget(maxBatches int) ([]string, bool) {
	return s.pruneExpiredLockedWithOptions(maxBatches, true)
}

func (s *ActivityStore) pruneExpiredLockedWithOptions(maxBatches int, allowCompact bool) ([]string, bool) {
	var warnings []string
	var hasMore bool
	if allowCompact {
		hasMore = s.pruneExpiredSQLiteWithBudget(maxBatches)
	} else {
		hasMore = s.pruneExpiredSQLiteWithOptions(maxBatches, false)
	}
	s.pruneExpiredLocked(s.opsPath)
	s.pruneExpiredLocked(s.logPath)
	if s.cfg.RetentionDays > 0 {
		cutoff := s.now().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
		if w := s.pruneExpiredJSONLLocked(s.logPath, "time", cutoff); w != "" {
			warnings = append(warnings, w)
		}
		if w := s.pruneExpiredJSONLLocked(s.opsPath, "timestamp", cutoff); w != "" {
			warnings = append(warnings, w)
		}
	}
	s.lastPrunedAt = s.now()
	return warnings, hasMore
}

func (s *ActivityStore) scheduleAsyncPruneLocked() {
	if s.closed {
		return
	}
	if !s.lastPrunedAt.IsZero() && s.now().Sub(s.lastPrunedAt) < defaultActivityPruneEvery {
		return
	}
	if !s.pruneInFlight.CompareAndSwap(false, true) {
		s.prunePending.Store(true)
		return
	}
	s.prunePending.Store(false)
	s.pruneWG.Add(1)
	go func() {
		defer s.pruneWG.Done()
		ownsFlight := true
		defer func() {
			if ownsFlight {
				s.pruneInFlight.Store(false)
			}
		}()
		const maxAsyncPruneRounds = 64
		for totalRounds := 0; totalRounds < maxAsyncPruneRounds; {
			for totalRounds < maxAsyncPruneRounds {
				totalRounds++
				if !s.pruneExpiredOnce() {
					break
				}
				if s.pruneCtx == nil {
					continue
				}
				select {
				case <-s.pruneCtx.Done():
					s.prunePending.Store(false)
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
			ownsFlight = false
			s.pruneInFlight.Store(false)
			if totalRounds >= maxAsyncPruneRounds || !s.prunePending.Swap(false) {
				return
			}
			s.mu.RLock()
			closed := s.closed
			s.mu.RUnlock()
			if closed || (s.pruneCtx != nil && s.pruneCtx.Err() != nil) {
				return
			}
			if !s.pruneInFlight.CompareAndSwap(false, true) {
				return
			}
			ownsFlight = true
		}
	}()
}

func (s *ActivityStore) pruneExpiredLocked(basePath string) {
	if s.cfg.RetentionDays <= 0 {
		return
	}
	cutoff := s.now().Add(-time.Duration(s.cfg.RetentionDays) * 24 * time.Hour)
	for i := 1; i <= maxRotatedBackups; i++ {
		p := fmt.Sprintf("%s.%d", basePath, i)
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.ModTime().Before(cutoff) {
			_ = os.Remove(p)
		}
	}
}

func parseJSONLLineTime(line []byte, tsField string) (time.Time, bool) {
	var probe struct {
		Time      string `json:"time"`
		Timestamp string `json:"timestamp"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return time.Time{}, false
	}
	raw := probe.Time
	if tsField == "timestamp" {
		raw = probe.Timestamp
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}, false
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t, true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, true
	}
	return time.Time{}, false
}

// pruneExpiredJSONLLocked streams through an active JSONL file and atomically drops entries
// older than cutoff, keeping 0600 permissions. It fast-paths out when the first valid entry is fresh.
func (s *ActivityStore) pruneExpiredJSONLLocked(path, tsField string, cutoff time.Time) string {
	info, err := os.Stat(path)
	if err != nil {
		return ""
	}
	f, err := os.Open(path)
	if err != nil {
		return fmt.Sprintf("open %s: %v", path, err)
	}
	br := bufio.NewReaderSize(f, 64*1024)
	var prefix [][]byte
	needsRewrite := false
	for {
		rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
		if len(rawLine) > 0 {
			trimmed := strings.TrimSpace(string(rawLine))
			if trimmed != "" {
				if ts, ok := parseJSONLLineTime([]byte(trimmed), tsField); ok {
					if !ts.Before(cutoff) {
						_ = f.Close()
						return ""
					}
					needsRewrite = true
					prefix = append(prefix, rawLine)
					break
				}
			}
			prefix = append(prefix, rawLine)
		}
		if !complete || rErr != nil {
			break
		}
	}
	if !needsRewrite {
		_ = f.Close()
		return ""
	}

	tmp, err := os.CreateTemp(s.dir, ".graft-prune-*.tmp")
	if err != nil {
		_ = f.Close()
		return fmt.Sprintf("create temp for %s: %v", path, err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpName)
		}
	}()
	bw := bufio.NewWriterSize(tmp, 64*1024)
	kept := 0
	dropped := 0
	processLine := func(rawLine []byte) error {
		trimmed := strings.TrimSpace(string(rawLine))
		if trimmed == "" {
			return nil
		}
		if ts, ok := parseJSONLLineTime([]byte(trimmed), tsField); ok {
			if ts.Before(cutoff) {
				dropped++
				return nil
			}
		} else if info.ModTime().Before(cutoff) {
			dropped++
			return nil
		}
		if _, err := bw.Write(rawLine); err != nil {
			return err
		}
		if rawLine[len(rawLine)-1] != '\n' {
			if err := bw.WriteByte('\n'); err != nil {
				return err
			}
		}
		kept++
		return nil
	}
	for _, rawLine := range prefix {
		if err := processLine(rawLine); err != nil {
			_ = f.Close()
			_ = tmp.Close()
			return fmt.Sprintf("write temp for %s: %v", path, err)
		}
	}
	for {
		rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
		if len(rawLine) > 0 {
			if err := processLine(rawLine); err != nil {
				_ = f.Close()
				_ = tmp.Close()
				return fmt.Sprintf("write temp for %s: %v", path, err)
			}
		}
		if !complete || rErr != nil {
			break
		}
	}
	_ = f.Close()
	if dropped == 0 {
		_ = tmp.Close()
		return ""
	}
	if kept == 0 {
		_ = tmp.Close()
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Sprintf("remove expired %s: %v", path, err)
		}
		_ = atomicfile.SyncDir(s.dir)
		return ""
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("flush temp for %s: %v", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("chmod temp for %s: %v", path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Sprintf("sync temp for %s: %v", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Sprintf("close temp for %s: %v", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Sprintf("rename temp -> %s: %v", path, err)
	}
	cleanupTmp = false
	_ = atomicfile.SyncDir(s.dir)
	return ""
}
