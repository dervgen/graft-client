package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"time"
)

// candidateFilesOrdered returns existing active and rotated files newest-first.
func candidateFilesOrdered(basePath string) []string {
	out := make([]string, 0, maxRotatedBackups+1)
	if _, err := os.Stat(basePath); err == nil {
		out = append(out, basePath)
	}
	for i := 1; i <= maxRotatedBackups; i++ {
		p := fmt.Sprintf("%s.%d", basePath, i)
		if _, err := os.Stat(p); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func readLinesReversed(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var lines []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), maxScanLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line != "" {
			lines = append(lines, line)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	slices.Reverse(lines)
	return lines, nil
}

// QueryOperations returns matching operation records ordered newest-first plus total matched count.
func (s *ActivityStore) QueryOperations(f OperationFilter) ([]OperationRecord, int, error) {
	if s == nil {
		return []OperationRecord{}, 0, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db != nil {
		return s.queryOperationsSQLite(f)
	}
	if s.hasSQLite {
		return []OperationRecord{}, 0, errAuditStoreClosed
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultOpsQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	toolFilter := strings.ToLower(strings.TrimSpace(f.Tool))
	statusFilter := strings.ToLower(strings.TrimSpace(f.Status))
	sessionFilter := strings.TrimSpace(f.SessionID)
	clientSessionFilter := strings.TrimSpace(f.ClientSessionID)
	parentSessionFilter := strings.TrimSpace(f.ParentSessionID)
	subAgentIDFilter := strings.TrimSpace(f.SubAgentID)
	subAgentRoleFilter := strings.ToLower(strings.TrimSpace(f.SubAgentRole))
	attrSourceFilter := strings.ToLower(strings.TrimSpace(f.AttributionSource))
	q := strings.ToLower(strings.TrimSpace(f.Query))

	var matched []OperationRecord
	total := 0
	for _, p := range candidateFilesOrdered(s.opsPath) {
		lines, err := readLinesReversed(p)
		if err != nil {
			return nil, 0, err
		}
		for _, line := range lines {
			var rec OperationRecord
			if json.Unmarshal([]byte(line), &rec) != nil {
				continue
			}
			if toolFilter != "" && strings.ToLower(rec.Tool) != toolFilter && strings.ToLower(rec.Event) != toolFilter {
				continue
			}
			if statusFilter != "" && strings.ToLower(rec.Status) != statusFilter {
				continue
			}
			if sessionFilter != "" && rec.SessionID != sessionFilter {
				continue
			}
			if clientSessionFilter != "" && rec.ClientSessionID != clientSessionFilter {
				continue
			}
			if parentSessionFilter != "" && rec.ParentSessionID != parentSessionFilter {
				continue
			}
			if subAgentIDFilter != "" && rec.SubAgentID != subAgentIDFilter {
				continue
			}
			if subAgentRoleFilter != "" && strings.ToLower(rec.SubAgentRole) != subAgentRoleFilter {
				continue
			}
			if attrSourceFilter != "" && strings.ToLower(rec.AttributionSource) != attrSourceFilter {
				continue
			}
			if q != "" {
				haystack := strings.ToLower(strings.Join([]string{
					rec.ID, rec.Event, rec.CallID, rec.SessionID,
					rec.ClientSessionID, rec.ParentSessionID, rec.SubAgentID, rec.SubAgentRole, rec.AttributionSource,
					rec.WorkspaceID, rec.Repo, rec.Tool, rec.Action, rec.ErrorCode, rec.ArgvPreview,
					rec.ArgsPreview, rec.ResultPreview,
				}, " "))
				if !strings.Contains(haystack, q) {
					continue
				}
			}
			total++
			if len(matched) < limit {
				matched = append(matched, rec)
			}
		}
	}
	if matched == nil {
		matched = []OperationRecord{}
	}
	return matched, total, nil
}

// ClearOperations deletes all SQLite audit tables and any legacy/rotated operation history files.
func (s *ActivityStore) ClearOperations() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	rmErr := removeWithBackups(s.opsPath)
	var dbErr error
	if s.hasSQLite {
		dbErr = s.clearSQLiteOperations()
	}
	clearedAt := s.now()
	s.mu.Unlock()
	if dbErr != nil {
		return dbErr
	}
	if rmErr != nil {
		return rmErr
	}
	s.emitEvent("records_cleared", map[string]any{
		"scope":      "operations",
		"cleared_at": clearedAt,
	})
	return nil
}

func levelRank(lvl string) int {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "debug":
		return 0
	case "info", "":
		return 1
	case "warn", "warning":
		return 2
	case "error":
		return 3
	default:
		return 1
	}
}

// QueryLogs returns matching structured log entries ordered newest-first plus total matched count.
func (s *ActivityStore) QueryLogs(f LogFilter) ([]LogEntry, int, error) {
	if s == nil {
		return []LogEntry{}, 0, nil
	}
	limit := f.Limit
	if limit <= 0 {
		limit = defaultLogQueryLimit
	}
	if limit > maxQueryLimit {
		limit = maxQueryLimit
	}
	minRank := -1
	if strings.TrimSpace(f.Level) != "" {
		minRank = levelRank(f.Level)
	}
	q := strings.ToLower(strings.TrimSpace(f.Query))

	var matched []LogEntry
	total := 0
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range candidateFilesOrdered(s.logPath) {
		lines, err := readLinesReversed(p)
		if err != nil {
			return nil, 0, err
		}
		for _, line := range lines {
			var entry LogEntry
			if json.Unmarshal([]byte(line), &entry) != nil {
				continue
			}
			if minRank >= 0 && levelRank(entry.Level) < minRank {
				continue
			}
			if q != "" {
				attrsJSON, _ := json.Marshal(entry.Attrs)
				haystack := strings.ToLower(entry.Level + " " + entry.Msg + " " + string(attrsJSON))
				if !strings.Contains(haystack, q) {
					continue
				}
			}
			total++
			if len(matched) < limit {
				matched = append(matched, entry)
			}
		}
	}
	if matched == nil {
		matched = []LogEntry{}
	}
	return matched, total, nil
}

// ClearLogs deletes the active and rotated structured log files.
func (s *ActivityStore) ClearLogs() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	err := removeWithBackups(s.logPath)
	clearedAt := s.now()
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.emitEvent("records_cleared", map[string]any{
		"scope":      "logs",
		"cleared_at": clearedAt,
	})
	return nil
}

func removeWithBackups(basePath string) error {
	var firstErr error
	if err := os.Remove(basePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		firstErr = err
	}
	for i := 1; i <= maxRotatedBackups; i++ {
		if err := os.Remove(fmt.Sprintf("%s.%d", basePath, i)); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// Stats returns counts of stored operation records and log entries without loading payloads into memory.
func (s *ActivityStore) Stats() (opsCount int, logsCount int) {
	if s == nil {
		return 0, 0
	}
	s.mu.RLock()
	if s.db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
		if err := s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM operations").Scan(&opsCount); err != nil {
			slog.Warn("agent: failed to query operations count", "error", err)
		}
		cancel()
	} else if !s.hasSQLite {
		opsCount = countJSONLLines(s.opsPath)
	}
	logsCount = countJSONLLines(s.logPath)
	s.mu.RUnlock()
	return opsCount, logsCount
}

// AuditCounts returns row counts for indexed SQLite audit tables without loading payloads.
func (s *ActivityStore) AuditCounts() (sessionsCount, commandsCount, filesCount, prsCount int) {
	if s == nil {
		return 0, 0, 0, 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0, 0, 0, 0
	}
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions").Scan(&sessionsCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM command_runs").Scan(&commandsCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses").Scan(&filesCount)
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM pull_requests").Scan(&prsCount)
	return sessionsCount, commandsCount, filesCount, prsCount
}

// ModifiedFilesCount returns the count of write/edit/delete/move file access records in SQLite.
func (s *ActivityStore) ModifiedFilesCount() int {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.db == nil {
		return 0
	}
	var n int
	ctx, cancel := context.WithTimeout(context.Background(), sqliteOpTimeout)
	defer cancel()
	_ = s.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM file_accesses WHERE LOWER(access_kind) IN ('write','edit','delete','move')").Scan(&n)
	return n
}

func countJSONLLines(basePath string) int {
	total := 0
	for _, p := range candidateFilesOrdered(basePath) {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 0, 64*1024), maxScanLineBytes)
		for sc.Scan() {
			if strings.TrimSpace(sc.Text()) != "" {
				total++
			}
		}
		if err := sc.Err(); err != nil {
			slog.Warn("activity: scan error while counting JSONL lines", "path", p, "error", err)
		}
		_ = f.Close()
	}
	return total
}

func readCompleteLineBounded(r *bufio.Reader, limit int) (line []byte, complete bool, err error) {
	var buf []byte
	for {
		frag, rErr := r.ReadSlice('\n')
		if len(buf)+len(frag) > limit {
			// Drain remainder of oversized line so caller can skip cleanly.
			if errors.Is(rErr, bufio.ErrBufferFull) {
				for errors.Is(rErr, bufio.ErrBufferFull) {
					_, rErr = r.ReadSlice('\n')
				}
			}
			return nil, rErr == nil, rErr
		}
		buf = append(buf, frag...)
		if rErr == nil {
			return buf, true, nil
		}
		if errors.Is(rErr, bufio.ErrBufferFull) {
			continue
		}
		return buf, false, rErr
	}
}

// FollowLogs polls agent.log for newly appended entries until ctx is canceled.
func (s *ActivityStore) FollowLogs(ctx context.Context, minLevel, query string, emit func(LogEntry)) error {
	if s == nil || emit == nil {
		return nil
	}
	var offset int64
	var lastInfo os.FileInfo
	if info, err := os.Stat(s.logPath); err == nil {
		offset = info.Size()
		lastInfo = info
	}
	minRank := -1
	if strings.TrimSpace(minLevel) != "" {
		minRank = levelRank(minLevel)
	}
	q := strings.ToLower(strings.TrimSpace(query))

	ticker := time.NewTicker(400 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			info, err := os.Stat(s.logPath)
			if err != nil {
				offset = 0
				lastInfo = nil
				continue
			}
			if (lastInfo != nil && !os.SameFile(lastInfo, info)) || info.Size() < offset {
				// Replaced (new inode) or truncated/rotated; start from beginning of new file.
				offset = 0
			}
			lastInfo = info
			if info.Size() == offset {
				continue
			}
			f, err := os.Open(s.logPath)
			if err != nil {
				continue
			}
			if _, err := f.Seek(offset, io.SeekStart); err == nil {
				br := bufio.NewReaderSize(f, 64*1024)
				for {
					rawLine, complete, rErr := readCompleteLineBounded(br, maxScanLineBytes)
					if !complete {
						// Incomplete trailing line without '\n'; leave offset unchanged so the
						// next poll re-reads it once flushed.
						break
					}
					offset += int64(len(rawLine))
					if len(rawLine) == 0 {
						continue
					}
					line := strings.TrimSpace(string(rawLine))
					if line == "" {
						continue
					}
					var entry LogEntry
					if json.Unmarshal([]byte(line), &entry) != nil {
						continue
					}
					if minRank >= 0 && levelRank(entry.Level) < minRank {
						continue
					}
					if q != "" {
						attrsJSON, _ := json.Marshal(entry.Attrs)
						haystack := strings.ToLower(entry.Level + " " + entry.Msg + " " + string(attrsJSON))
						if !strings.Contains(haystack, q) {
							continue
						}
					}
					emit(entry)
					if rErr != nil {
						break
					}
				}
			}
			_ = f.Close()
		}
	}
}
