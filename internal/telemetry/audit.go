package telemetry

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// AuditFilter narrows telemetry audit analysis to a lookback window, repo, or session.
type AuditFilter struct {
	Since     time.Duration
	Repo      string
	SessionID string
}

// PooledSessionGroup captures multiple MCP connections sharing the same principal,
// client, and workspace (e.g. Gemini Web connection pools).
type PooledSessionGroup struct {
	WorkspaceID      string   `json:"workspace_id,omitempty"`
	Repo             string   `json:"repo,omitempty"`
	ClientName       string   `json:"client_name,omitempty"`
	SessionIDs       []string `json:"session_ids"`
	SessionGroupSize int      `json:"session_group_size"`
	ToolCalls        int      `json:"tool_calls"`
}

// FlaggedSession reports one session/group exhibiting quality or grounding risks.
type FlaggedSession struct {
	SessionID        string   `json:"session_id"`
	WorkspaceID      string   `json:"workspace_id,omitempty"`
	Repo             string   `json:"repo,omitempty"`
	SessionGroupSize int      `json:"session_group_size"`
	ToolCalls        int      `json:"tool_calls"`
	Flags            []string `json:"flags"`
	Suggestions      []string `json:"suggestions"`
}

// AuditReport summarizes behavioral grounding, truncation, and pooling quality signals.
type AuditReport struct {
	WindowStart                  time.Time            `json:"window_start"`
	WindowEnd                    time.Time            `json:"window_end"`
	TotalSessions                int                  `json:"total_sessions"`
	PooledSessionGroups          []PooledSessionGroup `json:"pooled_session_groups,omitempty"`
	TotalToolCalls               int                  `json:"total_tool_calls"`
	PartialReadTotal             int                  `json:"partial_read_total"`
	PartialReadUnfollowed        int                  `json:"partial_read_unfollowed"`
	PartialReadUnfollowedRate    float64              `json:"partial_read_unfollowed_rate"`
	ZeroSearchBeforeSubmitCount  int                  `json:"zero_search_before_submit_count"`
	StaleVerifyBeforeSubmitCount int                  `json:"stale_verify_before_submit_count"`
	ResponseTruncatedCount       int                  `json:"response_truncated_count"`
	ArgsPreviewTruncatedCount    int                  `json:"args_preview_truncated_count"`
	TruncationLoopCount          int                  `json:"truncation_loop_count"`
	ErrorsByCode                 map[string]int       `json:"errors_by_code"`
	FlaggedSessions              []FlaggedSession     `json:"flagged_sessions,omitempty"`
}

// LoadAuditFromDir reads rotated JSONL/gzip telemetry shards directly from dir and computes an AuditReport.
func LoadAuditFromDir(dir string, filter AuditFilter) (AuditReport, error) {
	rec := &Recorder{cfg: RecorderConfig{Dir: dir}}
	return rec.Audit(filter)
}

// Audit analyzes persisted + buffered telemetry turns for quality and grounding defects.
func (r *Recorder) Audit(filter AuditFilter) (AuditReport, error) {
	now := r.nowUTC()
	var cutoff time.Time
	if filter.Since > 0 {
		cutoff = now.Add(-filter.Since)
	}
	ds, err := r.loadDataset(cutoff)
	if err != nil {
		return AuditReport{}, err
	}
	return computeAudit(ds, cutoff, now, filter), nil
}

type auditGroup struct {
	key         string
	workspaceID string
	repo        string
	clientName  string
	sessions    map[string]bool
	turns       []LLMToolTurn
}

const auditPoolIdleWindow = 30 * time.Minute

func computeAudit(ds *parsedDataset, cutoff, now time.Time, filter AuditFilter) AuditReport {
	rep := AuditReport{
		WindowStart:  cutoff,
		WindowEnd:    now,
		ErrorsByCode: make(map[string]int),
	}
	seenSessions := make(map[string]bool)
	rawGroups := make(map[string][]LLMToolTurn)

	for _, turn := range ds.turns {
		if !cutoff.IsZero() && !turn.TS.IsZero() && turn.TS.Before(cutoff) {
			continue
		}
		if filter.Repo != "" && !strings.EqualFold(turn.Workspace.Repo, filter.Repo) {
			continue
		}
		if filter.SessionID != "" && turn.SessionID != filter.SessionID {
			continue
		}
		if turn.SessionID != "" {
			seenSessions[turn.SessionID] = true
		}
		rep.TotalToolCalls++

		gKey := turn.SessionID
		if turn.PrincipalSubject != "" && turn.ClientName != "" && turn.Workspace.ID != "" {
			gKey = "pool|" + turn.PrincipalSubject + "|" + turn.ClientName + "|" + turn.Workspace.ID
		} else if gKey == "" {
			gKey = "ws|" + turn.Workspace.ID
		}
		rawGroups[gKey] = append(rawGroups[gKey], turn)
	}

	// Split pooled buckets across >30m idle gaps so unrelated conversations sharing a workspace are not conflated.
	var groups []*auditGroup
	rawKeys := make([]string, 0, len(rawGroups))
	for k := range rawGroups {
		rawKeys = append(rawKeys, k)
	}
	sort.Strings(rawKeys)
	for _, k := range rawKeys {
		turns := rawGroups[k]
		sort.Slice(turns, func(i, j int) bool {
			if !turns[i].TS.Equal(turns[j].TS) {
				return turns[i].TS.Before(turns[j].TS)
			}
			return turns[i].SessionSeq < turns[j].SessionSeq
		})
		isPool := strings.HasPrefix(k, "pool|")
		var cur *auditGroup
		var prevTS time.Time
		windowIdx := 0
		for _, turn := range turns {
			if cur == nil || (isPool && !prevTS.IsZero() && !turn.TS.IsZero() && turn.TS.Sub(prevTS) > auditPoolIdleWindow) {
				windowIdx++
				cur = &auditGroup{
					key:         fmt.Sprintf("%s#%d", k, windowIdx),
					workspaceID: turn.Workspace.ID,
					repo:        turn.Workspace.Repo,
					clientName:  turn.ClientName,
					sessions:    make(map[string]bool),
				}
				groups = append(groups, cur)
			}
			if turn.SessionID != "" {
				cur.sessions[turn.SessionID] = true
			}
			if cur.repo == "" && turn.Workspace.Repo != "" {
				cur.repo = turn.Workspace.Repo
			}
			if cur.clientName == "" && turn.ClientName != "" {
				cur.clientName = turn.ClientName
			}
			cur.turns = append(cur.turns, turn)
			if !turn.TS.IsZero() {
				prevTS = turn.TS
			}
		}
	}

	rep.TotalSessions = len(seenSessions)

	for _, g := range groups {

		sids := make([]string, 0, len(g.sessions))
		for sid := range g.sessions {
			sids = append(sids, sid)
		}
		sort.Strings(sids)
		groupSize := len(sids)
		if groupSize == 0 {
			groupSize = 1
		}
		if groupSize > 1 {
			rep.PooledSessionGroups = append(rep.PooledSessionGroups, PooledSessionGroup{
				WorkspaceID:      g.workspaceID,
				Repo:             g.repo,
				ClientName:       g.clientName,
				SessionIDs:       sids,
				SessionGroupSize: groupSize,
				ToolCalls:        len(g.turns),
			})
		}

		sawSearch := false
		lastEditIdx := -1
		lastVerifyIdx := -1
		partialSeen := make(map[string]bool)
		pendingPartial := make(map[string]bool)

		gZeroSearch := false
		gStaleVerify := false
		gTruncLoop := false
		gHasErrors := false

		for i, turn := range g.turns {
			if turn.Signals.Truncated {
				rep.ResponseTruncatedCount++
			}
			if turn.Signals.ArgsPreviewTruncated {
				rep.ArgsPreviewTruncatedCount++
			}
			if i > 0 && turn.Signals.Truncated && g.turns[i-1].Signals.Truncated && turn.Tool.Name == g.turns[i-1].Tool.Name {
				rep.TruncationLoopCount++
				gTruncLoop = true
			}
			if turn.Execution.IsError || (turn.Execution.ErrorCode != "" && turn.Execution.ErrorCode != "E_OK") {
				code := turn.Execution.ErrorCode
				if code == "" {
					code = "E_UNKNOWN"
				}
				rep.ErrorsByCode[code]++
				gHasErrors = true
			}

			switch turn.Tool.Name {
			case "read_file":
				p := extractArgString(turn.Tool.Args, "path")
				if p == "" {
					continue
				}
				if turn.Signals.HasMore {
					partialSeen[p] = true
					pendingPartial[p] = true
				} else if pendingPartial[p] && !strings.EqualFold(extractArgString(turn.Tool.Args, "mode"), "outline") &&
					(turn.Signals.Paginated || hasReadContinuationArg(turn.Tool.Args) || isFullReadTurn(turn)) {
					delete(pendingPartial, p)
				}
			case "search_text":
				sawSearch = true
			case "edit_file", "github_rebase":
				if !turn.Execution.IsError {
					lastEditIdx = i
				}
			case "run_command", "task_status", "ssh_exec", "colab_exec":
				if !turn.Execution.IsError && turn.Execution.ExitCode == 0 && !turn.Execution.Detached &&
					(turn.Execution.TaskStatus == "" || turn.Execution.TaskStatus == "completed") &&
					!isTrivialAuditArgv(turn.Tool.Args) {
					lastVerifyIdx = i
				}
			case "github_submit_pr":
				if turn.Tool.Action == "submit_pr_preflight" {
					continue
				}
				if lastEditIdx >= 0 && !sawSearch {
					rep.ZeroSearchBeforeSubmitCount++
					gZeroSearch = true
				}
				if lastEditIdx >= 0 && lastEditIdx > lastVerifyIdx {
					rep.StaleVerifyBeforeSubmitCount++
					gStaleVerify = true
				}
			}
		}

		rep.PartialReadTotal += len(partialSeen)
		rep.PartialReadUnfollowed += len(pendingPartial)

		var flags []string
		var suggestions []string
		if len(pendingPartial) > 0 {
			flags = append(flags, "partial_read_unfollowed")
			suggestions = append(suggestions, fmt.Sprintf("paginate %d partially read file(s) until has_more=false", len(pendingPartial)))
		}
		if gZeroSearch {
			flags = append(flags, "zero_search_before_submit")
			suggestions = append(suggestions, "run search_text for prior art and registries before submitting edits")
		}
		if gStaleVerify {
			flags = append(flags, "stale_verify_before_submit")
			suggestions = append(suggestions, "re-run required verification checks after the latest edit before github_submit_pr")
		}
		if gTruncLoop {
			flags = append(flags, "truncation_loop")
			suggestions = append(suggestions, "narrow list_files/search_text scope or page with offset/next_offset instead of repeating truncated calls")
		}
		if gHasErrors {
			flags = append(flags, "tool_errors")
			suggestions = append(suggestions, "inspect errors_by_code and address failing tool or gate calls")
		}
		if len(flags) > 0 {
			primarySID := ""
			if len(sids) > 0 {
				primarySID = sids[0]
			}
			rep.FlaggedSessions = append(rep.FlaggedSessions, FlaggedSession{
				SessionID:        primarySID,
				WorkspaceID:      g.workspaceID,
				Repo:             g.repo,
				SessionGroupSize: groupSize,
				ToolCalls:        len(g.turns),
				Flags:            flags,
				Suggestions:      suggestions,
			})
		}
	}

	if rep.PartialReadTotal > 0 {
		rep.PartialReadUnfollowedRate = math.Round(float64(rep.PartialReadUnfollowed)/float64(rep.PartialReadTotal)*1000) / 1000
	}
	sort.Slice(rep.FlaggedSessions, func(i, j int) bool {
		if len(rep.FlaggedSessions[i].Flags) != len(rep.FlaggedSessions[j].Flags) {
			return len(rep.FlaggedSessions[i].Flags) > len(rep.FlaggedSessions[j].Flags)
		}
		return rep.FlaggedSessions[i].SessionID < rep.FlaggedSessions[j].SessionID
	})
	return rep
}

func extractArgString(args map[string]any, key string) string {
	if args == nil {
		return ""
	}
	s, ok := args[key].(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func hasReadContinuationArg(args map[string]any) bool {
	if args == nil {
		return false
	}
	if _, ok := args["ranges"]; ok {
		return true
	}
	if raw, ok := args["start_line"].(float64); ok && raw > 1 {
		return true
	}
	return false
}

func isFullReadTurn(turn LLMToolTurn) bool {
	if turn.Signals.HasMore || turn.Tool.Action == "outline" {
		return false
	}
	return turn.Tool.Action == "lines" && !turn.Signals.Truncated
}

func isTrivialAuditArgv(args map[string]any) bool {
	if args == nil {
		return false
	}
	raw, ok := args["argv"].([]any)
	if !ok || len(raw) == 0 {
		return false
	}
	bin, ok := raw[0].(string)
	if !ok || strings.TrimSpace(bin) == "" {
		return false
	}
	norm := strings.ToLower(strings.TrimSpace(bin))
	if idx := strings.LastIndexAny(norm, "/\\"); idx >= 0 {
		norm = norm[idx+1:]
	}
	norm = strings.TrimSuffix(norm, ".exe")
	trivial := []string{
		"awk", "basename", "cat", "date", "dirname", "echo", "env", "false",
		"find", "git", "grep", "head", "id", "ls", "printenv", "printf", "pwd",
		"readlink", "realpath", "rg", "sed", "stat", "tail", "tree", "true",
		"type", "uname", "wc", "which", "whoami",
	}
	if slices.Contains(trivial, norm) {
		return true
	}
	if len(raw) >= 2 {
		if a1, ok := raw[1].(string); ok {
			first := strings.ToLower(strings.TrimSpace(a1))
			switch first {
			case "version", "--version", "-version", "help", "--help", "-h":
				return true
			case "-v":
				if len(raw) == 2 {
					return true
				}
			}
			if first != "-c" {
				for _, extra := range raw[2:] {
					if s, sOK := extra.(string); sOK {
						low := strings.ToLower(strings.TrimSpace(s))
						if low == "--help" || low == "-h" || low == "--version" {
							return true
						}
					}
				}
			}
			if auditPythonBinRe.MatchString(norm) && len(raw) >= 2 {
				optimize := false
				hasC := false
				code := ""
				for i := 1; i < len(raw); i++ {
					s, sOK := raw[i].(string)
					if !sOK || s == "--" {
						break
					}
					if !strings.HasPrefix(s, "-") || s == "-" {
						break
					}
					if s == "-W" || s == "-X" || s == "--check-hash-based-pycs" {
						i++
						continue
					}
					if strings.HasPrefix(s, "--check-hash-based-pycs=") {
						continue
					}
					if s == "-O" || s == "-OO" {
						optimize = true
						continue
					}
					if s == "-c" {
						hasC = true
						if i+1 < len(raw) {
							if cs, ok := raw[i+1].(string); ok {
								code = cs
							}
						}
						break
					}
					if len(s) > 2 && !strings.HasPrefix(s, "--") {
						for j := 1; j < len(s); j++ {
							switch s[j] {
							case 'O':
								optimize = true
							case 'W', 'X':
								if j == len(s)-1 {
									i++
								}
								j = len(s)
							case 'c':
								hasC = true
								if j+1 < len(s) {
									code = s[j+1:]
								} else if i+1 < len(raw) {
									if cs, ok := raw[i+1].(string); ok {
										code = cs
									}
								}
								j = len(s)
							}
						}
						if hasC {
							break
						}
					}
				}
				if hasC && !isRealPythonInlineCheckAudit(code, optimize) {
					return true
				}
			}
		}
	}
	return false
}

var (
	auditPythonBinRe     = regexp.MustCompile(`^python(\d+(\.\d+)*)?$`)
	auditPyAssertRe      = regexp.MustCompile(`(?:^\s*|(?:^|\s)(?:if|elif|else|for|while|with|try|except|finally)[^:\n]*:\s*)assert\b`)
	auditPyConstAssertRe = regexp.MustCompile(`(?:^\s*|(?:^|\s)(?:if|elif|else|for|while|with|try|except|finally)[^:\n]*:\s*)assert\s+(?:\(\s*)?(?:true|1|not\s+false)(?:\s*\))?(?:\s*,.*)?$`)
	auditPyRunnerRe      = regexp.MustCompile(`\b(?:pytest|unittest)\.main\s*\(`)
)

func isRealPythonInlineCheckAudit(code string, optimizeEnabled bool) bool {
	if strings.TrimSpace(code) == "" {
		return false
	}
	var scrubbed strings.Builder
	quote := ""
	inComment := false
	escaped := false
	for i := 0; i < len(code); i++ {
		ch := code[i]
		if inComment {
			if ch == '\n' {
				inComment = false
				scrubbed.WriteByte('\n')
			}
			continue
		}
		if quote != "" {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if strings.HasPrefix(code[i:], quote) {
				i += len(quote) - 1
				quote = ""
				scrubbed.WriteByte(' ')
			}
			continue
		}
		switch ch {
		case '#':
			inComment = true
		case '\'':
			if strings.HasPrefix(code[i:], "'''") {
				quote = "'''"
				i += 2
			} else {
				quote = "'"
			}
		case '"':
			if strings.HasPrefix(code[i:], `"""`) {
				quote = `"""`
				i += 2
			} else {
				quote = `"`
			}
		default:
			scrubbed.WriteByte(ch)
		}
	}
	clean := strings.ToLower(scrubbed.String())
	if auditPyRunnerRe.MatchString(clean) {
		return true
	}
	if optimizeEnabled {
		return false
	}
	for _, rawStmt := range strings.FieldsFunc(clean, func(r rune) bool { return r == ';' || r == '\n' }) {
		stmt := strings.TrimSpace(rawStmt)
		if auditPyAssertRe.MatchString(stmt) && !auditPyConstAssertRe.MatchString(stmt) {
			return true
		}
	}
	return false
}
