package remoterun

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

const (
	// ColabExitSentinelPrefix marks the authoritative remote command exit code inside colab exec output.
	ColabExitSentinelPrefix   = "GRAFT_EXIT_CODE="
	colabRunSentinelPrefix    = "GRAFT_EXIT_CODE_"
	releasedLeaseRetention    = 7 * 24 * time.Hour
	maxRetainedReleasedLeases = 100
	leaseRetryBaseBackoff     = 30 * time.Second
	leaseRetryMaxBackoff      = 15 * time.Minute
)

var (
	cuBalanceRegex      = regexp.MustCompile(`(?i)(?:current\s+balance|compute\s+units?\s+(?:remaining|available|balance)|(?:available|remaining)\s+compute\s+units?|balance)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)`)
	colabRunIDValidRe   = regexp.MustCompile(`^run_[a-f0-9]+$`)
	sessionGPUModelRe   = regexp.MustCompile(`(?i)\b(T4\s+--high-mem|T4|L4|A100|H100|G4|V100|CPU)\b`)
	bracketTokenRegex   = regexp.MustCompile(`^\[([^\]]+)\]\s*(.*)$`)
	sessionNameSafeRe   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{1,63}$`)
	colabSentinelLineRe = regexp.MustCompile(`(?m)^GRAFT_EXIT_CODE=(-?[0-9]+)\r?$`)
	colabScriptRunIDRe  = regexp.MustCompile(`\.graft-colab-exec-(run_[a-f0-9]+)-`)
	colabHTTP412Re      = regexp.MustCompile(`\b412\b`)
	colabHTTP403Re      = regexp.MustCompile(`\b403\b`)
	colabHTTP503Re      = regexp.MustCompile(`\b503\b`)
)

// NormalizeColabAccelerator validates and canonicalizes a Colab runtime tier string.
func NormalizeColabAccelerator(raw string) (string, error) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return "T4", nil
	}
	model := strings.ToUpper(fields[0])
	switch model {
	case "CPU", "T4", "L4", "A100", "H100", "G4":
	default:
		return "", fmt.Errorf("%w: unsupported colab accelerator %q (allowed: CPU, CPU --high-mem, T4, T4 --high-mem, L4, A100, H100, G4)", ErrInvalidInput, raw)
	}
	highMem := false
	for _, flag := range fields[1:] {
		if strings.EqualFold(flag, "--high-mem") {
			highMem = true
		} else {
			return "", fmt.Errorf("%w: unsupported colab accelerator option %q", ErrInvalidInput, flag)
		}
	}
	if highMem && (model == "CPU" || model == "T4") {
		return model + " --high-mem", nil
	}
	return model, nil
}

// ColabGPUBaseModel extracts the accelerator base family ("CPU", "T4", "L4", etc.).
func ColabGPUBaseModel(normSpec string) string {
	fields := strings.Fields(strings.TrimSpace(normSpec))
	if len(fields) == 0 {
		return "CPU"
	}
	return strings.ToUpper(fields[0])
}

// IsExpensiveColabGPU returns true for premium GPU tiers requiring explicit confirm=true.
func IsExpensiveColabGPU(normSpec string) bool {
	switch ColabGPUBaseModel(normSpec) {
	case "A100", "H100", "G4":
		return true
	default:
		return false
	}
}

// ListColab returns host `colab` CLI readiness, registered accounts, and active/recent leases.
func (s *Store) ListColab() ListColabResult {
	s.mu.Lock()
	defer s.mu.Unlock()

	accs := make([]ColabAccountSummary, 0, len(s.colabAccounts))
	for _, rec := range s.colabAccounts {
		accs = append(accs, cloneColabSummary(rec.Summary))
	}
	sort.Slice(accs, func(i, j int) bool {
		if accs[i].Priority != accs[j].Priority {
			return accs[i].Priority < accs[j].Priority
		}
		if accs[i].IsDefault != accs[j].IsDefault {
			return accs[i].IsDefault
		}
		return accs[i].Alias < accs[j].Alias
	})

	leases := make([]ColabLease, 0, len(s.colabLeases))
	for _, l := range s.colabLeases {
		leases = append(leases, l)
	}
	sort.Slice(leases, func(i, j int) bool {
		if (leases[i].Status == LeaseActive) != (leases[j].Status == LeaseActive) {
			return leases[i].Status == LeaseActive
		}
		return leases[i].CreatedAt.After(leases[j].CreatedAt)
	})

	return ListColabResult{
		ColabAvailable: s.colabBinary != "",
		ColabBinary:    s.colabBinary,
		Accounts:       accs,
		Leases:         leases,
	}
}

// AddColabAccount validates, encrypts, and stores a Google Colab ADC credential slot.
func (s *Store) AddColabAccount(in AddColabAccountInput) (ColabAccountSummary, error) {
	alias := strings.ToLower(strings.TrimSpace(in.Alias))
	if !colabAliasRegex.MatchString(alias) || strings.Contains(alias, "@") {
		return ColabAccountSummary{}, fmt.Errorf("%w: alias must match ^[a-z0-9][a-z0-9-]{1,23}$ without '@'", ErrInvalidInput)
	}
	authMode := strings.ToLower(strings.TrimSpace(in.AuthMode))
	if authMode == "" {
		authMode = "adc"
	}
	if authMode != "adc" {
		return ColabAccountSummary{}, fmt.Errorf("%w: unsupported colab auth_mode %q (expected adc)", ErrInvalidInput, in.AuthMode)
	}
	credJSON, hint, err := validateColabCredentialsJSON(in.CredentialsJSON)
	if err != nil {
		return ColabAccountSummary{}, err
	}
	allowedGPUs, err := normalizeColabAllowedGPUs(in.AllowedGPUs)
	if err != nil {
		return ColabAccountSummary{}, err
	}
	prio := in.Priority
	if prio <= 0 {
		prio = 100
	}
	maxSame := in.MaxSameGPU
	if maxSame <= 0 {
		maxSame = 2
	} else if maxSame > 8 {
		return ColabAccountSummary{}, fmt.Errorf("%w: max_same_gpu must be 1..8", ErrInvalidInput)
	}
	maxTotal := in.MaxTotalSessions
	if maxTotal <= 0 {
		maxTotal = 3
	} else if maxTotal > 16 {
		return ColabAccountSummary{}, fmt.Errorf("%w: max_total_sessions must be 1..16", ErrInvalidInput)
	}
	minCU := 0.5
	if in.MinCUReserve != nil {
		if *in.MinCUReserve < 0 {
			return ColabAccountSummary{}, fmt.Errorf("%w: min_cu_reserve must be >= 0", ErrInvalidInput)
		}
		minCU = *in.MinCUReserve
	}

	s.mu.Lock()
	if len(s.colabAccounts) >= maxStoredColabAccs {
		s.mu.Unlock()
		return ColabAccountSummary{}, fmt.Errorf("%w: maximum Colab account limit (%d) reached", ErrQuotaExceeded, maxStoredColabAccs)
	}
	for _, existing := range s.colabAccounts {
		if existing.Summary.Alias == alias {
			s.mu.Unlock()
			return ColabAccountSummary{}, fmt.Errorf("%w: colab account alias %q already exists", ErrInvalidInput, alias)
		}
	}
	id, err := randomHexID("ca_")
	if err != nil {
		s.mu.Unlock()
		return ColabAccountSummary{}, err
	}
	now := s.now().UTC()
	isDefault := in.IsDefault || len(s.colabAccounts) == 0
	prev := cloneColabAccountsMap(s.colabAccounts)
	if isDefault {
		for k, rec := range s.colabAccounts {
			rec.Summary.IsDefault = false
			s.colabAccounts[k] = rec
		}
	}

	rec := colabAccountRecord{
		Summary: ColabAccountSummary{
			ID:               id,
			Alias:            alias,
			AuthMode:         authMode,
			MaskedHint:       hint,
			Priority:         prio,
			AllowedGPUs:      allowedGPUs,
			MaxSameGPU:       maxSame,
			MaxTotalSessions: maxTotal,
			MinCUReserve:     minCU,
			IsDefault:        isDefault,
			Status:           StatusUnverified,
			CreatedAt:        now,
			UpdatedAt:        now,
		},
		CredentialsJSON: credJSON,
	}
	s.colabAccounts[id] = rec
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.colabAccounts = prev
		s.mu.Unlock()
		return ColabAccountSummary{}, saveErr
	}
	onSecret := s.onSecret
	summary := cloneColabSummary(rec.Summary)
	s.mu.Unlock()

	registerColabSecrets(onSecret, credJSON)
	return summary, nil
}

// UpdateColabAccount mutates non-identifying quotas or rotates credentials for a Colab account slot.
func (s *Store) UpdateColabAccount(id string, in UpdateColabAccountInput) (ColabAccountSummary, error) {
	cleanID := strings.TrimSpace(id)
	if !colabIDPattern.MatchString(cleanID) {
		return ColabAccountSummary{}, fmt.Errorf("%w: invalid colab account id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	rec, ok := s.colabAccounts[cleanID]
	if !ok {
		s.mu.Unlock()
		return ColabAccountSummary{}, fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
	}
	prev := cloneColabAccountsMap(s.colabAccounts)

	if in.Priority != nil {
		if *in.Priority <= 0 {
			s.mu.Unlock()
			return ColabAccountSummary{}, fmt.Errorf("%w: priority must be > 0", ErrInvalidInput)
		}
		rec.Summary.Priority = *in.Priority
	}
	if in.AllowedGPUs != nil {
		gpus, err := normalizeColabAllowedGPUs(*in.AllowedGPUs)
		if err != nil {
			s.mu.Unlock()
			return ColabAccountSummary{}, err
		}
		rec.Summary.AllowedGPUs = gpus
	}
	if in.MaxSameGPU != nil {
		if *in.MaxSameGPU < 1 || *in.MaxSameGPU > 8 {
			s.mu.Unlock()
			return ColabAccountSummary{}, fmt.Errorf("%w: max_same_gpu must be 1..8", ErrInvalidInput)
		}
		rec.Summary.MaxSameGPU = *in.MaxSameGPU
	}
	if in.MaxTotalSessions != nil {
		if *in.MaxTotalSessions < 1 || *in.MaxTotalSessions > 16 {
			s.mu.Unlock()
			return ColabAccountSummary{}, fmt.Errorf("%w: max_total_sessions must be 1..16", ErrInvalidInput)
		}
		rec.Summary.MaxTotalSessions = *in.MaxTotalSessions
	}
	if in.MinCUReserve != nil {
		if *in.MinCUReserve < 0 {
			s.mu.Unlock()
			return ColabAccountSummary{}, fmt.Errorf("%w: min_cu_reserve must be >= 0", ErrInvalidInput)
		}
		rec.Summary.MinCUReserve = *in.MinCUReserve
	}
	if in.CredentialsJSON != nil {
		credJSON, hint, err := validateColabCredentialsJSON(*in.CredentialsJSON)
		if err != nil {
			s.mu.Unlock()
			return ColabAccountSummary{}, err
		}
		rec.CredentialsJSON = credJSON
		rec.Summary.MaskedHint = hint
		rec.Summary.Status = StatusUnverified
		rec.Summary.ActiveSessions = nil
		rec.Summary.CUBalance = nil
		rec.Summary.LastError = ""
	}
	if in.IsDefault != nil {
		if *in.IsDefault {
			for k, other := range s.colabAccounts {
				other.Summary.IsDefault = false
				s.colabAccounts[k] = other
			}
			rec.Summary.IsDefault = true
		} else {
			rec.Summary.IsDefault = false
		}
	}

	rec.Summary.UpdatedAt = s.now().UTC()
	s.colabAccounts[cleanID] = rec
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.colabAccounts = prev
		s.mu.Unlock()
		return ColabAccountSummary{}, saveErr
	}
	onSecret := s.onSecret
	summary := cloneColabSummary(rec.Summary)
	credJSON := rec.CredentialsJSON
	s.mu.Unlock()

	registerColabSecrets(onSecret, credJSON)
	return summary, nil
}

// DeleteColabAccount removes a Colab credential slot unless active, releasing, error, or in-flight leases reference it.
func (s *Store) DeleteColabAccount(id string) error {
	cleanID := strings.TrimSpace(id)
	if !colabIDPattern.MatchString(cleanID) {
		return fmt.Errorf("%w: invalid colab account id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	rec, ok := s.colabAccounts[cleanID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
	}
	alias := rec.Summary.Alias
	s.mu.Unlock()

	// Serialize deletion with in-flight CLI operations on this account's state directory.
	releaseAcc := s.acquireColabAccountMutex(alias)
	defer releaseAcc()

	s.mu.Lock()
	rec, ok = s.colabAccounts[cleanID]
	if !ok {
		s.mu.Unlock()
		return fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
	}
	if s.colabInFlightByAcc[cleanID] > 0 || s.colabExecInFlightByAcc[cleanID] > 0 {
		s.mu.Unlock()
		return fmt.Errorf("%w: colab account %q has an active allocation or exec in progress; retry shortly", ErrBusy, cleanID)
	}
	for _, lease := range s.colabLeases {
		if lease.AccountID == cleanID && (lease.Status == LeaseActive || lease.Status == LeaseReleasing || lease.Status == LeaseError) {
			s.mu.Unlock()
			return fmt.Errorf("%w: colab account %q still has unresolved lease %q (status=%s); release it first", ErrBusy, cleanID, lease.ID, lease.Status)
		}
	}
	prev := cloneColabAccountsMap(s.colabAccounts)
	delete(s.colabAccounts, cleanID)
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.colabAccounts = prev
		s.mu.Unlock()
		return saveErr
	}
	s.mu.Unlock()

	if alias != "" && s.dataDir != "" {
		if err := os.RemoveAll(filepath.Join(s.dataDir, "state", "colab", alias)); err != nil && s.logger != nil {
			s.logger.Warn("failed to remove deleted colab account state dir", "alias", alias, "error", err)
		}
	}
	return nil
}

// VerifyColabAccount probes `colab sessions` and `colab usage` using the account's isolated ADC credentials.
func (s *Store) VerifyColabAccount(ctx context.Context, id string) (ColabVerifyResult, error) {
	rec, err := s.resolveColabAccountByID(id)
	if err != nil {
		return ColabVerifyResult{}, err
	}
	colabBin := s.ColabBinary()
	if colabBin == "" {
		return ColabVerifyResult{}, fmt.Errorf("%w: google-colab-cli (colab) binary not found on host", ErrUnavailable)
	}

	releaseAcc := s.acquireColabAccountMutex(rec.Summary.Alias)
	defer releaseAcc()

	// Re-fetch under lock so concurrent DeleteColabAccount cannot resurrect state/colab/<alias>
	// and concurrent UpdateColabAccount rotates the credentials actually verified.
	s.mu.Lock()
	fresh, exists := s.colabAccounts[rec.Summary.ID]
	s.mu.Unlock()
	if !exists {
		return ColabVerifyResult{}, fmt.Errorf("%w: colab account %q", ErrNotFound, rec.Summary.ID)
	}
	rec = fresh

	env, prefixArgs, cleanup, err := s.prepareColabCLI(rec)
	if err != nil {
		return ColabVerifyResult{}, err
	}
	defer cleanup()

	sessArgs := append(slices.Clone(prefixArgs), "sessions")
	sessOut, sessErrOut, sessRC, sessErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, sessArgs...)
	checkedAt := s.now().UTC()
	combinedErr := sanitizeSecrets(strings.TrimSpace(string(sessOut)+"\n"+string(sessErrOut)), extractColabSecretVariants(rec.CredentialsJSON)...)

	var activeNames []string
	var cuBalance *float64
	if sessErr == nil && sessRC == 0 {
		for _, ps := range ParseColabSessions(string(sessOut)) {
			activeNames = append(activeNames, ps.Name)
		}
		usageArgs := append(slices.Clone(prefixArgs), "usage")
		uOut, _, uRC, uErr := s.runColabWithTimeout(ctx, 45*time.Second, env, colabBin, usageArgs...)
		if uErr == nil && uRC == 0 {
			cuBalance = ParseColabUsageCU(string(uOut))
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	cur, ok := s.colabAccounts[rec.Summary.ID]
	if !ok {
		return ColabVerifyResult{}, fmt.Errorf("%w: colab account %q", ErrNotFound, rec.Summary.ID)
	}
	prev := cloneColabAccountsMap(s.colabAccounts)
	cur.Summary.LastVerifiedAt = checkedAt
	cur.Summary.UpdatedAt = checkedAt
	if sessErr != nil || sessRC != 0 {
		cur.Summary.Status = StatusError
		if combinedErr == "" && sessErr != nil {
			combinedErr = sanitizeSecrets(sessErr.Error(), extractColabSecretVariants(rec.CredentialsJSON)...)
		}
		combinedErr = truncateRunesUTF8(combinedErr, 300)
		cur.Summary.LastError = combinedErr
	} else {
		cur.Summary.Status = StatusVerified
		cur.Summary.LastError = ""
		cur.Summary.ActiveSessions = activeNames
		cur.Summary.CUBalance = cuBalance
	}
	s.colabAccounts[cur.Summary.ID] = cur
	if saveErr := s.saveVaultLocked(); saveErr != nil {
		s.colabAccounts = prev
		return ColabVerifyResult{}, saveErr
	}

	res := ColabVerifyResult{
		Account:        cloneColabSummary(cur.Summary),
		ActiveSessions: slices.Clone(activeNames),
		CUBalance:      cuBalance,
		CheckedAt:      checkedAt,
	}
	if sessErr != nil || sessRC != 0 {
		if sessErr != nil {
			if errors.Is(sessErr, context.Canceled) {
				return res, fmt.Errorf("verify colab account (%s): %w", cur.Summary.LastError, context.Canceled)
			}
			if errors.Is(sessErr, context.DeadlineExceeded) {
				return res, fmt.Errorf("verify colab account (%s): %w", cur.Summary.LastError, context.DeadlineExceeded)
			}
			return res, fmt.Errorf("verify colab account (%s)", cur.Summary.LastError)
		}
		return res, fmt.Errorf("verify colab account (exit %d): %s", sessRC, cur.Summary.LastError)
	}
	return res, nil
}

func (s *Store) selectCandidateColabAccounts(accountID string) ([]colabAccountRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleanID := strings.TrimSpace(accountID)
	if cleanID != "" {
		if colabIDPattern.MatchString(cleanID) {
			rec, ok := s.colabAccounts[cleanID]
			if !ok {
				return nil, fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
			}
			return []colabAccountRecord{rec}, nil
		}
		for _, rec := range s.colabAccounts {
			if strings.EqualFold(rec.Summary.Alias, cleanID) {
				return []colabAccountRecord{rec}, nil
			}
		}
		return nil, fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
	}
	if len(s.colabAccounts) == 0 {
		return nil, fmt.Errorf("%w: no Colab accounts configured; ask an operator to enroll one in Console SSH & Colab", ErrNotFound)
	}
	out := make([]colabAccountRecord, 0, len(s.colabAccounts))
	for _, rec := range s.colabAccounts {
		out = append(out, rec)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Summary.Priority != out[j].Summary.Priority {
			return out[i].Summary.Priority < out[j].Summary.Priority
		}
		if len(out[i].Summary.ActiveSessions) != len(out[j].Summary.ActiveSessions) {
			return len(out[i].Summary.ActiveSessions) < len(out[j].Summary.ActiveSessions)
		}
		return out[i].Summary.Alias < out[j].Summary.Alias
	})
	return out, nil
}

func (s *Store) resolveColabAccountByID(id string) (colabAccountRecord, error) {
	cleanID := strings.TrimSpace(id)
	if !colabIDPattern.MatchString(cleanID) {
		return colabAccountRecord{}, fmt.Errorf("%w: invalid colab account id %q", ErrInvalidInput, id)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.colabAccounts[cleanID]
	if !ok {
		return colabAccountRecord{}, fmt.Errorf("%w: colab account %q", ErrNotFound, cleanID)
	}
	return rec, nil
}

func validateColabCredentialsJSON(raw string) (canonical string, hint string, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > maxColabCredBytes || strings.ContainsRune(trimmed, '\x00') {
		return "", "", fmt.Errorf("%w: credentials_json is required (max %d bytes)", ErrInvalidInput, maxColabCredBytes)
	}
	var obj map[string]any
	if uErr := json.Unmarshal([]byte(trimmed), &obj); uErr != nil {
		return "", "", fmt.Errorf("%w: credentials_json must be valid JSON: %w", ErrInvalidInput, uErr)
	}
	tok, _ := obj["refresh_token"].(string)
	credType, _ := obj["type"].(string)
	if strings.TrimSpace(tok) == "" && strings.TrimSpace(credType) == "" {
		return "", "", fmt.Errorf("%w: credentials_json must contain refresh_token or credential type", ErrInvalidInput)
	}
	if len(tok) > 8 {
		hint = "adc:****" + tok[len(tok)-4:]
	} else if credType != "" {
		hint = "adc:" + credType
	} else {
		hint = "adc:****"
	}
	compact, err := json.Marshal(obj)
	if err != nil {
		return "", "", err
	}
	return string(compact), hint, nil
}

func normalizeColabAllowedGPUs(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return DefaultColabGPUs(), nil
	}
	var out []string
	for _, g := range raw {
		norm, err := NormalizeColabAccelerator(g)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, norm) {
			out = append(out, norm)
		}
	}
	return out, nil
}

func parseColabDurationBounded(raw string, defVal, maxVal time.Duration, fieldName string) (time.Duration, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		if defVal > maxVal {
			return maxVal, nil
		}
		return defVal, nil
	}
	d, err := time.ParseDuration(trimmed)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%w: %s must be a positive Go duration (e.g. 30m, 1h)", ErrInvalidInput, fieldName)
	}
	if d > maxVal {
		return 0, fmt.Errorf("%w: %s=%s exceeds maximum allowed %s", ErrInvalidInput, fieldName, d, maxVal)
	}
	return d, nil
}

func validateRelativeSubdir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return ".", nil
	}
	clean := path.Clean(strings.ReplaceAll(trimmed, "\\", "/"))
	if path.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, "../") || strings.ContainsAny(trimmed, "\r\n\x00") {
		return "", fmt.Errorf("%w: invalid relative subdir %q", ErrInvalidInput, raw)
	}
	return clean, nil
}

func sanitizeLeasePurpose(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	const maxPurposeBytes = 256
	if len(s) <= maxPurposeBytes {
		return s
	}
	return strings.ToValidUTF8(s[:maxPurposeBytes], "")
}

func cloneColabAccountsMap(src map[string]colabAccountRecord) map[string]colabAccountRecord {
	out := make(map[string]colabAccountRecord, len(src))
	for k, v := range src {
		v.Summary = cloneColabSummary(v.Summary)
		out[k] = v
	}
	return out
}
