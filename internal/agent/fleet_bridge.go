package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/internal/tools"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

const (
	maxFleetSyncJobs     = 64
	defaultFleetSyncTTL  = 24 * time.Hour
	fleetSyncTimeout     = 10 * time.Minute
	fleetSyncMinInterval = 5 * time.Second
	fleetCloseWait       = 15 * time.Second
)

var _ tools.FleetBridge = (*localFleetSyncBridge)(nil)

type fleetSyncJob struct {
	done   chan struct{}
	result tools.FleetSyncResult
}

type localFleetSyncBridge struct {
	github         tools.GitHubBridge
	baseCtx        context.Context
	jobs           map[string]*fleetSyncJob
	registry       *workspace.Registry
	ghLocal        *localGitHubBridge
	now            func() time.Time
	fleets         *workspace.FleetStore
	cancelAll      context.CancelFunc
	lastSyncAt     map[string]time.Time
	runningByFleet map[string]bool
	latestByFleet  map[string]string
	dataDir        string
	jobOrder       []string
	wg             sync.WaitGroup
	closeOnce      sync.Once
	mu             sync.Mutex
	closed         bool
}

func newLocalFleetSyncBridge(
	dataDir string,
	fleets *workspace.FleetStore,
	registry *workspace.Registry,
	gh tools.GitHubBridge,
	ghLocal *localGitHubBridge,
) *localFleetSyncBridge {
	baseCtx, cancel := context.WithCancel(context.Background())
	return &localFleetSyncBridge{
		dataDir:        strings.TrimSpace(dataDir),
		fleets:         fleets,
		registry:       registry,
		github:         gh,
		ghLocal:        ghLocal,
		now:            func() time.Time { return time.Now().UTC() },
		baseCtx:        baseCtx,
		cancelAll:      cancel,
		jobs:           make(map[string]*fleetSyncJob),
		latestByFleet:  make(map[string]string),
		runningByFleet: make(map[string]bool),
		lastSyncAt:     make(map[string]time.Time),
	}
}

func (b *localFleetSyncBridge) Close() {
	if b == nil {
		return
	}
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		b.mu.Unlock()
		b.cancelAll()
		done := make(chan struct{})
		go func() {
			b.wg.Wait()
			close(done)
		}()
		timer := time.NewTimer(fleetCloseWait)
		defer timer.Stop()
		select {
		case <-done:
		case <-timer.C:
		}
	})
}

func (b *localFleetSyncBridge) RefreshMetrics() {}

func (b *localFleetSyncBridge) GetSyncStatus(fleetID, syncID string) (tools.FleetSyncResult, bool) {
	if b == nil {
		return tools.FleetSyncResult{}, false
	}
	fleetID = strings.TrimSpace(fleetID)
	syncID = strings.TrimSpace(syncID)

	b.mu.Lock()
	defer b.mu.Unlock()

	if syncID == "" {
		if fleetID == "" {
			return tools.FleetSyncResult{}, false
		}
		syncID = b.latestByFleet[fleetID]
		if syncID == "" {
			return tools.FleetSyncResult{}, false
		}
	}
	job, ok := b.jobs[syncID]
	if !ok {
		return tools.FleetSyncResult{}, false
	}
	if fleetID != "" && job.result.FleetID != fleetID {
		return tools.FleetSyncResult{}, false
	}
	return cloneFleetSyncResult(job.result), true
}

func (b *localFleetSyncBridge) StartSync(ctx context.Context, req tools.FleetSyncRequest) (tools.FleetSyncResult, error) {
	if b == nil || b.fleets == nil || b.registry == nil {
		return tools.FleetSyncResult{}, tools.ErrGitHubUnavailable
	}
	if err := ctx.Err(); err != nil {
		return tools.FleetSyncResult{}, err
	}
	if req.CallerMax != "" && !req.CallerMax.Allows(workspace.ModeWrite) {
		return tools.FleetSyncResult{}, fmt.Errorf("%w: fleet sync requires write mode (ceiling %q)", tools.ErrGitHubForbidden, req.CallerMax)
	}
	refOverride := strings.TrimSpace(req.RefOverride)
	if refOverride != "" && !gitx.IsSafeRef(refOverride) {
		return tools.FleetSyncResult{}, fmt.Errorf("%w: unsafe ref %q", tools.ErrGitHubInvalid, refOverride)
	}
	ttl := defaultFleetSyncTTL
	if strings.TrimSpace(req.TTL) != "" {
		parsed, parseErr := parseCloneTTL(req.TTL)
		if parseErr != nil {
			return tools.FleetSyncResult{}, parseErr
		}
		ttl = parsed
	}
	fleetID := strings.TrimSpace(req.FleetID)
	fleet, err := b.fleets.Get(fleetID)
	if err != nil {
		if errors.Is(err, workspace.ErrFleetNotFound) {
			return tools.FleetSyncResult{}, fmt.Errorf("%w: %s", tools.ErrFleetNotFound, fleetID)
		}
		return tools.FleetSyncResult{}, err
	}
	if req.RefreshOrg && fleet.SourceOrg != "" && b.github == nil {
		return tools.FleetSyncResult{}, tools.ErrGitHubUnavailable
	}

	now := b.now()
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return tools.FleetSyncResult{}, tools.ErrGitHubUnavailable
	}
	if b.runningByFleet[fleet.ID] {
		b.mu.Unlock()
		return tools.FleetSyncResult{}, fmt.Errorf("%w: fleet %q sync already running", tools.ErrGitHubBusy, fleet.ID)
	}
	if req.EnforceRate {
		if last, ok := b.lastSyncAt[fleet.ID]; ok && now.Sub(last) < fleetSyncMinInterval {
			b.mu.Unlock()
			return tools.FleetSyncResult{}, fmt.Errorf("%w: fleet %q sync rate limited", tools.ErrGitHubQuota, fleet.ID)
		}
	}
	b.runningByFleet[fleet.ID] = true
	b.mu.Unlock()

	launched := false
	defer func() {
		if !launched {
			b.mu.Lock()
			delete(b.runningByFleet, fleet.ID)
			b.mu.Unlock()
		}
	}()

	if req.RefreshOrg && fleet.SourceOrg != "" {
		fleet, err = b.refreshFleetFromOrg(ctx, fleet, req.KeyID)
		if err != nil {
			return tools.FleetSyncResult{}, err
		}
	}

	targets := filterFleetRepos(fleet.Repos, req.ReposFilter)
	rawID := make([]byte, 6)
	if _, err := rand.Read(rawID); err != nil {
		return tools.FleetSyncResult{}, err
	}
	syncID := "sync_" + hex.EncodeToString(rawID)

	initialRepos := make([]tools.FleetSyncRepoResult, len(targets))
	for i, r := range targets {
		wsID := r.WorkspaceID
		if wsID == "" {
			wsID = workspace.FleetWorkspaceID(fleet.ID, r.RepoURL)
		}
		initialRepos[i] = tools.FleetSyncRepoResult{
			Repo:        r.Repo,
			RepoURL:     r.RepoURL,
			WorkspaceID: wsID,
			Status:      "pending",
		}
	}
	job := &fleetSyncJob{
		result: tools.FleetSyncResult{
			SyncID:    syncID,
			FleetID:   fleet.ID,
			Status:    "running",
			Total:     len(targets),
			Repos:     initialRepos,
			StartedAt: now,
		},
		done: make(chan struct{}),
	}

	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return tools.FleetSyncResult{}, tools.ErrGitHubUnavailable
	}
	b.lastSyncAt[fleet.ID] = now
	b.evictFinishedLocked()
	b.jobs[syncID] = job
	b.jobOrder = append(b.jobOrder, syncID)
	b.latestByFleet[fleet.ID] = syncID
	syncCtx, cancel := context.WithTimeout(b.baseCtx, fleetSyncTimeout)
	b.wg.Add(1)
	launched = true
	b.mu.Unlock()

	go func() {
		defer b.wg.Done()
		defer cancel()
		b.runSync(syncCtx, job, fleet, targets, req, refOverride, ttl)
	}()

	waitSec := req.WaitSeconds
	if waitSec < 0 {
		waitSec = 0
	}
	if waitSec > 60 {
		waitSec = 60
	}
	if waitSec > 0 {
		timer := time.NewTimer(time.Duration(waitSec) * time.Second)
		defer timer.Stop()
		select {
		case <-job.done:
		case <-ctx.Done():
		case <-timer.C:
		}
	}

	b.mu.Lock()
	snap := cloneFleetSyncResult(job.result)
	b.mu.Unlock()
	return snap, nil
}

func normalizeRepoURLKey(raw string) string {
	s := strings.TrimRight(strings.ToLower(strings.TrimSpace(raw)), "/")
	return strings.TrimSuffix(s, ".git")
}

func (b *localFleetSyncBridge) refreshFleetFromOrg(ctx context.Context, fleet workspace.Fleet, keyID string) (workspace.Fleet, error) {
	discovered, err := b.github.ListRepos(ctx, tools.GitHubListReposRequest{
		KeyID:           keyID,
		Org:             fleet.SourceOrg,
		Query:           fleet.SourceQuery,
		IncludeArchived: fleet.IncludeArchived,
		Limit:           workspace.MaxReposPerFleet,
	})
	if err != nil {
		return fleet, err
	}
	return b.fleets.Mutate(fleet.ID, func(existing workspace.Fleet, existed bool) (workspace.Fleet, error) {
		if !existed {
			return workspace.Fleet{}, workspace.ErrFleetNotFound
		}
		excluded := make(map[string]bool, len(existing.ExcludeRepos))
		for _, ex := range existing.ExcludeRepos {
			excluded[strings.ToLower(strings.TrimSpace(ex))] = true
		}
		seen := make(map[string]bool, len(existing.Repos))
		for _, r := range existing.Repos {
			seen[normalizeRepoURLKey(r.RepoURL)] = true
		}
		for _, dr := range discovered {
			if len(existing.Repos) >= workspace.MaxReposPerFleet {
				break
			}
			full := strings.ToLower(strings.TrimSpace(dr.FullName))
			name := strings.ToLower(strings.TrimSpace(dr.Name))
			if full == "" || excluded[full] || (name != "" && excluded[name]) {
				continue
			}
			host := strings.TrimRight(strings.TrimSpace(dr.Host), "/")
			if host == "" {
				host = "https://github.com"
			}
			if !strings.HasPrefix(strings.ToLower(host), "https://") {
				continue
			}
			repoURL := host + "/" + dr.FullName
			key := normalizeRepoURLKey(repoURL)
			if seen[key] {
				continue
			}
			seen[key] = true
			existing.Repos = append(existing.Repos, workspace.FleetRepo{
				Repo:    dr.FullName,
				RepoURL: repoURL,
				Ref:     dr.DefaultBranch,
			})
		}
		return existing, nil
	})
}

func (b *localFleetSyncBridge) runSync(
	ctx context.Context,
	job *fleetSyncJob,
	fleet workspace.Fleet,
	targets []workspace.FleetRepo,
	req tools.FleetSyncRequest,
	refOverride string,
	ttl time.Duration,
) {
	defer func() {
		b.mu.Lock()
		delete(b.runningByFleet, fleet.ID)
		b.mu.Unlock()
		close(job.done)
	}()

	var persistErr error
	var cancelErr error
	for i, target := range targets {
		if err := ctx.Err(); err != nil {
			cancelErr = err
			res := tools.FleetSyncRepoResult{
				Repo:        target.Repo,
				RepoURL:     target.RepoURL,
				WorkspaceID: job.result.Repos[i].WorkspaceID,
				Status:      "skipped",
				Error:       err.Error(),
			}
			b.recordRepoResult(job, i, res)
			continue
		}

		ref := refOverride
		if ref == "" {
			ref = strings.TrimSpace(target.Ref)
		}
		if ref == "" {
			ref = strings.TrimSpace(fleet.DefaultRef)
		}
		res := b.syncOneRepo(ctx, fleet.ID, target, ref, req, ttl)
		b.recordRepoResult(job, i, res)

		if _, mErr := b.fleets.Mutate(fleet.ID, func(existing workspace.Fleet, existed bool) (workspace.Fleet, error) {
			if !existed {
				return workspace.Fleet{}, workspace.ErrFleetNotFound
			}
			wantKey := normalizeRepoURLKey(target.RepoURL)
			for j := range existing.Repos {
				if normalizeRepoURLKey(existing.Repos[j].RepoURL) != wantKey {
					continue
				}
				existing.Repos[j].Status = res.Status
				if res.WorkspaceID != "" {
					existing.Repos[j].WorkspaceID = res.WorkspaceID
				}
			}
			return existing, nil
		}); mErr != nil && persistErr == nil {
			persistErr = mErr
		}
	}

	finished := b.now()
	b.mu.Lock()
	job.result.FinishedAt = finished
	switch {
	case job.result.Failed == 0 && job.result.Skipped == 0 && persistErr == nil:
		job.result.Status = "completed"
	case job.result.Succeeded > 0 || job.result.Unchanged > 0:
		job.result.Status = "partial"
	case job.result.Skipped > 0 && job.result.Failed == 0:
		job.result.Status = "canceled"
	default:
		job.result.Status = "failed"
	}
	if cancelErr != nil {
		job.result.Error = cancelErr.Error()
	} else if persistErr != nil {
		job.result.Error = "persist fleet state: " + persistErr.Error()
	}
	b.mu.Unlock()
}

func (b *localFleetSyncBridge) syncOneRepo(
	ctx context.Context,
	fleetID string,
	target workspace.FleetRepo,
	ref string,
	req tools.FleetSyncRequest,
	ttl time.Duration,
) tools.FleetSyncRepoResult {
	wsID := target.WorkspaceID
	if wsID == "" {
		wsID = workspace.FleetWorkspaceID(fleetID, target.RepoURL)
	}
	res := tools.FleetSyncRepoResult{
		Repo:        target.Repo,
		RepoURL:     target.RepoURL,
		WorkspaceID: wsID,
	}

	existing, found := b.findBaseline(wsID, target)
	if found && b.ghLocal != nil {
		res.WorkspaceID = existing.ID
		prevSHA, newSHA, _, err := b.ghLocal.fetchBaseline(ctx, existing.ID, ref, req.KeyID, ttl)
		res.PrevSHA = prevSHA
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		res.BaseSHA = newSHA
		// PLAN-0059 (ARCH-59-03 / NEG-059-03): Do NOT fetch or extend TTL of unpinned
		// redundant sibling baselines (which doubles GitHub PAT quota usage and blocks GC
		// retirement). Only sync another sibling when the user explicitly Pinned it too.
		if b.registry != nil {
			baselines, _ := b.registry.ListBaselines()
			for _, sib := range baselines {
				if sib.ID == existing.ID || !sib.Pinned || !baselineMatchesTarget(sib, target) {
					continue
				}
				if ref == "" && sib.Branch != "" && existing.Branch != "" && sib.Branch != existing.Branch {
					continue
				}
				_, _, _, _ = b.ghLocal.fetchBaseline(ctx, sib.ID, ref, req.KeyID, ttl)
			}
		}
		if prevSHA != "" && prevSHA == newSHA {
			res.Status = "unchanged"
			return res
		}
		res.Status = "synced"
		res.Changed = true
		return res
	}

	if b.github == nil {
		res.Status = "failed"
		res.Error = tools.ErrGitHubUnavailable.Error()
		return res
	}
	cloned, err := b.github.CloneRepo(ctx, tools.GitHubCloneRequest{
		RepoURL:       target.RepoURL,
		Ref:           ref,
		KeyID:         req.KeyID,
		TTL:           ttl.String(),
		Mode:          string(workspace.ModeRead),
		Kind:          string(workspace.KindBaseline),
		Immutable:     true,
		Purpose:       "fleet:" + fleetID,
		CallerMaxMode: req.CallerMax,
	})
	if err != nil {
		res.Status = "failed"
		res.Error = err.Error()
		return res
	}
	res.WorkspaceID = cloned.ID
	res.BaseSHA = cloned.BaseSHA
	res.Status = "synced"
	res.Changed = true
	return res
}

func baselineMatchesTarget(ws workspace.Workspace, target workspace.FleetRepo) bool {
	if ws.Kind != workspace.KindBaseline {
		return false
	}
	wsURL := normalizeRepoURLKey(ws.RepoURL)
	targetURL := normalizeRepoURLKey(target.RepoURL)
	if wsURL != "" && targetURL != "" {
		return wsURL == targetURL
	}
	return strings.EqualFold(strings.TrimSpace(ws.Repo), strings.TrimSpace(target.Repo))
}

func baselinePermRank(m workspace.PermissionMode) int {
	switch m {
	case workspace.ModeExec:
		return 3
	case workspace.ModeWrite:
		return 2
	case workspace.ModeRead:
		return 1
	default:
		return 0
	}
}

func (b *localFleetSyncBridge) findBaseline(wsID string, target workspace.FleetRepo) (workspace.Workspace, bool) {
	if b.registry == nil {
		return workspace.Workspace{}, false
	}
	var (
		best  workspace.Workspace
		found bool
	)
	better := func(cand, cur workspace.Workspace) bool {
		if cand.Pinned != cur.Pinned {
			return cand.Pinned
		}
		cCeil := baselinePermRank(cand.EffectiveForkCeiling())
		bCeil := baselinePermRank(cur.EffectiveForkCeiling())
		if cCeil != bCeil {
			return cCeil > bCeil
		}
		cMode := baselinePermRank(cand.Mode)
		bMode := baselinePermRank(cur.Mode)
		if cMode != bMode {
			return cMode > bMode
		}
		if !cand.SyncedAt.Equal(cur.SyncedAt) {
			return cand.SyncedAt.After(cur.SyncedAt)
		}
		cAct := cand.ActivityTime()
		bAct := cur.ActivityTime()
		if !cAct.Equal(bAct) {
			return cAct.After(bAct)
		}
		if wsID != "" && (cand.ID == wsID) != (cur.ID == wsID) {
			return cand.ID == wsID
		}
		return cand.ID < cur.ID
	}
	consider := func(ws workspace.Workspace) {
		if !baselineMatchesTarget(ws, target) {
			return
		}
		if !found || better(ws, best) {
			best = ws
			found = true
		}
	}
	if wsID != "" {
		if ws, err := b.registry.Get(wsID); err == nil {
			consider(ws)
		}
	}
	baselines, _ := b.registry.ListBaselines()
	for _, ws := range baselines {
		consider(ws)
	}
	return best, found
}

func (b *localFleetSyncBridge) recordRepoResult(job *fleetSyncJob, idx int, res tools.FleetSyncRepoResult) {
	b.mu.Lock()
	defer b.mu.Unlock()
	job.result.Repos[idx] = res
	switch res.Status {
	case "synced":
		job.result.Succeeded++
	case "unchanged":
		job.result.Unchanged++
	case "skipped":
		job.result.Skipped++
	case "failed":
		job.result.Failed++
	}
}

func (b *localFleetSyncBridge) evictFinishedLocked() {
	for len(b.jobOrder) >= maxFleetSyncJobs {
		evictIdx := -1
		fallbackIdx := -1
		for i, id := range b.jobOrder {
			j, ok := b.jobs[id]
			if !ok || j.result.Status == "running" {
				continue
			}
			if b.latestByFleet[j.result.FleetID] != id {
				evictIdx = i
				break
			}
			if fallbackIdx < 0 {
				fallbackIdx = i
			}
		}
		if evictIdx < 0 {
			evictIdx = fallbackIdx
		}
		if evictIdx < 0 {
			return
		}
		id := b.jobOrder[evictIdx]
		if j, ok := b.jobs[id]; ok && b.latestByFleet[j.result.FleetID] == id {
			delete(b.latestByFleet, j.result.FleetID)
		}
		b.jobOrder = append(b.jobOrder[:evictIdx], b.jobOrder[evictIdx+1:]...)
		delete(b.jobs, id)
	}
}

func filterFleetRepos(repos []workspace.FleetRepo, filter []string) []workspace.FleetRepo {
	if len(filter) == 0 {
		out := make([]workspace.FleetRepo, len(repos))
		copy(out, repos)
		return out
	}
	want := make(map[string]bool, len(filter))
	for _, f := range filter {
		if s := strings.ToLower(strings.TrimSpace(f)); s != "" {
			want[s] = true
		}
	}
	if len(want) == 0 {
		out := make([]workspace.FleetRepo, len(repos))
		copy(out, repos)
		return out
	}
	var out []workspace.FleetRepo
	for _, r := range repos {
		short := r.Repo
		if idx := strings.LastIndex(short, "/"); idx >= 0 {
			short = short[idx+1:]
		}
		if want[strings.ToLower(r.Repo)] || want[strings.ToLower(r.RepoURL)] || want[strings.ToLower(short)] {
			out = append(out, r)
		}
	}
	return out
}

func cloneFleetSyncResult(in tools.FleetSyncResult) tools.FleetSyncResult {
	out := in
	if in.Repos != nil {
		out.Repos = make([]tools.FleetSyncRepoResult, len(in.Repos))
		copy(out.Repos, in.Repos)
	}
	return out
}
