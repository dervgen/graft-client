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
	"github.com/dervgen/graft-common/gitx"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxFleetSyncJobs    = 64
	defaultFleetSyncTTL = 24 * time.Hour
	fleetSyncTimeout    = 10 * time.Minute
)

var _ tools.FleetBridge = (*localFleetSyncBridge)(nil)

type fleetSyncJob struct {
	result tools.FleetSyncResult
	done   chan struct{}
}

type localFleetSyncBridge struct {
	dataDir  string
	fleets   *workspace.FleetStore
	registry *workspace.Registry
	github   tools.GitHubBridge
	ghLocal  *localGitHubBridge
	now      func() time.Time

	baseCtx   context.Context
	cancelAll context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once

	mu             sync.Mutex
	closed         bool
	jobs           map[string]*fleetSyncJob
	jobOrder       []string
	latestByFleet  map[string]string
	runningByFleet map[string]bool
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
		b.wg.Wait()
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
	if req.CallerMax != "" && !req.CallerMax.Allows(workspace.ModeWrite) {
		return tools.FleetSyncResult{}, fmt.Errorf("%w: fleet sync requires write mode (ceiling %q)", tools.ErrGitHubForbidden, req.CallerMax)
	}
	refOverride := strings.TrimSpace(req.RefOverride)
	if refOverride != "" && !gitx.IsSafeRef(refOverride) {
		return tools.FleetSyncResult{}, fmt.Errorf("%w: unsafe ref %q", tools.ErrGitHubInvalid, refOverride)
	}
	fleetID := strings.TrimSpace(req.FleetID)
	fleet, err := b.fleets.Get(fleetID)
	if err != nil {
		if errors.Is(err, workspace.ErrFleetNotFound) {
			return tools.FleetSyncResult{}, fmt.Errorf("%w: %s", tools.ErrFleetNotFound, fleetID)
		}
		return tools.FleetSyncResult{}, err
	}

	if req.RefreshOrg && fleet.SourceOrg != "" && b.github != nil {
		fleet, err = b.refreshFleetFromOrg(ctx, fleet, req.KeyID)
		if err != nil {
			return tools.FleetSyncResult{}, err
		}
	}

	targets := filterFleetRepos(fleet.Repos, req.ReposFilter)
	ttl := defaultFleetSyncTTL
	if rawTTL := strings.TrimSpace(req.TTL); rawTTL != "" {
		parsed, parseErr := time.ParseDuration(rawTTL)
		if parseErr != nil || parsed <= 0 {
			return tools.FleetSyncResult{}, fmt.Errorf("%w: invalid ttl %q", tools.ErrGitHubInvalid, rawTTL)
		}
		ttl = parsed
	}

	rawID := make([]byte, 6)
	if _, err := rand.Read(rawID); err != nil {
		return tools.FleetSyncResult{}, err
	}
	syncID := "sync_" + hex.EncodeToString(rawID)
	now := b.now()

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
	if b.runningByFleet[fleet.ID] {
		b.mu.Unlock()
		return tools.FleetSyncResult{}, fmt.Errorf("%w: fleet %q sync already running", tools.ErrGitHubBusy, fleet.ID)
	}
	b.runningByFleet[fleet.ID] = true
	b.evictFinishedLocked()
	b.jobs[syncID] = job
	b.jobOrder = append(b.jobOrder, syncID)
	b.latestByFleet[fleet.ID] = syncID
	b.mu.Unlock()

	syncCtx, cancel := context.WithTimeout(b.baseCtx, fleetSyncTimeout)
	b.wg.Add(1)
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
	excluded := make(map[string]bool, len(fleet.ExcludeRepos))
	for _, ex := range fleet.ExcludeRepos {
		excluded[strings.ToLower(strings.TrimSpace(ex))] = true
	}
	return b.fleets.Mutate(fleet.ID, func(existing workspace.Fleet, existed bool) (workspace.Fleet, error) {
		if !existed {
			return workspace.Fleet{}, workspace.ErrFleetNotFound
		}
		seen := make(map[string]bool, len(existing.Repos))
		for _, r := range existing.Repos {
			seen[strings.ToLower(r.Repo)] = true
		}
		for _, dr := range discovered {
			full := strings.ToLower(strings.TrimSpace(dr.FullName))
			name := strings.ToLower(strings.TrimSpace(dr.Name))
			if full == "" || excluded[full] || (name != "" && excluded[name]) || seen[full] {
				continue
			}
			host := strings.TrimRight(strings.TrimSpace(dr.Host), "/")
			if host == "" {
				host = "https://github.com"
			}
			if !strings.HasPrefix(strings.ToLower(host), "https://") {
				continue
			}
			seen[full] = true
			existing.Repos = append(existing.Repos, workspace.FleetRepo{
				Repo:    dr.FullName,
				RepoURL: host + "/" + dr.FullName,
				Ref:     dr.DefaultBranch,
			})
			if len(existing.Repos) >= workspace.MaxReposPerFleet {
				break
			}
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

	updates := make(map[string]tools.FleetSyncRepoResult, len(targets))
	for i, target := range targets {
		if err := ctx.Err(); err != nil {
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
		updates[strings.ToLower(target.RepoURL)] = res
		b.recordRepoResult(job, i, res)
	}

	if len(updates) > 0 {
		_, _ = b.fleets.Mutate(fleet.ID, func(existing workspace.Fleet, existed bool) (workspace.Fleet, error) {
			if !existed {
				return workspace.Fleet{}, workspace.ErrFleetNotFound
			}
			for i := range existing.Repos {
				upd, ok := updates[strings.ToLower(existing.Repos[i].RepoURL)]
				if !ok {
					continue
				}
				existing.Repos[i].Status = upd.Status
				if upd.WorkspaceID != "" {
					existing.Repos[i].WorkspaceID = upd.WorkspaceID
				}
			}
			return existing, nil
		})
	}

	finished := b.now()
	b.mu.Lock()
	job.result.FinishedAt = finished
	switch {
	case job.result.Failed == 0:
		job.result.Status = "completed"
	case job.result.Succeeded > 0 || job.result.Unchanged > 0:
		job.result.Status = "partial"
	default:
		job.result.Status = "failed"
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
		prevSHA, newSHA, err := b.ghLocal.fetchBaseline(ctx, existing, ref, req.KeyID)
		res.PrevSHA = prevSHA
		if err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
		}
		res.BaseSHA = newSHA
		now := b.now()
		existing.BaseSHA = newSHA
		if ref != "" {
			existing.Branch = ref
		}
		existing.LastUsedAt = now
		existing.ExpiresAt = now.Add(ttl)
		if err := b.registry.Register(existing); err != nil {
			res.Status = "failed"
			res.Error = err.Error()
			return res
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

func (b *localFleetSyncBridge) findBaseline(wsID string, target workspace.FleetRepo) (workspace.Workspace, bool) {
	if wsID != "" {
		if ws, err := b.registry.Get(wsID); err == nil && ws.Kind == workspace.KindBaseline {
			return ws, true
		}
	}
	baselines, _ := b.registry.ListBaselines()
	for _, ws := range baselines {
		if strings.EqualFold(ws.RepoURL, target.RepoURL) || strings.EqualFold(ws.Repo, target.Repo) {
			return ws, true
		}
	}
	return workspace.Workspace{}, false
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
		for i, id := range b.jobOrder {
			if j, ok := b.jobs[id]; ok && j.result.Status != "running" {
				evictIdx = i
				break
			}
		}
		if evictIdx < 0 {
			return
		}
		id := b.jobOrder[evictIdx]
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
