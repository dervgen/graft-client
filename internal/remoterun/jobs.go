package remoterun

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

// Remote job kinds and lifecycle statuses.
const (
	JobKindTest  = "test"
	JobKindBuild = "build"

	JobStatusRunning   = "running"
	JobStatusCompleted = "completed"
	JobStatusFailed    = "failed"
	JobStatusCanceled  = "canceled"

	defaultJobTimeoutSeconds = 1800
	maxJobTimeoutSeconds     = 1800
	maxConcurrentRunnerJobs  = 4
	maxRetainedRunnerJobs    = 64
	maxJobLogBytes           = 4 << 20
	defaultJobLogPageBytes   = 32 << 10
	maxJobLogPageBytes       = 64 << 10
	defaultJobArtifactTTL    = 2 * time.Hour
)

var jobIDPattern = regexp.MustCompile(`^job_[a-f0-9]{12}$`)

// SourceResolverFunc resolves a workspace_id and optional ro_deps into sanitized SyncSources.
type SourceResolverFunc func(wsID string, roDeps []string) (sources []SyncSource, multiRepo bool, primaryMount string, resolvedWSID string, wsRoot string, err error)

// JobRequest configures an asynchronous remote test or build/publish/deploy job.
type JobRequest struct {
	Deploy           *DeploySpec  `json:"deploy,omitempty"`
	Publish          *PublishSpec `json:"publish,omitempty"`
	TTL              string       `json:"ttl,omitempty"`
	WorkspaceID      string       `json:"workspace_id"`
	Purpose          string       `json:"purpose,omitempty"`
	Subdir           string       `json:"subdir,omitempty"`
	TargetID         string       `json:"target_id,omitempty"`
	Kind             string       `json:"kind"`
	PythonEnv        string       `json:"python_env,omitempty"`
	GPU              string       `json:"gpu,omitempty"`
	AccountID        string       `json:"account_id,omitempty"`
	IdleTTL          string       `json:"idle_ttl,omitempty"`
	Artifacts        []string     `json:"artifacts,omitempty"`
	FallbackGPUs     []string     `json:"fallback_gpus,omitempty"`
	TestArgv         []string     `json:"test_argv,omitempty"`
	BuildArgv        []string     `json:"build_argv,omitempty"`
	Argv             []string     `json:"argv,omitempty"`
	RoDeps           []string     `json:"ro_deps,omitempty"`
	TimeoutSeconds   int          `json:"timeout_seconds,omitempty"`
	KeepLease        bool         `json:"keep_lease,omitempty"`
	Confirm          bool         `json:"confirm,omitempty"`
	Prebuild         bool         `json:"prebuild,omitempty"`
	RunTestsFirst    bool         `json:"run_tests_first,omitempty"`
	CollectArtifacts bool         `json:"collect_artifacts,omitempty"`
}

// JobView represents a snapshot of a remote test/build job plus optional paginated log output.
type JobView struct {
	StartedAt         time.Time       `json:"started_at"`
	FinishedAt        time.Time       `json:"finished_at,omitzero"`
	Error             string          `json:"error,omitempty"`
	DeployedTo        string          `json:"deployed_to,omitempty"`
	WorkspaceID       string          `json:"workspace_id"`
	TargetID          string          `json:"target_id,omitempty"`
	ArtifactTarName   string          `json:"artifact_tar_name,omitempty"`
	GPUAccelerator    string          `json:"gpu_accelerator,omitempty"`
	LeaseID           string          `json:"lease_id,omitempty"`
	LeaseSession      string          `json:"lease_session,omitempty"`
	Output            string          `json:"output,omitempty"`
	Kind              string          `json:"kind"`
	DetectedReason    string          `json:"detected_reason,omitempty"`
	Status            string          `json:"status"`
	Stage             string          `json:"stage"`
	ID                string          `json:"id"`
	GPUBackend        string          `json:"gpu_backend,omitempty"`
	ArtifactTarSHA256 string          `json:"artifact_tar_sha256,omitempty"`
	PublishedTo       string          `json:"published_to,omitempty"`
	ExecutedArgv      []string        `json:"executed_argv,omitempty"`
	Artifacts         []ArtifactEntry `json:"artifacts,omitempty"`
	ArtifactTarSize   int64           `json:"artifact_tar_size,omitempty"`
	OffsetBytes       int64           `json:"offset_bytes,omitempty"`
	ExitCode          int             `json:"exit_code"`
	NextOffset        int64           `json:"next_offset,omitempty"`
	TotalBytes        int64           `json:"total_bytes"`
	DroppedBytes      int64           `json:"dropped_bytes,omitempty"`
	ArtifactReady     bool            `json:"artifact_ready,omitempty"`
	LeaseKept         bool            `json:"lease_kept,omitempty"`
	EOF               bool            `json:"eof"`
}

// JobManager orchestrates remote SSH build/test/publish/deploy and pluggable GPU test jobs.
type JobManager struct {
	baseCtx        context.Context
	resolveSources SourceResolverFunc
	logger         *slog.Logger
	store          *Store
	baseCancel     context.CancelFunc
	gpuRunners     map[string]GPURunner
	jobs           map[string]*managedJob
	jobOrder       []string
	wg             sync.WaitGroup
	artifactTTL    time.Duration
	activeCount    int
	maxConcurrent  int
	mu             sync.Mutex
	closed         bool
}

type managedJob struct {
	logBuf          *jobLogBuffer
	logOut          *redactingLogWriter
	cancel          context.CancelFunc
	artifactTarPath string
	releaseErr      string
	view            JobView
	mu              sync.Mutex
	releasedByUser  bool
}

type preparedJobPlan struct {
	detectedReason string
	primaryMount   string
	gpuTarget      string
	canonicalSSH   string
	gpuBackend     string
	resolvedWSID   string
	sources        []SyncSource
	argv           []string
	buildArgv      []string
	testFirstArgv  []string
	secrets        []string
	req            JobRequest
	multiRepo      bool
}

// NewJobManager constructs a JobManager wired to store with built-in Colab and SSH GPU runners.
func NewJobManager(store *Store, resolver SourceResolverFunc, logger *slog.Logger) *JobManager {
	ctx, cancel := context.WithCancel(context.Background())
	mgr := &JobManager{
		store:          store,
		resolveSources: resolver,
		logger:         logger,
		artifactTTL:    defaultJobArtifactTTL,
		maxConcurrent:  maxConcurrentRunnerJobs,
		gpuRunners:     make(map[string]GPURunner),
		jobs:           make(map[string]*managedJob),
		baseCtx:        ctx,
		baseCancel:     cancel,
	}
	if store != nil {
		mgr.RegisterGPURunner(ColabGPURunner{Store: store})
		mgr.RegisterGPURunner(SSHGPURunner{Store: store})
	}
	return mgr
}

// RegisterGPURunner registers or replaces a pluggable GPURunner backend by name.
func (m *JobManager) RegisterGPURunner(runner GPURunner) {
	if m == nil || runner == nil {
		return
	}
	name := strings.ToLower(strings.TrimSpace(runner.Backend()))
	if name == "" {
		return
	}
	m.mu.Lock()
	m.gpuRunners[name] = runner
	m.mu.Unlock()
}

// Close cancels all running jobs and waits for background goroutines (and Colab teardowns) to complete.
func (m *JobManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.baseCancel()
	m.wg.Wait()
}

// StartJob validates req, reserves a concurrency slot, and launches execution asynchronously.
func (m *JobManager) StartJob(req JobRequest) (JobView, error) {
	plan, err := m.prepareJobPlan(req)
	if err != nil {
		return JobView{}, err
	}

	jobID, idErr := randomJobID()
	if idErr != nil {
		return JobView{}, idErr
	}
	now := m.store.now().UTC()
	jobCtx, jobCancel := context.WithTimeout(m.baseCtx, time.Duration(plan.req.TimeoutSeconds)*time.Second)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		jobCancel()
		return JobView{}, fmt.Errorf("%w: job manager is shutting down", ErrUnavailable)
	}
	if m.activeCount >= m.maxConcurrent {
		m.mu.Unlock()
		jobCancel()
		return JobView{}, fmt.Errorf("%w: maximum concurrent remote jobs (%d) reached", ErrBusy, m.maxConcurrent)
	}
	staleDirs := m.pruneJobsLocked(now)

	logBuf := newJobLogBuffer(maxJobLogBytes)
	entry := &managedJob{
		view: JobView{
			ID:             jobID,
			Kind:           plan.req.Kind,
			Status:         JobStatusRunning,
			Stage:          "starting",
			WorkspaceID:    plan.resolvedWSID,
			TargetID:       plan.canonicalSSH,
			GPUBackend:     plan.gpuBackend,
			GPUAccelerator: plan.gpuTarget,
			ExecutedArgv:   slices.Clone(plan.argv),
			DetectedReason: plan.detectedReason,
			StartedAt:      now,
		},
		logBuf: logBuf,
		logOut: newRedactingLogWriter(logBuf, plan.secrets),
		cancel: jobCancel,
	}
	m.jobs[jobID] = entry
	m.jobOrder = append(m.jobOrder, jobID)
	m.activeCount++
	m.wg.Add(1)
	snapshot := cloneJobView(entry.view)
	m.mu.Unlock()

	for _, d := range staleDirs {
		cleanupJobDir(d)
	}

	go m.runJob(jobCtx, entry, plan)
	return snapshot, nil
}

func (m *JobManager) prepareJobPlan(req JobRequest) (preparedJobPlan, error) {
	if m == nil || m.store == nil {
		return preparedJobPlan{}, fmt.Errorf("%w: remote runner store unavailable", ErrUnavailable)
	}
	if m.resolveSources == nil {
		return preparedJobPlan{}, fmt.Errorf("%w: workspace source resolver unavailable", ErrUnavailable)
	}
	gpuBackend, gpuTarget, err := m.validateJobRequest(&req)
	if err != nil {
		return preparedJobPlan{}, err
	}
	sources, multiRepo, primaryMount, resolvedWSID, wsRoot, err := m.resolveSources(req.WorkspaceID, req.RoDeps)
	if err != nil {
		return preparedJobPlan{}, err
	}
	argv, detectedReason, buildArgv, testFirstArgv, err := resolveJobCommands(&req, wsRoot, gpuBackend)
	if err != nil {
		return preparedJobPlan{}, err
	}
	canonicalSSH, secrets, err := m.validateAndResolveTargets(&req, gpuBackend, gpuTarget, argv, buildArgv, testFirstArgv)
	if err != nil {
		return preparedJobPlan{}, err
	}
	return preparedJobPlan{
		req:            req,
		gpuBackend:     gpuBackend,
		gpuTarget:      gpuTarget,
		canonicalSSH:   canonicalSSH,
		sources:        sources,
		multiRepo:      multiRepo,
		primaryMount:   primaryMount,
		resolvedWSID:   resolvedWSID,
		argv:           argv,
		detectedReason: detectedReason,
		buildArgv:      buildArgv,
		testFirstArgv:  testFirstArgv,
		secrets:        secrets,
	}, nil
}

func (m *JobManager) validateJobRequest(req *JobRequest) (gpuBackend, gpuTarget string, err error) {
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind != JobKindTest && kind != JobKindBuild {
		return "", "", fmt.Errorf("%w: invalid job kind %q (expected test or build)", ErrInvalidInput, req.Kind)
	}
	req.Kind = kind
	req.WorkspaceID = strings.TrimSpace(req.WorkspaceID)
	if req.WorkspaceID == "" {
		return "", "", fmt.Errorf("%w: workspace_id is required", ErrInvalidInput)
	}
	cleanSubdir, subErr := validateRelativeSubdir(req.Subdir)
	if subErr != nil {
		return "", "", subErr
	}
	req.Subdir = cleanSubdir
	cleanArtifacts, aErr := ValidateArtifactPaths(req.Artifacts)
	if aErr != nil {
		return "", "", aErr
	}
	req.Artifacts = cleanArtifacts

	pyEnv := strings.ToLower(strings.TrimSpace(req.PythonEnv))
	switch pyEnv {
	case "", "auto", "venv312", "system":
		req.PythonEnv = pyEnv
	default:
		return "", "", fmt.Errorf("%w: invalid python_env %q (expected auto, venv312, or system)", ErrInvalidInput, req.PythonEnv)
	}

	if req.TimeoutSeconds <= 0 {
		req.TimeoutSeconds = defaultJobTimeoutSeconds
	}
	if req.TimeoutSeconds > maxJobTimeoutSeconds {
		req.TimeoutSeconds = maxJobTimeoutSeconds
	}

	gpuBackend, gpuTarget, err = ParseGPUSpec(req.GPU)
	if err != nil {
		return "", "", err
	}
	if gpuBackend != "" {
		if kind != JobKindTest {
			return "", "", fmt.Errorf("%w: gpu runner is only supported for test jobs", ErrInvalidInput)
		}
		m.mu.Lock()
		_, hasRunner := m.gpuRunners[gpuBackend]
		m.mu.Unlock()
		if !hasRunner {
			return "", "", fmt.Errorf("%w: gpu backend %q is not registered", ErrUnavailable, gpuBackend)
		}
		if gpuBackend == "colab" {
			if IsExpensiveColabGPU(gpuTarget) && !req.Confirm {
				return "", "", fmt.Errorf("%w: accelerator %q uses higher Compute Units; re-run with confirm=true after verifying budget", ErrConfirmRequired, gpuTarget)
			}
			for _, fb := range req.FallbackGPUs {
				normFB, fbErr := NormalizeColabAccelerator(fb)
				if fbErr != nil {
					return "", "", fbErr
				}
				if IsExpensiveColabGPU(normFB) && !req.Confirm {
					return "", "", fmt.Errorf("%w: fallback accelerator %q uses higher Compute Units; re-run with confirm=true", ErrConfirmRequired, normFB)
				}
			}
		}
	}

	if req.Publish != nil {
		if kind != JobKindBuild {
			return "", "", fmt.Errorf("%w: publish is only supported for build jobs", ErrInvalidInput)
		}
		cleanDest, pErr := ValidatePublishDir(req.Publish.DestDir)
		if pErr != nil {
			return "", "", pErr
		}
		pubCopy := *req.Publish
		pubCopy.TargetID = strings.TrimSpace(pubCopy.TargetID)
		pubCopy.DestDir = cleanDest
		req.Publish = &pubCopy
	}
	if req.Deploy != nil {
		if kind != JobKindBuild {
			return "", "", fmt.Errorf("%w: deploy is only supported for build jobs", ErrInvalidInput)
		}
		cleanDeploy, dErr := ValidateDeploySpec(*req.Deploy)
		if dErr != nil {
			return "", "", dErr
		}
		cleanDeploy.TargetID = strings.TrimSpace(cleanDeploy.TargetID)
		req.Deploy = &cleanDeploy
	}
	return gpuBackend, gpuTarget, nil
}

func resolveJobCommands(req *JobRequest, wsRoot, gpuBackend string) (argv []string, detectedReason string, buildArgv, testFirstArgv []string, err error) {
	argv = slices.Clone(req.Argv)
	if len(argv) == 0 {
		detectedArgv, reason, dErr := DetectProjectCommandInSubdir(wsRoot, req.Subdir, req.Kind)
		if dErr != nil {
			return nil, "", nil, nil, dErr
		}
		argv = detectedArgv
		detectedReason = reason
	}
	if gpuBackend == "colab" && req.Prebuild {
		buildArgv = slices.Clone(req.BuildArgv)
		if len(buildArgv) == 0 {
			detBuild, _, dErr := DetectProjectCommandInSubdir(wsRoot, req.Subdir, JobKindBuild)
			if dErr != nil {
				return nil, "", nil, nil, dErr
			}
			buildArgv = detBuild
		}
	}
	if req.Kind == JobKindBuild && req.RunTestsFirst {
		testFirstArgv = slices.Clone(req.TestArgv)
		if len(testFirstArgv) == 0 {
			detTest, _, dErr := DetectProjectCommandInSubdir(wsRoot, req.Subdir, JobKindTest)
			if dErr != nil {
				return nil, "", nil, nil, dErr
			}
			testFirstArgv = detTest
		}
	}
	return argv, detectedReason, buildArgv, testFirstArgv, nil
}

func (m *JobManager) validateAndResolveTargets(
	req *JobRequest,
	gpuBackend, gpuTarget string,
	argv, buildArgv, testFirstArgv []string,
) (canonicalSSH string, secrets []string, err error) {
	seenSecrets := make(map[string]bool)
	addSecret := func(vals ...string) {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" && !seenSecrets[v] {
				seenSecrets[v] = true
				secrets = append(secrets, v)
			}
		}
	}
	requirePinnedSSH := func(rawID string, needPOSIX, needLinux bool) (sshTargetRecord, error) {
		rec, rErr := m.store.resolveSSHTargetRecord(rawID)
		if rErr != nil {
			return sshTargetRecord{}, rErr
		}
		if rec.HostKey == "" {
			return sshTargetRecord{}, fmt.Errorf("%w: ssh target %q host key is not pinned; verify target in Console -> SSH & Colab or configure host_key first", ErrForbidden, rec.Summary.ID)
		}
		if needLinux && rec.Summary.OS != "linux" {
			return sshTargetRecord{}, fmt.Errorf("%w: remote systemd deploy requires a linux SSH target (got %q)", ErrInvalidInput, rec.Summary.OS)
		}
		if needPOSIX && rec.Summary.OS == "windows" {
			return sshTargetRecord{}, fmt.Errorf("%w: artifact collection/publish requires a linux/darwin SSH target (got %q)", ErrInvalidInput, rec.Summary.OS)
		}
		addSecret(rec.PrivateKeyPEM, rec.Passphrase)
		return rec, nil
	}

	collectArtifacts := req.Kind == JobKindBuild && (req.CollectArtifacts || len(req.Artifacts) > 0 || req.Publish != nil || req.Deploy != nil)
	switch gpuBackend {
	case "":
		rec, rErr := requirePinnedSSH(req.TargetID, collectArtifacts, false)
		if rErr != nil {
			return "", nil, rErr
		}
		if vErr := ValidateRemoteCommandArgv(argv, rec.Summary.AllowedCommands); vErr != nil {
			return "", nil, vErr
		}
		if len(testFirstArgv) > 0 {
			if vErr := ValidateRemoteCommandArgv(testFirstArgv, rec.Summary.AllowedCommands); vErr != nil {
				return "", nil, vErr
			}
		}
		canonicalSSH = rec.Summary.ID
		req.TargetID = canonicalSSH
	case "ssh":
		rec, rErr := requirePinnedSSH(gpuTarget, false, false)
		if rErr != nil {
			return "", nil, rErr
		}
		if vErr := ValidateRemoteCommandArgv(argv, rec.Summary.AllowedCommands); vErr != nil {
			return "", nil, vErr
		}
		canonicalSSH = rec.Summary.ID
	case "colab":
		if vErr := ValidateRemoteCommandArgv(argv, nil); vErr != nil {
			return "", nil, vErr
		}
		if req.Prebuild {
			rec, rErr := requirePinnedSSH(req.TargetID, true, false)
			if rErr != nil {
				return "", nil, rErr
			}
			if vErr := ValidateRemoteCommandArgv(buildArgv, rec.Summary.AllowedCommands); vErr != nil {
				return "", nil, vErr
			}
			canonicalSSH = rec.Summary.ID
			req.TargetID = canonicalSSH
		}
		addSecret(m.store.colabAccountSecrets(req.AccountID)...)
	}

	if req.Publish != nil {
		pubTarget := req.Publish.TargetID
		if pubTarget == "" {
			pubTarget = canonicalSSH
		}
		rec, rErr := requirePinnedSSH(pubTarget, true, false)
		if rErr != nil {
			return "", nil, rErr
		}
		req.Publish.TargetID = rec.Summary.ID
	}
	if req.Deploy != nil {
		depTarget := req.Deploy.TargetID
		if depTarget == "" {
			depTarget = canonicalSSH
		}
		if req.Deploy.DryRun {
			rec, rErr := m.store.resolveSSHTargetRecord(depTarget)
			if rErr != nil {
				return "", nil, rErr
			}
			if rec.Summary.OS != "linux" {
				return "", nil, fmt.Errorf("%w: remote systemd deploy requires a linux SSH target (got %q)", ErrInvalidInput, rec.Summary.OS)
			}
			addSecret(rec.PrivateKeyPEM, rec.Passphrase)
			req.Deploy.TargetID = rec.Summary.ID
		} else {
			rec, rErr := requirePinnedSSH(depTarget, true, true)
			if rErr != nil {
				return "", nil, rErr
			}
			req.Deploy.TargetID = rec.Summary.ID
		}
	}
	return canonicalSSH, secrets, nil
}

// ListJobs returns recent jobs ordered newest-first (without log bodies).
func (m *JobManager) ListJobs() []JobView {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	ids := make([]string, len(m.jobOrder))
	copy(ids, m.jobOrder)
	jobs := make([]*managedJob, 0, len(ids))
	for i := len(ids) - 1; i >= 0; i-- {
		if j, ok := m.jobs[ids[i]]; ok {
			jobs = append(jobs, j)
		}
	}
	m.mu.Unlock()

	out := make([]JobView, 0, len(jobs))
	for _, j := range jobs {
		j.mu.Lock()
		v := cloneJobView(j.view)
		v.TotalBytes = j.logBuf.total()
		v.EOF = v.Status != JobStatusRunning
		j.mu.Unlock()
		out = append(out, v)
	}
	return out
}

// GetJob returns job state and a bounded log slice starting at offsetBytes.
func (m *JobManager) GetJob(jobID string, offsetBytes int64, maxBytes int) (JobView, error) {
	j, _, err := m.lookup(jobID)
	if err != nil {
		return JobView{}, err
	}
	if offsetBytes < 0 {
		offsetBytes = 0
	}
	if maxBytes <= 0 {
		maxBytes = defaultJobLogPageBytes
	}
	if maxBytes > maxJobLogPageBytes {
		maxBytes = maxJobLogPageBytes
	}

	j.mu.Lock()
	v := cloneJobView(j.view)
	data, startOffset, nextOffset, total, dropped := j.logBuf.readPage(offsetBytes, maxBytes)
	v.Output = string(data)
	v.OffsetBytes = startOffset
	v.NextOffset = nextOffset
	v.TotalBytes = total
	v.DroppedBytes = dropped
	v.EOF = v.Status != JobStatusRunning && nextOffset >= total
	j.mu.Unlock()
	return v, nil
}

// CancelJob cancels a running job (triggering compensating Colab lease teardown).
func (m *JobManager) CancelJob(jobID string) (JobView, error) {
	j, _, err := m.lookup(jobID)
	if err != nil {
		return JobView{}, err
	}
	j.mu.Lock()
	if j.view.Status == JobStatusRunning && j.cancel != nil {
		j.releasedByUser = true
		j.cancel()
	}
	v := cloneJobView(j.view)
	v.TotalBytes = j.logBuf.total()
	j.mu.Unlock()
	return v, nil
}

// OpenArtifact opens the verified artifact archive of a finished build job for HTTPS download.
func (m *JobManager) OpenArtifact(jobID string) (*os.File, JobView, error) {
	j, cleanID, err := m.lookup(jobID)
	if err != nil {
		return nil, JobView{}, err
	}
	j.mu.Lock()
	tarPath := j.artifactTarPath
	v := cloneJobView(j.view)
	j.mu.Unlock()
	if !v.ArtifactReady || tarPath == "" {
		return nil, JobView{}, fmt.Errorf("%w: job %q has no downloadable artifact archive", ErrNotFound, cleanID)
	}
	baseDir := filepath.Clean(m.jobDir(cleanID))
	cleanTar := filepath.Clean(tarPath)
	rel, relErr := filepath.Rel(baseDir, cleanTar)
	if relErr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return nil, JobView{}, fmt.Errorf("%w: artifact archive path outside job directory", ErrForbidden)
	}
	f, openErr := openReadFileNoFollow(cleanTar)
	if openErr != nil {
		return nil, JobView{}, fmt.Errorf("%w: artifact archive unavailable: %w", ErrNotFound, openErr)
	}
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, JobView{}, fmt.Errorf("%w: artifact archive is not a regular file", ErrNotFound)
	}
	return f, v, nil
}

// DeleteJob removes a finished job entry and its staged artifact tarball.
func (m *JobManager) DeleteJob(jobID string) error {
	cleanID := strings.TrimSpace(jobID)
	if !jobIDPattern.MatchString(cleanID) {
		return fmt.Errorf("%w: invalid job id %q", ErrInvalidInput, jobID)
	}
	m.mu.Lock()
	j, ok := m.jobs[cleanID]
	if !ok {
		m.mu.Unlock()
		return fmt.Errorf("%w: job %q", ErrNotFound, cleanID)
	}
	j.mu.Lock()
	running := j.view.Status == JobStatusRunning
	j.mu.Unlock()
	if running {
		m.mu.Unlock()
		return fmt.Errorf("%w: job %q is still running; cancel it first", ErrBusy, cleanID)
	}
	delete(m.jobs, cleanID)
	m.removeOrderLocked(cleanID)
	m.mu.Unlock()

	cleanupJobDir(m.jobDir(cleanID))
	return nil
}

// PruneExpired removes completed jobs and staged artifact directories past artifactTTL.
func (m *JobManager) PruneExpired(now time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	staleDirs := m.pruneJobsLocked(now.UTC())
	m.mu.Unlock()
	for _, d := range staleDirs {
		cleanupJobDir(d)
	}
}

func (m *JobManager) pruneJobsLocked(now time.Time) []string {
	cutoff := now.Add(-m.artifactTTL)
	var removeDirs []string
	kept := m.jobOrder[:0]
	for _, id := range m.jobOrder {
		j, ok := m.jobs[id]
		if !ok {
			continue
		}
		j.mu.Lock()
		finished := !j.view.FinishedAt.IsZero()
		expired := finished && j.view.FinishedAt.Before(cutoff)
		j.mu.Unlock()
		if expired {
			delete(m.jobs, id)
			removeDirs = append(removeDirs, m.jobDir(id))
			continue
		}
		kept = append(kept, id)
	}
	m.jobOrder = kept

	// Evict oldest finished jobs while exceeding maxRetainedRunnerJobs, skipping active ones.
	if len(m.jobOrder) > maxRetainedRunnerJobs {
		excess := len(m.jobOrder) - maxRetainedRunnerJobs
		compacted := make([]string, 0, len(m.jobOrder))
		for _, id := range m.jobOrder {
			j, ok := m.jobs[id]
			if !ok {
				if excess > 0 {
					excess--
				}
				continue
			}
			if excess > 0 {
				j.mu.Lock()
				running := j.view.Status == JobStatusRunning
				j.mu.Unlock()
				if !running {
					delete(m.jobs, id)
					removeDirs = append(removeDirs, m.jobDir(id))
					excess--
					continue
				}
			}
			compacted = append(compacted, id)
		}
		m.jobOrder = compacted
	}
	return removeDirs
}

func (m *JobManager) removeOrderLocked(id string) {
	for i, cur := range m.jobOrder {
		if cur == id {
			m.jobOrder = append(m.jobOrder[:i], m.jobOrder[i+1:]...)
			return
		}
	}
}

func (m *JobManager) lookup(jobID string) (*managedJob, string, error) {
	cleanID := strings.TrimSpace(jobID)
	if !jobIDPattern.MatchString(cleanID) {
		return nil, "", fmt.Errorf("%w: invalid job id %q", ErrInvalidInput, jobID)
	}
	m.mu.Lock()
	j, ok := m.jobs[cleanID]
	m.mu.Unlock()
	if !ok {
		return nil, "", fmt.Errorf("%w: job %q", ErrNotFound, cleanID)
	}
	return j, cleanID, nil
}

func (m *JobManager) jobDir(jobID string) string {
	return filepath.Join(m.store.tmpDir, "jobs", jobID)
}

func (m *JobManager) runJob(ctx context.Context, j *managedJob, plan preparedJobPlan) {
	var (
		exitCode int
		runErr   error
	)
	defer func() {
		if r := recover(); r != nil {
			runErr = fmt.Errorf("internal panic in remote job runner: %v", r)
			if m.logger != nil {
				m.logger.Error("panic in remote runner job", "job_id", j.view.ID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			}
		}
		j.logOut.Flush()

		status := JobStatusCompleted
		errMsg := ""
		if runErr != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				status = JobStatusCanceled
			} else {
				status = JobStatusFailed
			}
			errMsg = runErr.Error()
		} else if exitCode != 0 {
			status = JobStatusFailed
			errMsg = fmt.Sprintf("command exited with code %d", exitCode)
		}
		j.mu.Lock()
		if j.releaseErr != "" {
			if status == JobStatusCompleted {
				status = JobStatusFailed
			}
			if errMsg != "" {
				errMsg += "; " + j.releaseErr
			} else {
				errMsg = j.releaseErr
			}
		}
		j.view.Status = status
		j.view.Stage = "done"
		j.view.ExitCode = exitCode
		j.view.Error = errMsg
		j.view.FinishedAt = m.store.now().UTC()
		if j.cancel != nil {
			j.cancel()
		}
		j.mu.Unlock()

		m.mu.Lock()
		if m.activeCount > 0 {
			m.activeCount--
		}
		m.mu.Unlock()
		m.wg.Done()
	}()

	if plan.gpuBackend != "" {
		exitCode, runErr = m.executeGPUJob(ctx, j, plan)
		return
	}
	exitCode, runErr = m.executeSSHJob(ctx, j, plan)
}

func (m *JobManager) executeSSHJob(ctx context.Context, j *managedJob, plan preparedJobPlan) (int, error) {
	req := plan.req
	wsID := plan.resolvedWSID
	rec, rErr := m.store.resolveSSHTargetRecord(req.TargetID)
	if rErr != nil {
		return -1, rErr
	}
	unlockTargetWS, pinnedRec, ok := m.store.tryLockSSHTargetWSRecord(rec.Summary.ID, wsID)
	if !ok {
		return -1, fmt.Errorf("%w: SSH target %q (%s) is busy with another remote job", ErrBusy, rec.Summary.ID, wsID)
	}
	defer unlockTargetWS()

	j.setStage("syncing")
	j.logf("[graft] syncing workspace %s to SSH target %q...\n", wsID, pinnedRec.Summary.ID)
	_, manifest, syncErr := m.store.syncWorkspaceToSSHRecord(ctx, pinnedRec, wsID, plan.sources, plan.multiRepo)
	if syncErr != nil {
		return -1, syncErr
	}
	j.logf("[graft] synced %d files (%d bytes)\n", manifest.Files, manifest.TotalBytes)

	if len(plan.testFirstArgv) > 0 {
		j.setStage("testing")
		j.logf("[graft] running pre-build tests: %s\n", strings.Join(plan.testFirstArgv, " "))
		rc, err := m.streamSSHCommandRecord(ctx, j, pinnedRec, wsID, req.Subdir, plan.primaryMount, plan.testFirstArgv)
		if err != nil {
			return rc, err
		}
		if rc != 0 {
			return rc, fmt.Errorf("pre-build tests failed with exit code %d", rc)
		}
	}

	if req.Kind == JobKindBuild {
		j.setStage("building")
	} else {
		j.setStage("testing")
	}
	j.logf("[graft] executing: %s\n", strings.Join(plan.argv, " "))
	rc, err := m.streamSSHCommandRecord(ctx, j, pinnedRec, wsID, req.Subdir, plan.primaryMount, plan.argv)
	if err != nil || rc != 0 {
		return rc, err
	}

	if req.Kind == JobKindBuild && (req.CollectArtifacts || len(req.Artifacts) > 0 || req.Publish != nil || req.Deploy != nil) {
		bundle, tarName, aErr := m.stageArtifactsFromSSHRecord(ctx, j, pinnedRec, wsID, plan.primaryMount, req.Artifacts)
		if aErr != nil {
			return 1, aErr
		}
		if req.Publish != nil {
			j.setStage("publishing")
			pubSpec := *req.Publish
			j.logf("[graft] publishing %s (sha256=%s) -> %s:%s\n", tarName, bundle.SHA256, targetLabel(pubSpec.TargetID), pubSpec.DestDir)
			if pErr := m.store.PublishArtifactBundle(ctx, pubSpec, bundle, tarName); pErr != nil {
				return 1, pErr
			}
			j.mu.Lock()
			j.view.PublishedTo = targetLabel(pubSpec.TargetID) + ":" + pubSpec.DestDir + "/" + tarName
			j.mu.Unlock()
		}
		if req.Deploy != nil {
			j.setStage("deploying")
			depSpec := *req.Deploy
			j.logf("[graft] deploying %s -> %s (service=%s, dry_run=%v)\n", tarName, targetLabel(depSpec.TargetID), depSpec.Service, depSpec.DryRun)
			out, dErr := m.store.DeployArtifactBundle(ctx, depSpec, bundle, tarName)
			if out != "" {
				j.logf("%s\n", out)
			}
			if dErr != nil {
				return 1, dErr
			}
			j.mu.Lock()
			j.view.DeployedTo = targetLabel(depSpec.TargetID) + ":" + depSpec.Service
			j.mu.Unlock()
		}
	}
	return 0, nil
}

func (m *JobManager) executeGPUJob(ctx context.Context, j *managedJob, plan preparedJobPlan) (int, error) {
	req := plan.req
	wsID := plan.resolvedWSID

	m.mu.Lock()
	runner := m.gpuRunners[plan.gpuBackend]
	m.mu.Unlock()
	if runner == nil {
		return -1, fmt.Errorf("%w: gpu backend %q is not registered", ErrUnavailable, plan.gpuBackend)
	}

	var artifactTarPath string
	if plan.gpuBackend == "colab" && req.Prebuild {
		rec, rErr := m.store.resolveSSHTargetRecord(req.TargetID)
		if rErr != nil {
			return -1, rErr
		}
		unlockTargetWS, pinnedRec, ok := m.store.tryLockSSHTargetWSRecord(rec.Summary.ID, wsID)
		if !ok {
			return -1, fmt.Errorf("%w: SSH target %q (%s) is busy with another remote job", ErrBusy, rec.Summary.ID, wsID)
		}
		j.setStage("syncing")
		j.logf("[graft] syncing workspace %s to build target %q for prebuild...\n", wsID, pinnedRec.Summary.ID)
		if _, _, err := m.store.syncWorkspaceToSSHRecord(ctx, pinnedRec, wsID, plan.sources, plan.multiRepo); err != nil {
			unlockTargetWS()
			return -1, err
		}
		j.setStage("building")
		j.logf("[graft] prebuilding on %q: %s\n", pinnedRec.Summary.ID, strings.Join(plan.buildArgv, " "))
		rc, err := m.streamSSHCommandRecord(ctx, j, pinnedRec, wsID, req.Subdir, plan.primaryMount, plan.buildArgv)
		if err != nil {
			unlockTargetWS()
			return rc, err
		}
		if rc != 0 {
			unlockTargetWS()
			return rc, fmt.Errorf("prebuild failed with exit code %d", rc)
		}
		bundle, _, aErr := m.stageArtifactsFromSSHRecord(ctx, j, pinnedRec, wsID, plan.primaryMount, req.Artifacts)
		unlockTargetWS()
		if aErr != nil {
			return 1, aErr
		}
		artifactTarPath = bundle.Path
	}

	j.setStage("leasing_gpu")
	purpose := strings.TrimSpace(req.Purpose)
	if purpose == "" {
		purpose = "graft-test-" + wsID
	}
	gpuReq := GPURunRequest{
		AccountID:       req.AccountID,
		Accelerator:     plan.gpuTarget,
		FallbackGPUs:    req.FallbackGPUs,
		Purpose:         purpose,
		WorkspaceID:     wsID,
		TTL:             req.TTL,
		IdleTTL:         req.IdleTTL,
		Confirm:         req.Confirm,
		TargetID:        plan.gpuTarget,
		Sources:         plan.sources,
		MultiRepoLayout: plan.multiRepo,
		Subdir:          req.Subdir,
		PythonEnv:       req.PythonEnv,
		ArtifactTarPath: artifactTarPath,
		Argv:            plan.argv,
		Timeout:         time.Duration(req.TimeoutSeconds) * time.Second,
	}
	gpuRes, err := runner.Acquire(ctx, gpuReq)
	if err != nil {
		return -1, err
	}
	if plan.gpuBackend == "colab" {
		j.logOut.AddSecrets(m.store.colabAccountSecrets(gpuRes.AccountAlias)...)
	}
	j.mu.Lock()
	j.view.LeaseID = gpuRes.LeaseID
	j.view.LeaseSession = gpuRes.SessionName
	if gpuRes.Accelerator != "" {
		j.view.GPUAccelerator = gpuRes.Accelerator
	}
	if gpuRes.TargetID != "" {
		j.view.TargetID = gpuRes.TargetID
	}
	j.mu.Unlock()
	if gpuRes.LeaseID != "" {
		j.logf("[graft] acquired %s lease %s (session=%s, accelerator=%s)\n", plan.gpuBackend, gpuRes.LeaseID, gpuRes.SessionName, gpuRes.Accelerator)
	}

	defer func() {
		j.mu.Lock()
		canceled := j.releasedByUser || ctx.Err() != nil
		j.mu.Unlock()
		if req.KeepLease && !canceled && gpuRes.LeaseID != "" {
			j.mu.Lock()
			j.view.LeaseKept = true
			j.mu.Unlock()
			j.logf("[graft] keeping lease %s active until %s (--keep-lease)\n", gpuRes.LeaseID, gpuRes.ExpiresAt.Format(time.RFC3339))
			return
		}
		if gpuRes.LeaseID != "" {
			j.setStage("releasing_gpu")
			j.logf("[graft] releasing %s lease %s...\n", plan.gpuBackend, gpuRes.LeaseID)
			relCtx, relCancel := context.WithTimeout(context.Background(), 210*time.Second)
			if relErr := runner.Release(relCtx, gpuRes); relErr != nil {
				msg := fmt.Sprintf("lease release failed (%s): %v", gpuRes.LeaseID, relErr)
				j.mu.Lock()
				j.releaseErr = msg
				j.mu.Unlock()
				j.logf("[graft] warning: %s\n", msg)
				if m.logger != nil {
					m.logger.Warn("failed to release gpu lease after job", "job_id", j.view.ID, "lease_id", gpuRes.LeaseID, "error", relErr)
				}
			} else {
				j.logf("[graft] released lease %s\n", gpuRes.LeaseID)
			}
			relCancel()
		}
	}()

	j.setStage("uploading_gpu")
	cmd, cleanup, prepErr := runner.PrepareExec(ctx, gpuRes, gpuReq)
	if prepErr != nil {
		return -1, prepErr
	}
	defer cleanup()

	j.setStage("running_gpu")
	j.logf("[graft] running on %s: %s\n", plan.gpuBackend, strings.Join(plan.argv, " "))
	cmd.Stdout = j.logOut
	cmd.Stderr = j.logOut
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	runErr := cmd.Run()
	j.logOut.Flush()
	rc := extractExitCode(runErr)
	runID := ExtractColabRunIDFromCmd(cmd)
	if runErr != nil {
		j.mu.Lock()
		keepActive := req.KeepLease && ctx.Err() == nil && !j.releasedByUser
		j.mu.Unlock()
		if plan.gpuBackend == "colab" && runID != "" && keepActive {
			m.store.CleanupColabRunArtifacts(ctx, gpuRes.LeaseID, runID)
		}
		return -1, runErr
	}
	if plan.gpuBackend == "colab" {
		if runID == "" {
			return -1, errors.New("colab job finished without verifiable per-run sentinel ID (fail-closed)")
		}
		tail := j.logBuf.tailString(64 << 10)
		sentinelCode, found := ParseColabExitSentinelForRun(tail, runID)
		if !found {
			j.mu.Lock()
			keepActive := req.KeepLease && ctx.Err() == nil && !j.releasedByUser
			j.mu.Unlock()
			if keepActive {
				m.store.CleanupColabRunArtifacts(ctx, gpuRes.LeaseID, runID)
			}
			return -1, fmt.Errorf("colab job finished without required %s<rc> sentinel (exit masked)", ColabExitSentinelPrefixForRun(runID))
		}
		rc = sentinelCode
	}
	return rc, nil
}

func (m *JobManager) stageArtifactsFromSSHRecord(ctx context.Context, j *managedJob, rec sshTargetRecord, wsID, primaryMount string, relPaths []string) (ArtifactBundle, string, error) {
	if !wsSegSafePattern.MatchString(wsID) {
		return ArtifactBundle{}, "", fmt.Errorf("%w: invalid workspace id %q", ErrInvalidInput, wsID)
	}
	cleanPaths, err := ValidateArtifactPaths(relPaths)
	if err != nil {
		return ArtifactBundle{}, "", err
	}
	j.setStage("staging_artifacts")
	tarName := fmt.Sprintf("%s-%s.tar.gz", sanitizeTarSlug(wsID), j.view.ID)
	dstPath := filepath.Join(m.jobDir(j.view.ID), tarName)
	j.logf("[graft] collecting and verifying artifacts from %s...\n", rec.Summary.ID)
	bundle, err := m.store.fetchRemoteArtifactsRecord(ctx, rec, wsID, primaryMount, cleanPaths, dstPath)
	if err != nil {
		return ArtifactBundle{}, "", err
	}
	j.mu.Lock()
	j.artifactTarPath = bundle.Path
	j.view.Artifacts = bundle.Entries
	j.view.ArtifactTarName = tarName
	j.view.ArtifactTarSHA256 = bundle.SHA256
	j.view.ArtifactTarSize = bundle.Size
	j.view.ArtifactReady = true
	j.mu.Unlock()
	j.logf("[graft] staged %s (%d files, %d bytes, sha256=%s)\n", tarName, len(bundle.Entries), bundle.Size, bundle.SHA256)
	return bundle, tarName, nil
}

func (m *JobManager) streamSSHCommandRecord(ctx context.Context, j *managedJob, rec sshTargetRecord, wsID, subdir, primaryMount string, argv []string) (int, error) {
	cmd, cleanup, err := m.store.prepareSSHExecCmdRecord(ctx, rec, wsID, subdir, primaryMount, argv)
	if err != nil {
		return -1, err
	}
	defer cleanup()
	cmd.Stdout = j.logOut
	cmd.Stderr = j.logOut
	workspace.ConfigureCommandCancellation(cmd, 2*time.Second)
	runErr := cmd.Run()
	j.logOut.Flush()
	rc := extractExitCode(runErr)
	if runErr != nil && rc == -1 {
		return -1, runErr
	}
	return rc, nil
}

func (s *Store) colabAccountSecrets(selector string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	trim := strings.TrimSpace(selector)
	var out []string
	for _, rec := range s.colabAccounts {
		if trim == "" || rec.Summary.ID == trim || strings.EqualFold(rec.Summary.Alias, trim) {
			out = append(out, extractColabSecretVariants(rec.CredentialsJSON)...)
		}
	}
	return out
}

func (j *managedJob) setStage(stage string) {
	j.mu.Lock()
	j.view.Stage = stage
	j.mu.Unlock()
}

func (j *managedJob) logf(format string, args ...any) {
	_, _ = fmt.Fprintf(j.logOut, format, args...)
}

func cloneJobView(in JobView) JobView {
	out := in
	out.ExecutedArgv = slices.Clone(in.ExecutedArgv)
	out.Artifacts = slices.Clone(in.Artifacts)
	return out
}

func targetLabel(targetID string) string {
	if strings.TrimSpace(targetID) == "" {
		return "default"
	}
	return targetID
}

func sanitizeTarSlug(wsID string) string {
	var b strings.Builder
	for _, r := range wsID {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := strings.Trim(b.String(), "_-")
	if s == "" {
		return "artifact"
	}
	if len(s) > 32 {
		return s[:32]
	}
	return s
}

func cleanupJobDir(dir string) {
	if strings.TrimSpace(dir) != "" {
		_ = os.RemoveAll(dir)
	}
}

func randomJobID() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return "job_" + hex.EncodeToString(buf[:]), nil
}

// redactingLogWriter scrubs known secrets (including values split across writes) before appending to jobLogBuffer.
type redactingLogWriter struct {
	dst      *jobLogBuffer
	carry    string
	variants []string
	mu       sync.Mutex
}

func newRedactingLogWriter(dst *jobLogBuffer, secrets []string) *redactingLogWriter {
	w := &redactingLogWriter{dst: dst}
	w.AddSecrets(secrets...)
	return w
}

func (w *redactingLogWriter) AddSecrets(secrets ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	seen := make(map[string]bool, len(w.variants))
	for _, v := range w.variants {
		seen[v] = true
	}
	for _, sec := range secrets {
		for _, v := range expandSecretVariants(sec) {
			if len(v) >= 4 && !seen[v] {
				seen[v] = true
				w.variants = append(w.variants, v)
			}
		}
	}
}

func (w *redactingLogWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.variants) == 0 {
		_, err := w.dst.Write(p)
		return len(p), err
	}
	combined := w.carry + string(p)
	for _, v := range w.variants {
		combined = strings.ReplaceAll(combined, v, "***")
	}
	hold := w.maxPrefixOverlap(combined)
	emitLen := len(combined) - hold
	if emitLen > 0 {
		_, _ = w.dst.Write([]byte(combined[:emitLen]))
	}
	w.carry = combined[emitLen:]
	return len(p), nil
}

func (w *redactingLogWriter) Flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.carry == "" {
		return
	}
	out := w.carry
	w.carry = ""
	for _, v := range w.variants {
		out = strings.ReplaceAll(out, v, "***")
	}
	_, _ = w.dst.Write([]byte(out))
}

func (w *redactingLogWriter) maxPrefixOverlap(s string) int {
	const minHold = 4
	best := 0
	for _, v := range w.variants {
		lim := min(len(v)-1, len(s))
		for n := lim; n >= minHold && n > best; n-- {
			if strings.HasSuffix(s, v[:n]) {
				best = n
				break
			}
		}
	}
	return best
}

// jobLogBuffer is a concurrency-safe bounded sliding buffer supporting incremental byte paging.
type jobLogBuffer struct {
	data    []byte
	maxSize int
	dropped int64
	mu      sync.Mutex
}

func newJobLogBuffer(maxSize int) *jobLogBuffer {
	if maxSize <= 0 {
		maxSize = maxJobLogBytes
	}
	return &jobLogBuffer{maxSize: maxSize}
}

func (b *jobLogBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(p) >= b.maxSize {
		b.dropped += int64(len(b.data)) + int64(len(p)-b.maxSize)
		b.data = append(b.data[:0], p[len(p)-b.maxSize:]...)
		return len(p), nil
	}
	if overflow := len(b.data) + len(p) - b.maxSize; overflow > 0 {
		b.dropped += int64(overflow)
		copy(b.data, b.data[overflow:])
		b.data = b.data[:len(b.data)-overflow]
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (b *jobLogBuffer) total() int64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.dropped + int64(len(b.data))
}

func (b *jobLogBuffer) tailString(maxBytes int) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.data) <= maxBytes {
		return string(b.data)
	}
	return string(b.data[len(b.data)-maxBytes:])
}

func (b *jobLogBuffer) readPage(offset int64, maxBytes int) (chunk []byte, startOffset, nextOffset, total, dropped int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	dropped = b.dropped
	total = b.dropped + int64(len(b.data))
	if offset < dropped {
		offset = dropped
	}
	if offset >= total {
		return nil, offset, total, total, dropped
	}
	rel := int(offset - dropped)
	end := rel + maxBytes
	if end > len(b.data) {
		end = len(b.data)
	}
	chunk = make([]byte, end-rel)
	copy(chunk, b.data[rel:end])
	return chunk, offset, dropped + int64(end), total, dropped
}

var (
	_ io.Writer = (*jobLogBuffer)(nil)
	_ io.Writer = (*redactingLogWriter)(nil)
)
