package tools

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultTaskRetention = 15 * time.Minute
	maxStoredTasks       = 64
	taskStatusRunning    = "running"
	taskStatusCompleted  = "completed"
	taskStatusFailed     = "failed"
	taskStatusTimedOut   = "timed_out"
	taskStatusKilled     = "killed"
	maxBusyTaskWait      = 5 * time.Second
)

type callMetaKey struct{}

type callMeta struct {
	CallID string
	Tool   string
}

// WithCallMeta attaches the originating call_id and tool name to ctx for background task tracking.
func WithCallMeta(ctx context.Context, callID, tool string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, callMetaKey{}, callMeta{
		CallID: strings.TrimSpace(callID),
		Tool:   strings.TrimSpace(tool),
	})
}

// CallMetaFromContext extracts the originating call_id and tool name from ctx, if present.
func CallMetaFromContext(ctx context.Context) (callID, tool string) {
	if ctx == nil {
		return "", ""
	}
	if m, ok := ctx.Value(callMetaKey{}).(callMeta); ok {
		return m.CallID, m.Tool
	}
	return "", ""
}

type commandTask struct {
	startedAt     time.Time
	finishedAt    time.Time
	outBuf        *taskOutputBuffer
	cancel        context.CancelFunc
	done          chan struct{}
	owner         SessionOwner
	wsPurpose     string
	execErr       string
	startTreeHash string
	id            string
	callID        string
	wsBranch      string
	sourceWSID    string
	wsID          string
	status        string
	tool          string
	roDeps        []string
	argv          []string
	exitCode      int
	durationMS    int64
	doneOnce      sync.Once
	mu            sync.Mutex
	wgPending     atomic.Bool
	tracked       bool
	timedOut      bool
	truncated     bool
	detached      bool
}

func (t *commandTask) markDetachedIfRunning() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.status == taskStatusRunning {
		t.detached = true
	}
	t.mu.Unlock()
}

func (t *commandTask) wasDetached() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.detached
}

func (t *commandTask) setOwner(owner SessionOwner) {
	if t == nil {
		return
	}
	clean := owner.Normalize()
	if clean.IsEmpty() {
		return
	}
	t.mu.Lock()
	t.owner = clean
	t.mu.Unlock()
}

func (t *commandTask) getOwner() SessionOwner {
	if t == nil {
		return SessionOwner{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.owner
}

func (t *commandTask) setWorkspaceMeta(branch, purpose string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.wsBranch = branch
	t.wsPurpose = purpose
	t.mu.Unlock()
}

func (t *commandTask) workspaceMeta() (branch, purpose string) {
	if t == nil {
		return "", ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.wsBranch, t.wsPurpose
}

type taskSnapshot struct {
	ID            string
	Workspace     string
	StartTreeHash string
	Status        string
	ExecErr       string
	Argv          []string
	ExitCode      int
	DurationMS    int64
	TimedOut      bool
	Truncated     bool
}

func (t *commandTask) snapshot() taskSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	dur := t.durationMS
	if t.status == taskStatusRunning {
		dur = time.Since(t.startedAt).Milliseconds()
	}
	argvCopy := append([]string(nil), t.argv...)
	return taskSnapshot{
		ID:            t.id,
		Workspace:     t.wsID,
		Argv:          argvCopy,
		StartTreeHash: t.startTreeHash,
		Status:        t.status,
		ExitCode:      t.exitCode,
		TimedOut:      t.timedOut,
		Truncated:     t.truncated,
		DurationMS:    dur,
		ExecErr:       t.execErr,
	}
}

type taskManager struct {
	tasks       map[string]*commandTask
	activeByWS  map[string]string
	onTaskState func(taskID, callID, tool, status, detail string)
	wg          sync.WaitGroup
	retention   time.Duration
	maxStored   int
	mu          sync.Mutex
	closed      bool
}

func (m *taskManager) SetTaskLifecycleHook(fn func(taskID, callID, tool, status, detail string)) {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.onTaskState = fn
	m.mu.Unlock()
}

func (m *taskManager) trackRunning(task *commandTask, callID, tool string) {
	if m == nil || task == nil {
		return
	}
	task.mu.Lock()
	task.callID = strings.TrimSpace(callID)
	task.tool = strings.TrimSpace(tool)
	task.tracked = true
	detail := strings.Join(task.argv, " ")
	task.mu.Unlock()

	m.mu.Lock()
	fn := m.onTaskState
	m.mu.Unlock()
	if fn != nil {
		fn(task.id, strings.TrimSpace(callID), strings.TrimSpace(tool), taskStatusRunning, detail)
	}
}

func newTaskManager(retention time.Duration, maxStored int) *taskManager {
	if retention <= 0 {
		retention = defaultTaskRetention
	}
	if maxStored <= 0 {
		maxStored = maxStoredTasks
	}
	return &taskManager{
		tasks:      make(map[string]*commandTask),
		activeByWS: make(map[string]string),
		retention:  retention,
		maxStored:  maxStored,
	}
}

func (m *taskManager) RunningForWorkspace(wsID string) string {
	id, _ := m.LookupRunningForWorkspace(wsID)
	return id
}

func (m *taskManager) RunningIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.activeByWS) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(m.activeByWS))
	out := make([]string, 0, len(m.activeByWS))
	for _, id := range m.activeByWS {
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	slices.Sort(out)
	return out
}

func (m *taskManager) KillByID(taskID string) bool {
	if taskID == "" {
		return false
	}
	m.mu.Lock()
	t, ok := m.tasks[taskID]
	m.mu.Unlock()
	if !ok || t == nil || t.cancel == nil {
		return false
	}
	t.cancel()
	return true
}

func (m *taskManager) LookupRunningForWorkspace(wsID string) (string, *commandTask) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if id := m.activeByWS[wsID]; id != "" {
		return id, m.tasks[id]
	}
	for _, id := range m.activeByWS {
		t, ok := m.tasks[id]
		if !ok {
			continue
		}
		matched := t.sourceWSID == wsID
		if !matched {
			for _, dep := range t.roDeps {
				if dep == wsID {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		t.mu.Lock()
		running := t.status == taskStatusRunning
		t.mu.Unlock()
		if running {
			return id, t
		}
	}
	return "", nil
}

func (m *taskManager) Reserve(wsID string, argv []string, cancel context.CancelFunc) (*commandTask, string, error) {
	return m.ReserveWithSource(wsID, wsID, argv, cancel)
}

func (m *taskManager) ReserveWithSource(taskKey, sourceWSID string, argv []string, cancel context.CancelFunc) (*commandTask, string, error) {
	task, busyID, _, err := m.reserveWithConflict(taskKey, sourceWSID, argv, cancel, false)
	return task, busyID, err
}

func (m *taskManager) reserveWithConflict(taskKey, sourceWSID string, argv []string, cancel context.CancelFunc, trackWG bool) (*commandTask, string, *commandTask, error) {
	return m.reserveWithConflictAndDeps(taskKey, sourceWSID, nil, argv, cancel, trackWG)
}

func (m *taskManager) reserveWithConflictAndDeps(taskKey, sourceWSID string, roDepIDs []string, argv []string, cancel context.CancelFunc, trackWG bool) (*commandTask, string, *commandTask, error) {
	taskID, err := newTaskID()
	if err != nil {
		return nil, "", nil, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return nil, "", nil, errors.New("executor is shutting down")
	}
	m.pruneLocked(time.Now().UTC())
	if existingID := m.activeByWS[taskKey]; existingID != "" {
		return nil, existingID, m.tasks[existingID], nil
	}
	if sourceWSID != "" || len(roDepIDs) > 0 {
		// Prevent local run_command and remote ssh_exec/colab_exec tasks from mutating or syncing
		// either the primary workspace or any workspace mounted as an active ro_dep.
		depSet := make(map[string]bool, len(roDepIDs))
		for _, d := range roDepIDs {
			if d != "" {
				depSet[d] = true
			}
		}
		for _, otherID := range m.activeByWS {
			t, ok := m.tasks[otherID]
			if !ok {
				continue
			}
			if sourceWSID != "" {
				if t.wsID == sourceWSID || t.sourceWSID == sourceWSID {
					return nil, otherID, t, nil
				}
				for _, td := range t.roDeps {
					if td == sourceWSID {
						return nil, otherID, t, nil
					}
				}
			}
			if depSet[t.wsID] || depSet[t.sourceWSID] {
				return nil, otherID, t, nil
			}
		}
	}

	task := &commandTask{
		id:         taskID,
		wsID:       taskKey,
		sourceWSID: sourceWSID,
		roDeps:     append([]string(nil), roDepIDs...),
		argv:       append([]string(nil), argv...),
		startedAt:  time.Now().UTC(),
		done:       make(chan struct{}),
		cancel:     cancel,
		outBuf:     newTaskOutputBuffer(),
		status:     taskStatusRunning,
	}
	m.tasks[taskID] = task
	m.activeByWS[taskKey] = taskID
	if trackWG {
		// Increment WaitGroup under m.mu so CancelAll cannot race wg.Add against wg.Wait.
		m.wg.Add(1)
		task.wgPending.Store(true)
	}
	return task, "", nil, nil
}

func (m *taskManager) finishWG(task *commandTask) {
	if m == nil || task == nil {
		return
	}
	if task.wgPending.CompareAndSwap(true, false) {
		m.wg.Done()
	}
}

func busyTaskMessage(wsID, busyID string, busyTask *commandTask) string {
	if busyTask != nil {
		ownerWS := wsID
		depNote := ""
		isRoDepHolder := false
		if busyTask.sourceWSID != "" && busyTask.sourceWSID != wsID {
			ownerWS = busyTask.sourceWSID
			if slices.Contains(busyTask.roDeps, wsID) {
				isRoDepHolder = true
				depNote = fmt.Sprintf(" (mounting %q as an active ro_dep)", wsID)
			} else {
				depNote = fmt.Sprintf(" (conflicts with requested ro_dep %q)", ownerWS)
			}
		}
		switch {
		case strings.HasPrefix(busyTask.wsID, "ssh:"):
			return fmt.Sprintf("workspace %q already has running ssh task %q%s; poll with task_status(workspace_id=%q, task_id=%q, runner='ssh') or cancel with task_cancel(workspace_id=%q, task_id=%q, runner='ssh') first", ownerWS, busyID, depNote, ownerWS, busyID, ownerWS, busyID)
		case strings.HasPrefix(busyTask.wsID, "colab:"):
			return fmt.Sprintf("workspace %q already has running colab task %q%s; poll with task_status(workspace_id=%q, task_id=%q, runner='colab') or cancel with task_cancel(workspace_id=%q, task_id=%q, runner='colab') first", ownerWS, busyID, depNote, ownerWS, busyID, ownerWS, busyID)
		}
		if depNote != "" {
			if isRoDepHolder {
				return fmt.Sprintf("workspace %q is mounted as an active ro_dep by running task %q in workspace %q; poll with task_status(workspace_id=%q, task_id=%q) or cancel with task_cancel(workspace_id=%q, task_id=%q) first", wsID, busyID, ownerWS, ownerWS, busyID, ownerWS, busyID)
			}
			return fmt.Sprintf("requested ro_dep %q already has running task %q; poll with task_status(workspace_id=%q, task_id=%q) or cancel with task_cancel(workspace_id=%q, task_id=%q) first", ownerWS, busyID, ownerWS, busyID, ownerWS, busyID)
		}
	}
	return fmt.Sprintf("workspace %q already has running task %q; poll with task_status(workspace_id=%q, task_id=%q) or cancel with task_cancel(workspace_id=%q, task_id=%q) first", wsID, busyID, wsID, busyID, wsID, busyID)
}

func (t *commandTask) closeDone() {
	if t != nil {
		t.doneOnce.Do(func() { close(t.done) })
	}
}

func (m *taskManager) Abort(task *commandTask) {
	if m == nil || task == nil {
		return
	}
	if task.cancel != nil {
		task.cancel()
	}
	task.mu.Lock()
	tracked := task.tracked
	callID := task.callID
	tool := task.tool
	task.mu.Unlock()

	m.mu.Lock()
	if m.activeByWS[task.wsID] == task.id {
		delete(m.activeByWS, task.wsID)
	}
	delete(m.tasks, task.id)
	fn := m.onTaskState
	m.mu.Unlock()
	if tracked && fn != nil {
		fn(task.id, callID, tool, taskStatusFailed, "aborted")
	}
	m.finishWG(task)
	task.closeDone()
}

func (m *taskManager) Complete(task *commandTask, res commandExecResult, execErr error, onBeforeDone ...func()) {
	now := time.Now().UTC()

	task.mu.Lock()
	task.timedOut = res.TimedOut
	task.truncated = res.Truncated
	if execErr != nil {
		task.status = taskStatusFailed
		task.exitCode = -1
		task.execErr = execErr.Error()
		task.durationMS = now.Sub(task.startedAt).Milliseconds()
	} else {
		task.exitCode = res.ExitCode
		task.durationMS = res.DurationMS
		switch {
		case res.TimedOut:
			task.status = taskStatusTimedOut
		case res.Killed:
			task.status = taskStatusKilled
		case res.ExitCode != 0:
			task.status = taskStatusFailed
		default:
			task.status = taskStatusCompleted
		}
	}
	task.finishedAt = now
	tracked := task.tracked
	callID := task.callID
	tool := task.tool
	rawStatus := task.status
	exitCode := task.exitCode
	execErrStr := task.execErr
	task.mu.Unlock()

	m.mu.Lock()
	if m.activeByWS[task.wsID] == task.id {
		delete(m.activeByWS, task.wsID)
	}
	m.pruneLocked(now)
	fn := m.onTaskState
	m.mu.Unlock()

	if tracked && fn != nil {
		reportStatus := rawStatus
		if reportStatus == taskStatusTimedOut {
			reportStatus = taskStatusFailed
		}
		detail := fmt.Sprintf("exit_code=%d", exitCode)
		if execErrStr != "" {
			detail = execErrStr
		} else if rawStatus == taskStatusTimedOut {
			detail = "timed_out"
		}
		fn(task.id, callID, tool, reportStatus, detail)
	}

	for _, fn := range onBeforeDone {
		if fn != nil {
			fn()
		}
	}
	task.closeDone()
}

func (m *taskManager) Get(wsID, taskID string) (*commandTask, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[taskID]
	if !ok || t.wsID != wsID {
		return nil, false
	}
	return t, true
}

func (m *taskManager) GetByPrefix(prefix, taskID string) (*commandTask, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[taskID]
	if !ok || !strings.HasPrefix(t.wsID, prefix) {
		return nil, false
	}
	return t, true
}

const cancelWaitTimeout = 10 * time.Second

func waitTaskDoneBounded(done <-chan struct{}, timeout time.Duration) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (m *taskManager) CancelWorkspace(wsID string) {
	m.mu.Lock()
	var toCancel []*commandTask
	activeIDs := make(map[string]bool)
	for _, activeID := range m.activeByWS {
		if t, ok := m.tasks[activeID]; ok && (t.wsID == wsID || t.sourceWSID == wsID) {
			toCancel = append(toCancel, t)
			activeIDs[activeID] = true
		}
	}
	for id, candidate := range m.tasks {
		if (candidate.wsID == wsID || candidate.sourceWSID == wsID) && !activeIDs[id] {
			delete(m.tasks, id)
		}
	}
	m.mu.Unlock()
	for _, t := range toCancel {
		t.cancel()
	}
	deadline := time.Now().Add(cancelWaitTimeout)
	for _, t := range toCancel {
		rem := time.Until(deadline)
		if rem <= 0 {
			break
		}
		waitTaskDoneBounded(t.done, rem)
	}
}

func (m *taskManager) CancelAll() {
	m.mu.Lock()
	m.closed = true
	running := make([]*commandTask, 0, len(m.activeByWS))
	for _, id := range m.activeByWS {
		if t, ok := m.tasks[id]; ok {
			running = append(running, t)
		}
	}
	m.mu.Unlock()

	for _, t := range running {
		t.cancel()
	}
	if len(running) == 0 {
		m.waitGroupBounded(cancelWaitTimeout)
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, t := range running {
			<-t.done
		}
		m.wg.Wait()
	}()
	timer := time.NewTimer(cancelWaitTimeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (m *taskManager) waitGroupBounded(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		m.wg.Wait()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

func (m *taskManager) pruneLocked(now time.Time) {
	for id, t := range m.tasks {
		t.mu.Lock()
		isRunning := t.status == taskStatusRunning
		finishedAt := t.finishedAt
		t.mu.Unlock()
		if !isRunning && !finishedAt.IsZero() && now.Sub(finishedAt) >= m.retention {
			delete(m.tasks, id)
		}
	}
	for len(m.tasks) > m.maxStored {
		var oldestID string
		var oldestAt time.Time
		for id, t := range m.tasks {
			t.mu.Lock()
			isRunning := t.status == taskStatusRunning
			finishedAt := t.finishedAt
			t.mu.Unlock()
			if isRunning {
				continue
			}
			if oldestID == "" || finishedAt.Before(oldestAt) {
				oldestID = id
				oldestAt = finishedAt
			}
		}
		if oldestID == "" {
			break
		}
		delete(m.tasks, oldestID)
	}
}

func newTaskID() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "task_" + hex.EncodeToString(buf), nil
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
