package tools

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-client/internal/workspace"
)

const (
	// MaxCommandOutputBytes bounds combined stdout/stderr from run_command (32 KiB).
	MaxCommandOutputBytes = 32 * 1024
	// HeadKeepBytes retains the leading 8 KiB when run_command output exceeds 32 KiB.
	HeadKeepBytes = 8 * 1024
	// TailKeepBytes retains the trailing 24 KiB when run_command output exceeds 32 KiB.
	TailKeepBytes = 24 * 1024

	bwrapTmpfsMaxBytes        = "268435456"    // 256 MiB
	bazelDefaultTmpfsMaxBytes = int64(2) << 30 // 2 GiB lazy tmpfs for Bazel output_user_root when GRAFT_SANDBOX_TMPFS_BYTES is unset
	cmdWaitDelay              = 3 * time.Second
	maxTaskPagedBytes         = 2 * 1024 * 1024 // 2 MiB paged buffer for offset_bytes status reads
	maxTaskOutputPageLen      = MaxCommandOutputBytes
)

// CacheMount defines an optional host read-only dependency cache bound into Linux bwrap.
type CacheMount struct {
	HostDir   string
	MountPath string
	EnvVar    string
}

type commandExecResult struct {
	ExitCode   int    `json:"exit_code"`
	DurationMS int64  `json:"duration_ms"`
	TimedOut   bool   `json:"timed_out"`
	Killed     bool   `json:"killed"`
	Truncated  bool   `json:"truncated"`
	Output     string `json:"output"`
}

// DefaultAllowedCommands lists build, test, and lint binaries permitted by run_command.
// Shells and network downloaders (sh, bash, curl, wget, ssh, etc.) are excluded.
func DefaultAllowedCommands() []string {
	return remoterun.BaseAllowedCommands()
}

// ValidateCommandArgv validates that argv is non-empty, contains no NUL bytes,
// and argv[0] is a bare binary name on the allowlist.
func ValidateCommandArgv(argv []string, allowed []string) error {
	if len(argv) == 0 {
		return fmt.Errorf("argv must not be empty")
	}
	bin := strings.TrimSpace(argv[0])
	if bin == "" || bin != argv[0] {
		return fmt.Errorf("argv[0] must be a non-empty binary name without leading/trailing whitespace")
	}
	if strings.ContainsAny(bin, `/\`) || strings.ContainsRune(bin, '\x00') {
		return fmt.Errorf("argv[0] %q must be a bare command name without path separators", bin)
	}
	for _, a := range argv[1:] {
		if strings.ContainsRune(a, '\x00') {
			return fmt.Errorf("command argument contains null byte")
		}
	}

	if len(allowed) == 0 {
		allowed = DefaultAllowedCommands()
	}
	normBin := strings.ToLower(bin)
	if strings.EqualFold(filepath.Ext(bin), ".exe") {
		normBin = strings.ToLower(strings.TrimSuffix(bin, filepath.Ext(bin)))
	}
	for _, entry := range allowed {
		if strings.EqualFold(normBin, strings.TrimSpace(entry)) {
			return nil
		}
	}
	return fmt.Errorf("command %q is not in run_command allowlist", bin)
}

// BuildBwrapArgs constructs the Linux bubblewrap isolation arguments used to run
// argv inside wsRoot with network/namespace isolation and read-only caches.
func BuildBwrapArgs(wsRoot, gomodCacheDir string, argv []string) []string {
	return BuildBwrapArgsWithCaches(wsRoot, gomodCacheDir, nil, argv)
}

// BuildBwrapArgsWithCaches constructs Linux bubblewrap arguments with optional extra
// read-only dependency caches and /tmp write-cache redirections.
func BuildBwrapArgsWithCaches(wsRoot, gomodCacheDir string, caches []CacheMount, argv []string) []string {
	args, _ := buildBwrapArgsWithCommands(wsRoot, gomodCacheDir, caches, nil, argv)
	return args
}

// ReadOnlyDepMount defines an extra sibling workspace mounted read-only into Linux bwrap.
type ReadOnlyDepMount struct {
	WorkspaceID string
	MountName   string
	HostRoot    string
}

func sandboxMountsPayload(ws workspace.Workspace) map[string]any {
	if len(ws.RoDeps) == 0 {
		return nil
	}
	depMounts := make(map[string]string, len(ws.RoDeps))
	for _, dep := range ws.RoDeps {
		mountName := strings.TrimSpace(dep.MountName)
		if mountName == "" {
			mountName = dep.WorkspaceID
		}
		depMounts[dep.WorkspaceID] = "/workspace/" + mountName
	}
	return map[string]any{
		"primary":        "/workspace/" + sandboxMountName(ws.Repo, ws.ID),
		"read_only_deps": depMounts,
	}
}

// SandboxOptions extends bwrap configuration with managed toolchain mounts, sibling ro_deps, and tmpfs sizing.
type SandboxOptions struct {
	WSRoot               string
	DataDir              string
	PrimaryMountName     string
	ReadOnlyDeps         []ReadOnlyDepMount
	GomodCacheDir        string
	Caches               []CacheMount
	ManagedToolchainDirs []string
	ManagedPathDirs      []string
	AllowedCommands      []string
	TmpfsMaxBytes        int64
	Argv                 []string
}

// EffectiveSandboxTmpfsBytes returns the /tmp tmpfs cap for bwrap. When configuredBytes > 0 it is
// honored directly; otherwise Bazel workspaces/commands automatically scale up from 256 MiB to 2 GiB.
func EffectiveSandboxTmpfsBytes(wsRoot string, argv []string, configuredBytes int64) int64 {
	if configuredBytes > 0 {
		return configuredBytes
	}
	if len(argv) > 0 {
		base := strings.ToLower(strings.TrimSpace(filepath.Base(argv[0])))
		if base == "bazel" || base == "bazelisk" {
			return bazelDefaultTmpfsMaxBytes
		}
	}
	if trimmedRoot := strings.TrimSpace(wsRoot); trimmedRoot != "" {
		for _, marker := range []string{".bazelrc.user", "MODULE.bazel", "WORKSPACE", "WORKSPACE.bazel", ".bazelversion"} {
			if _, err := os.Stat(filepath.Join(trimmedRoot, marker)); err == nil {
				return bazelDefaultTmpfsMaxBytes
			}
		}
	}
	return 0
}

// BuildBwrapArgsWithOptions constructs Linux bubblewrap arguments with managed toolchain dirs,
// read-only dependency caches, and optional /tmp tmpfs size override.
func BuildBwrapArgsWithOptions(opts SandboxOptions) ([]string, error) {
	plan := resolveLinuxToolchainPlan(opts.WSRoot, opts.DataDir, opts.GomodCacheDir, opts.Caches, opts.AllowedCommands, opts.Argv)

	tmpfsSize := bwrapTmpfsMaxBytes
	if effTmpfs := EffectiveSandboxTmpfsBytes(opts.WSRoot, opts.Argv, opts.TmpfsMaxBytes); effTmpfs > 0 {
		tmpfsSize = fmt.Sprintf("%d", effTmpfs)
	}

	args := []string{
		"--die-with-parent",
		"--unshare-all",
		"--hostname", "graft-sandbox",
		"--cap-drop", "ALL",
		"--new-session",
		"--proc", "/proc",
		"--dev", "/dev",
		"--size", tmpfsSize,
		"--tmpfs", "/tmp",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind-try", "/bin", "/bin",
		"--ro-bind-try", "/lib", "/lib",
		"--ro-bind-try", "/lib64", "/lib64",
		"--ro-bind-try", "/etc/alternatives", "/etc/alternatives",
		"--ro-bind-try", "/etc/ssl/certs", "/etc/ssl/certs",
		"--ro-bind-try", "/usr/local/go", "/usr/local/go",
	}

	for _, dir := range opts.ManagedToolchainDirs {
		cleanDir := filepath.Clean(strings.TrimSpace(dir))
		if cleanDir != "" && cleanDir != "/" {
			args = append(args, "--ro-bind-try", cleanDir, cleanDir)
		}
	}

	for _, dir := range plan.DirBinds {
		args = append(args, "--ro-bind-try", dir, dir)
	}
	for _, file := range plan.FileBinds {
		args = append(args, "--ro-bind-try", file, file)
	}
	for _, sl := range plan.Symlinks {
		args = append(args, "--symlink", sl.Target, sl.LinkPath)
	}

	gomodTarget := "/tmp/gomod"
	if strings.TrimSpace(opts.GomodCacheDir) != "" {
		gomodTarget = "/var/lib/graft/cache/gomod"
		args = append(args, "--ro-bind-try", opts.GomodCacheDir, gomodTarget)
	}
	var cacheEnvArgs []string
	for _, cm := range opts.Caches {
		hostDir := strings.TrimSpace(cm.HostDir)
		mountPath := strings.TrimSpace(cm.MountPath)
		if hostDir == "" || mountPath == "" {
			continue
		}
		args = append(args, "--ro-bind-try", hostDir, mountPath)
		if envName := strings.TrimSpace(cm.EnvVar); envName != "" {
			cacheEnvArgs = append(cacheEnvArgs, "--setenv", envName, mountPath)
		}
	}

	var pathParts []string
	for _, dir := range opts.ManagedPathDirs {
		if d := strings.TrimSpace(dir); d != "" {
			pathParts = append(pathParts, d)
		}
	}
	pathParts = append(pathParts, defaultSandboxPATH)
	pathParts = append(pathParts, plan.ExtraPathDirs...)
	sandboxPATH := strings.Join(pathParts, ":")

	wsRoot := opts.WSRoot
	primaryTarget := "/work"
	if len(opts.ReadOnlyDeps) > 0 {
		primaryName := workspace.PrimaryWorkspaceMountName(opts.PrimaryMountName)
		if trimmed := strings.TrimSpace(opts.PrimaryMountName); trimmed != "" {
			if err := workspace.ValidateRoDepMountName(trimmed); err != nil {
				return nil, fmt.Errorf("invalid primary mount name %q for multi-repo sandbox: %w", opts.PrimaryMountName, err)
			}
			primaryName = trimmed
		}
		primaryTarget = "/workspace/" + primaryName
	}

	wsBindArgs, bindErr := buildSandboxWorkspaceBindArgs(wsRoot, primaryTarget, false)
	if bindErr != nil {
		return nil, bindErr
	}
	args = append(args, wsBindArgs...)

	if len(opts.ReadOnlyDeps) > 0 {
		seenMounts := map[string]bool{
			strings.ToLower(strings.TrimPrefix(primaryTarget, "/workspace/")): true,
		}
		for _, dep := range opts.ReadOnlyDeps {
			depName := strings.TrimSpace(dep.MountName)
			if err := workspace.ValidateRoDepMountName(depName); err != nil {
				return nil, fmt.Errorf("invalid ro_dep mount name %q: %w", dep.MountName, err)
			}
			key := strings.ToLower(depName)
			if seenMounts[key] {
				return nil, fmt.Errorf("duplicate multi-repo sandbox mount name %q", depName)
			}
			seenMounts[key] = true
			if strings.TrimSpace(dep.HostRoot) == "" {
				return nil, fmt.Errorf("ro_dep %q host root directory is empty", dep.WorkspaceID)
			}
			depArgs, depErr := buildSandboxWorkspaceBindArgs(dep.HostRoot, "/workspace/"+depName, true)
			if depErr != nil {
				return nil, depErr
			}
			args = append(args, depArgs...)
		}
	}

	args = append(args,
		"--chdir", primaryTarget,
		"--clearenv",
		"--setenv", "PATH", sandboxPATH,
		"--setenv", "HOME", "/tmp",
		"--setenv", "TMPDIR", "/tmp",
		"--setenv", "XDG_CACHE_HOME", "/tmp/xdg-cache",
		"--setenv", "NO_COLOR", "1",
		"--setenv", "TERM", "dumb",
		"--setenv", "CI", "true",
		"--setenv", "GOPROXY", "off",
		"--setenv", "GOCACHE", "/tmp/gocache",
		"--setenv", "GOMODCACHE", gomodTarget,
		"--setenv", "GOLANGCI_LINT_CACHE", "/tmp/golangci-lint",
		"--setenv", "CGO_ENABLED", "0",
		"--setenv", "PYTHONDONTWRITEBYTECODE", "1",
		"--setenv", "PYTHONPYCACHEPREFIX", "/tmp/pycache",
		"--setenv", "PIP_NO_INDEX", "1",
		"--setenv", "RUFF_CACHE_DIR", "/tmp/ruff",
		"--setenv", "MYPY_CACHE_DIR", "/tmp/mypy",
		"--setenv", "PYTEST_DEBUG_TEMPROOT", "/tmp/pytest",
		"--setenv", "npm_config_cache", "/tmp/npm-cache",
		"--setenv", "npm_config_offline", "true",
		"--setenv", "CARGO_HOME", "/tmp/cargo",
		"--setenv", "CARGO_NET_OFFLINE", "true",
	)
	args = append(args, cacheEnvArgs...)
	args = append(args, "--")
	args = append(args, opts.Argv...)
	return args, nil
}

func buildBwrapArgsWithCommands(wsRoot, gomodCacheDir string, caches []CacheMount, allowedCommands, argv []string) ([]string, error) {
	return BuildBwrapArgsWithOptions(SandboxOptions{
		WSRoot:          wsRoot,
		GomodCacheDir:   gomodCacheDir,
		Caches:          caches,
		AllowedCommands: allowedCommands,
		Argv:            argv,
	})
}

// TruncateHeadTail keeps at most limitBytes (default 32 KiB: head 8 KiB + tail 24 KiB),
// trimming along UTF-8 rune boundaries so multi-byte characters are never split.
func TruncateHeadTail(data []byte, limitBytes int) (string, bool) {
	if limitBytes <= 0 {
		limitBytes = MaxCommandOutputBytes
	}
	if len(data) <= limitBytes {
		return string(data), false
	}

	headKeep := HeadKeepBytes
	tailKeep := TailKeepBytes
	if headKeep+tailKeep > limitBytes {
		headKeep = limitBytes / 4
		tailKeep = limitBytes - headKeep
	}
	return formatHeadTail(data[:headKeep], data[len(data)-tailKeep:], int64(len(data)), limitBytes), true
}

func formatHeadTail(headRaw, tailRaw []byte, totalBytes int64, limitBytes int) string {
	headLen := len(headRaw)
	if headLen > HeadKeepBytes {
		headLen = HeadKeepBytes
	}
	tailLen := len(tailRaw)
	if tailLen > TailKeepBytes {
		tailLen = TailKeepBytes
	}
	if headLen+tailLen > limitBytes {
		headLen = limitBytes / 4
		tailLen = limitBytes - headLen
	}

	for iter := 0; iter < 3; iter++ {
		omitted := totalBytes - int64(headLen) - int64(tailLen)
		if omitted < 0 {
			omitted = 0
		}
		marker := fmt.Sprintf("\n... [truncated %d bytes; showing first %dB + last %dB] ...\n", omitted, headLen, tailLen)
		if headLen+len(marker)+tailLen <= limitBytes {
			head := trimIncompleteTrailingUTF8(headRaw[:headLen])
			tail := trimIncompleteLeadingUTF8(tailRaw[len(tailRaw)-tailLen:])
			// Recompute marker using the rune-trimmed lengths so total size only shrinks or stays equal.
			finalOmitted := totalBytes - int64(len(head)) - int64(len(tail))
			if finalOmitted < 0 {
				finalOmitted = 0
			}
			finalMarker := fmt.Sprintf("\n... [truncated %d bytes; showing first %dB + last %dB] ...\n", finalOmitted, len(head), len(tail))
			if len(head)+len(finalMarker)+len(tail) <= limitBytes {
				var sb strings.Builder
				sb.Grow(len(head) + len(finalMarker) + len(tail))
				sb.Write(head)
				sb.WriteString(finalMarker)
				sb.Write(tail)
				return sb.String()
			}
		}
		avail := limitBytes - len(marker)
		if avail <= 0 {
			if len(headRaw) >= limitBytes {
				return string(trimIncompleteTrailingUTF8(headRaw[:limitBytes]))
			}
			return string(headRaw)
		}
		headLen = avail / 4
		tailLen = avail - headLen
		if headLen > len(headRaw) {
			headLen = len(headRaw)
		}
		if tailLen > len(tailRaw) {
			tailLen = len(tailRaw)
		}
	}

	avail := limitBytes
	if avail > len(headRaw) {
		avail = len(headRaw)
	}
	return string(trimIncompleteTrailingUTF8(headRaw[:avail]))
}

func trimIncompleteTrailingUTF8(b []byte) []byte {
	if len(b) == 0 || b[len(b)-1] < 0x80 {
		return b
	}
	i := len(b) - 1
	steps := 0
	for i > 0 && steps < 3 && (b[i]&0xC0) == 0x80 {
		i--
		steps++
	}
	if !utf8.FullRune(b[i:]) {
		return b[:i]
	}
	return b
}

func trimIncompleteLeadingUTF8(b []byte) []byte {
	for i := 0; i < 3 && len(b) > 0; i++ {
		if (b[0] & 0xC0) != 0x80 {
			break
		}
		b = b[1:]
	}
	return b
}

func runCapturedCommand(ctx context.Context, cmd *exec.Cmd, cmdLabel string, outBuf *taskOutputBuffer) (commandExecResult, error) {
	start := time.Now()
	if outBuf == nil {
		outBuf = newTaskOutputBuffer()
	}
	cmd.Stdout = outBuf
	cmd.Stderr = outBuf
	workspace.ConfigureCommandCancellation(cmd, cmdWaitDelay)

	err := cmd.Run()
	duration := time.Since(start)
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	killed := !timedOut && errors.Is(ctx.Err(), context.Canceled)
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else if timedOut || killed {
			exitCode = -1
		} else {
			return commandExecResult{}, fmt.Errorf("exec %q: %w", cmdLabel, err)
		}
	}

	outStr, truncated := outBuf.RenderHeadTail()
	return commandExecResult{
		ExitCode:   exitCode,
		DurationMS: duration.Milliseconds(),
		TimedOut:   timedOut,
		Killed:     killed,
		Truncated:  truncated,
		Output:     outStr,
	}, nil
}

type taskOutputBuffer struct {
	headTail *headTailBuffer
	mu       sync.Mutex
	paged    bytes.Buffer
	pagedCap int
	pagedOv  bool
}

func newTaskOutputBuffer() *taskOutputBuffer {
	return &taskOutputBuffer{
		headTail: newHeadTailBuffer(MaxCommandOutputBytes, HeadKeepBytes, TailKeepBytes),
		pagedCap: maxTaskPagedBytes,
	}
}

func (b *taskOutputBuffer) Write(p []byte) (int, error) {
	_, _ = b.headTail.Write(p)

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pagedCap > 0 {
		rem := b.pagedCap - b.paged.Len()
		if rem > 0 {
			if len(p) <= rem {
				_, _ = b.paged.Write(p)
			} else {
				_, _ = b.paged.Write(p[:rem])
				b.pagedOv = true
			}
		} else {
			b.pagedOv = true
		}
	}
	return len(p), nil
}

func (b *taskOutputBuffer) RenderHeadTail() (string, bool) {
	return b.headTail.Render()
}

// TotalBytes returns the total captured byte count without allocating a paged snapshot copy.
func (b *taskOutputBuffer) TotalBytes() int64 {
	b.headTail.mu.Lock()
	total := b.headTail.totalBytes
	b.headTail.mu.Unlock()
	return total
}

func (b *taskOutputBuffer) PagedSnapshot() ([]byte, int64, bool) {
	b.headTail.mu.Lock()
	total := b.headTail.totalBytes
	b.headTail.mu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make([]byte, b.paged.Len())
	copy(cp, b.paged.Bytes())
	return cp, total, b.pagedOv
}

// headTailBuffer streams unlimited command output into constant memory, keeping the
// exact leading headMax bytes and trailing tailMax bytes so failure stack traces are never lost.
type headTailBuffer struct {
	mu         sync.Mutex
	limitBytes int
	headMax    int
	tailMax    int

	raw        bytes.Buffer
	head       []byte
	tailRing   []byte
	tailPos    int
	tailFull   bool
	overflowed bool
	totalBytes int64
}

func newHeadTailBuffer(limitBytes, headMax, tailMax int) *headTailBuffer {
	if limitBytes <= 0 {
		limitBytes = MaxCommandOutputBytes
	}
	if headMax <= 0 || headMax >= limitBytes {
		headMax = limitBytes / 4
	}
	if tailMax <= 0 || tailMax > limitBytes {
		tailMax = limitBytes - headMax
	}
	return &headTailBuffer{
		limitBytes: limitBytes,
		headMax:    headMax,
		tailMax:    tailMax,
	}
}

func (b *headTailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if len(p) == 0 {
		return 0, nil
	}
	b.totalBytes += int64(len(p))

	if !b.overflowed {
		if b.raw.Len()+len(p) <= b.limitBytes {
			_, _ = b.raw.Write(p)
			return len(p), nil
		}
		// Transition from raw exact mode to bounded head+tail ring mode.
		b.overflowed = true
		existing := b.raw.Bytes()
		if len(existing) >= b.headMax {
			b.head = append([]byte(nil), existing[:b.headMax]...)
		} else {
			b.head = make([]byte, 0, b.headMax)
			b.head = append(b.head, existing...)
			need := b.headMax - len(b.head)
			if need > len(p) {
				need = len(p)
			}
			b.head = append(b.head, p[:need]...)
		}

		b.tailRing = make([]byte, b.tailMax)
		b.writeRing(existing)
		b.writeRing(p)
		b.raw.Reset()
		return len(p), nil
	}

	b.writeRing(p)
	return len(p), nil
}

func (b *headTailBuffer) writeRing(p []byte) {
	if len(p) == 0 || b.tailMax == 0 {
		return
	}
	if len(p) >= b.tailMax {
		copy(b.tailRing, p[len(p)-b.tailMax:])
		b.tailPos = 0
		b.tailFull = true
		return
	}
	first := b.tailMax - b.tailPos
	if first >= len(p) {
		copy(b.tailRing[b.tailPos:], p)
		b.tailPos += len(p)
		if b.tailPos == b.tailMax {
			b.tailPos = 0
			b.tailFull = true
		}
		return
	}
	copy(b.tailRing[b.tailPos:], p[:first])
	rem := len(p) - first
	copy(b.tailRing[:rem], p[first:])
	b.tailPos = rem
	b.tailFull = true
}

func (b *headTailBuffer) Render() (string, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if !b.overflowed {
		return b.raw.String(), false
	}
	var tail []byte
	if b.tailFull {
		tail = make([]byte, b.tailMax)
		n := copy(tail, b.tailRing[b.tailPos:])
		copy(tail[n:], b.tailRing[:b.tailPos])
	} else {
		tail = append([]byte(nil), b.tailRing[:b.tailPos]...)
	}
	return formatHeadTail(b.head, tail, b.totalBytes, b.limitBytes), true
}

const maxSandboxSensitiveMasks = workspace.MaxSandboxSensitiveMasks

// buildSandboxWorkspaceBindArgs binds hostRoot into mountTarget inside bwrap and isolates
// .git metadata (case-insensitively) and sensitive files via os.OpenRoot overlays.
func buildSandboxWorkspaceBindArgs(hostRoot, mountTarget string, readOnly bool) ([]string, error) {
	bindFlag := "--bind"
	if readOnly {
		bindFlag = "--ro-bind"
	}
	args := []string{bindFlag, hostRoot, mountTarget}
	gitMetaPath := filepath.Join(hostRoot, ".git")
	if _, wsStatErr := os.Stat(hostRoot); wsStatErr == nil {
		entries, readErr := os.ReadDir(hostRoot)
		if readErr != nil {
			return nil, fmt.Errorf("read workspace root for sandbox .git isolation: %w", readErr)
		}
		foundTopGit := false
		for _, entry := range entries {
			if !strings.EqualFold(entry.Name(), ".git") {
				continue
			}
			foundTopGit = true
			entryHostPath := filepath.Join(hostRoot, entry.Name())
			entryTarget := mountTarget + "/" + entry.Name()
			if entry.Type()&os.ModeSymlink != 0 {
				// Never pass a host symlink as --ro-bind source; mask it with /dev/null.
				args = append(args, "--ro-bind", "/dev/null", entryTarget)
				continue
			}
			if readOnly {
				// Mask .git inside read-only dependency trees so sibling repos reveal code without .git internals.
				if entry.IsDir() {
					args = append(args, "--size", "4096", "--tmpfs", entryTarget)
				} else {
					args = append(args, "--ro-bind", "/dev/null", entryTarget)
				}
			} else {
				args = append(args, "--ro-bind-try", entryHostPath, entryTarget)
			}
		}
		if !foundTopGit && !readOnly {
			args = append(args, "--size", "4096", "--tmpfs", mountTarget+"/.git")
		}
		maskArgs, maskErr := collectSensitiveSandboxMaskArgsAt(hostRoot, mountTarget, readOnly)
		if maskErr != nil {
			return nil, maskErr
		}
		args = append(args, maskArgs...)
	} else if !readOnly {
		args = append(args, "--ro-bind-try", gitMetaPath, mountTarget+"/.git")
	}
	return args, nil
}

// collectSensitiveSandboxMaskArgsAt scans wsRoot via os.OpenRoot and returns bwrap
// mount overlays under mountTarget that mask sensitive files (with /dev/null), sensitive
// directories (with an isolated empty tmpfs), and nested .git metadata (read-only in primary
// workspaces, masked in read-only deps) so run_command cannot read or exfiltrate workspace secrets.
// It fails closed on unreadable paths or when the mask cap is exceeded.
func collectSensitiveSandboxMaskArgsAt(wsRoot, mountTarget string, readOnly bool) ([]string, error) {
	return workspace.CollectSensitiveBwrapMaskArgs(wsRoot, mountTarget, readOnly)
}
