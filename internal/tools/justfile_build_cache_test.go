package tools

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type justCacheProbeRecord struct {
	Tool          string `json:"tool"`
	GoCache       string `json:"gocache"`
	LintCache     string `json:"lintcache"`
	GoTmpDir      string `json:"gotmpdir"`
	TmpDir        string `json:"tmpdir"`
	GoCacheHit    bool   `json:"gocache_hit"`
	LintCacheHit  bool   `json:"lintcache_hit"`
	GoCacheExists bool   `json:"gocache_exists"`
}

func requireJustAndBash(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("justfile shell cache/parallel-build tests require POSIX bash and df")
	}
	if _, err := exec.LookPath("just"); err != nil {
		t.Skipf("just binary not available: %v", err)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skipf("bash binary not available: %v", err)
	}
	repoRoot, err := filepath.Abs("../..")
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	justfilePath := filepath.Join(repoRoot, "justfile")
	if _, err := os.ReadFile(justfilePath); err != nil {
		t.Fatalf("read repo justfile %q: %v", justfilePath, err)
	}
	return repoRoot
}

func filteredEnv(base []string, unset []string, overrides map[string]string) []string {
	unsetSet := make(map[string]struct{}, len(unset)+len(overrides))
	for _, k := range unset {
		unsetSet[k] = struct{}{}
	}
	for k := range overrides {
		unsetSet[k] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, drop := unsetSet[k]; drop {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func writeCacheProbeShims(t *testing.T, binDir, logFile string) {
	t.Helper()
	shim := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
tool="$(basename "$0")"
go_hit=false
lint_hit=false
go_exists=false
if [ -n "${GOCACHE:-}" ] && [ -d "${GOCACHE}" ]; then
  go_exists=true
  if [ -f "${GOCACHE}/probe.marker" ]; then
    go_hit=true
  else
    printf 'warm\n' > "${GOCACHE}/probe.marker"
  fi
fi
if [ "$tool" = "golangci-lint" ] && [ -n "${GOLANGCI_LINT_CACHE:-}" ] && [ -d "${GOLANGCI_LINT_CACHE}" ]; then
  if [ -f "${GOLANGCI_LINT_CACHE}/lint.marker" ]; then
    lint_hit=true
  else
    printf 'warm\n' > "${GOLANGCI_LINT_CACHE}/lint.marker"
  fi
fi
printf '{"tool":"%%s","gocache":"%%s","lintcache":"%%s","gotmpdir":"%%s","tmpdir":"%%s","gocache_hit":%%s,"lintcache_hit":%%s,"gocache_exists":%%s}\n' \
  "$tool" "${GOCACHE:-}" "${GOLANGCI_LINT_CACHE:-}" "${GOTMPDIR:-}" "${TMPDIR:-}" "$go_hit" "$lint_hit" "$go_exists" >> %q
`, logFile)
	for _, name := range []string{"go", "golangci-lint"} {
		p := filepath.Join(binDir, name)
		if err := os.WriteFile(p, []byte(shim), 0o755); err != nil {
			t.Fatalf("write shim %s: %v", name, err)
		}
	}
}

func runJustRecipe(t *testing.T, justfilePath, workDir string, env []string, recipe string) (string, string, error) {
	t.Helper()
	cmd := exec.Command("just", "--justfile", justfilePath, "--working-directory", workDir, recipe)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

func readCacheProbeRecords(t *testing.T, logFile string) []justCacheProbeRecord {
	t.Helper()
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read probe log %q: %v", logFile, err)
	}
	var records []justCacheProbeRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var rec justCacheProbeRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("unmarshal probe line %q: %v", line, err)
		}
		records = append(records, rec)
	}
	return records
}

func TestJustfilePersistentCacheReuseAndFallback(t *testing.T) {
	t.Parallel()
	repoRoot := requireJustAndBash(t)
	justfilePath := filepath.Join(repoRoot, "justfile")

	t.Run("persistent_host_cache_reused", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(td, "probe.jsonl")
		writeCacheProbeShims(t, binDir, logFile)

		xdgCache := filepath.Join(td, "xdg-cache")
		// Simulate macOS-style long TMPDIR (~55 bytes) to verify AF_UNIX short-path guard.
		longTmpDir := filepath.Join(td, "var-folders-long-macos-style-tmpdir-segment")
		if err := os.MkdirAll(longTmpDir, 0o755); err != nil {
			t.Fatal(err)
		}

		env := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": xdgCache,
				"TMPDIR":         longTmpDir,
			},
		)

		for _, recipe := range []string{"vet", "vet", "lint", "lint", "test", "test-nocache", "test-race"} {
			if _, stderr, err := runJustRecipe(t, justfilePath, repoRoot, env, recipe); err != nil {
				t.Fatalf("just %s failed: %v\nstderr:\n%s", recipe, err, stderr)
			}
		}

		recs := readCacheProbeRecords(t, logFile)
		if len(recs) != 7 {
			t.Fatalf("expected 7 probe records, got %d", len(recs))
		}

		wantGoCache := filepath.Join(xdgCache, "go-build")
		wantLintCache := filepath.Join(xdgCache, "golangci-lint")

		for i, rec := range recs {
			if rec.GoCache != wantGoCache {
				t.Fatalf("record[%d] (%s): GOCACHE=%q, want persistent %q", i, rec.Tool, rec.GoCache, wantGoCache)
			}
			if rec.LintCache != "" && rec.LintCache != wantLintCache {
				t.Fatalf("record[%d] (%s): GOLANGCI_LINT_CACHE=%q, want persistent %q", i, rec.Tool, rec.LintCache, wantLintCache)
			}
			// GOTMPDIR must stay stable across invocations on normal hosts so Go's test cache
			// input ID is never busted by randomized temp paths, and short for AF_UNIX sun_path.
			if rec.GoTmpDir != recs[0].GoTmpDir {
				t.Fatalf("record[%d]: GOTMPDIR changed across runs (%q -> %q), which busts Go test cache", i, recs[0].GoTmpDir, rec.GoTmpDir)
			}
			if len(rec.GoTmpDir) > 24 {
				t.Fatalf("record[%d]: GOTMPDIR %q (%d bytes) exceeds short AF_UNIX budget (<= 24 bytes)", i, rec.GoTmpDir, len(rec.GoTmpDir))
			}
		}

		// Run 1 of vet populates persistent GOCACHE; Run 2 of vet MUST reuse it.
		if recs[0].GoCacheHit {
			t.Fatalf("expected first vet invocation to start cold, got cache hit")
		}
		if !recs[1].GoCacheHit {
			t.Fatalf("expected second vet invocation to reuse persistent GOCACHE (got cache miss)")
		}
		// Run 1 of lint populates persistent GOLANGCI_LINT_CACHE; Run 2 MUST reuse it.
		if recs[2].LintCache != wantLintCache {
			t.Fatalf("lint Run 1: GOLANGCI_LINT_CACHE=%q, want %q", recs[2].LintCache, wantLintCache)
		}
		if recs[2].LintCacheHit {
			t.Fatalf("expected first lint invocation to start cold, got lint cache hit")
		}
		if !recs[3].LintCacheHit {
			t.Fatalf("expected second lint invocation to reuse persistent GOLANGCI_LINT_CACHE (got cache miss)")
		}
		// test, test-nocache, and test-race invocations must reuse persistent GOCACHE and receive a short TMPDIR.
		for _, idx := range []int{4, 5, 6} {
			if !recs[idx].GoCacheHit {
				t.Fatalf("record[%d]: expected test recipe invocation to reuse persistent GOCACHE", idx)
			}
			if len(recs[idx].TmpDir) > 24 {
				t.Fatalf("record[%d]: test invocation TMPDIR %q (%d bytes) exceeds short AF_UNIX budget", idx, recs[idx].TmpDir, len(recs[idx].TmpDir))
			}
		}
		if _, err := os.Stat(filepath.Join(wantGoCache, "probe.marker")); err != nil {
			t.Fatalf("persistent GOCACHE marker missing after recipes exited: %v", err)
		}
		if _, err := os.Stat(filepath.Join(wantLintCache, "lint.marker")); err != nil {
			t.Fatalf("persistent GOLANGCI_LINT_CACHE marker missing after recipes exited: %v", err)
		}
	})

	t.Run("explicit_gocache_env_respected", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(td, "probe.jsonl")
		writeCacheProbeShims(t, binDir, logFile)
		explicitGoCache := filepath.Join(td, "custom-go-cache")

		env := filteredEnv(
			os.Environ(),
			[]string{"GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": filepath.Join(td, "xdg-cache"),
				"GOCACHE":        explicitGoCache,
			},
		)
		if _, stderr, err := runJustRecipe(t, justfilePath, repoRoot, env, "vet"); err != nil {
			t.Fatalf("just vet with explicit GOCACHE failed: %v\nstderr:\n%s", err, stderr)
		}
		recs := readCacheProbeRecords(t, logFile)
		if len(recs) != 1 || recs[0].GoCache != explicitGoCache {
			t.Fatalf("expected explicit GOCACHE %q, got %+v", explicitGoCache, recs)
		}
	})

	// NEG-417-07(a): Verify that forcing ephemeral $d/c triggers a cache miss across two runs.
	t.Run("neg417_07_forced_ephemeral_cache_detected_as_miss", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(td, "probe.jsonl")
		writeCacheProbeShims(t, binDir, logFile)

		raw, err := os.ReadFile(justfilePath)
		if err != nil {
			t.Fatal(err)
		}
		// Inject fault: force vet to destroy GOCACHE in ephemeral $d/c on every run.
		mutated := strings.Replace(
			string(raw),
			"{{gotmp_setup}} && go vet -buildvcs=false ./...",
			"{{gotmp_setup}} && mkdir -p \"$d/c\" && GOCACHE=\"$d/c\" go vet -buildvcs=false ./...",
			1,
		)
		if mutated == string(raw) {
			t.Fatalf("fault injection target line not found in justfile (vet recipe changed?)")
		}
		mutatedJustfile := filepath.Join(td, "justfile")
		if err := os.WriteFile(mutatedJustfile, []byte(mutated), 0o644); err != nil {
			t.Fatal(err)
		}

		env := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": filepath.Join(td, "xdg-cache"),
			},
		)
		for range 2 {
			if _, stderr, err := runJustRecipe(t, mutatedJustfile, repoRoot, env, "vet"); err != nil {
				t.Fatalf("mutated just vet failed: %v\nstderr:\n%s", err, stderr)
			}
		}
		recs := readCacheProbeRecords(t, logFile)
		if len(recs) != 2 {
			t.Fatalf("expected 2 records, got %d", len(recs))
		}
		if recs[1].GoCacheHit {
			t.Fatalf("NEG-417-07(a) guard failed: forced $d/c unexpectedly reported cache hit")
		}
		if !strings.HasSuffix(recs[1].GoCache, "/c") {
			t.Fatalf("NEG-417-07(a): expected mutated recipe to use ephemeral $d/c, got %q", recs[1].GoCache)
		}
	})

	t.Run("fallback_to_ephemeral_on_low_disk_or_unwritable_cache", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}

		// Case 1: Simulated < 2 GiB free space on host cache filesystem.
		lowDiskLog := filepath.Join(td, "lowdisk.jsonl")
		writeCacheProbeShims(t, binDir, lowDiskLog)
		lowDiskXDG := filepath.Join(td, "xdg-lowdisk")
		envLowDisk := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT"},
			map[string]string{
				"PATH":               binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME":     lowDiskXDG,
				"GRAFT_CACHE_MIN_KB": "999999999999",
			},
		)
		if _, stderr, err := runJustRecipe(t, justfilePath, repoRoot, envLowDisk, "vet"); err != nil {
			t.Fatalf("just vet under simulated low disk failed: %v\nstderr:\n%s", err, stderr)
		}
		recs := readCacheProbeRecords(t, lowDiskLog)
		if len(recs) != 1 {
			t.Fatalf("expected 1 low-disk record, got %d", len(recs))
		}
		if !strings.HasSuffix(recs[0].GoCache, "/c") {
			t.Fatalf("low-disk fallback expected ephemeral $d/c, got GOCACHE=%q", recs[0].GoCache)
		}
		if _, err := os.Stat(lowDiskXDG); !os.IsNotExist(err) {
			t.Fatalf("low-disk fallback must not create persistent cache dir %q", lowDiskXDG)
		}
		if _, err := os.Stat(recs[0].GoCache); !os.IsNotExist(err) {
			t.Fatalf("ephemeral fallback cache %q must be removed on exit", recs[0].GoCache)
		}

		// Case 2: Unwritable XDG_CACHE_HOME (regular file blocks mkdir -p even as root).
		unwritableLog := filepath.Join(td, "unwritable.jsonl")
		writeCacheProbeShims(t, binDir, unwritableLog)
		blockerFile := filepath.Join(td, "not-a-dir")
		if err := os.WriteFile(blockerFile, []byte("readonly-blocker"), 0o444); err != nil {
			t.Fatal(err)
		}
		envUnwritable := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": blockerFile,
			},
		)
		if _, stderr, err := runJustRecipe(t, justfilePath, repoRoot, envUnwritable, "vet"); err != nil {
			t.Fatalf("just vet under unwritable cache path failed: %v\nstderr:\n%s", err, stderr)
		}
		recs = readCacheProbeRecords(t, unwritableLog)
		if len(recs) != 1 {
			t.Fatalf("expected 1 unwritable record, got %d", len(recs))
		}
		if !strings.HasSuffix(recs[0].GoCache, "/c") {
			t.Fatalf("unwritable fallback expected ephemeral $d/c, got GOCACHE=%q", recs[0].GoCache)
		}
		if _, err := os.Stat(recs[0].GoCache); !os.IsNotExist(err) {
			t.Fatalf("ephemeral unwritable fallback cache %q must be removed on exit", recs[0].GoCache)
		}
	})
}

type buildAllEvent struct {
	Target  string `json:"target"`
	GoCache string `json:"gocache"`
	StartMS int64  `json:"start_ms"`
	EndMS   int64  `json:"end_ms"`
	PID     int    `json:"pid"`
}

func writeBuildAllGoShim(t *testing.T, binDir, logFile string, failWindows bool, sleepSec string) {
	t.Helper()
	failBlock := ""
	if failWindows {
		failBlock = `
if [ "${GOOS:-}" = "windows" ]; then
  sleep 0.05
  end_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
  printf '{"target":"%s","gocache":"%s","start_ms":%s,"end_ms":%s,"pid":%s}\n' "$target" "${GOCACHE:-}" "$start_ms" "$end_ms" "$$" >> "$log_file"
  echo "injected GOOS=windows build failure" >&2
  exit 42
fi`
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
log_file=%q
target="${GOOS:-host}/${GOARCH:-host}"
out_path=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out_path="$arg"
  fi
  if [[ "$arg" == *demo_mock_console.go ]]; then
    target="demo_mock_console"
  fi
  prev="$arg"
done
start_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
%s
sleep %s
if [ -n "$out_path" ]; then
  printf 'fake-binary\n' > "$out_path"
fi
end_ms="$(python3 -c 'import time; print(int(time.monotonic()*1000))')"
printf '{"target":"%%s","gocache":"%%s","start_ms":%%s,"end_ms":%%s,"pid":%%s}\n' "$target" "${GOCACHE:-}" "$start_ms" "$end_ms" "$$" >> "$log_file"
`, logFile, failBlock, sleepSec)
	if err := os.WriteFile(filepath.Join(binDir, "go"), []byte(script), 0o755); err != nil {
		t.Fatalf("write fake go shim: %v", err)
	}
}

func readBuildAllEvents(t *testing.T, logFile string) []buildAllEvent {
	t.Helper()
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read build-all event log %q: %v", logFile, err)
	}
	var events []buildAllEvent
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var ev buildAllEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("unmarshal build-all event %q: %v", line, err)
		}
		events = append(events, ev)
	}
	return events
}

func TestJustfileBuildAllParallelAndFailClosed(t *testing.T) {
	t.Parallel()
	repoRoot := requireJustAndBash(t)
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skipf("python3 not available for monotonic timestamps: %v", err)
	}
	justfilePath := filepath.Join(repoRoot, "justfile")

	t.Run("parallel_all_targets_succeed_and_share_persistent_gocache", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(td, "build-all.jsonl")
		writeBuildAllGoShim(t, binDir, logFile, false, "0.35")

		xdgCache := filepath.Join(td, "xdg-cache")
		wantGoCache := filepath.Join(xdgCache, "go-build")
		env := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": xdgCache,
			},
		)

		if _, stderr, err := runJustRecipe(t, justfilePath, repoRoot, env, "build-all"); err != nil {
			t.Fatalf("just build-all failed: %v\nstderr:\n%s", err, stderr)
		}

		events := readBuildAllEvents(t, logFile)
		if len(events) != 4 {
			t.Fatalf("expected 4 build-all targets, got %d: %+v", len(events), events)
		}

		seen := make(map[string]bool, 4)
		var maxStart, minEnd int64
		for i, ev := range events {
			seen[ev.Target] = true
			if ev.GoCache != wantGoCache {
				t.Fatalf("target %s used GOCACHE=%q, want persistent %q", ev.Target, ev.GoCache, wantGoCache)
			}
			if i == 0 || ev.StartMS > maxStart {
				maxStart = ev.StartMS
			}
			if i == 0 || ev.EndMS < minEnd {
				minEnd = ev.EndMS
			}
		}
		for _, want := range []string{"linux/amd64", "darwin/arm64", "windows/amd64", "demo_mock_console"} {
			if !seen[want] {
				t.Fatalf("missing build-all target %q in %+v", want, events)
			}
		}
		// All 4 builds must run concurrently (every build started before the earliest build finished).
		if maxStart >= minEnd {
			t.Fatalf("build-all targets did not overlap concurrently (maxStart=%d >= minEnd=%d): %+v", maxStart, minEnd, events)
		}
	})

	// NEG-417-07(b): Simulate GOOS=windows target failing and verify parallel wait exits non-zero.
	t.Run("neg417_07_windows_failure_causes_nonzero_exit", func(t *testing.T) {
		td := t.TempDir()
		binDir := filepath.Join(td, "bin")
		if err := os.MkdirAll(binDir, 0o755); err != nil {
			t.Fatal(err)
		}
		logFile := filepath.Join(td, "build-all-fail.jsonl")
		writeBuildAllGoShim(t, binDir, logFile, true, "0.15")

		env := filteredEnv(
			os.Environ(),
			[]string{"GOCACHE", "GOLANGCI_LINT_CACHE", "GRAFT_GOTMP_ROOT", "GRAFT_CACHE_MIN_KB"},
			map[string]string{
				"PATH":           binDir + string(os.PathListSeparator) + os.Getenv("PATH"),
				"XDG_CACHE_HOME": filepath.Join(td, "xdg-cache"),
			},
		)

		_, stderr, err := runJustRecipe(t, justfilePath, repoRoot, env, "build-all")
		if err == nil {
			t.Fatalf("NEG-417-07(b) fail-closed violated: build-all returned exit 0 despite GOOS=windows failing")
		}
		if !strings.Contains(stderr, "injected GOOS=windows build failure") {
			t.Fatalf("expected injected windows failure message in stderr, got:\n%s", stderr)
		}
		if !strings.Contains(stderr, "build-all failed: windows/amd64") {
			t.Fatalf("expected build-all failed summary for windows/amd64 in stderr, got:\n%s", stderr)
		}
		// All 4 parallel children must be reaped via wait before build-all exits.
		events := readBuildAllEvents(t, logFile)
		if len(events) != 4 {
			t.Fatalf("expected all 4 parallel build targets to be waited before exit, got %d: %+v", len(events), events)
		}
	})
}
