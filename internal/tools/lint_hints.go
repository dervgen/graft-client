package tools

import (
	"context"
	"encoding/json"
	"errors"
	"go/format"
	"go/parser"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-common/workspace"
)

const (
	maxLintHintsPerCall = 12
	maxRuffLintSeconds  = 3
)

// LintHint reports a non-blocking read-only syntax or style finding detected after edit_file.
type LintHint struct {
	Path     string `json:"path"`
	Tool     string `json:"tool"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Line     int    `json:"line,omitempty"`
	Column   int    `json:"column,omitempty"`
}

type editedFileSnapshot struct {
	Path    string
	Content []byte
}

func (e *Executor) collectEditLintHints(
	ctx context.Context,
	ws workspace.Workspace,
	effectiveMode workspace.PermissionMode,
	files []editedFileSnapshot,
	verify bool,
) []LintHint {
	if e == nil || len(files) == 0 {
		return nil
	}
	var hints []LintHint
	var pyPaths []string

	for _, f := range files {
		if len(hints) >= maxLintHintsPerCall {
			break
		}
		ext := strings.ToLower(path.Ext(f.Path))
		switch ext {
		case ".go":
			hints = appendGoLintHints(hints, f.Path, f.Content)
		case ".json":
			hints = appendJSONLintHints(hints, f.Path, f.Content)
		case ".py":
			pyPaths = append(pyPaths, f.Path)
		}
	}

	if verify && len(pyPaths) > 0 && len(hints) < maxLintHintsPerCall && effectiveMode.Allows(workspace.ModeExec) {
		hints = append(hints, e.runSandboxedRuffHints(ctx, ws, pyPaths, maxLintHintsPerCall-len(hints))...)
	}
	if len(hints) > maxLintHintsPerCall {
		hints = hints[:maxLintHintsPerCall]
	}
	return hints
}

func appendGoLintHints(hints []LintHint, relPath string, src []byte) []LintHint {
	fset := token.NewFileSet()
	_, err := parser.ParseFile(fset, relPath, src, parser.AllErrors)
	if err != nil {
		var errList scanner.ErrorList
		if errors.As(err, &errList) {
			for _, e := range errList {
				if len(hints) >= maxLintHintsPerCall {
					break
				}
				hints = append(hints, LintHint{
					Path:     relPath,
					Tool:     "go/parser",
					Severity: "error",
					Line:     e.Pos.Line,
					Column:   e.Pos.Column,
					Message:  e.Msg,
				})
			}
			return hints
		}
		hints = append(hints, LintHint{
			Path:     relPath,
			Tool:     "go/parser",
			Severity: "error",
			Message:  err.Error(),
		})
		return hints
	}

	formatted, fmtErr := format.Source(src)
	if fmtErr == nil && string(formatted) != string(src) {
		hints = append(hints, LintHint{
			Path:     relPath,
			Tool:     "gofmt",
			Severity: "style",
			Message:  "file is not gofmt-formatted",
		})
	}
	return hints
}

func appendJSONLintHints(hints []LintHint, relPath string, src []byte) []LintHint {
	var v any
	err := json.Unmarshal(src, &v)
	if err == nil {
		return hints
	}
	var synErr *json.SyntaxError
	if errors.As(err, &synErr) {
		line, col := byteOffsetToLineCol(src, synErr.Offset)
		hints = append(hints, LintHint{
			Path:     relPath,
			Tool:     "json",
			Severity: "error",
			Line:     line,
			Column:   col,
			Message:  synErr.Error(),
		})
		return hints
	}
	hints = append(hints, LintHint{
		Path:     relPath,
		Tool:     "json",
		Severity: "error",
		Message:  err.Error(),
	})
	return hints
}

func byteOffsetToLineCol(src []byte, offset int64) (int, int) {
	if offset <= 0 {
		return 1, 1
	}
	if int(offset) > len(src) {
		offset = int64(len(src))
	}
	line := 1
	col := 1
	for i := 0; i < int(offset); i++ {
		if src[i] == '\n' {
			line++
			col = 1
		} else {
			col++
		}
	}
	return line, col
}

var ruffConcisePattern = regexp.MustCompile(`^(.+?):(\d+):(\d+):\s+(.+)$`)

func hasRuffAvailable(cfg ExecutorConfig) bool {
	if _, err := exec.LookPath("ruff"); err == nil {
		return true
	}
	if cfg.ManagedToolchainProvider != nil {
		_, pathDirs := cfg.ManagedToolchainProvider()
		for _, dir := range pathDirs {
			cand := filepath.Join(dir, "ruff")
			if info, err := os.Stat(cand); err == nil && !info.IsDir() {
				return true
			}
		}
	}
	return false
}

func (e *Executor) runSandboxedRuffHints(ctx context.Context, ws workspace.Workspace, pyPaths []string, limit int) []LintHint {
	if e == nil || limit <= 0 || len(pyPaths) == 0 {
		return nil
	}
	cfgSnap := e.cfgSnapshot()
	if !hasRuffAvailable(cfgSnap) {
		return nil
	}
	if err := ValidateCommandArgv([]string{"ruff"}, cfgSnap.AllowedCommands); err != nil {
		return nil
	}
	if e.execSem != nil {
		select {
		case e.execSem <- struct{}{}:
			if e.cfg.Metrics != nil {
				e.cfg.Metrics.ExecSlotsInUse.Add(1)
			}
			defer func() {
				if e.cfg.Metrics != nil {
					e.cfg.Metrics.ExecSlotsInUse.Add(-1)
				}
				<-e.execSem
			}()
		default:
			return nil
		}
	}

	argv := append([]string{"ruff", "check", "--no-fix", "--output-format", "concise", "--"}, pyPaths...)
	runCtx, cancel := context.WithTimeout(ctx, maxRuffLintSeconds*time.Second)
	defer cancel()

	outBuf := newTaskOutputBuffer()
	res, runErr := runSandboxedCommand(runCtx, cfgSnap, ws.Root, "", nil, argv, outBuf)
	if runErr != nil || res.ExitCode == 0 {
		return nil
	}

	var hints []LintHint
	fallback := pyPaths[0]
	for _, rawLine := range strings.Split(res.Output, "\n") {
		hint, ok := parseRuffConciseLine(rawLine, fallback)
		if !ok {
			continue
		}
		hints = append(hints, hint)
		if len(hints) >= limit {
			break
		}
	}
	return hints
}

func parseRuffConciseLine(rawLine, fallbackPath string) (LintHint, bool) {
	line := strings.TrimSpace(strings.TrimRight(rawLine, "\r"))
	if line == "" ||
		strings.HasPrefix(line, "Found ") ||
		strings.HasPrefix(line, "[*]") ||
		strings.HasPrefix(line, "warning:") {
		return LintHint{}, false
	}
	if m := ruffConcisePattern.FindStringSubmatch(line); len(m) == 5 {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(m[1])), "/work/")
		p = strings.TrimPrefix(p, "./")
		lineNo, _ := strconv.Atoi(m[2])
		colNo, _ := strconv.Atoi(m[3])
		msg := strings.TrimSpace(m[4])
		if msg == "" {
			return LintHint{}, false
		}
		return LintHint{
			Path:     p,
			Tool:     "ruff",
			Severity: "warning",
			Line:     lineNo,
			Column:   colNo,
			Message:  truncateRunes(msg, 240),
		}, true
	}
	return LintHint{
		Path:     fallbackPath,
		Tool:     "ruff",
		Severity: "warning",
		Message:  truncateRunes(line, 240),
	}, true
}
