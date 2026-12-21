package workspace

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/gitx"
)

const (
	// MaxConflictEntries caps how many conflicted paths are inspected in one scan.
	MaxConflictEntries = 100
	// MaxConflictHunksPerFile caps detailed conflict hunks stored per file.
	MaxConflictHunksPerFile = 20
	// MaxConflictScanBytes bounds file scanning memory for MCP git_inspect responses.
	MaxConflictScanBytes = 1 << 20
	// MaxConflictVerifyBytes caps full streaming verification during host rebase --continue.
	MaxConflictVerifyBytes = 16 << 20
)

// ConflictHunk describes the 1-based line range of a Git conflict marker block.
type ConflictHunk struct {
	StartLine     int    `json:"start_line"`
	SeparatorLine int    `json:"separator_line,omitempty"`
	EndLine       int    `json:"end_line,omitempty"`
	OursLabel     string `json:"ours_label,omitempty"`
	TheirsLabel   string `json:"theirs_label,omitempty"`
	Unclosed      bool   `json:"unclosed,omitempty"`
}

// ConflictScanReport summarizes conflict markers inside a workspace file.
type ConflictScanReport struct {
	FileExists     bool
	Binary         bool
	ScanTruncated  bool
	MarkerCount    int
	Hunks          []ConflictHunk
	HunksTruncated bool
}

// StatusConflictRecord represents one unmerged record parsed from `git status --porcelain=v1 -z`.
type StatusConflictRecord struct {
	Status string
	Path   string
}

// IsSafeGitRef validates single git refs/revisions without permitting option injection or range operators.
func IsSafeGitRef(ref string) bool {
	return gitx.IsSafeRef(ref)
}

// SafeGitBaseArgs returns git -c overrides that neutralize hook, fsmonitor, credential, and pager execution vectors.
func SafeGitBaseArgs() []string {
	return gitx.SafeBaseArgs()
}

// ResolveGitSubpath resolves a git metadata subpath (e.g. "rebase-merge") inside wsRoot safely.
func ResolveGitSubpath(ctx context.Context, wsRoot, gitSubpath string) (string, bool) {
	if wsRoot == "" || gitSubpath == "" {
		return "", false
	}
	if strings.HasPrefix(gitSubpath, "-") || filepath.IsAbs(gitSubpath) || strings.Contains(gitSubpath, "..") || strings.ContainsRune(gitSubpath, '\x00') {
		return "", false
	}
	res, err := gitx.Run(ctx, gitx.Options{
		Dir:       wsRoot,
		WaitDelay: 3 * time.Second,
	}, "rev-parse", "--git-path", gitSubpath)
	if err != nil {
		return "", false
	}
	p := strings.TrimSpace(res.Stdout)
	if p == "" {
		return "", false
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(wsRoot, p)
	}
	return p, true
}

// GitSubpathExists reports whether a git metadata file or directory exists inside wsRoot.
func GitSubpathExists(ctx context.Context, wsRoot, gitSubpath string) bool {
	p, ok := ResolveGitSubpath(ctx, wsRoot, gitSubpath)
	if !ok {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

// ReadGitSubpath reads a small git metadata file (such as rebase-merge/onto) inside wsRoot.
func ReadGitSubpath(ctx context.Context, wsRoot, gitSubpath string) (string, bool) {
	p, ok := ResolveGitSubpath(ctx, wsRoot, gitSubpath)
	if !ok {
		return "", false
	}
	f, err := openFileNoFollowNonBlock(p)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()
	info, statErr := f.Stat()
	if statErr != nil || !info.Mode().IsRegular() {
		return "", false
	}
	raw, err := io.ReadAll(io.LimitReader(f, 64<<10))
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(raw)), true
}

// ParseUnmergedStatusEntries parses NUL-separated `git status --porcelain=v1 -z` output
// and extracts only unmerged index conflict records.
func ParseUnmergedStatusEntries(raw string) ([]StatusConflictRecord, bool) {
	recs := strings.Split(raw, "\x00")
	var out []StatusConflictRecord
	truncated := false
	for i := 0; i < len(recs); i++ {
		rec := recs[i]
		if len(rec) < 4 || rec[2] != ' ' {
			continue
		}
		code := rec[:2]
		pathPart := rec[3:]
		if rec[0] == 'R' || rec[0] == 'C' {
			// Porcelain v1 -z emits two NUL-terminated paths for rename/copy records.
			i++
		}
		if !IsUnmergedStatusCode(code) {
			continue
		}
		if len(out) >= MaxConflictEntries {
			truncated = true
			break
		}
		out = append(out, StatusConflictRecord{Status: code, Path: pathPart})
	}
	return out, truncated
}

// IsUnmergedStatusCode reports whether a two-character porcelain status code indicates a merge/rebase conflict.
func IsUnmergedStatusCode(code string) bool {
	switch code {
	case "DD", "AU", "UD", "UA", "DU", "AA", "UU":
		return true
	default:
		return false
	}
}

// ScanFileConflictHunks scans relPath inside wsRoot via kernel-enforced os.OpenRoot for detailed hunks (capped at MaxConflictScanBytes).
func ScanFileConflictHunks(wsRoot, relPath string) (ConflictScanReport, error) {
	return scanFileConflictMarkers(wsRoot, relPath, MaxConflictScanBytes, true)
}

// ScanFileConflictMarkersFull streams relPath up to MaxConflictVerifyBytes via os.OpenRoot to ensure no markers remain before rebase --continue.
func ScanFileConflictMarkersFull(wsRoot, relPath string) (ConflictScanReport, error) {
	return scanFileConflictMarkers(wsRoot, relPath, MaxConflictVerifyBytes, false)
}

func scanFileConflictMarkers(wsRoot, relPath string, limitBytes int64, collectHunks bool) (ConflictScanReport, error) {
	f, err := OpenRead(wsRoot, relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ConflictScanReport{FileExists: false}, nil
		}
		return ConflictScanReport{}, err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return ConflictScanReport{}, err
	}
	if info.IsDir() {
		return ConflictScanReport{}, errors.New("workspace: conflict target is a directory")
	}

	var reader io.Reader = f
	if limitBytes > 0 {
		reader = io.LimitReader(f, limitBytes+1)
	}
	br := bufio.NewReaderSize(reader, 32*1024)

	var rep ConflictScanReport
	rep.FileExists = true

	peekLen := 8192
	if info.Size() >= 0 && info.Size() < int64(peekLen) {
		peekLen = int(info.Size())
	}
	if peekLen > 0 {
		peek, pErr := br.Peek(peekLen)
		if pErr != nil && !errors.Is(pErr, io.EOF) && !errors.Is(pErr, bufio.ErrBufferFull) {
			return ConflictScanReport{}, pErr
		}
		if bytes.IndexByte(peek, 0) >= 0 {
			rep.Binary = true
			return rep, nil
		}
	}

	var current *ConflictHunk
	appendHunk := func(h ConflictHunk) {
		rep.MarkerCount++
		if !collectHunks {
			return
		}
		if len(rep.Hunks) < MaxConflictHunksPerFile {
			rep.Hunks = append(rep.Hunks, h)
		} else {
			rep.HunksTruncated = true
		}
	}

	var bytesRead int64
	lineNum := 0
	for {
		line, readErr := br.ReadString('\n')
		if len(line) > 0 {
			bytesRead += int64(len(line))
			if limitBytes > 0 && bytesRead > limitBytes {
				rep.ScanTruncated = true
				break
			}
			lineNum++
			trimmed := strings.TrimRight(line, "\r\n")
			switch {
			case trimmed == "<<<<<<<" || strings.HasPrefix(trimmed, "<<<<<<< "):
				if current != nil {
					current.Unclosed = true
					appendHunk(*current)
				}
				current = &ConflictHunk{
					StartLine: lineNum,
					OursLabel: strings.TrimSpace(strings.TrimPrefix(trimmed, "<<<<<<<")),
				}
			case trimmed == "=======":
				if current != nil && current.SeparatorLine == 0 {
					current.SeparatorLine = lineNum
				}
			case trimmed == ">>>>>>>" || strings.HasPrefix(trimmed, ">>>>>>> "):
				if current != nil {
					current.EndLine = lineNum
					current.TheirsLabel = strings.TrimSpace(strings.TrimPrefix(trimmed, ">>>>>>>"))
					appendHunk(*current)
					current = nil
				} else {
					appendHunk(ConflictHunk{
						StartLine: lineNum,
						EndLine:   lineNum,
						Unclosed:  true,
					})
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return ConflictScanReport{}, readErr
		}
	}
	if current != nil {
		current.Unclosed = true
		appendHunk(*current)
	}
	return rep, nil
}
