package tools

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"math"
	"net/http"
	"path"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

func normalizeRelSlash(rel string) string {
	return path.Clean(strings.ReplaceAll(strings.TrimSpace(rel), `\`, "/"))
}

const (
	maxReadRanges       = 6
	maxReadBatchFiles   = 6
	maxReadImageBytes   = 2 * 1024 * 1024
	maxOutlineFileBytes = 2 * 1024 * 1024
	maxOutlineSymbols   = 250
	maxSigRunes         = 180
)

type lineRange struct {
	StartLine int
	EndLine   int
}

type readSegment struct {
	Content   string `json:"content"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	TotalRead int    `json:"lines_returned"`
	Truncated bool   `json:"truncated,omitempty"`
	HasMore   bool   `json:"has_more,omitempty"`
}

type outlineSymbol struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Signature string `json:"signature,omitempty"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
}

func (e *Executor) execReadFile(ws workspace.Workspace, args map[string]any) CallResult {
	rawFiles, hasFiles := args["files"]
	rawPath, hasPath := args["path"]
	pathStr, pathOK := rawPath.(string)
	hasNonEmptyPath := hasPath && pathOK && strings.TrimSpace(pathStr) != ""

	if hasFiles && rawFiles != nil {
		if hasNonEmptyPath {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "specify either \"path\" or \"files\", not both")
		}
		if args["mode"] != nil || args["ranges"] != nil || args["start_line"] != nil || args["end_line"] != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "cannot combine top-level mode, ranges, start_line, or end_line with \"files\"; configure each entry inside files[]")
		}
		return e.execReadBatch(ws, rawFiles)
	}

	relPath, err := requiredString(args, "path")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	mode := strings.TrimSpace(optionalString(args, "mode", "lines"))
	if mode == "" {
		mode = "lines"
	}
	if mode != "lines" && mode != "outline" && mode != "image" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported read_file mode %q: expected lines, outline, or image", mode)
	}

	rawRanges, hasRanges := args["ranges"]
	if mode == "image" {
		if hasRanges && rawRanges != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "cannot combine mode='image' with ranges")
		}
		return e.execReadImage(ws, relPath)
	}
	if mode == "outline" {
		if hasRanges && rawRanges != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "cannot combine mode='outline' with ranges")
		}
		return e.execReadOutline(ws, relPath)
	}
	if hasRanges && rawRanges != nil {
		return e.execReadRanges(ws, relPath, rawRanges)
	}
	return e.execReadLines(ws, relPath, args)
}

type readLinesResult struct {
	NormPath            string
	Content             string
	FormattedLines      []string
	StartLine           int
	ActualEnd           int
	TotalLines          int
	LinesRead           int
	BytesUsed           int
	NextStartLine       int
	Truncated           bool
	HasMore             bool
	FileExceededInspect bool
}

func readLinesWindow(wsRoot, relPath string, startLine, endLine int, explicitEnd bool, lineBudget, byteBudget int) (readLinesResult, toolspec.ErrorCode, error) {
	if startLine < 1 {
		return readLinesResult{}, toolspec.ErrCodeInvalidParams, errors.New("start_line must be >= 1")
	}
	if endLine < startLine {
		return readLinesResult{}, toolspec.ErrCodeInvalidParams, fmt.Errorf("end_line (%d) must be >= start_line (%d)", endLine, startLine)
	}
	if lineBudget <= 0 || byteBudget <= 0 {
		return readLinesResult{
			NormPath:      normalizeRelSlash(relPath),
			StartLine:     startLine,
			Truncated:     true,
			HasMore:       true,
			NextStartLine: startLine,
		}, toolspec.ErrCodeOK, nil
	}

	clampedByLines := false
	if endLine-startLine >= lineBudget {
		endLine = startLine + lineBudget - 1
		clampedByLines = true
	}

	f, err := workspace.OpenRead(wsRoot, relPath)
	if err != nil {
		return readLinesResult{}, toolspec.ClassifyWorkspaceOrPathError(err), err
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return readLinesResult{}, toolspec.ClassifyWorkspaceOrPathError(err), fmt.Errorf("stat %q: %w", relPath, err)
	}
	if info.IsDir() {
		return readLinesResult{}, toolspec.ErrCodeInvalidParams, fmt.Errorf("%q is a directory", relPath)
	}
	fileExceededInspect := info.Size() > maxInspectFileBytes
	limitTruncated := fileExceededInspect

	reader := bufio.NewReaderSize(io.LimitReader(f, maxInspectFileBytes), 64*1024)
	peek, _ := reader.Peek(minInt(8192, int(info.Size())))
	if bytes.IndexByte(peek, 0) >= 0 {
		return readLinesResult{}, toolspec.ErrCodeInvalidParams, fmt.Errorf("%q appears to be a binary file", relPath)
	}

	var out strings.Builder
	var formattedLines []string
	totalLines := 0
	actualEnd := 0
	linesRead := 0
	byteLimitHit := false

	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			totalLines++
			if totalLines >= startLine && totalLines <= endLine && !byteLimitHit {
				cleanLine := strings.TrimRight(line, "\r\n")
				formatted := fmt.Sprintf("%d: %s\n", totalLines, cleanLine)
				if out.Len()+len(formatted)-1 > byteBudget {
					if out.Len() == 0 {
						truncFormatted := truncateLineForByteBudget(totalLines, cleanLine, byteBudget)
						out.WriteString(truncFormatted)
						formattedLines = append(formattedLines, truncFormatted)
						actualEnd = totalLines
						linesRead = 1
					}
					byteLimitHit = true
					limitTruncated = true
				} else {
					out.WriteString(formatted)
					formattedLines = append(formattedLines, formatted)
					actualEnd = totalLines
					linesRead++
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return readLinesResult{}, toolspec.ErrCodeInternal, fmt.Errorf("read %q: %w", relPath, readErr)
		}
	}

	if clampedByLines && totalLines > endLine {
		limitTruncated = true
	}
	hasMore := actualEnd > 0 && (totalLines > actualEnd || fileExceededInspect)
	if hasMore && !explicitEnd {
		limitTruncated = true
	}
	nextStartLine := 0
	if actualEnd > 0 && totalLines > actualEnd {
		nextStartLine = actualEnd + 1
	}

	content := strings.TrimSuffix(out.String(), "\n")
	return readLinesResult{
		NormPath:            normalizeRelSlash(relPath),
		StartLine:           startLine,
		ActualEnd:           actualEnd,
		TotalLines:          totalLines,
		LinesRead:           linesRead,
		BytesUsed:           len(content),
		Truncated:           limitTruncated,
		HasMore:             hasMore,
		NextStartLine:       nextStartLine,
		FileExceededInspect: fileExceededInspect,
		FormattedLines:      formattedLines,
		Content:             content,
	}, toolspec.ErrCodeOK, nil
}

func (e *Executor) execReadLines(ws workspace.Workspace, relPath string, args map[string]any) CallResult {
	startLine := optionalInt(args, "start_line", 1)
	if startLine < 1 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "start_line must be >= 1")
	}
	rawEnd, hasEnd := args["end_line"]
	explicitEnd := hasEnd && rawEnd != nil
	defaultEnd := math.MaxInt
	if startLine <= math.MaxInt-(defaultReadLines-1) {
		defaultEnd = startLine + defaultReadLines - 1
	}
	endLine := optionalInt(args, "end_line", defaultEnd)
	res, errCode, err := readLinesWindow(ws.Root, relPath, startLine, endLine, explicitEnd, hardReadMaxLines, hardReadMaxBytes)
	if err != nil {
		return errorResultWithCode(errCode, "%s", err.Error())
	}

	resp := map[string]any{
		"workspace_id": ws.ID,
		"path":         res.NormPath,
		"start_line":   res.StartLine,
		"end_line":     res.ActualEnd,
		"total_lines":  res.TotalLines,
		"truncated":    res.Truncated,
		"has_more":     res.HasMore,
		"content":      res.Content,
	}
	if res.NextStartLine > 0 {
		resp["next_start_line"] = res.NextStartLine
	}
	var partialPaths []string
	var completedPaths []string
	if res.HasMore {
		partialPaths = []string{res.NormPath}
	} else {
		completedPaths = []string{res.NormPath}
	}
	return jsonResultWithTelemetry(resp, toolspec.CallTelemetry{
		Action:         "lines",
		Engine:         "open_root",
		TotalLines:     res.TotalLines,
		Truncated:      res.Truncated,
		Paginated:      res.StartLine > 1,
		HasMore:        res.HasMore,
		AccessedPaths:  []string{res.NormPath},
		PartialPaths:   partialPaths,
		CompletedPaths: completedPaths,
	})
}

type readBatchEntry struct {
	HasMore       *bool           `json:"has_more,omitempty"`
	Parser        string          `json:"parser,omitempty"`
	Mode          string          `json:"mode,omitempty"`
	Content       string          `json:"content,omitempty"`
	Path          string          `json:"path"`
	Error         string          `json:"error,omitempty"`
	ErrorCode     string          `json:"error_code,omitempty"`
	Symbols       []outlineSymbol `json:"symbols,omitempty"`
	StartLine     int             `json:"start_line,omitempty"`
	EndLine       int             `json:"end_line,omitempty"`
	TotalLines    int             `json:"total_lines,omitempty"`
	NextStartLine int             `json:"next_start_line,omitempty"`
	Count         int             `json:"count,omitempty"`
	Truncated     bool            `json:"truncated,omitempty"`
}

type batchReadCandidate struct {
	errEnt      *readBatchEntry
	mode        string
	outlineEnt  readBatchEntry
	linesRes    readLinesResult
	lineAlloc   int
	byteAlloc   int
	explicitEnd bool
}

func boolPtrCopy(v bool) *bool {
	b := v
	return &b
}

// waterFill distributes total integer budget across non-zero needs using max-min fairness:
// smaller requests receive their full need first and surplus is divided evenly among larger ones.
func waterFill(needs []int, total int) []int {
	alloc := make([]int, len(needs))
	if total <= 0 || len(needs) == 0 {
		return alloc
	}
	active := make([]int, 0, len(needs))
	for i, n := range needs {
		if n > 0 {
			active = append(active, i)
		}
	}
	rem := total
	for len(active) > 0 && rem > 0 {
		share := rem / len(active)
		extra := rem % len(active)
		if share == 0 {
			for _, idx := range active {
				if rem == 0 {
					break
				}
				give := minInt(needs[idx]-alloc[idx], 1)
				alloc[idx] += give
				rem -= give
			}
			break
		}
		progressed := false
		nextActive := active[:0]
		for pos, idx := range active {
			want := needs[idx] - alloc[idx]
			capShare := share
			if pos < extra {
				capShare++
			}
			if want <= capShare {
				alloc[idx] += want
				rem -= want
				progressed = true
			} else {
				alloc[idx] += capShare
				rem -= capShare
				if alloc[idx] < needs[idx] {
					nextActive = append(nextActive, idx)
				}
				progressed = true
			}
		}
		active = nextActive
		if !progressed {
			break
		}
	}
	return alloc
}

func truncateLineForByteBudget(lineNum int, cleanLine string, byteBudget int) string {
	prefix := fmt.Sprintf("%d: ", lineNum)
	rem := byteBudget - len(prefix)
	if rem <= 0 {
		cleanLine = ""
	} else if rem < len(cleanLine) {
		cleanLine = truncateStringBytesUTF8(cleanLine, rem)
	}
	return fmt.Sprintf("%s%s\n", prefix, cleanLine)
}

func trimReadLinesResult(res readLinesResult, lineCap, byteCap int) readLinesResult {
	if res.LinesRead == 0 || (res.LinesRead <= lineCap && res.BytesUsed <= byteCap) {
		return res
	}
	if lineCap <= 0 || byteCap <= 0 {
		res.ActualEnd = 0
		res.LinesRead = 0
		res.BytesUsed = 0
		res.Content = ""
		res.Truncated = true
		if res.TotalLines >= res.StartLine {
			res.HasMore = true
			res.NextStartLine = res.StartLine
		}
		return res
	}

	var out strings.Builder
	kept := 0
	trimmedByCap := false
	for _, ln := range res.FormattedLines {
		if kept >= lineCap {
			trimmedByCap = true
			break
		}
		if out.Len()+len(ln)-1 > byteCap {
			if kept == 0 {
				prefix := fmt.Sprintf("%d: ", res.StartLine)
				rawLine := strings.TrimSuffix(ln, "\n")
				body := strings.TrimPrefix(rawLine, prefix)
				out.WriteString(truncateLineForByteBudget(res.StartLine, body, byteCap))
				kept = 1
			}
			trimmedByCap = true
			break
		}
		out.WriteString(ln)
		kept++
	}

	if kept > 0 {
		res.ActualEnd = res.StartLine + kept - 1
	} else {
		res.ActualEnd = 0
	}
	res.LinesRead = kept
	res.Content = strings.TrimSuffix(out.String(), "\n")
	res.BytesUsed = len(res.Content)
	if trimmedByCap {
		res.Truncated = true
	}
	res.HasMore = res.ActualEnd > 0 && (res.TotalLines > res.ActualEnd || res.FileExceededInspect)
	if res.ActualEnd > 0 && res.TotalLines > res.ActualEnd {
		res.NextStartLine = res.ActualEnd + 1
	} else if kept == 0 && res.TotalLines >= res.StartLine {
		res.HasMore = true
		res.NextStartLine = res.StartLine
	} else {
		res.NextStartLine = 0
	}
	return res
}

func estimateLinesEntryBytes(res readLinesResult) int {
	hasMore := res.HasMore
	entry := readBatchEntry{
		Path:          res.NormPath,
		Mode:          "lines",
		StartLine:     res.StartLine,
		EndLine:       res.ActualEnd,
		TotalLines:    res.TotalLines,
		Truncated:     res.Truncated,
		HasMore:       &hasMore,
		NextStartLine: res.NextStartLine,
		Content:       res.Content,
	}
	if enc, err := json.MarshalIndent(entry, "    ", "  "); err == nil && len(enc) > 0 {
		return len(enc)
	}
	return 160 + len(res.NormPath) + len(res.Content)
}

func estimateOutlineEntryBytes(entry readBatchEntry) int {
	entry.Count = len(entry.Symbols)
	if enc, err := json.MarshalIndent(entry, "    ", "  "); err == nil && len(enc) > 0 {
		return len(enc)
	}
	return 160 + len(entry.Path) + len(entry.Parser) + len(entry.Symbols)*160
}

func (e *Executor) execReadBatch(ws workspace.Workspace, rawFiles any) CallResult {
	items, ok := rawFiles.([]any)
	if !ok || len(items) == 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files must be a non-empty array")
	}
	if len(items) > maxReadBatchFiles {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files supports at most %d entries per call (got %d)", maxReadBatchFiles, len(items))
	}

	candidates := make([]batchReadCandidate, len(items))
	lineIndices := make([]int, 0, len(items))
	lineNeeds := make([]int, 0, len(items))
	validByteIndices := make([]int, 0, len(items))

	for idx, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d] must be an object", idx)
		}
		relPath, err := requiredString(m, "path")
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d]: %s", idx, err.Error())
		}
		mode := strings.TrimSpace(optionalString(m, "mode", "lines"))
		if mode == "" {
			mode = "lines"
		}
		if mode == "image" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d]: mode='image' is not supported in batch files; read images individually", idx)
		}
		if mode != "lines" && mode != "outline" {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "files[%d]: unsupported mode %q (expected lines or outline)", idx, mode)
		}

		normPath := normalizeRelSlash(relPath)
		if mode == "outline" {
			outRes, errCode, outErr := readOutlineData(ws.Root, relPath)
			if outErr != nil {
				errEnt := readBatchEntry{
					Path:      normPath,
					Mode:      mode,
					Error:     outErr.Error(),
					ErrorCode: string(errCode),
				}
				candidates[idx] = batchReadCandidate{mode: mode, errEnt: &errEnt}
				continue
			}
			candidates[idx] = batchReadCandidate{
				mode: mode,
				outlineEnt: readBatchEntry{
					Path:       outRes.NormPath,
					Mode:       "outline",
					Parser:     outRes.Parser,
					TotalLines: outRes.TotalLines,
					Truncated:  outRes.Truncated,
					Symbols:    outRes.Symbols,
				},
			}
			validByteIndices = append(validByteIndices, idx)
			continue
		}

		startLine := optionalInt(m, "start_line", 1)
		rawEnd, hasEnd := m["end_line"]
		explicitEnd := hasEnd && rawEnd != nil
		defaultEnd := math.MaxInt
		if startLine >= 1 && startLine <= math.MaxInt-(defaultReadLines-1) {
			defaultEnd = startLine + defaultReadLines - 1
		}
		endLine := optionalInt(m, "end_line", defaultEnd)
		sliceRes, errCode, sliceErr := readLinesWindow(ws.Root, relPath, startLine, endLine, explicitEnd, hardReadMaxLines, hardReadMaxBytes)
		if sliceErr != nil {
			errEnt := readBatchEntry{
				Path:      normPath,
				Mode:      "lines",
				Error:     sliceErr.Error(),
				ErrorCode: string(errCode),
			}
			candidates[idx] = batchReadCandidate{mode: "lines", errEnt: &errEnt}
			continue
		}
		candidates[idx] = batchReadCandidate{
			mode:        "lines",
			explicitEnd: explicitEnd,
			linesRes:    sliceRes,
		}
		lineIndices = append(lineIndices, idx)
		lineNeeds = append(lineNeeds, sliceRes.LinesRead)
		validByteIndices = append(validByteIndices, idx)
	}

	// Stage 1: Water-fill line budget across readable lines entries so earlier large files cannot starve later entries.
	lineAllocs := waterFill(lineNeeds, hardReadMaxLines)
	for pos, idx := range lineIndices {
		candidates[idx].lineAlloc = lineAllocs[pos]
		candidates[idx].linesRes = trimReadLinesResult(candidates[idx].linesRes, lineAllocs[pos], hardReadMaxBytes)
	}

	// Stage 2: Water-fill total byte budget across all readable entries using JSON-encoded byte estimates.
	byteNeeds := make([]int, len(validByteIndices))
	for pos, idx := range validByteIndices {
		if candidates[idx].mode == "outline" {
			byteNeeds[pos] = estimateOutlineEntryBytes(candidates[idx].outlineEnt)
		} else {
			byteNeeds[pos] = estimateLinesEntryBytes(candidates[idx].linesRes)
		}
	}
	byteAllocs := waterFill(byteNeeds, hardReadMaxBytes)
	for pos, idx := range validByteIndices {
		candidates[idx].byteAlloc = byteAllocs[pos]
	}

	entries := make([]readBatchEntry, 0, len(items))
	accessed := make([]string, 0, len(items))
	anyTruncated := false
	successCount := 0

	for _, cand := range candidates {
		if cand.errEnt != nil {
			entries = append(entries, *cand.errEnt)
			continue
		}
		if cand.mode == "outline" {
			entry, _ := fitBatchOutlineEntryBudget(cand.outlineEnt, cand.byteAlloc)
			if entry.Truncated {
				anyTruncated = true
			}
			entries = append(entries, entry)
			accessed = append(accessed, entry.Path)
			successCount++
			continue
		}

		finalRes := trimReadLinesResult(cand.linesRes, cand.lineAlloc, cand.byteAlloc)
		if finalRes.Truncated {
			anyTruncated = true
		}
		entries = append(entries, readBatchEntry{
			Path:          finalRes.NormPath,
			Mode:          "lines",
			StartLine:     finalRes.StartLine,
			EndLine:       finalRes.ActualEnd,
			TotalLines:    finalRes.TotalLines,
			Truncated:     finalRes.Truncated,
			HasMore:       boolPtrCopy(finalRes.HasMore),
			NextStartLine: finalRes.NextStartLine,
			Content:       finalRes.Content,
		})
		accessed = append(accessed, finalRes.NormPath)
		successCount++
	}

	if successCount == 0 {
		firstErr := "all files failed to read"
		firstCode := toolspec.ErrCodeInvalidParams
		for _, ent := range entries {
			if ent.Error != "" {
				firstErr = fmt.Sprintf("%s: %s", ent.Path, ent.Error)
				if ent.ErrorCode != "" {
					firstCode = toolspec.ErrorCode(ent.ErrorCode)
				}
				break
			}
		}
		return errorResultWithCode(firstCode, "%s", firstErr)
	}

	var batchPartial []string
	var batchCompleted []string
	batchHasMore := false
	for _, ent := range entries {
		if ent.Error != "" || ent.HasMore == nil {
			continue
		}
		if *ent.HasMore {
			batchHasMore = true
			batchPartial = append(batchPartial, ent.Path)
		} else {
			batchCompleted = append(batchCompleted, ent.Path)
		}
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"mode":         "batch",
		"count":        len(entries),
		"truncated":    anyTruncated,
		"files":        entries,
	}, toolspec.CallTelemetry{
		Action:         "batch",
		Engine:         "open_root",
		Truncated:      anyTruncated,
		HasMore:        batchHasMore,
		AccessedPaths:  accessed,
		PartialPaths:   batchPartial,
		CompletedPaths: batchCompleted,
	})
}

func (e *Executor) execReadImage(ws workspace.Workspace, relPath string) CallResult {
	f, err := workspace.OpenRead(ws.Root, relPath)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "stat %q: %v", relPath, err)
	}
	if info.IsDir() {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is a directory", relPath)
	}
	if info.Size() > maxReadImageBytes {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q exceeds max image size limit (%d bytes)", relPath, maxReadImageBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxReadImageBytes+1))
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "read image %q: %v", relPath, err)
	}
	if len(raw) == 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is empty", relPath)
	}
	if len(raw) > maxReadImageBytes {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q exceeds max image size limit (%d bytes)", relPath, maxReadImageBytes)
	}

	mimeType := http.DetectContentType(raw)
	switch mimeType {
	case "image/png", "image/jpeg", "image/gif", "image/webp":
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q has unsupported image content type %q (allowed: png, jpeg, gif, webp)", relPath, mimeType)
	}

	normPath := normalizeRelSlash(relPath)
	payload := map[string]any{
		"workspace_id": ws.ID,
		"path":         normPath,
		"mode":         "image",
		"mime_type":    mimeType,
		"bytes":        len(raw),
	}
	if mimeType == "image/webp" {
		if !isValidWebPContainer(raw) {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is not a valid WebP image", relPath)
		}
	} else {
		cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(raw))
		if cfgErr != nil || cfg.Width <= 0 || cfg.Height <= 0 {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is not a valid %s image", relPath, mimeType)
		}
		payload["width"] = cfg.Width
		payload["height"] = cfg.Height
	}

	res := jsonResultWithTelemetry(payload, toolspec.CallTelemetry{
		Action:        "image",
		Engine:        "open_root",
		TotalBytes:    int64(len(raw)),
		AccessedPaths: []string{normPath},
	})
	res.Images = []ImageContent{{
		MIMEType: mimeType,
		Data:     base64.StdEncoding.EncodeToString(raw),
	}}
	return res
}

func (e *Executor) execReadRanges(ws workspace.Workspace, relPath string, rawRanges any) CallResult {
	ranges, err := parseReadRanges(rawRanges)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}

	f, err := workspace.OpenRead(ws.Root, relPath)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "stat %q: %v", relPath, err)
	}
	if info.IsDir() {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q is a directory", relPath)
	}

	reader := bufio.NewReaderSize(io.LimitReader(f, maxInspectFileBytes+1), 64*1024)
	peek, _ := reader.Peek(minInt(8192, int(info.Size())))
	if bytes.IndexByte(peek, 0) >= 0 {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%q appears to be a binary file", relPath)
	}

	builders := make([]strings.Builder, len(ranges))
	counts := make([]int, len(ranges))
	actualEnds := make([]int, len(ranges))
	segTruncated := make([]bool, len(ranges))

	totalLines := 0
	totalLinesReturned := 0
	totalBytesReturned := 0
	globalTruncated := info.Size() > maxInspectFileBytes

	for {
		line, readErr := reader.ReadString('\n')
		if len(line) > 0 {
			totalLines++
			cleanLine := strings.TrimRight(line, "\r\n")
			formatted := fmt.Sprintf("%d: %s\n", totalLines, cleanLine)
			for idx, rng := range ranges {
				if totalLines < rng.StartLine || totalLines > rng.EndLine {
					continue
				}
				if totalLinesReturned >= hardReadMaxLines || totalBytesReturned+len(formatted)-1 > hardReadMaxBytes {
					if counts[idx] == 0 && totalBytesReturned == 0 {
						truncatedFormatted := truncateLineForByteBudget(totalLines, cleanLine, hardReadMaxBytes)
						_, _ = builders[idx].WriteString(truncatedFormatted)
						counts[idx]++
						actualEnds[idx] = totalLines
						totalLinesReturned++
						totalBytesReturned += len(truncatedFormatted)
					}
					segTruncated[idx] = true
					globalTruncated = true
					continue
				}
				_, _ = builders[idx].WriteString(formatted)
				counts[idx]++
				actualEnds[idx] = totalLines
				totalLinesReturned++
				totalBytesReturned += len(formatted)
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			return errorResultWithCode(toolspec.ErrCodeInternal, "read %q: %v", relPath, readErr)
		}
	}

	segments := make([]readSegment, 0, len(ranges))
	for idx, rng := range ranges {
		end := actualEnds[idx]
		if end == 0 {
			end = rng.StartLine - 1
		}
		segHasMore := segTruncated[idx] && (end < rng.EndLine || totalLines > end)
		segments = append(segments, readSegment{
			StartLine: rng.StartLine,
			EndLine:   end,
			TotalRead: counts[idx],
			Truncated: segTruncated[idx],
			HasMore:   segHasMore,
			Content:   strings.TrimSuffix(builders[idx].String(), "\n"),
		})
	}

	normPath := normalizeRelSlash(relPath)
	anySegHasMore := false
	for _, seg := range segments {
		if seg.HasMore {
			anySegHasMore = true
			break
		}
	}
	var segPartial []string
	if anySegHasMore {
		segPartial = []string{normPath}
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         normPath,
		"mode":         "ranges",
		"total_lines":  totalLines,
		"truncated":    globalTruncated,
		"segments":     segments,
	}, toolspec.CallTelemetry{
		Action:        "ranges",
		Engine:        "open_root",
		TotalLines:    totalLines,
		Truncated:     globalTruncated,
		Paginated:     len(ranges) > 1 || (len(ranges) == 1 && ranges[0].StartLine > 1),
		HasMore:       anySegHasMore,
		AccessedPaths: []string{normPath},
		PartialPaths:  segPartial,
	})
}

func parseReadRanges(raw any) ([]lineRange, error) {
	items, ok := raw.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("ranges must be a non-empty array")
	}
	if len(items) > maxReadRanges {
		return nil, fmt.Errorf("ranges supports at most %d segments per call", maxReadRanges)
	}
	out := make([]lineRange, 0, len(items))
	for idx, item := range items {
		m, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("ranges[%d] must be an object", idx)
		}
		startLine := optionalInt(m, "start_line", 0)
		endLine := optionalInt(m, "end_line", 0)
		if startLine < 1 {
			return nil, fmt.Errorf("ranges[%d].start_line must be >= 1", idx)
		}
		if endLine < startLine {
			return nil, fmt.Errorf("ranges[%d].end_line (%d) must be >= start_line (%d)", idx, endLine, startLine)
		}
		out = append(out, lineRange{StartLine: startLine, EndLine: endLine})
	}
	return out, nil
}
