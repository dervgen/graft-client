package tools

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

const (
	maxInspectHashBytes = 64 * 1024 * 1024 // 64 MiB streaming cap for sha256/wc
	maxInspectDiffBytes = 48 * 1024        // 48 KiB bounded diff output
	maxInspectJSONBytes = 4 * 1024 * 1024  // 4 MiB structured query cap
	maxDiffMatrixCells  = 4_000_000        // guard against quadratic diff blowup
)

func (e *Executor) execInspectFile(ws workspace.Workspace, args map[string]any) CallResult {
	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "")))
	if action == "" {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parameter \"action\" is required")
	}
	relPath, err := requiredString(args, "path")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cleaned, err := workspace.ValidateRelPath(relPath, false)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}

	root, err := os.OpenRoot(ws.Root)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "failed to open workspace root: %v", err)
	}
	defer func() { _ = root.Close() }()

	if symErr := workspace.CheckNoSymlinkPrefix(root, cleaned); symErr != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "%s", symErr.Error())
	}

	var res CallResult
	switch action {
	case "stat":
		res = execInspectStat(ws, root, cleaned)
	case "wc":
		res = execInspectWC(ws, root, cleaned)
	case "sha256":
		res = execInspectSHA256(ws, root, cleaned)
	case "diff_files":
		res = execInspectDiffFiles(ws, root, cleaned, args)
	case "json_query":
		res = execInspectStructuredQuery(ws, root, cleaned, args, false)
	case "yaml_query":
		res = execInspectStructuredQuery(ws, root, cleaned, args, true)
	default:
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported inspect_file action %q: expected stat, wc, sha256, diff_files, json_query, or yaml_query", action)
	}
	res.Telemetry.Action = action
	if res.Telemetry.Engine == "" {
		res.Telemetry.Engine = "open_root"
	}
	if !res.IsError {
		res.Telemetry.AccessedPaths = append(res.Telemetry.AccessedPaths, cleaned)
	}
	return res
}

func openInspectRegularFile(root *os.Root, cleaned string, maxBytes int64) (*os.File, os.FileInfo, CallResult, bool) {
	if workspace.IsSensitivePath(cleaned) {
		return nil, nil, errorResultWithCode(toolspec.ErrCodeSensitivePath, "access to sensitive file %q is blocked", cleaned), false
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return nil, nil, errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "stat %q: %v", cleaned, err), false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, errorResultWithCode(toolspec.ErrCodePathJail, "symlinks are not allowed: %q", cleaned), false
	}
	if info.IsDir() {
		return nil, nil, errorResultWithCode(toolspec.ErrCodeInvalidParams, "path %q is a directory", cleaned), false
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errorResultWithCode(toolspec.ErrCodeInvalidParams, "path %q is not a regular file", cleaned), false
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, nil, errorResultWithCode(toolspec.ErrCodeInvalidParams, "file %q (%d bytes) exceeds inspect limit (%d bytes)", cleaned, info.Size(), maxBytes), false
	}
	f, err := root.Open(cleaned)
	if err != nil {
		return nil, nil, errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "open %q: %v", cleaned, err), false
	}
	return f, info, CallResult{}, true
}

func execInspectStat(ws workspace.Workspace, root *os.Root, cleaned string) CallResult {
	if workspace.IsSensitivePath(cleaned) {
		return errorResultWithCode(toolspec.ErrCodeSensitivePath, "access to sensitive path %q is blocked", cleaned)
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "stat %q: %v", cleaned, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return errorResultWithCode(toolspec.ErrCodePathJail, "symlinks are not allowed: %q", cleaned)
	}
	kind := "other"
	switch {
	case info.IsDir():
		kind = "dir"
	case info.Mode().IsRegular():
		kind = "file"
	}
	payload := map[string]any{
		"workspace_id": ws.ID,
		"path":         cleaned,
		"kind":         kind,
		"size_bytes":   info.Size(),
		"mode":         info.Mode().Perm().String(),
		"mod_time":     info.ModTime().UTC().Format("2006-01-02T15:04:05Z07:00"),
	}
	if ext := strings.ToLower(path.Ext(cleaned)); ext != "" && kind == "file" {
		payload["ext"] = ext
	}
	if kind == "file" {
		if f, oErr := root.Open(cleaned); oErr == nil {
			head := make([]byte, 512)
			n, _ := io.ReadFull(f, head)
			_ = f.Close()
			if n > 0 {
				head = head[:n]
				payload["binary"] = bytes.IndexByte(head, 0) >= 0
			} else {
				payload["binary"] = false
			}
		}
	}
	return jsonResultWithTelemetry(payload, toolspec.CallTelemetry{Action: "stat", Engine: "open_root", TotalBytes: info.Size()})
}

func execInspectWC(ws workspace.Workspace, root *os.Root, cleaned string) CallResult {
	f, info, errRes, ok := openInspectRegularFile(root, cleaned, maxInspectHashBytes)
	if !ok {
		return errRes
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, 32*1024)
	var lines, words, byteCount, runeCount int64
	inWord := false
	isBinary := false
	for {
		n, rErr := f.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			byteCount += int64(n)
			if bytes.IndexByte(chunk, 0) >= 0 {
				isBinary = true
			}
			for _, b := range chunk {
				if b == '\n' {
					lines++
				}
				wsChar := b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\f' || b == '\v'
				if wsChar {
					inWord = false
				} else if !inWord {
					inWord = true
					words++
				}
			}
			runeCount += int64(utf8.RuneCount(chunk))
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return errorResultWithCode(toolspec.ErrCodeInternal, "read %q: %v", cleaned, rErr)
		}
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         cleaned,
		"lines":        lines,
		"words":        words,
		"bytes":        byteCount,
		"chars":        runeCount,
		"binary":       isBinary,
		"size_bytes":   info.Size(),
	}, toolspec.CallTelemetry{Action: "wc", Engine: "open_root", TotalBytes: byteCount, TotalLines: int(lines)})
}

func execInspectSHA256(ws workspace.Workspace, root *os.Root, cleaned string) CallResult {
	f, info, errRes, ok := openInspectRegularFile(root, cleaned, maxInspectHashBytes)
	if !ok {
		return errRes
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInternal, "hash %q: %v", cleaned, err)
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         cleaned,
		"sha256":       hex.EncodeToString(h.Sum(nil)),
		"size_bytes":   info.Size(),
		"bytes_hashed": n,
	}, toolspec.CallTelemetry{Action: "sha256", Engine: "open_root", TotalBytes: n})
}

func execInspectDiffFiles(ws workspace.Workspace, root *os.Root, cleanedA string, args map[string]any) CallResult {
	compareRaw, err := requiredString(args, "compare_path")
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	cleanedB, err := workspace.ValidateRelPath(compareRaw, false)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "%s", err.Error())
	}
	if symErr := workspace.CheckNoSymlinkPrefix(root, cleanedB); symErr != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(symErr), "%s", symErr.Error())
	}
	dataA, err := workspace.ReadFileRoot(ws.Root, cleanedA, maxEditableBytes)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "read %q: %v", cleanedA, err)
	}
	dataB, err := workspace.ReadFileRoot(ws.Root, cleanedB, maxEditableBytes)
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "read %q: %v", cleanedB, err)
	}
	if bytes.IndexByte(dataA, 0) >= 0 || bytes.IndexByte(dataB, 0) >= 0 {
		identical := bytes.Equal(dataA, dataB)
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": ws.ID,
			"path":         cleanedA,
			"compare_path": cleanedB,
			"binary":       true,
			"identical":    identical,
		}, toolspec.CallTelemetry{Action: "diff_files", Engine: "open_root"})
	}
	if bytes.Equal(dataA, dataB) {
		return jsonResultWithTelemetry(map[string]any{
			"workspace_id": ws.ID,
			"path":         cleanedA,
			"compare_path": cleanedB,
			"identical":    true,
			"diff":         "",
		}, toolspec.CallTelemetry{Action: "diff_files", Engine: "open_root"})
	}
	ctxLines := clampInt(optionalInt(args, "context_lines", 3), 0, 10)
	diffText := unifiedLineDiff(cleanedA, cleanedB, string(dataA), string(dataB), ctxLines)
	truncated := false
	if len(diffText) > maxInspectDiffBytes {
		diffText = diffText[:maxInspectDiffBytes] + "\n... [diff truncated at 48 KiB] ..."
		truncated = true
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         cleanedA,
		"compare_path": cleanedB,
		"identical":    false,
		"truncated":    truncated,
		"diff":         diffText,
	}, toolspec.CallTelemetry{
		Action:        "diff_files",
		Engine:        "open_root",
		Truncated:     truncated,
		TotalBytes:    int64(len(diffText)),
		AccessedPaths: []string{cleanedB},
	})
}

func execInspectStructuredQuery(ws workspace.Workspace, root *os.Root, cleaned string, args map[string]any, isYAML bool) CallResult {
	f, _, errRes, ok := openInspectRegularFile(root, cleaned, maxInspectJSONBytes)
	if !ok {
		return errRes
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxInspectJSONBytes+1))
	if err != nil {
		return errorResultWithCode(toolspec.ClassifyWorkspaceOrPathError(err), "read %q: %v", cleaned, err)
	}
	if int64(len(raw)) > maxInspectJSONBytes {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "file %q exceeds inspect limit (%d bytes)", cleaned, maxInspectJSONBytes)
	}
	var doc any
	if isYAML {
		doc, err = parseMinimalYAML(string(raw))
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parse YAML %q: %v", cleaned, err)
		}
	} else {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "parse JSON %q: %v", cleaned, err)
		}
	}
	query := strings.TrimSpace(optionalString(args, "query", ""))
	if query == "" {
		summary := map[string]any{
			"workspace_id": ws.ID,
			"path":         cleaned,
			"format":       formatLabel(isYAML),
			"root_type":    jsonValueType(doc),
		}
		switch v := doc.(type) {
		case map[string]any:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			summary["keys"] = keys
			summary["count"] = len(keys)
		case []any:
			summary["count"] = len(v)
		default:
			summary["value"] = v
		}
		return jsonResultWithTelemetry(summary, toolspec.CallTelemetry{Action: queryAction(isYAML), Engine: "open_root"})
	}
	val, found, qErr := evalDotQuery(doc, query)
	if qErr != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "invalid query %q: %v", query, qErr)
	}
	if !found {
		return errorResultWithCode(toolspec.ErrCodeNotFound, "query %q matched no field in %q", query, cleaned)
	}
	encoded, _ := json.Marshal(val)
	truncated := false
	resultVal := val
	if len(encoded) > maxInspectDiffBytes {
		resultVal = string(encoded[:maxInspectDiffBytes]) + "... [truncated at 48 KiB]"
		truncated = true
	}
	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         cleaned,
		"format":       formatLabel(isYAML),
		"query":        query,
		"type":         jsonValueType(val),
		"value":        resultVal,
		"truncated":    truncated,
	}, toolspec.CallTelemetry{Action: queryAction(isYAML), Engine: "open_root", Truncated: truncated})
}

func formatLabel(isYAML bool) string {
	if isYAML {
		return "yaml"
	}
	return "json"
}

func queryAction(isYAML bool) string {
	if isYAML {
		return "yaml_query"
	}
	return "json_query"
}

func jsonValueType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64, int, int64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	default:
		return "unknown"
	}
}

// evalDotQuery traverses JSON/YAML objects using safe dot/bracket segments (e.g. a.b[0].c or a["x.y"]).
func evalDotQuery(root any, expr string) (any, bool, error) {
	expr = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(expr), "."))
	if expr == "" {
		return root, true, nil
	}
	cur := root
	i := 0
	for i < len(expr) {
		switch expr[i] {
		case '.':
			i++
			continue
		case '[':
			i++
			if i >= len(expr) {
				return nil, false, fmt.Errorf("unterminated '['")
			}
			if expr[i] == '"' || expr[i] == '\'' {
				quote := expr[i]
				i++
				var kb strings.Builder
				closed := false
				for i < len(expr) {
					if expr[i] == '\\' && i+1 < len(expr) {
						i++
						kb.WriteByte(expr[i])
						i++
						continue
					}
					if expr[i] == quote {
						i++
						closed = true
						break
					}
					kb.WriteByte(expr[i])
					i++
				}
				if !closed || i >= len(expr) || expr[i] != ']' {
					return nil, false, fmt.Errorf("unterminated quoted key in brackets")
				}
				i++
				obj, ok := cur.(map[string]any)
				if !ok {
					return nil, false, nil
				}
				next, exists := obj[kb.String()]
				if !exists {
					return nil, false, nil
				}
				cur = next
			} else {
				end := strings.IndexByte(expr[i:], ']')
				if end < 0 {
					return nil, false, fmt.Errorf("unterminated '['")
				}
				idxStr := strings.TrimSpace(expr[i : i+end])
				i += end + 1
				idx, err := strconv.Atoi(idxStr)
				if err != nil || idx < 0 {
					return nil, false, fmt.Errorf("invalid array index %q", idxStr)
				}
				arr, ok := cur.([]any)
				if !ok || idx >= len(arr) {
					return nil, false, nil
				}
				cur = arr[idx]
			}
		default:
			start := i
			for i < len(expr) && expr[i] != '.' && expr[i] != '[' {
				i++
			}
			key := expr[start:i]
			obj, ok := cur.(map[string]any)
			if !ok {
				return nil, false, nil
			}
			next, exists := obj[key]
			if !exists {
				return nil, false, nil
			}
			cur = next
		}
	}
	return cur, true, nil
}

// unifiedLineDiff produces a compact unified diff between two text contents (bounded LCS matrix).
func unifiedLineDiff(labelA, labelB, textA, textB string, ctxLines int) string {
	a := strings.Split(strings.ReplaceAll(textA, "\r\n", "\n"), "\n")
	b := strings.Split(strings.ReplaceAll(textB, "\r\n", "\n"), "\n")

	type diffOp struct {
		line string
		kind byte
	}
	var ops []diffOp
	if len(a)*len(b) > maxDiffMatrixCells {
		// Linear fallback: common prefix/suffix replacement hunk.
		pre := 0
		for pre < len(a) && pre < len(b) && a[pre] == b[pre] {
			pre++
		}
		suf := 0
		for suf < len(a)-pre && suf < len(b)-pre && a[len(a)-1-suf] == b[len(b)-1-suf] {
			suf++
		}
		for i := 0; i < pre; i++ {
			ops = append(ops, diffOp{kind: ' ', line: a[i]})
		}
		for i := pre; i < len(a)-suf; i++ {
			ops = append(ops, diffOp{kind: '-', line: a[i]})
		}
		for i := pre; i < len(b)-suf; i++ {
			ops = append(ops, diffOp{kind: '+', line: b[i]})
		}
		for i := len(a) - suf; i < len(a); i++ {
			ops = append(ops, diffOp{kind: ' ', line: a[i]})
		}
	} else {
		n, m := len(a), len(b)
		dp := make([][]int, n+1)
		for i := range dp {
			dp[i] = make([]int, m+1)
		}
		for i := n - 1; i >= 0; i-- {
			for j := m - 1; j >= 0; j-- {
				if a[i] == b[j] {
					dp[i][j] = dp[i+1][j+1] + 1
				} else if dp[i+1][j] >= dp[i][j+1] {
					dp[i][j] = dp[i+1][j]
				} else {
					dp[i][j] = dp[i][j+1]
				}
			}
		}
		i, j := 0, 0
		for i < n && j < m {
			if a[i] == b[j] {
				ops = append(ops, diffOp{kind: ' ', line: a[i]})
				i++
				j++
			} else if dp[i+1][j] >= dp[i][j+1] {
				ops = append(ops, diffOp{kind: '-', line: a[i]})
				i++
			} else {
				ops = append(ops, diffOp{kind: '+', line: b[j]})
				j++
			}
		}
		for ; i < n; i++ {
			ops = append(ops, diffOp{kind: '-', line: a[i]})
		}
		for ; j < m; j++ {
			ops = append(ops, diffOp{kind: '+', line: b[j]})
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "--- %s\n+++ %s\n", labelA, labelB)
	changed := make([]int, 0)
	for idx, op := range ops {
		if op.kind != ' ' {
			changed = append(changed, idx)
		}
	}
	if len(changed) == 0 {
		return ""
	}
	lineA := make([]int, len(ops)+1)
	lineB := make([]int, len(ops)+1)
	for idx, op := range ops {
		lineA[idx+1] = lineA[idx]
		lineB[idx+1] = lineB[idx]
		if op.kind != '+' {
			lineA[idx+1]++
		}
		if op.kind != '-' {
			lineB[idx+1]++
		}
	}

	hunkStart := max(0, changed[0]-ctxLines)
	hunkEnd := min(len(ops), changed[0]+ctxLines+1)
	flush := func(s, e int) {
		countA := lineA[e] - lineA[s]
		countB := lineB[e] - lineB[s]
		fmt.Fprintf(&sb, "@@ -%d,%d +%d,%d @@\n", lineA[s]+1, countA, lineB[s]+1, countB)
		for k := s; k < e; k++ {
			sb.WriteByte(ops[k].kind)
			sb.WriteString(ops[k].line)
			sb.WriteByte('\n')
		}
	}
	for _, ci := range changed[1:] {
		ns := max(0, ci-ctxLines)
		ne := min(len(ops), ci+ctxLines+1)
		if ns <= hunkEnd {
			hunkEnd = max(hunkEnd, ne)
		} else {
			flush(hunkStart, hunkEnd)
			hunkStart, hunkEnd = ns, ne
		}
	}
	flush(hunkStart, hunkEnd)
	return strings.TrimRight(sb.String(), "\n")
}

// parseMinimalYAML parses common config-style YAML (mappings, sequences, comments, scalars)
// using stdlib only so graft-client keeps zero extra dependencies.
func parseMinimalYAML(content string) (any, error) {
	type yamlLine struct {
		text   string
		indent int
	}
	rawLines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	lines := make([]yamlLine, 0, len(rawLines))
	for _, raw := range rawLines {
		trimmed := stripYAMLComment(raw)
		if strings.TrimSpace(trimmed) == "" || strings.TrimSpace(trimmed) == "---" || strings.TrimSpace(trimmed) == "..." {
			continue
		}
		indent := 0
		for indent < len(trimmed) && trimmed[indent] == ' ' {
			indent++
		}
		if indent < len(trimmed) && trimmed[indent] == '\t' {
			return nil, fmt.Errorf("tab indentation is not supported in YAML")
		}
		lines = append(lines, yamlLine{indent: indent, text: strings.TrimSpace(trimmed)})
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}
	var parseNode func(idx, minIndent int) (any, int, error)
	parseNode = func(idx, minIndent int) (any, int, error) {
		if idx >= len(lines) {
			return nil, idx, nil
		}
		cur := lines[idx]
		if cur.indent < minIndent {
			return nil, idx, nil
		}
		if strings.HasPrefix(cur.text, "- ") || cur.text == "-" {
			arr := make([]any, 0)
			seqIndent := cur.indent
			for idx < len(lines) && lines[idx].indent == seqIndent && (strings.HasPrefix(lines[idx].text, "- ") || lines[idx].text == "-") {
				rest := strings.TrimSpace(strings.TrimPrefix(lines[idx].text, "-"))
				idx++
				if rest == "" {
					child, next, err := parseNode(idx, seqIndent+1)
					if err != nil {
						return nil, next, err
					}
					arr = append(arr, child)
					idx = next
					continue
				}
				if k, v, ok := splitYAMLKeyVal(rest); ok {
					item := map[string]any{}
					if v == "" {
						child, next, err := parseNode(idx, seqIndent+2)
						if err != nil {
							return nil, next, err
						}
						item[k] = child
						idx = next
					} else {
						item[k] = parseYAMLScalar(v)
					}
					// Continuation keys belonging to the same sequence object.
					for idx < len(lines) && lines[idx].indent > seqIndent && !strings.HasPrefix(lines[idx].text, "- ") {
						ck, cv, cok := splitYAMLKeyVal(lines[idx].text)
						if !cok {
							break
						}
						ci := lines[idx].indent
						idx++
						if cv == "" {
							child, next, err := parseNode(idx, ci+1)
							if err != nil {
								return nil, next, err
							}
							item[ck] = child
							idx = next
						} else {
							item[ck] = parseYAMLScalar(cv)
						}
					}
					arr = append(arr, item)
					continue
				}
				arr = append(arr, parseYAMLScalar(rest))
			}
			return arr, idx, nil
		}
		if _, _, ok := splitYAMLKeyVal(cur.text); ok {
			obj := map[string]any{}
			mapIndent := cur.indent
			for idx < len(lines) && lines[idx].indent == mapIndent {
				if strings.HasPrefix(lines[idx].text, "- ") {
					break
				}
				k, v, ok := splitYAMLKeyVal(lines[idx].text)
				if !ok {
					return nil, idx, fmt.Errorf("expected key: value near %q", lines[idx].text)
				}
				idx++
				if v == "" || v == "|" || v == ">" || v == "|-" || v == ">-" {
					if v != "" {
						var block []string
						blockIndent := -1
						for idx < len(lines) && lines[idx].indent > mapIndent {
							if blockIndent < 0 {
								blockIndent = lines[idx].indent
							}
							block = append(block, lines[idx].text)
							idx++
						}
						joiner := "\n"
						if strings.HasPrefix(v, ">") {
							joiner = " "
						}
						obj[k] = strings.Join(block, joiner)
						continue
					}
					if idx < len(lines) && lines[idx].indent > mapIndent {
						child, next, err := parseNode(idx, mapIndent+1)
						if err != nil {
							return nil, next, err
						}
						obj[k] = child
						idx = next
					} else {
						obj[k] = nil
					}
				} else {
					obj[k] = parseYAMLScalar(v)
				}
			}
			return obj, idx, nil
		}
		return parseYAMLScalar(cur.text), idx + 1, nil
	}
	val, _, err := parseNode(0, lines[0].indent)
	return val, err
}

func stripYAMLComment(raw string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if c == '\\' && inDouble && i+1 < len(raw) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == '#' && !inSingle && !inDouble && (i == 0 || raw[i-1] == ' ' || raw[i-1] == '\t') {
			return raw[:i]
		}
	}
	return raw
}

func splitYAMLKeyVal(s string) (key, val string, ok bool) {
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && inDouble && i+1 < len(s) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ':' && !inSingle && !inDouble {
			if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
				k := strings.TrimSpace(s[:i])
				if k == "" {
					return "", "", false
				}
				return unquoteYAMLScalar(k), strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

func parseYAMLScalar(v string) any {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" || trimmed == "null" || trimmed == "~" {
		return nil
	}
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		inner := strings.TrimSpace(trimmed[1 : len(trimmed)-1])
		if inner == "" {
			return []any{}
		}
		parts := strings.Split(inner, ",")
		arr := make([]any, 0, len(parts))
		for _, p := range parts {
			arr = append(arr, parseYAMLScalar(p))
		}
		return arr
	}
	if (strings.HasPrefix(trimmed, "\"") && strings.HasSuffix(trimmed, "\"") && len(trimmed) >= 2) ||
		(strings.HasPrefix(trimmed, "'") && strings.HasSuffix(trimmed, "'") && len(trimmed) >= 2) {
		return unquoteYAMLScalar(trimmed)
	}
	switch strings.ToLower(trimmed) {
	case "true":
		return true
	case "false":
		return false
	}
	if iv, err := strconv.ParseInt(trimmed, 10, 64); err == nil {
		return float64(iv)
	}
	if fv, err := strconv.ParseFloat(trimmed, 64); err == nil {
		return fv
	}
	return trimmed
}
