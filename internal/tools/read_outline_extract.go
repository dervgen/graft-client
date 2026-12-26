package tools

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

type outlineData struct {
	NormPath   string
	Parser     string
	Engine     string
	Symbols    []outlineSymbol
	TotalLines int
	Truncated  bool
}

func isValidWebPContainer(raw []byte) bool {
	if len(raw) < 16 || string(raw[:4]) != "RIFF" || string(raw[8:12]) != "WEBP" {
		return false
	}
	chunk := string(raw[12:16])
	return chunk == "VP8 " || chunk == "VP8L" || chunk == "VP8X"
}

//nolint:unparam // returns fitted byte budget alongside entry for caller diagnostics
func fitBatchOutlineEntryBudget(entry readBatchEntry, remBytes int) (readBatchEntry, int) {
	if remBytes <= 0 {
		entry.Symbols = nil
		entry.Count = 0
		entry.Truncated = true
		return entry, 0
	}
	full := entry
	full.Count = len(full.Symbols)
	if enc, err := json.MarshalIndent(full, "    ", "  "); err == nil && len(enc) <= remBytes {
		return full, len(enc)
	}
	kept := make([]outlineSymbol, 0, len(entry.Symbols))
	used := 160 + len(entry.Path) + len(entry.Parser)
	for _, sym := range entry.Symbols {
		symBytes := 120 + len(sym.Kind) + len(sym.Name) + len(sym.Signature)
		if enc, err := json.MarshalIndent(sym, "        ", "  "); err == nil {
			symBytes = len(enc) + 2
		}
		if used+symBytes > remBytes {
			entry.Truncated = true
			break
		}
		used += symBytes
		kept = append(kept, sym)
	}
	entry.Symbols = kept
	entry.Count = len(kept)
	if enc, err := json.MarshalIndent(entry, "    ", "  "); err == nil {
		used = len(enc)
	}
	return entry, used
}

func readOutlineData(wsRoot, relPath string) (outlineData, toolspec.ErrorCode, error) {
	return readOutlineDataFromRoot(nil, wsRoot, relPath)
}

func readOutlineDataFromRoot(root *os.Root, wsRoot, relPath string) (outlineData, toolspec.ErrorCode, error) {
	var (
		data []byte
		err  error
	)
	if root != nil {
		data, err = workspace.ReadFileInRoot(root, relPath, maxOutlineFileBytes)
	} else {
		data, err = workspace.ReadFileRoot(wsRoot, relPath, maxOutlineFileBytes)
	}
	if err != nil {
		return outlineData{}, toolspec.ClassifyWorkspaceOrPathError(err), err
	}
	if len(data) > maxOutlineFileBytes {
		return outlineData{}, toolspec.ErrCodeInvalidParams, fmt.Errorf("%q exceeds outline size limit (%d bytes)", relPath, maxOutlineFileBytes)
	}
	if bytes.IndexByte(data, 0) >= 0 {
		return outlineData{}, toolspec.ErrCodeInvalidParams, fmt.Errorf("%q appears to be a binary file", relPath)
	}

	totalLines := countLines(data)
	normPath := normalizeRelSlash(relPath)
	ext := strings.ToLower(path.Ext(normPath))

	var symbols []outlineSymbol
	var truncated bool
	parserName := "heuristic"

	if ext == ".go" {
		if goSyms, goTrunc, ok := extractGoOutline(normPath, data); ok {
			symbols = goSyms
			truncated = goTrunc
			parserName = "go/ast"
		}
	}
	if parserName == "heuristic" {
		symbols, truncated = extractHeuristicOutline(ext, data)
	}

	engineName := "heuristic"
	if parserName == "go/ast" {
		engineName = "go_ast"
	}
	return outlineData{
		NormPath:   normPath,
		Parser:     parserName,
		Engine:     engineName,
		TotalLines: totalLines,
		Truncated:  truncated,
		Symbols:    symbols,
	}, toolspec.ErrCodeOK, nil
}

func (e *Executor) execReadOutline(ws workspace.Workspace, relPath string) CallResult {
	out, errCode, err := readOutlineData(ws.Root, relPath)
	if err != nil {
		return errorResultWithCode(errCode, "%s", err.Error())
	}

	return jsonResultWithTelemetry(map[string]any{
		"workspace_id": ws.ID,
		"path":         out.NormPath,
		"mode":         "outline",
		"parser":       out.Parser,
		"total_lines":  out.TotalLines,
		"count":        len(out.Symbols),
		"truncated":    out.Truncated,
		"symbols":      out.Symbols,
	}, toolspec.CallTelemetry{
		Action:        "outline",
		Engine:        out.Engine,
		TotalLines:    out.TotalLines,
		Truncated:     out.Truncated,
		AccessedPaths: []string{out.NormPath},
	})
}

func countLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	n := bytes.Count(data, []byte{'\n'})
	if data[len(data)-1] != '\n' {
		n++
	}
	return n
}

func extractGoOutline(filename string, src []byte) ([]outlineSymbol, bool, bool) {
	fset := token.NewFileSet()
	file, parseErr := parser.ParseFile(fset, filename, src, 0)
	if file == nil {
		return nil, false, false
	}
	if parseErr != nil && len(file.Decls) == 0 && file.Name == nil {
		return nil, false, false
	}

	var symbols []outlineSymbol
	truncated := false
	add := func(sym outlineSymbol) bool {
		if len(symbols) >= maxOutlineSymbols {
			truncated = true
			return false
		}
		symbols = append(symbols, sym)
		return true
	}

	if file.Name != nil && file.Package.IsValid() {
		pos := fset.Position(file.Package)
		endPos := fset.Position(file.Name.End())
		add(outlineSymbol{
			Kind:      "package",
			Name:      file.Name.Name,
			Signature: "package " + file.Name.Name,
			StartLine: pos.Line,
			EndLine:   endPos.Line,
		})
	}

	importStart := 0
	importEnd := 0
	for _, imp := range file.Imports {
		s := fset.Position(imp.Pos()).Line
		e := fset.Position(imp.End()).Line
		if importStart == 0 || s < importStart {
			importStart = s
		}
		if e > importEnd {
			importEnd = e
		}
	}
	if len(file.Imports) > 0 {
		add(outlineSymbol{
			Kind:      "imports",
			Name:      fmt.Sprintf("%d imports", len(file.Imports)),
			StartLine: importStart,
			EndLine:   importEnd,
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			if d.Tok != token.TYPE {
				continue
			}
			for _, spec := range d.Specs {
				ts, ok := spec.(*ast.TypeSpec)
				if !ok {
					continue
				}
				kind := "type"
				var sig string
				switch t := ts.Type.(type) {
				case *ast.StructType:
					kind = "struct"
					fieldCount := 0
					if t.Fields != nil {
						fieldCount = len(t.Fields.List)
					}
					sig = fmt.Sprintf("type %s struct (%d fields)", ts.Name.Name, fieldCount)
				case *ast.InterfaceType:
					kind = "interface"
					methCount := 0
					if t.Methods != nil {
						methCount = len(t.Methods.List)
					}
					sig = fmt.Sprintf("type %s interface (%d members)", ts.Name.Name, methCount)
				default:
					sig = truncateRunes("type "+ts.Name.Name+" "+types.ExprString(ts.Type), maxSigRunes)
				}
				s := fset.Position(ts.Pos()).Line
				e := fset.Position(ts.End()).Line
				if !add(outlineSymbol{
					Kind:      kind,
					Name:      ts.Name.Name,
					Signature: sig,
					StartLine: s,
					EndLine:   e,
				}) {
					return symbols, truncated, true
				}
			}
		case *ast.FuncDecl:
			kind := "func"
			name := d.Name.Name
			var sigBuf strings.Builder
			sigBuf.WriteString("func ")
			if d.Recv != nil && len(d.Recv.List) > 0 {
				kind = "method"
				recvExpr := types.ExprString(d.Recv.List[0].Type)
				name = recvExpr + "." + d.Name.Name
				sigBuf.WriteString("(")
				sigBuf.WriteString(formatFieldList(d.Recv))
				sigBuf.WriteString(") ")
			}
			sigBuf.WriteString(d.Name.Name)
			sigBuf.WriteString("(")
			sigBuf.WriteString(formatFieldList(d.Type.Params))
			sigBuf.WriteString(")")
			if d.Type.Results != nil && len(d.Type.Results.List) > 0 {
				resStr := formatFieldList(d.Type.Results)
				if len(d.Type.Results.List) > 1 || len(d.Type.Results.List[0].Names) > 0 {
					sigBuf.WriteString(" (")
					sigBuf.WriteString(resStr)
					sigBuf.WriteString(")")
				} else {
					sigBuf.WriteString(" ")
					sigBuf.WriteString(resStr)
				}
			}
			s := fset.Position(d.Pos()).Line
			e := fset.Position(d.End()).Line
			if !add(outlineSymbol{
				Kind:      kind,
				Name:      name,
				Signature: truncateRunes(sigBuf.String(), maxSigRunes),
				StartLine: s,
				EndLine:   e,
			}) {
				return symbols, truncated, true
			}
		}
	}
	return symbols, truncated, true
}

func formatFieldList(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return ""
	}
	parts := make([]string, 0, len(fl.List))
	for _, f := range fl.List {
		typeStr := types.ExprString(f.Type)
		if len(f.Names) == 0 {
			parts = append(parts, typeStr)
			continue
		}
		names := make([]string, 0, len(f.Names))
		for _, n := range f.Names {
			names = append(names, n.Name)
		}
		parts = append(parts, strings.Join(names, ", ")+" "+typeStr)
	}
	return strings.Join(parts, ", ")
}

var (
	mdHeadingPattern = regexp.MustCompile(`^(#{1,4})\s+(.+)$`)
	pyDeclPattern    = regexp.MustCompile(`^\s*(async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	jsDeclPattern    = regexp.MustCompile(`^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?(function|class|interface|type|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	jsArrowPattern   = regexp.MustCompile(`^\s*(?:export\s+)?const\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?\(`)
	rustDeclPattern  = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl|mod)\s+([A-Za-z_][A-Za-z0-9_:]*)`)
	cDeclPattern     = regexp.MustCompile(`^\s*(?:template\s*<[^>]*>\s*)?(class|struct|enum|namespace)\s+([A-Za-z_][A-Za-z0-9_]*)`)
)

type pyOutlineFrame struct {
	symIdx int
	indent int
}

type braceOutlineFrame struct {
	symIdx    int
	baseDepth int
	seenBrace bool
}

func extractHeuristicOutline(ext string, data []byte) ([]outlineSymbol, bool) {
	switch ext {
	case ".py", ".pyi":
		return extractPythonOutline(data)
	case ".md", ".markdown":
		return extractMarkdownOutline(data)
	default:
		return extractBraceOutline(ext, data)
	}
}

func extractMarkdownOutline(data []byte) ([]outlineSymbol, bool) {
	var symbols []outlineSymbol
	truncated := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 16*1024), maxOutlineFileBytes+1)
	lineNum := 0
	var fenceChar byte
	fenceLen := 0
	for scanner.Scan() {
		lineNum++
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" {
			continue
		}
		if len(trimmed) >= 3 && (trimmed[0] == '`' || trimmed[0] == '~') {
			ch := trimmed[0]
			n := 0
			for n < len(trimmed) && trimmed[n] == ch {
				n++
			}
			if n >= 3 {
				if fenceChar == 0 {
					fenceChar = ch
					fenceLen = n
					continue
				} else if ch == fenceChar && n >= fenceLen && strings.TrimSpace(trimmed[n:]) == "" {
					fenceChar = 0
					fenceLen = 0
					continue
				}
			}
		}
		if fenceChar != 0 {
			continue
		}
		if m := mdHeadingPattern.FindStringSubmatch(trimmed); len(m) == 3 {
			if len(symbols) >= maxOutlineSymbols {
				truncated = true
				return symbols, truncated
			}
			symbols = append(symbols, outlineSymbol{
				Kind:      "heading",
				Name:      m[2],
				Signature: truncateRunes(trimmed, maxSigRunes),
				StartLine: lineNum,
				EndLine:   lineNum,
			})
		}
	}
	if scanner.Err() != nil {
		truncated = true
	}
	return symbols, truncated
}

func extractPythonOutline(data []byte) ([]outlineSymbol, bool) {
	var symbols []outlineSymbol
	var stack []pyOutlineFrame
	truncated := false
	lastCodeLine := 0
	parenDepth := 0
	tripleQuote := ""

	closeDownTo := func(indent int, endLine int) {
		for len(stack) > 0 && indent <= stack[len(stack)-1].indent {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if endLine > symbols[top.symIdx].StartLine {
				symbols[top.symIdx].EndLine = endLine
			}
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 16*1024), maxOutlineFileBytes+1)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)

		if tripleQuote != "" {
			var delta int
			delta, tripleQuote = scanPythonLine(line, tripleQuote)
			parenDepth += delta
			if parenDepth < 0 {
				parenDepth = 0
			}
			lastCodeLine = lineNum
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		indent := countLeadingIndent(line)
		if parenDepth == 0 {
			closeDownTo(indent, lastCodeLine)
		}

		if m := pyDeclPattern.FindStringSubmatch(line); len(m) == 3 {
			if len(symbols) >= maxOutlineSymbols {
				truncated = true
				closeDownTo(-1, lastCodeLine)
				return symbols, truncated
			}
			kind := "func"
			if m[1] == "class" {
				kind = "class"
			}
			idx := len(symbols)
			symbols = append(symbols, outlineSymbol{
				Kind:      kind,
				Name:      m[2],
				Signature: truncateRunes(trimmed, maxSigRunes),
				StartLine: lineNum,
				EndLine:   lineNum,
			})
			stack = append(stack, pyOutlineFrame{symIdx: idx, indent: indent})
		}

		var delta int
		delta, tripleQuote = scanPythonLine(line, "")
		parenDepth += delta
		if parenDepth < 0 {
			parenDepth = 0
		}
		lastCodeLine = lineNum
	}
	if scanner.Err() != nil {
		truncated = true
	}
	closeDownTo(-1, lastCodeLine)
	return symbols, truncated
}

func countLeadingIndent(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func scanPythonLine(line, tripleQuote string) (int, string) {
	delta := 0
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		if tripleQuote != "" {
			if strings.HasPrefix(line[i:], tripleQuote) {
				tripleQuote = ""
				i += 2
				continue
			}
			if line[i] == '\\' && i+1 < len(line) {
				i++
			}
			continue
		}
		ch := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if (ch == '"' || ch == '\'') && i+2 < len(line) && line[i+1] == ch && line[i+2] == ch {
			tripleQuote = line[i : i+3]
			i += 2
			continue
		}
		switch ch {
		case '#':
			return delta, ""
		case '\'', '"':
			quote = ch
		case '(', '[', '{':
			delta++
		case ')', ']', '}':
			delta--
		}
	}
	return delta, tripleQuote
}

func extractBraceOutline(ext string, data []byte) ([]outlineSymbol, bool) {
	var symbols []outlineSymbol
	var stack []braceOutlineFrame
	truncated := false
	braceDepth := 0
	inBlockComment := false

	closeEOF := func(endLine int) {
		for len(stack) > 0 {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if top.seenBrace && endLine > symbols[top.symIdx].StartLine {
				symbols[top.symIdx].EndLine = endLine
			}
		}
	}

	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 16*1024), maxOutlineFileBytes+1)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}

		depthBefore := braceDepth
		if !inBlockComment {
			if kind, name, ok := matchBraceDecl(ext, line); ok {
				if len(symbols) >= maxOutlineSymbols {
					truncated = true
					closeEOF(lineNum)
					return symbols, truncated
				}
				// Pop any prior unbraced declaration (e.g. TS type alias without trailing ';') at same or deeper level.
				for len(stack) > 0 && !stack[len(stack)-1].seenBrace && depthBefore <= stack[len(stack)-1].baseDepth {
					stack = stack[:len(stack)-1]
				}
				idx := len(symbols)
				symbols = append(symbols, outlineSymbol{
					Kind:      kind,
					Name:      name,
					Signature: truncateRunes(trimmed, maxSigRunes),
					StartLine: lineNum,
					EndLine:   lineNum,
				})
				stack = append(stack, braceOutlineFrame{symIdx: idx, baseDepth: depthBefore})
			}
		}

		var quote byte
		escaped := false
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if inBlockComment {
				if ch == '*' && i+1 < len(line) && line[i+1] == '/' {
					inBlockComment = false
					i++
				}
				continue
			}
			if quote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if ch == '\\' {
					escaped = true
					continue
				}
				if ch == quote {
					quote = 0
				}
				continue
			}
			if ch == '/' && i+1 < len(line) {
				if line[i+1] == '/' {
					break
				}
				if line[i+1] == '*' {
					inBlockComment = true
					i++
					continue
				}
			}
			switch ch {
			case '"', '`':
				quote = ch
			case '\'':
				// In Rust, `'a` / `'static` are lifetime annotations rather than char literals.
				// Only enter single-quote literal mode for Rust when it looks like a char literal ('x' or '\x').
				if ext == ".rs" {
					if i+2 < len(line) && line[i+1] == '\\' {
						quote = ch
					} else if i+2 < len(line) && line[i+2] == '\'' {
						quote = ch
					}
				} else {
					quote = ch
				}
			case '{':
				braceDepth++
				if len(stack) > 0 && !stack[len(stack)-1].seenBrace && braceDepth > stack[len(stack)-1].baseDepth {
					stack[len(stack)-1].seenBrace = true
				}
			case '}':
				if braceDepth > 0 {
					braceDepth--
				}
				for len(stack) > 0 && stack[len(stack)-1].seenBrace && braceDepth <= stack[len(stack)-1].baseDepth {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					if lineNum > symbols[top.symIdx].StartLine {
						symbols[top.symIdx].EndLine = lineNum
					}
				}
			case ';':
				for len(stack) > 0 && !stack[len(stack)-1].seenBrace && braceDepth <= stack[len(stack)-1].baseDepth {
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					if lineNum > symbols[top.symIdx].StartLine {
						symbols[top.symIdx].EndLine = lineNum
					}
				}
			}
		}
	}
	if scanner.Err() != nil {
		truncated = true
	}
	closeEOF(lineNum)
	return symbols, truncated
}

func matchBraceDecl(ext, line string) (kind, name string, ok bool) {
	switch ext {
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".mts":
		if m := jsDeclPattern.FindStringSubmatch(line); len(m) == 3 {
			kind = m[1]
			if kind == "function" {
				kind = "func"
			}
			return kind, m[2], true
		}
		if m := jsArrowPattern.FindStringSubmatch(line); len(m) == 2 {
			return "func", m[1], true
		}
	case ".rs":
		if m := rustDeclPattern.FindStringSubmatch(line); len(m) == 3 {
			kind = m[1]
			if kind == "fn" {
				kind = "func"
			}
			return kind, m[2], true
		}
	default:
		if m := cDeclPattern.FindStringSubmatch(line); len(m) == 3 {
			return m[1], m[2], true
		}
		if m := jsDeclPattern.FindStringSubmatch(line); len(m) == 3 {
			return m[1], m[2], true
		}
	}
	return "", "", false
}
