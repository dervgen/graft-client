package tools

import (
	"fmt"
	"strings"
)

const (
	maxEditAutoDiffBytes  = 8 * 1024
	maxBatchAutoDiffBytes = 16 * 1024
	diffContextLines      = 3
	maxDiffDPMatrixCells  = 4_000_000
)

type diffOpKind uint8

const (
	diffEqual diffOpKind = iota
	diffDel
	diffAdd
)

type diffOp struct {
	kind diffOpKind
	line string
}

// buildBoundedUnifiedDiff renders a git-style unified diff between beforeContent and afterContent
// capped at maxBytes (default 8 KiB) along valid UTF-8 rune boundaries.
func buildBoundedUnifiedDiff(beforePath, afterPath, beforeContent, afterContent string, maxBytes int) (string, bool) {
	if maxBytes <= 0 {
		maxBytes = maxEditAutoDiffBytes
	}
	if beforePath == afterPath && beforeContent == afterContent {
		return "", false
	}
	oldLines := splitLinesForDiff(beforeContent)
	newLines := splitLinesForDiff(afterContent)
	ops := computeLineDiffOps(oldLines, newLines)

	var out strings.Builder
	if beforePath == "/dev/null" {
		out.WriteString("--- /dev/null\n")
	} else {
		fmt.Fprintf(&out, "--- a/%s\n", beforePath)
	}
	if afterPath == "/dev/null" {
		out.WriteString("+++ /dev/null\n")
	} else {
		fmt.Fprintf(&out, "+++ b/%s\n", afterPath)
	}

	hunks := groupDiffHunks(ops, diffContextLines)
	for _, h := range hunks {
		fmt.Fprintf(&out, "@@ -%d,%d +%d,%d @@\n", h.oldStart, h.oldCount, h.newStart, h.newCount)
		for _, op := range h.ops {
			switch op.kind {
			case diffEqual:
				out.WriteByte(' ')
			case diffDel:
				out.WriteByte('-')
			case diffAdd:
				out.WriteByte('+')
			}
			out.WriteString(op.line)
			out.WriteByte('\n')
		}
	}

	rendered := out.String()
	if len(rendered) <= maxBytes {
		return rendered, false
	}
	suffix := fmt.Sprintf("\n... [auto_diff truncated at %d KiB]\n", maxBytes/1024)
	keep := maxBytes - len(suffix)
	if keep <= 0 {
		return truncateStringBytesUTF8(rendered, maxBytes), true
	}
	return truncateStringBytesUTF8(rendered, keep) + suffix, true
}

func splitLinesForDiff(s string) []string {
	if s == "" {
		return nil
	}
	trimmed := strings.TrimSuffix(s, "\n")
	parts := strings.Split(trimmed, "\n")
	for i := range parts {
		parts[i] = strings.TrimSuffix(parts[i], "\r")
	}
	return parts
}

func computeLineDiffOps(a, b []string) []diffOp {
	prefix := 0
	for prefix < len(a) && prefix < len(b) && a[prefix] == b[prefix] {
		prefix++
	}
	suffix := 0
	for suffix < len(a)-prefix && suffix < len(b)-prefix && a[len(a)-1-suffix] == b[len(b)-1-suffix] {
		suffix++
	}

	ops := make([]diffOp, 0, len(a)+len(b))
	for i := 0; i < prefix; i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}

	midA := a[prefix : len(a)-suffix]
	midB := b[prefix : len(b)-suffix]
	if len(midA) == 0 {
		for _, l := range midB {
			ops = append(ops, diffOp{kind: diffAdd, line: l})
		}
	} else if len(midB) == 0 {
		for _, l := range midA {
			ops = append(ops, diffOp{kind: diffDel, line: l})
		}
	} else if int64(len(midA))*int64(len(midB)) <= maxDiffDPMatrixCells {
		ops = append(ops, lcsMidDiff(midA, midB)...)
	} else {
		for _, l := range midA {
			ops = append(ops, diffOp{kind: diffDel, line: l})
		}
		for _, l := range midB {
			ops = append(ops, diffOp{kind: diffAdd, line: l})
		}
	}

	for i := len(a) - suffix; i < len(a); i++ {
		ops = append(ops, diffOp{kind: diffEqual, line: a[i]})
	}
	return ops
}

func lcsMidDiff(a, b []string) []diffOp {
	m, n := len(a), len(b)
	cols := n + 1
	dp := make([]int32, (m+1)*cols)
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i*cols+j] = 1 + dp[(i+1)*cols+(j+1)]
			} else if dp[(i+1)*cols+j] >= dp[i*cols+(j+1)] {
				dp[i*cols+j] = dp[(i+1)*cols+j]
			} else {
				dp[i*cols+j] = dp[i*cols+(j+1)]
			}
		}
	}
	out := make([]diffOp, 0, m+n)
	i, j := 0, 0
	for i < m && j < n {
		if a[i] == b[j] {
			out = append(out, diffOp{kind: diffEqual, line: a[i]})
			i++
			j++
		} else if dp[(i+1)*cols+j] >= dp[i*cols+(j+1)] {
			out = append(out, diffOp{kind: diffDel, line: a[i]})
			i++
		} else {
			out = append(out, diffOp{kind: diffAdd, line: b[j]})
			j++
		}
	}
	for i < m {
		out = append(out, diffOp{kind: diffDel, line: a[i]})
		i++
	}
	for j < n {
		out = append(out, diffOp{kind: diffAdd, line: b[j]})
		j++
	}
	return out
}

type diffHunk struct {
	oldStart int
	oldCount int
	newStart int
	newCount int
	ops      []diffOp
}

func groupDiffHunks(ops []diffOp, ctx int) []diffHunk {
	type indexedOp struct {
		op      diffOp
		oldLine int
		newLine int
	}
	indexed := make([]indexedOp, len(ops))
	ol, nl := 1, 1
	var changed []int
	for idx, op := range ops {
		indexed[idx] = indexedOp{op: op, oldLine: ol, newLine: nl}
		switch op.kind {
		case diffEqual:
			ol++
			nl++
		case diffDel:
			changed = append(changed, idx)
			ol++
		case diffAdd:
			changed = append(changed, idx)
			nl++
		}
	}
	if len(changed) == 0 {
		return nil
	}

	var hunks []diffHunk
	i := 0
	for i < len(changed) {
		startIdx := maxInt(0, changed[i]-ctx)
		endIdx := minInt(len(ops)-1, changed[i]+ctx)
		i++
		for i < len(changed) && changed[i]-ctx <= endIdx+1 {
			endIdx = minInt(len(ops)-1, changed[i]+ctx)
			i++
		}

		oldStart := indexed[startIdx].oldLine
		newStart := indexed[startIdx].newLine
		oldCount, newCount := 0, 0
		hOps := make([]diffOp, 0, endIdx-startIdx+1)
		for k := startIdx; k <= endIdx; k++ {
			op := indexed[k].op
			hOps = append(hOps, op)
			switch op.kind {
			case diffEqual:
				oldCount++
				newCount++
			case diffDel:
				oldCount++
			case diffAdd:
				newCount++
			}
		}
		if oldCount == 0 {
			oldStart = maxInt(0, oldStart-1)
		}
		if newCount == 0 {
			newStart = maxInt(0, newStart-1)
		}
		hunks = append(hunks, diffHunk{
			oldStart: oldStart,
			oldCount: oldCount,
			newStart: newStart,
			newCount: newCount,
			ops:      hOps,
		})
	}
	return hunks
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
