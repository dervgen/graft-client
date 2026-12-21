package tools

import (
	"regexp"
	"strings"
)

const (
	maxSummaryFailedTests = 15
	maxSummaryDiagnostics = 20
	maxSummaryTotalBytes  = 4 * 1024
)

// FailureSummary extracts structured failed test names and compiler/runtime diagnostics
// from build or test logs so callers see key errors even when full logs exceed 32 KiB.
type FailureSummary struct {
	FailedTests  []string `json:"failed_tests,omitempty"`
	Diagnostics  []string `json:"diagnostics,omitempty"`
	TotalMatched int      `json:"total_matched,omitempty"`
}

var (
	ansiEscapePattern     = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)
	goFailTestPattern     = regexp.MustCompile(`^---\s+FAIL:\s+(\S+)`)
	goFailPkgPattern      = regexp.MustCompile(`^FAIL\s+([^\s]+)\s+\[`)
	goTestFileLinePattern = regexp.MustCompile(`^[^\s][^:]*_test\.go:\d+:\s+`)
	pytestFailPattern     = regexp.MustCompile(`^FAILED\s+(\S+)`)
	pytestCollectPattern  = regexp.MustCompile(`^ERROR\s+collecting\s+(\S+)`)
	vitestFailPattern     = regexp.MustCompile(`^FAIL\s+([^\s]+\.(?:test|spec)\.[jt]sx?(?:\s+.*)?|[^\s].*\s+>\s+.*)$`)
	vitestTestFailPattern = regexp.MustCompile(`^[×❯]\s+(.+)$`)
	rustFailTestPattern   = regexp.MustCompile(`^test\s+(\S+)\s+\.\.\.\s+FAILED$`)
	tsErrorPattern        = regexp.MustCompile(`^[^\s].*\(\d+,\d+\):\s+error\s+TS\d+:`)
	lintConciseErrPattern = regexp.MustCompile(`^[^\s][^:]*\.(?:py|tsx?|jsx?):\d+:\d+:\s+`)
	fileLineColErr        = regexp.MustCompile(`^[^\s][^:]*:\d+(?::\d+)?:\s+(?:fatal\s+)?error:`)
	goCompileErrPattern   = regexp.MustCompile(`^[^\s][^:]*\.go:\d+:\d+:\s+`)
	rustErrPattern        = regexp.MustCompile(`^error(?:\[E\d+\])?:\s+`)
	bazelErrPattern       = regexp.MustCompile(`^ERROR:\s+`)
)

// ExtractFailureSummary scans output lines and returns bounded deduplicated test/diagnostic findings.
func ExtractFailureSummary(output string, _ []string) *FailureSummary {
	if strings.TrimSpace(output) == "" {
		return nil
	}

	seenTests := make(map[string]bool)
	seenDiags := make(map[string]bool)
	var failedTests []string
	var diagnostics []string
	totalMatched := 0
	totalBytes := 0

	addTest := func(name string) {
		clean := truncateRunes(strings.TrimSpace(name), 160)
		if clean == "" || seenTests[clean] {
			return
		}
		seenTests[clean] = true
		totalMatched++
		if len(failedTests) >= maxSummaryFailedTests || totalBytes+len(clean) > maxSummaryTotalBytes {
			return
		}
		failedTests = append(failedTests, clean)
		totalBytes += len(clean)
	}

	addDiag := func(line string) {
		clean := truncateRunes(strings.TrimSpace(line), 220)
		if clean == "" || seenDiags[clean] {
			return
		}
		seenDiags[clean] = true
		totalMatched++
		if len(diagnostics) >= maxSummaryDiagnostics || totalBytes+len(clean) > maxSummaryTotalBytes {
			return
		}
		diagnostics = append(diagnostics, clean)
		totalBytes += len(clean)
	}

	for _, raw := range strings.Split(output, "\n") {
		stripped := ansiEscapePattern.ReplaceAllString(raw, "")
		line := strings.TrimSpace(strings.TrimRight(stripped, "\r"))
		if line == "" {
			continue
		}

		if m := goFailTestPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}
		if m := goFailPkgPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}
		if m := pytestFailPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}
		if m := pytestCollectPattern.FindStringSubmatch(line); len(m) == 2 {
			addDiag(line)
			continue
		}
		if m := rustFailTestPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}
		if m := vitestFailPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}
		if m := vitestTestFailPattern.FindStringSubmatch(line); len(m) == 2 {
			addTest(m[1])
			continue
		}

		switch {
		case tsErrorPattern.MatchString(line),
			lintConciseErrPattern.MatchString(line),
			fileLineColErr.MatchString(line),
			goCompileErrPattern.MatchString(line),
			goTestFileLinePattern.MatchString(line),
			rustErrPattern.MatchString(line),
			bazelErrPattern.MatchString(line),
			strings.HasPrefix(line, "panic:"),
			strings.HasPrefix(line, "fatal error:"),
			strings.HasPrefix(line, "E   "),
			strings.HasPrefix(line, "AssertionError"),
			strings.HasPrefix(line, "Traceback (most recent call last):"):
			addDiag(line)
		}
	}

	if len(failedTests) == 0 && len(diagnostics) == 0 {
		return nil
	}
	return &FailureSummary{
		FailedTests:  failedTests,
		Diagnostics:  diagnostics,
		TotalMatched: totalMatched,
	}
}
