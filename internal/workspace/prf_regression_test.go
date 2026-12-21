package workspace

import (
	"strings"
	"testing"
	"time"
)

func TestRenderReviewMarkdownEscapesUntrustedFields(t *testing.T) {
	c := ReviewCampaign{
		ID:        "rev_esc",
		Title:     "Audit <script>alert(1)</script>",
		Goal:      "Check | pipes\nand `ticks`",
		UpdatedAt: time.Unix(1700000000, 0).UTC(),
		Repos: []ReviewRepoEntry{
			{
				Repo:        "org/a|b",
				WorkspaceID: "ws_1",
				Status:      "reviewed",
				Summary:     "line1\nline2 | cell <img src=x>",
			},
		},
		Findings: []ReviewFinding{
			{
				ID:             "F1",
				Repo:           "org/a",
				Severity:       "P1",
				Category:       "security",
				Status:         "open",
				Title:          "XSS <script>",
				Evidence:       "bad\n<iframe src=x>",
				Recommendation: "fix [link](javascript:alert(1))",
				IssueURL:       "javascript:alert(1)",
			},
		},
	}
	md := RenderReviewMarkdown(c, nil)
	for _, forbidden := range []string{"<script>", "<img ", "<iframe "} {
		if strings.Contains(md, forbidden) {
			t.Fatalf("unescaped HTML %q leaked into Markdown:\n%s", forbidden, md)
		}
	}
	if !strings.Contains(md, "`javascript:alert(1)`") {
		t.Fatalf("expected non-http IssueURL wrapped as inert code span:\n%s", md)
	}
}
