package protocol

import (
	"slices"
	"testing"
)

func TestSanitizeHealthCodesAndTags(t *testing.T) {
	codes := SanitizeHealthCodes([]string{
		" Clock-Skew ",
		"clock-skew",
		"",
		"INVALID SPACE",
		"token-expiring-soon",
		"../bad",
	})
	wantCodes := []string{"clock-skew", "token-expiring-soon"}
	if !slices.Equal(codes, wantCodes) {
		t.Fatalf("codes=%v want=%v", codes, wantCodes)
	}

	tags := SanitizeTags([]string{
		"tag:GPU-Build",
		"tag:gpu-build",
		"not-prefixed",
		"tag:",
		"tag:ci_runner",
		"tag:bad space",
	})
	wantTags := []string{"tag:gpu-build", "tag:ci_runner"}
	if !slices.Equal(tags, wantTags) {
		t.Fatalf("tags=%v want=%v", tags, wantTags)
	}
}
