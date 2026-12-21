package telemetry

import (
	"testing"
)

func TestPlan0013_NormalizeRouteFleetsAndReviews(t *testing.T) {
	cases := map[string]string{
		"/api/v1/fleets":                        "/api/v1/fleets",
		"/api/v1/fleets/core":                   "/api/v1/fleets/{id}",
		"/api/v1/fleets/core/import":            "/api/v1/fleets/{id}/import",
		"/api/v1/fleets/core/sync":              "/api/v1/fleets/{id}/sync",
		"/api/v1/fleets/core/sync-status":       "/api/v1/fleets/{id}/sync-status",
		"/api/v1/fleets/core/overview":          "/api/v1/fleets/{id}/overview",
		"/api/v1/fleets/a/b/sync":               "/api/v1/fleets/{id}/*",
		"/api/v1/reviews":                       "/api/v1/reviews",
		"/api/v1/reviews/rev_1":                 "/api/v1/reviews/{id}",
		"/api/v1/reviews/rev_1/summary":         "/api/v1/reviews/{id}/summary",
		"/api/v1/reviews/rev_1/export":          "/api/v1/reviews/{id}/export",
		"/api/v1/reviews/rev_1/repos":           "/api/v1/reviews/{id}/repos",
		"/api/v1/reviews/rev_1/findings":        "/api/v1/reviews/{id}/findings",
		"/api/v1/reviews/rev_1/findings/f_123":  "/api/v1/reviews/{id}/findings/{finding_id}",
		"/api/v1/reviews/a/b/findings/f1/extra": "/api/v1/reviews/{id}/*",
	}
	for input, want := range cases {
		if got := NormalizeRoute("", input); got != want {
			t.Errorf("NormalizeRoute(%q) = %q, want %q", input, got, want)
		}
		if got := NormalizeRoute("/gemini-dev", "/gemini-dev"+input); got != want {
			t.Errorf("NormalizeRoute(/gemini-dev, %q) = %q, want %q", "/gemini-dev"+input, got, want)
		}
	}
}

func TestPlan0013_RandomHexID(t *testing.T) {
	id1 := randomHexID(16)
	id2 := randomHexID(16)
	if len(id1) != 32 || !isHexLower(id1) {
		t.Fatalf("unexpected randomHexID format: %q", id1)
	}
	if id1 == id2 {
		t.Fatalf("expected distinct random IDs, both were %q", id1)
	}
	if id1 == "00000000000000000000000000000000" {
		t.Fatalf("expected non-zero random ID")
	}
}
