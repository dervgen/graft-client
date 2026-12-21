package workspace

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestFleetStoreAndManifestParsing(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fleets")
	store, err := NewFleetStore(dir)
	if err != nil {
		t.Fatalf("NewFleetStore: %v", err)
	}

	jsonManifest := []byte(`{"repos":[
		{"name":"alpha","url":"https://github.com/acme/alpha","layer":"1","tags":["core"]},
		{"repo":"acme/beta","status":"active"},
		{"repo":"acme/old-repo","status":"archived"},
		{"repo":"acme/future-repo","status":"planned"}
	]}`)
	repos, err := ParseFleetManifest(jsonManifest, FleetManifestOptions{DefaultOwner: "acme"})
	if err != nil {
		t.Fatalf("ParseFleetManifest JSON: %v", err)
	}
	if len(repos) != 2 {
		t.Fatalf("JSON manifest repos len = %d, want 2: %+v", len(repos), repos)
	}

	mdYAML := []byte("# Registry\n```yaml\nrepos:\n  - name: service-a\n    layer: 2\n    category: core\n    tags: [go, mcp]\n  - name: service-b\n    status: archived\n  - name: service-c\n    url: https://github.com/other/service-c\n    ref: release\n```\n")
	mdRepos, err := ParseFleetManifest(mdYAML, FleetManifestOptions{DefaultOwner: "acme"})
	if err != nil {
		t.Fatalf("ParseFleetManifest Markdown YAML: %v", err)
	}
	if len(mdRepos) != 2 || mdRepos[0].Repo != "acme/service-a" || mdRepos[1].Repo != "other/service-c" || mdRepos[1].Ref != "release" {
		t.Fatalf("unexpected markdown YAML repos: %+v", mdRepos)
	}

	if _, err := ParseFleetManifest([]byte(`[{"url":"http://insecure.example/a/b"}]`), FleetManifestOptions{}); err == nil {
		t.Fatal("expected error for non-HTTPS manifest URL")
	}

	saved, err := store.Upsert(Fleet{
		ID:        "acme-core",
		Name:      "Acme Core",
		SourceOrg: "acme",
		Repos:     mdRepos,
	})
	if err != nil {
		t.Fatalf("Upsert: %v", err)
	}
	if len(saved.Repos) != 2 {
		t.Fatalf("saved repos len = %d, want 2", len(saved.Repos))
	}
	for _, r := range saved.Repos {
		if err := ValidateID(r.WorkspaceID); err != nil {
			t.Fatalf("generated WorkspaceID %q invalid: %v", r.WorkspaceID, err)
		}
		if r.WorkspaceID != FleetWorkspaceID("acme-core", r.RepoURL) {
			t.Fatalf("non-deterministic WorkspaceID %q", r.WorkspaceID)
		}
	}

	reloaded, err := NewFleetStore(dir)
	if err != nil {
		t.Fatalf("reload NewFleetStore: %v", err)
	}
	got, err := reloaded.Get("acme-core")
	if err != nil || got.Name != "Acme Core" || len(got.Repos) != 2 {
		t.Fatalf("reloaded fleet mismatch: %+v err=%v", got, err)
	}
	if err := reloaded.Delete("acme-core"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := reloaded.Get("acme-core"); err == nil {
		t.Fatal("expected ErrFleetNotFound after delete")
	}
}

func TestReviewStoreLifecycleDriftAndExport(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reviews")
	store, err := NewReviewStore(dir)
	if err != nil {
		t.Fatalf("NewReviewStore: %v", err)
	}
	fixed := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	store.nowFn = func() time.Time { return fixed }

	c, err := store.Create(ReviewCampaign{
		ID:      "q4-audit",
		Title:   "Q4 Ecosystem Audit",
		FleetID: "acme-core",
		Repos: []ReviewRepoEntry{
			{Repo: "acme/alpha", WorkspaceID: "fl_alpha_111111", Tags: []string{"layer:1"}},
			{Repo: "acme/beta", WorkspaceID: "fl_beta_222222", Tags: []string{"layer:2"}},
			{Repo: "acme/gamma", WorkspaceID: "fl_gamma_333333", Tags: []string{"layer:2"}},
		},
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if len(c.Repos) != 3 {
		t.Fatalf("repos len = %d, want 3", len(c.Repos))
	}

	revStatus := "reviewed"
	sha1 := "1111111111111111111111111111111111111111"
	sumText := "Clean module boundaries."
	if _, err := store.UpdateRepo("q4-audit", "acme/alpha", ReviewRepoUpdate{
		Status:      &revStatus,
		ReviewedSHA: &sha1,
		Summary:     &sumText,
	}); err != nil {
		t.Fatalf("UpdateRepo: %v", err)
	}

	if _, err := store.UpsertFinding("q4-audit", ReviewFinding{
		Repo:     "acme/alpha",
		Severity: "P1",
		Category: "security",
		Title:    "Bad URL",
		IssueURL: "javascript:alert(1)",
	}); err == nil {
		t.Fatal("expected error for javascript: issue_url")
	}

	f, err := store.UpsertFinding("q4-audit", ReviewFinding{
		Repo:           "acme/alpha",
		WorkspaceID:    "fl_alpha_111111",
		Severity:       "P1",
		Category:       "security",
		Path:           "internal/auth.go",
		Line:           42,
		Title:          "Missing timeout",
		Evidence:       "http.Client without Timeout",
		Recommendation: "Set explicit timeout",
		IssueURL:       "https://github.com/acme/alpha/issues/12",
	})
	if err != nil {
		t.Fatalf("UpsertFinding: %v", err)
	}

	got, err := store.Get("q4-audit")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	latest := map[string]string{
		"acme/alpha": "2222222222222222222222222222222222222222", // drifted!
	}
	batch := SelectNextReviewBatch(got, 2, latest, "")
	if len(batch) != 2 || !batch[0].Drifted || batch[0].Repo != "acme/alpha" || batch[1].Repo != "acme/beta" {
		t.Fatalf("unexpected next batch order: %+v", batch)
	}
	sum := BuildReviewSummary(got, latest)
	if sum.DriftedCount != 1 || sum.SeverityCounts["P1"] != 1 || len(sum.OpenP0P1) != 1 {
		t.Fatalf("unexpected summary: %+v", sum)
	}
	md := RenderReviewMarkdown(got, latest)
	if !strings.Contains(md, "internal/auth.go:42") || !strings.Contains(md, "(drifted)") || !strings.Contains(md, "Missing timeout") {
		t.Fatalf("unexpected markdown export:\n%s", md)
	}

	if err := store.DeleteFinding("q4-audit", f.ID); err != nil {
		t.Fatalf("DeleteFinding: %v", err)
	}
	after, _ := store.Get("q4-audit")
	if len(after.Findings) != 0 {
		t.Fatalf("expected 0 findings after delete, got %d", len(after.Findings))
	}
}

func TestFleetManifestAndStoreHardening(t *testing.T) {
	// Real-world Markdown/YAML edge cases: uppercase fence, comment after repos:,
	// nested map keys, multi-line nested list items, inline comments on quoted values,
	// keywords fallback, and retired/reserved lifecycle statuses.
	md := []byte("# Registry\n" +
		"```YAML\n" +
		"repos: # active catalog\n" +
		"  - name: \"active-svc\" # keep\n" +
		"    keywords: [go, \"api,v2\"] # fallback tags\n" +
		"    meta:\n" +
		"      name: child-should-not-override\n" +
		"      url: https://evil.example/a/b\n" +
		"    depends_on:\n" +
		"      - sibling-lib\n" +
		"  - name: old-consolidated\n" +
		"    status: consolidated\n" +
		"  - name: old-deleted\n" +
		"    status: deleted\n" +
		"  - name: future-reserved\n" +
		"    status: reserved\n" +
		"  - name: deprecated-flag\n" +
		"    deprecated: true\n" +
		"```\n")
	repos, err := ParseFleetManifest(md, FleetManifestOptions{DefaultOwner: "acme"})
	if err != nil {
		t.Fatalf("ParseFleetManifest hardened YAML: %v", err)
	}
	if len(repos) != 1 {
		t.Fatalf("expected only 1 active repo after filtering retired/reserved, got %d: %+v", len(repos), repos)
	}
	if repos[0].Repo != "acme/active-svc" || repos[0].RepoURL != "https://github.com/acme/active-svc" {
		t.Fatalf("nested map corrupted repo entry: %+v", repos[0])
	}
	if len(repos[0].Tags) != 2 || repos[0].Tags[0] != "api,v2" || repos[0].Tags[1] != "go" {
		t.Fatalf("expected keywords fallback tags [api,v2 go], got %+v", repos[0].Tags)
	}

	// Empty post-filter result must error instead of wiping an existing fleet.
	if _, err := ParseFleetManifest([]byte(`{"repos":[{"name":"gone","status":"archived"}]}`), FleetManifestOptions{DefaultOwner: "acme"}); err == nil {
		t.Fatal("expected error when all manifest repos are filtered out")
	}

	// Duplicate explicit workspace_id across two repos must be rejected.
	store, err := NewFleetStore(filepath.Join(t.TempDir(), "fleets"))
	if err != nil {
		t.Fatal(err)
	}
	longExclude := "acme/" + strings.Repeat("a", 60)
	if _, err := store.Upsert(Fleet{
		ID:           "dup-ws",
		Name:         strings.Repeat("中", 90),
		ExcludeRepos: []string{longExclude},
		Repos: []FleetRepo{
			{Repo: "acme/one", WorkspaceID: "fl_shared_id"},
			{Repo: "acme/two", WorkspaceID: "fl_shared_id"},
		},
	}); err == nil {
		t.Fatal("expected error for duplicate workspace_id within one fleet")
	}
	saved, err := store.Upsert(Fleet{
		ID:           "utf8-ok",
		Name:         strings.Repeat("中", 90),
		ExcludeRepos: []string{longExclude},
		Repos:        []FleetRepo{{Repo: "acme/one"}},
	})
	if err != nil {
		t.Fatalf("Upsert utf8-ok: %v", err)
	}
	if !strings.HasPrefix(saved.Name, "中") || len([]rune(saved.Name)) != 80 {
		t.Fatalf("expected 80 UTF-8 runes, got %d runes", len([]rune(saved.Name)))
	}
	if len(saved.ExcludeRepos) != 1 || saved.ExcludeRepos[0] != longExclude {
		t.Fatalf("exclude_repos truncated unexpectedly: %+v", saved.ExcludeRepos)
	}

	// ReviewStore hardening: reject initial findings, reject bad finding ID, track open_severity_counts.
	rStore, err := NewReviewStore(filepath.Join(t.TempDir(), "reviews"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rStore.Create(ReviewCampaign{
		ID:       "bad-init",
		Findings: []ReviewFinding{{Repo: "acme/one", Title: "nope"}},
	}); err == nil {
		t.Fatal("expected error for non-empty Findings on Create")
	}
	if _, err := rStore.Create(ReviewCampaign{ID: "hard-rev", Title: "Hardened"}); err != nil {
		t.Fatal(err)
	}
	if _, err := rStore.UpsertFinding("hard-rev", ReviewFinding{
		ID:    "bad/slash",
		Repo:  "acme/one",
		Title: "Slash ID",
	}); err == nil {
		t.Fatal("expected error for finding_id containing slash")
	}
	if _, err := rStore.UpsertFinding("hard-rev", ReviewFinding{
		ID:       "f_fixed",
		Repo:     "acme/one",
		Severity: "P0",
		Status:   "fixed",
		Title:    "Already fixed",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := rStore.UpsertFinding("hard-rev", ReviewFinding{
		ID:       "f_open",
		Repo:     "acme/one",
		Severity: "P1",
		Status:   "open",
		Title:    "Still open",
		Evidence: strings.Repeat("证", 1100),
	}); err != nil {
		t.Fatal(err)
	}
	c, _ := rStore.Get("hard-rev")
	sum := BuildReviewSummary(c, nil)
	if sum.SeverityCounts["P0"] != 1 || sum.OpenSeverityCounts["P0"] != 0 || sum.OpenSeverityCounts["P1"] != 1 {
		t.Fatalf("unexpected open_severity_counts: total=%+v open=%+v", sum.SeverityCounts, sum.OpenSeverityCounts)
	}
}
