package keyring

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestPlan0013_ListReposSupports128AcrossPages(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		page := r.URL.Query().Get("page")
		if page == "" {
			page = "1"
		}
		var rows []map[string]any
		start, end := 1, 100
		if page == "2" {
			start, end = 101, 135
		}
		for i := start; i <= end; i++ {
			rows = append(rows, map[string]any{
				"full_name":      fmt.Sprintf("acme/repo-%03d", i),
				"name":           fmt.Sprintf("repo-%03d", i),
				"default_branch": "main",
				"owner":          map[string]any{"login": "acme"},
			})
		}
		if page == "1" {
			w.Header().Set("Link", fmt.Sprintf(`<%s/orgs/acme/repos?per_page=100&page=2>; rel="next"`, srv.URL))
		}
		_ = json.NewEncoder(w).Encode(rows)
	}))
	defer srv.Close()

	store, err := NewStore(Config{
		StatePath:        filepath.Join(t.TempDir(), "state", "github-keys.enc"),
		AllowAutoKeyFile: true,
		APIBaseURLFunc:   func(string) string { return srv.URL },
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	created, err := store.Add(AddInput{Name: "org-key", Kind: KindPAT, Token: "ghp_test123"})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	repos, err := store.ListRepos(context.Background(), ListReposInput{
		KeyID: created.ID,
		Org:   "acme",
		Limit: 128,
	})
	if err != nil {
		t.Fatalf("ListRepos: %v", err)
	}
	if len(repos) != 128 {
		t.Fatalf("expected 128 repos across 2 pages, got %d", len(repos))
	}
}

func TestPlan0013_ExtractGitHubMsgUTF8RuneSafe(t *testing.T) {
	body := []byte(strings.Repeat("错", 200))
	got := extractGitHubMsg(body)
	if !utf8.ValidString(got) {
		t.Fatalf("expected valid UTF-8 after truncation, got invalid bytes")
	}
	if len([]rune(got)) != 160 {
		t.Fatalf("expected 160 runes, got %d", len([]rune(got)))
	}
}
