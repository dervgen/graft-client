package tools

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dervgen/graft-common/workspace"
)

func TestParseJustRecipesParameterizedAndAssignments(t *testing.T) {
	content := `# comment
set allow-duplicate-recipes
export GOFLAGS := "-buildvcs=false -trimpath"
version := "1.2.3"
alias b := build

default: check

bz-profile target="//..." mode="build":
    bazel {{mode}} --profile=bazel-profile.json.gz {{target}}

go-build *args:
    go build {{args}} ./...

@quiet-check +files:
    echo {{files}}

url-task endpoint="https://example.com/api":
    echo {{endpoint}}
`
	got := parseJustRecipes(content)
	for _, want := range []string{"default", "bz-profile", "go-build", "quiet-check", "url-task"} {
		if !slices.Contains(got, want) {
			t.Fatalf("expected recipe %q in %v", want, got)
		}
	}
	for _, forbidden := range []string{"export", "version", "alias", "set", "GOFLAGS"} {
		if slices.Contains(got, forbidden) {
			t.Fatalf("unexpected non-recipe token %q parsed in %v", forbidden, got)
		}
	}
}

func TestParseJustRecipesWithImportsBoundedAndFailClosed(t *testing.T) {
	wsDir := t.TempDir()
	sharedDepDir := t.TempDir()
	unmountedSibling := t.TempDir()

	if err := os.MkdirAll(filepath.Join(wsDir, "just"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sharedDepDir, "just"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(unmountedSibling, "just"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Intra-workspace cyclic imports must terminate cleanly.
	if err := os.WriteFile(filepath.Join(wsDir, "just", "local.just"), []byte("import '../justfile'\nlocal-task arg=\"ok\":\n    echo {{arg}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Mounted ro_dep shared recipes.
	if err := os.WriteFile(filepath.Join(sharedDepDir, "just", "bazel.just"), []byte("bz-profile target=\"//...\" mode=\"build\":\n    bazel {{mode}} {{target}}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Unmounted sibling must NOT be read even if referenced via relative path.
	if err := os.WriteFile(filepath.Join(unmountedSibling, "just", "secret.just"), []byte("secret-recipe:\n    echo nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	mainJust := `import 'just/local.just'
import? '../shared-env/just/bazel.just'
import? '../` + filepath.Base(unmountedSibling) + `/just/secret.just'
import? '../../etc/passwd'

root-check:
    echo ok
`
	if err := os.WriteFile(filepath.Join(wsDir, "justfile"), []byte(mainJust), 0o644); err != nil {
		t.Fatal(err)
	}

	roDeps := []ReadOnlyDepMount{
		{
			WorkspaceID: "ws_shared_env",
			MountName:   "shared-env",
			HostRoot:    sharedDepDir,
		},
	}
	got := parseJustRecipesWithImports(wsDir, roDeps, "justfile", mainJust)
	for _, want := range []string{"root-check", "local-task", "bz-profile"} {
		if !slices.Contains(got, want) {
			t.Fatalf("expected recipe %q in %v", want, got)
		}
	}
	if slices.Contains(got, "secret-recipe") {
		t.Fatalf("unmounted sibling recipe must not be imported: %v", got)
	}
}

func TestResolveJustImportDepsIncludesWorkdirSiblings(t *testing.T) {
	t.Parallel()
	appDir := t.TempDir()
	envDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(envDir, "just"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "just", "bazel.just"), []byte("bz-profile target=\"//...\" mode=\"build\":\n    echo ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "justfile"), []byte("import? '../rules_env/just/bazel.just'\napp-check:\n    echo ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg := workspace.NewRegistry()
	ws := workspace.Workspace{ID: "ws_wd_app", Repo: "app", Root: appDir, Mode: workspace.ModeExec, Kind: workspace.KindSession}
	if err := reg.Register(ws); err != nil {
		t.Fatal(err)
	}
	wd := &overlayStubWorkdirBridge{
		spec: WorkdirSandboxSpec{
			WorkdirID:    "wd_just_demo",
			PrimaryAlias: "app",
			Mounts: []WorkdirRepoMount{
				{Alias: "app", HostRoot: appDir, ReadOnly: false},
				{Alias: "rules_env", HostRoot: envDir, ReadOnly: true},
			},
		},
	}
	ex, err := NewExecutor(ExecutorConfig{Registry: reg, MaxMode: workspace.ModeExec, Workdirs: wd})
	if err != nil {
		t.Fatal(err)
	}
	defer ex.Close()

	res := ex.execWorkspaceContext(context.Background(), ws, map[string]any{
		"workdir_id": "wd_just_demo",
		"repo":       "app",
		"include":    []any{"toolchain"},
	})
	if res.IsError {
		t.Fatalf("execWorkspaceContext error: %s", res.Text)
	}
	var payload struct {
		Recipes map[string][]string `json:"recipes"`
	}
	if err := json.Unmarshal([]byte(res.Text), &payload); err != nil {
		t.Fatalf("unmarshal workspace_context: %v\n%s", err, res.Text)
	}
	justRecs := payload.Recipes["just"]
	if !slices.Contains(justRecs, "app-check") || !slices.Contains(justRecs, "bz-profile") {
		t.Fatalf("expected workdir imported recipe bz-profile and app-check, got %v", justRecs)
	}
}
