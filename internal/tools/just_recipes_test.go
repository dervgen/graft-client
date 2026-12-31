package tools

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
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
