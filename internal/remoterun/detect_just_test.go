package remoterun

import "testing"

func TestParseDetectJustRecipesParameterized(t *testing.T) {
	content := `export GOFLAGS := "-trimpath"
ver := "1.0"
import? '../shared/just/bazel.just'

check target="./...":
    go test {{target}}

@build *args:
    go build {{args}} ./...

import-data src="fixtures":
    echo {{src}}
`
	got := parseDetectJustRecipes(content)
	if !got["check"] || !got["build"] || !got["import-data"] {
		t.Fatalf("expected parameterized recipes check, build, and import-data, got %+v", got)
	}
	if got["ver"] || got["export"] || got["GOFLAGS"] || got["import"] {
		t.Fatalf("assignments/imports must not be detected as recipes: %+v", got)
	}
}
