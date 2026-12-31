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
`
	got := parseDetectJustRecipes(content)
	if !got["check"] || !got["build"] {
		t.Fatalf("expected parameterized recipes check and build, got %+v", got)
	}
	if got["ver"] || got["export"] || got["GOFLAGS"] {
		t.Fatalf("assignments must not be detected as recipes: %+v", got)
	}
}
