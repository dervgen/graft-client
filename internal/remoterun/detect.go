package remoterun

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const maxDetectFileBytes = 256 * 1024

var (
	detectJustAssignPattern = regexp.MustCompile(`^@?[A-Za-z0-9_-]+\s*:=`)
	detectJustImportPattern = regexp.MustCompile(`^import\??\s+["']([^"'\r\n]+)["']\s*$`)
	detectJustRecipePattern = regexp.MustCompile(`^@?([A-Za-z0-9][A-Za-z0-9_-]*)(?:\s+(?:[*+$]?[A-Za-z_][A-Za-z0-9_-]*(?:=(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s:]+))?))*\s*:(?:[^=]|$)`)
	detectMakeTargetPattern = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9_.-]*):(?:\s|$)`)
	detectPyprojectToolRe   = regexp.MustCompile(`^\[tool\.([A-Za-z0-9_-]+)`)
)

// DetectProjectCommand inspects wsRoot via os.OpenRoot and picks a default allowlisted
// argv for kind ("test" or "build") without executing any shell or repo scripts.
func DetectProjectCommand(wsRoot, kind string) (argv []string, reason string, err error) {
	return DetectProjectCommandInSubdir(wsRoot, ".", kind)
}

// DetectProjectCommandInSubdir inspects subdir inside wsRoot via os.OpenRoot (rejecting symlinks)
// and picks a default allowlisted argv for kind ("test" or "build").
func DetectProjectCommandInSubdir(wsRoot, subdir, kind string) (argv []string, reason string, err error) {
	normKind := strings.ToLower(strings.TrimSpace(kind))
	if normKind != "test" && normKind != "build" {
		return nil, "", fmt.Errorf("%w: unsupported detect kind %q (expected test or build)", ErrInvalidInput, kind)
	}
	cleanSubdir, err := validateRelativeSubdir(subdir)
	if err != nil {
		return nil, "", err
	}
	origRoot, openErr := os.OpenRoot(wsRoot)
	if openErr != nil {
		return nil, "", fmt.Errorf("open workspace root: %w", openErr)
	}
	root := origRoot
	defer func() { _ = origRoot.Close() }()

	if cleanSubdir != "." {
		cur := ""
		for _, seg := range strings.Split(cleanSubdir, "/") {
			if seg == "" || seg == "." {
				continue
			}
			cur = path.Join(cur, seg)
			info, sErr := origRoot.Lstat(cur)
			if sErr != nil {
				return nil, "", fmt.Errorf("%w: subdir %q not found in workspace", ErrInvalidInput, cleanSubdir)
			}
			if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return nil, "", fmt.Errorf("%w: subdir %q must be a real directory inside workspace", ErrInvalidInput, cleanSubdir)
			}
		}
		targetDir := filepath.Join(wsRoot, filepath.FromSlash(cleanSubdir))
		subRoot, subErr := os.OpenRoot(targetDir)
		if subErr != nil {
			return nil, "", fmt.Errorf("open workspace subdir %q: %w", cleanSubdir, subErr)
		}
		defer func() { _ = subRoot.Close() }()
		root = subRoot
	}

	readText := func(name string) (string, bool) {
		f, fErr := root.Open(name)
		if fErr != nil {
			return "", false
		}
		defer func() { _ = f.Close() }()
		info, sErr := f.Stat()
		if sErr != nil || !info.Mode().IsRegular() {
			return "", false
		}
		data, rErr := io.ReadAll(io.LimitReader(f, maxDetectFileBytes))
		if rErr != nil || bytes.IndexByte(data, 0) >= 0 {
			return "", false
		}
		return string(data), true
	}

	hasFile := func(name string) bool {
		info, sErr := root.Lstat(name)
		return sErr == nil && info.Mode().IsRegular()
	}

	// 1. Prefer explicit justfile recipes when present (e.g. just check/test or just package/release/build).
	for _, jf := range []string{"justfile", "Justfile"} {
		if data, ok := readText(jf); ok {
			recipes := parseDetectJustRecipes(data)
			if normKind == "test" {
				for _, pref := range []string{"check", "test"} {
					if recipes[pref] {
						return []string{"just", pref}, jf + ":" + pref, nil
					}
				}
			} else {
				for _, pref := range []string{"package", "release", "build"} {
					if recipes[pref] {
						return []string{"just", pref}, jf + ":" + pref, nil
					}
				}
			}
			break
		}
	}

	// 2. Go module.
	if hasFile("go.mod") {
		if normKind == "test" {
			return []string{"go", "test", "./..."}, "go.mod", nil
		}
		return []string{"go", "build", "./..."}, "go.mod", nil
	}

	// 3. Bazel workspace.
	for _, bf := range []string{"MODULE.bazel", "WORKSPACE.bazel", "WORKSPACE"} {
		if hasFile(bf) {
			if normKind == "test" {
				return []string{"bazel", "test", "//..."}, bf, nil
			}
			return []string{"bazel", "build", "//..."}, bf, nil
		}
	}

	// 4. Python pyproject.toml.
	if data, ok := readText("pyproject.toml"); ok {
		if normKind == "test" {
			if hasPyprojectTool(data, "pytest") || hasFile("pytest.ini") {
				return []string{"pytest"}, "pyproject.toml:pytest", nil
			}
		} else {
			return []string{"uv", "build"}, "pyproject.toml", nil
		}
	}

	// 5. Node / pnpm / npm package.json.
	if data, ok := readText("package.json"); ok {
		var pkg struct {
			Scripts        map[string]string `json:"scripts"`
			PackageManager string            `json:"packageManager"`
		}
		if json.Unmarshal([]byte(data), &pkg) == nil {
			runner := "npm"
			if strings.HasPrefix(pkg.PackageManager, "pnpm") || hasFile("pnpm-lock.yaml") {
				runner = "pnpm"
			}
			if normKind == "test" {
				for _, s := range []string{"test", "check"} {
					if _, exists := pkg.Scripts[s]; exists {
						return []string{runner, "run", s}, "package.json:" + s, nil
					}
				}
			} else {
				if _, exists := pkg.Scripts["build"]; exists {
					return []string{runner, "run", "build"}, "package.json:build", nil
				}
			}
		}
	}

	// 6. Rust Cargo.
	if hasFile("Cargo.toml") {
		if normKind == "test" {
			return []string{"cargo", "test"}, "Cargo.toml", nil
		}
		return []string{"cargo", "build", "--release"}, "Cargo.toml", nil
	}

	// 7. Makefile fallback.
	if data, ok := readText("Makefile"); ok {
		targets := parseDetectMakeTargets(data)
		if normKind == "test" {
			for _, pref := range []string{"test", "check"} {
				if targets[pref] {
					return []string{"make", pref}, "Makefile:" + pref, nil
				}
			}
		} else {
			for _, pref := range []string{"package", "build"} {
				if targets[pref] {
					return []string{"make", pref}, "Makefile:" + pref, nil
				}
			}
		}
	}

	return nil, "", fmt.Errorf("%w: could not auto-detect %s command for workspace; pass explicit command after '--'", ErrInvalidInput, normKind)
}

func parseDetectJustRecipes(content string) map[string]bool {
	out := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") {
			continue
		}
		trimmed := strings.TrimSpace(line)
		if detectJustImportPattern.MatchString(trimmed) {
			continue
		}
		if strings.HasPrefix(trimmed, "set ") || strings.HasPrefix(trimmed, "alias ") || strings.HasPrefix(trimmed, "export ") || strings.HasPrefix(trimmed, "mod ") {
			continue
		}
		if detectJustAssignPattern.MatchString(trimmed) {
			continue
		}
		if m := detectJustRecipePattern.FindStringSubmatch(trimmed); len(m) == 2 {
			out[m[1]] = true
		}
	}
	return out
}

func parseDetectMakeTargets(content string) map[string]bool {
	out := make(map[string]bool)
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ".") {
			continue
		}
		if m := detectMakeTargetPattern.FindStringSubmatch(line); len(m) == 2 {
			out[m[1]] = true
		}
	}
	return out
}

func hasPyprojectTool(content, name string) bool {
	target := strings.ToLower(strings.TrimSpace(name))
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if m := detectPyprojectToolRe.FindStringSubmatch(line); len(m) == 2 {
			if strings.ToLower(m[1]) == target {
				return true
			}
		}
	}
	return false
}
