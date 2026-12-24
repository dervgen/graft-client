package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
)

var (
	publishSemVerRe = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	publishTagRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

func lookupEnvTrim(key string) string {
	return strings.TrimSpace(os.Getenv(key))
}

func validateSafeRegistryURL(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	if strings.ContainsAny(trimmed, "\x00\r\n ") || strings.HasPrefix(trimmed, "-") {
		return errors.New("registry_url contains disallowed whitespace, control characters, or leading dash")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.Host == "" {
		return fmt.Errorf("invalid registry_url %q", raw)
	}
	if u.User != nil {
		return errors.New("registry_url must not contain embedded credentials")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return fmt.Errorf("registry_url must use https scheme, got %q", u.Scheme)
	}
	return nil
}

func (e *Executor) execPackagePublish(ctx context.Context, ws workspace.Workspace, args map[string]any, ceiling workspace.PermissionMode) CallResult {
	ecosystem := strings.ToLower(strings.TrimSpace(optionalString(args, "ecosystem", "")))
	if ecosystem == "" {
		return errorResultWithCode(ErrCodeInvalidParams, "parameter \"ecosystem\" is required")
	}
	switch ecosystem {
	case "go", "npm", "pnpm", "bcr", "pypi", "crates", "docker":
	default:
		return errorResultWithCode(ErrCodeInvalidParams, "unsupported ecosystem %q (expected go, npm, pnpm, bcr, pypi, crates, or docker)", ecosystem)
	}

	action := strings.ToLower(strings.TrimSpace(optionalString(args, "action", "dry_run")))
	if action == "" {
		action = "dry_run"
	}
	switch action {
	case "preflight", "dry_run", "publish":
	default:
		return errorResultWithCode(ErrCodeInvalidParams, "unsupported action %q (expected preflight, dry_run, or publish)", action)
	}

	version := strings.TrimSpace(optionalString(args, "version", ""))
	if version != "" {
		if err := toolspec.ValidateToolchainVersion(version); err != nil || !publishSemVerRe.MatchString(version) {
			return errorResultWithCode(ErrCodeInvalidParams, "invalid SemVer version %q", version)
		}
	}
	pkgFilter := strings.TrimSpace(optionalString(args, "package_filter", ""))
	if err := validatePackageFilter(pkgFilter); err != nil {
		return errorResultWithCode(ErrCodeInvalidParams, "%s", err.Error())
	}
	distTag := strings.TrimSpace(optionalString(args, "dist_tag", ""))
	if distTag != "" && !publishTagRe.MatchString(distTag) {
		return errorResultWithCode(ErrCodeInvalidParams, "invalid dist_tag %q", distTag)
	}
	access := strings.ToLower(strings.TrimSpace(optionalString(args, "access", "")))
	if access != "" && access != "public" && access != "restricted" {
		return errorResultWithCode(ErrCodeInvalidParams, "invalid access %q (expected public or restricted)", access)
	}
	registryURL := strings.TrimSpace(optionalString(args, "registry_url", ""))
	if err := validateSafeRegistryURL(registryURL); err != nil {
		return errorResultWithCode(ErrCodeInvalidParams, "%s", err.Error())
	}
	bcrRepo := strings.TrimSpace(optionalString(args, "bcr_repo", "bazelbuild/bazel-central-registry"))
	if bcrRepo != "" && (strings.HasPrefix(bcrRepo, "-") || strings.ContainsAny(bcrRepo, "\x00\r\n ")) {
		return errorResultWithCode(ErrCodeInvalidParams, "invalid bcr_repo %q", bcrRepo)
	}
	provenance := optionalBool(args, "provenance", false)
	confirm := optionalBool(args, "confirm", false)

	if action == "publish" && !confirm && RequireConfirmOrWarn(ctx, "package_publish(ecosystem="+ecosystem+", action=publish)") {
		return errorResultWithCode(ErrCodeConfirmRequired, "package_publish(ecosystem=%q, action='publish') requires confirm=true (Tier C)", ecosystem)
	}

	unlock := e.cfg.Registry.Lock(ws.ID)
	defer unlock()

	wsRoot, wdID, errRes, ok := e.resolveToolWorkspaceRoot(ctx, ws, args)
	if !ok {
		return errRes
	}
	if e.HasRunningTask(ws.ID) {
		return errorResultWithCode(ErrCodeBusyTask, "workspace %q has an active command task", ws.ID)
	}

	_, timeoutSec := e.resolveWaitAndTimeout(args, 60, hardCmdMaxSeconds)
	pubCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	// Verify manifest exists and run preflight checks across all ecosystems.
	preflight := map[string]any{
		"workspace_id": ws.ID,
		"ecosystem":    ecosystem,
		"action":       action,
		"version":      version,
	}
	if wdID != "" {
		preflight["workdir_id"] = wdID
	}

	var manifestCheckErr error
	var credEnvName string
	switch ecosystem {
	case "go":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "go.mod")
	case "npm":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "package.json")
		credEnvName = "NPM_TOKEN"
	case "pnpm":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "package.json")
		credEnvName = "NPM_TOKEN"
	case "bcr":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "MODULE.bazel")
	case "pypi":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "pyproject.toml")
		credEnvName = "UV_PUBLISH_TOKEN"
	case "crates":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "Cargo.toml")
		credEnvName = "CARGO_REGISTRY_TOKEN"
	case "docker":
		manifestCheckErr = requireWorkspaceFile(wsRoot, "Dockerfile")
	}
	if manifestCheckErr != nil {
		return errorResultWithCode(ErrCodePreflightFailed, "package_publish(%s) preflight failed: %s", ecosystem, manifestCheckErr.Error())
	}

	// Dirty tree check for real publishing (preflight reports cleanliness without failing).
	porcelain, _, gErr := runSafeHostGit(pubCtx, wsRoot, "status", "--porcelain")
	dirty := gErr == nil && strings.TrimSpace(porcelain) != ""
	preflight["git_clean"] = !dirty
	if action == "publish" && dirty {
		return errorResultWithCode(ErrCodePreflightFailed, "refusing to publish %s package from a dirty working tree; commit or stash changes first", ecosystem)
	}

	if ecosystem == "bcr" {
		return e.execBCRPackagePublish(wsRoot, wdID, ws.ID, action, version, bcrRepo, registryURL, preflight)
	}

	if action == "preflight" {
		credReady := credEnvName == "" || lookupEnvTrim(credEnvName) != ""
		preflight["host_credential_env"] = credEnvName
		preflight["host_credential_configured"] = credReady
		preflight["ready"] = !dirty && (version != "" || ecosystem == "docker")
		return jsonResultWithTelemetry(preflight, CallTelemetry{
			Action: "package_publish_preflight",
			Engine: ecosystem,
		})
	}

	// Build exact command argv & optional host-only credential env injection.
	var argv []string
	var extraEnv []string
	switch ecosystem {
	case "go":
		if action == "dry_run" {
			argv = []string{"go", "vet", "./..."}
		} else {
			if version == "" {
				return errorResultWithCode(ErrCodeInvalidParams, "version tag (e.g. 'v1.8.0') is required for Go publish")
			}
			tag := version
			if !strings.HasPrefix(tag, "v") {
				tag = "v" + tag
			}
			if !isSafeLocalTagName(tag) {
				return errorResultWithCode(ErrCodeInvalidParams, "invalid Go module tag %q", tag)
			}
			if _, stderr, tErr := runSafeHostGit(pubCtx, wsRoot, "tag", "-a", tag, "-m", "release "+tag); tErr != nil {
				return errorResultWithCode(ErrCodePublishDenied, "failed to create tag %q: %s", tag, stderr)
			}
			preflight["tag_created"] = tag
			preflight["published"] = false
			preflight["note"] = "Local annotated tag created safely with hooks disabled; push tag via host-mediated git credential or GitHub Release to publish to GOPROXY."
			return jsonResultWithTelemetry(preflight, CallTelemetry{
				Action: "package_publish_publish",
				Engine: "go",
			})
		}
	case "npm":
		argv = []string{"npm", "publish"}
		if action == "dry_run" {
			argv = append(argv, "--dry-run")
		}
		if pkgFilter != "" {
			argv = append(argv, "--workspace="+pkgFilter)
		}
		if distTag != "" {
			argv = append(argv, "--tag", distTag)
		}
		if access != "" {
			argv = append(argv, "--access", access)
		}
		if provenance {
			argv = append(argv, "--provenance")
		}
		if registryURL != "" {
			argv = append(argv, "--registry", registryURL)
		}
	case "pnpm":
		argv = []string{"pnpm"}
		if pkgFilter != "" {
			argv = append(argv, "--filter", pkgFilter)
		}
		argv = append(argv, "publish", "--no-git-checks")
		if action == "dry_run" {
			argv = append(argv, "--dry-run")
		}
		if distTag != "" {
			argv = append(argv, "--tag", distTag)
		}
		if access != "" {
			argv = append(argv, "--access", access)
		}
		if provenance {
			argv = append(argv, "--provenance")
		}
		if registryURL != "" {
			argv = append(argv, "--registry", registryURL)
		}
	case "pypi":
		if action == "dry_run" {
			argv = []string{"uv", "build"}
		} else {
			argv = []string{"uv", "publish"}
			if registryURL != "" {
				argv = append(argv, "--publish-url", registryURL)
			}
		}
	case "crates":
		argv = []string{"cargo", "publish"}
		if action == "dry_run" {
			argv = append(argv, "--dry-run")
		}
		if pkgFilter != "" {
			argv = append(argv, "-p", pkgFilter)
		}
	case "docker":
		if distTag == "" && version == "" {
			return errorResultWithCode(ErrCodeInvalidParams, "version or dist_tag is required for docker publish")
		}
		tag := distTag
		if tag == "" {
			tag = version
		}
		ref := filepath.Base(wsRoot) + ":" + tag
		if registryURL != "" {
			u, _ := url.Parse(registryURL)
			ref = strings.TrimRight(u.Host+u.Path, "/") + ":" + tag
		}
		if action == "dry_run" {
			argv = []string{"docker", "build", "--check", "-t", ref, "."}
		} else {
			argv = []string{"docker", "buildx", "build", "--push", "-t", ref, "."}
		}
	}

	// Route dry_run through the categorized sandbox executor (Linux bwrap) so untrusted
	// lifecycle scripts (prepublishOnly, build.rs, PEP 517 hooks) never execute unsandboxed on the host.
	if action == "dry_run" {
		if argv == nil {
			return errorResultWithCode(ErrCodeInvalidParams, "no dry_run command configured for ecosystem %q", ecosystem)
		}
		return e.execCategorizedArgv(ctx, ws, args, ceiling, argv, CategoryBuild, "package_publish_dry_run", true)
	}

	if credEnvName != "" {
		tok := lookupEnvTrim(credEnvName)
		if tok == "" {
			return errorResultWithCode(ErrCodePublishDenied, "host credential %s is not configured for %s publish (R-GOV-03: refusing unauthenticated publish)", credEnvName, ecosystem)
		}
		if ecosystem == "npm" || ecosystem == "pnpm" {
			extraEnv = append(extraEnv, "NODE_AUTH_TOKEN="+tok, "NPM_TOKEN="+tok)
		} else {
			extraEnv = append(extraEnv, credEnvName+"="+tok)
		}
	}

	cmd := exec.CommandContext(pubCtx, argv[0], argv[1:]...)
	cmd.Dir = wsRoot
	cmd.Env = cleanPublishEnv(ecosystem, extraEnv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &limitedBuffer{buf: &stdout, max: maxGitManageOutputSize}
	cmd.Stderr = &limitedBuffer{buf: &stderr, max: maxGitManageOutputSize}
	runErr := cmd.Run()
	preflight["argv"] = argv
	preflight["stdout"] = strings.TrimSpace(stdout.String())
	preflight["stderr"] = strings.TrimSpace(stderr.String())
	if runErr != nil {
		if errors.Is(pubCtx.Err(), context.DeadlineExceeded) {
			return errorResultWithCode(ErrCodeCmdTimeout, "package_publish(%s, %s) timed out", ecosystem, action)
		}
		preflight["error"] = runErr.Error()
		out := jsonResultWithTelemetry(preflight, CallTelemetry{
			ErrorCode: ErrCodePublishDenied,
			Outcome:   outcomeForErrorCode(ErrCodePublishDenied),
			Action:    "package_publish_" + action,
			Engine:    ecosystem,
		})
		out.IsError = true
		return out
	}
	preflight["ok"] = true
	return jsonResultWithTelemetry(preflight, CallTelemetry{
		Action: "package_publish_" + action,
		Engine: ecosystem,
	})
}

func cleanPublishEnv(ecosystem string, extraEnv []string) []string {
	out := make([]string, 0, 16+len(extraEnv))
	for _, key := range []string{
		"PATH", "HOME", "USERPROFILE", "SystemRoot", "COMSPEC",
		"TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
		"GOCACHE", "GOMODCACHE", "GOPROXY",
		"NPM_CONFIG_REGISTRY", "UV_DEFAULT_INDEX",
	} {
		if v := lookupEnvTrim(key); v != "" {
			out = append(out, key+"="+v)
		}
	}
	if ecosystem == "npm" || ecosystem == "pnpm" {
		out = append(out, "npm_config_yes=true")
	}
	return append(out, extraEnv...)
}

func (e *Executor) execBCRPackagePublish(wsRoot, wdID, wsID, action, version, bcrRepo, registryURL string, out map[string]any) CallResult {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return errorResultWithCode(ErrCodePathJail, "%s", err.Error())
	}
	defer func() { _ = root.Close() }()
	modRaw, err := root.ReadFile("MODULE.bazel")
	if err != nil {
		return errorResultWithCode(ErrCodePreflightFailed, "read MODULE.bazel: %v", err)
	}
	sum := sha256.Sum256(modRaw)
	modDigest := hex.EncodeToString(sum[:])
	hasPresubmit := fileExistsInWS(wsRoot, "presubmit.yml")
	out["bcr_repo"] = bcrRepo
	out["module_bazel_sha256"] = modDigest
	out["has_presubmit_yml"] = hasPresubmit
	if registryURL != "" {
		out["registry_url"] = registryURL
	}
	if action == "publish" {
		return errorResultWithCode(ErrCodePublishDenied, "automated BCR PR submission requires host-side BCR fork configuration and tarball archive upload; use preflight/dry_run to verify MODULE.bazel and submit via github_submit_pr against %s", bcrRepo)
	}
	meta := map[string]any{
		"name_line": firstMatchingLine(string(modRaw), "module("),
		"version":   version,
	}
	rawMeta, _ := json.Marshal(meta)
	out["module_preview"] = string(rawMeta)
	out["ok"] = true
	out["workspace_id"] = wsID
	if wdID != "" {
		out["workdir_id"] = wdID
	}
	return jsonResultWithTelemetry(out, CallTelemetry{
		Action: "package_publish_" + action,
		Engine: "bcr",
	})
}

func requireWorkspaceFile(wsRoot, name string) error {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	st, err := root.Stat(name)
	if err != nil {
		return fmt.Errorf("missing required manifest %s", name)
	}
	if st.IsDir() {
		return fmt.Errorf("%s is a directory, expected regular file", name)
	}
	return nil
}

func firstMatchingLine(text, substr string) string {
	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, substr) {
			return strings.TrimSpace(line)
		}
	}
	return ""
}
