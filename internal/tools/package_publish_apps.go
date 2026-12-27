package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"time"

	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/graft-common/workspace"
	"github.com/dervgen/solum/core/gitx"
)

type appStorePublishSpec struct {
	Ecosystem      string
	RequiredOS     string
	AllowedExts    []string
	CredEnvNames   []string
	RequiredBinary string
	AllowedTracks  []string
}

var appStorePublishSpecs = map[string]appStorePublishSpec{
	"appstore": {
		Ecosystem:      "appstore",
		RequiredOS:     "darwin",
		AllowedExts:    []string{".ipa", ".pkg"},
		CredEnvNames:   []string{"APP_STORE_CONNECT_API_KEY_ID", "APP_STORE_CONNECT_ISSUER_ID"},
		RequiredBinary: "xcrun",
	},
	"testflight": {
		Ecosystem:      "testflight",
		RequiredOS:     "darwin",
		AllowedExts:    []string{".ipa"},
		CredEnvNames:   []string{"APP_STORE_CONNECT_API_KEY_ID", "APP_STORE_CONNECT_ISSUER_ID"},
		RequiredBinary: "xcrun",
	},
	"macos_notarize": {
		Ecosystem:      "macos_notarize",
		RequiredOS:     "darwin",
		AllowedExts:    []string{".dmg", ".pkg", ".zip"},
		CredEnvNames:   []string{"APPLE_NOTARY_KEYCHAIN_PROFILE"},
		RequiredBinary: "xcrun",
	},
	"google_play": {
		Ecosystem:      "google_play",
		RequiredOS:     "",
		AllowedExts:    []string{".aab", ".apk"},
		CredEnvNames:   []string{"GOOGLE_PLAY_SERVICE_ACCOUNT_JSON"},
		RequiredBinary: "bundletool",
		AllowedTracks:  []string{"internal", "alpha", "beta", "production"},
	},
	"msstore": {
		Ecosystem:      "msstore",
		RequiredOS:     "windows",
		AllowedExts:    []string{".msix", ".msixbundle", ".appx", ".appxbundle"},
		CredEnvNames:   []string{"MSSTORE_TENANT_ID", "MSSTORE_CLIENT_ID", "MSSTORE_CLIENT_SECRET"},
		RequiredBinary: "msstore",
	},
	"winget": {
		Ecosystem:      "winget",
		RequiredOS:     "windows",
		AllowedExts:    []string{".yaml", ".yml", ".msix", ".msi", ".exe"},
		CredEnvNames:   []string{"WINGET_GITHUB_TOKEN"},
		RequiredBinary: "wingetcreate",
	},
	"homebrew": {
		Ecosystem:      "homebrew",
		RequiredOS:     "",
		AllowedExts:    []string{".rb", ".tar.gz", ".zip"},
		CredEnvNames:   []string{"HOMEBREW_GITHUB_API_TOKEN"},
		RequiredBinary: "",
	},
}

func isAppStoreEcosystem(ecosystem string) bool {
	_, ok := appStorePublishSpecs[ecosystem]
	return ok
}

func hasAllowedArtifactExtension(cleanPath string, allowedExts []string) bool {
	lower := strings.ToLower(cleanPath)
	for _, ext := range allowedExts {
		if strings.HasSuffix(lower, ext) {
			return true
		}
	}
	return false
}

func validateAppArtifactPath(wsRoot, rawPath string, allowedExts []string) (string, string, int64, error) {
	trimmed := strings.TrimSpace(rawPath)
	if trimmed == "" {
		return "", "", 0, errors.New("artifact_path is required for OS/App Store ecosystems")
	}
	if strings.HasPrefix(trimmed, "-") || strings.ContainsAny(trimmed, "\x00\r\n") {
		return "", "", 0, fmt.Errorf("invalid artifact_path %q", rawPath)
	}
	clean, err := workspace.ValidateRelPath(trimmed, false)
	if err != nil {
		return "", "", 0, err
	}
	if workspace.IsSensitivePath(clean) {
		return "", "", 0, fmt.Errorf("artifact_path %q points to a blocked sensitive path", clean)
	}
	if !hasAllowedArtifactExtension(clean, allowedExts) {
		return "", "", 0, fmt.Errorf("artifact_path %q has unsupported extension (allowed: %s)", clean, strings.Join(allowedExts, ", "))
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return "", "", 0, err
	}
	defer func() { _ = root.Close() }()
	if symErr := workspace.CheckNoSymlinkPrefix(root, clean); symErr != nil {
		return "", "", 0, symErr
	}
	st, err := root.Lstat(clean)
	if err != nil {
		return "", "", 0, fmt.Errorf("artifact_path %q not found in workspace: %w", clean, err)
	}
	if !st.Mode().IsRegular() {
		return "", "", 0, fmt.Errorf("artifact_path %q must be a regular file (got mode %s)", clean, st.Mode())
	}
	f, err := root.Open(clean)
	if err != nil {
		return "", "", 0, fmt.Errorf("open artifact_path %q: %w", clean, err)
	}
	defer func() { _ = f.Close() }()
	hasher := sha256.New()
	written, err := io.Copy(hasher, f)
	if err != nil {
		return "", "", 0, fmt.Errorf("hash artifact_path %q: %w", clean, err)
	}
	return clean, hex.EncodeToString(hasher.Sum(nil)), written, nil
}

func validateHomebrewArtifact(wsRoot, cleanArtifact string) error {
	lower := strings.ToLower(cleanArtifact)
	if strings.HasSuffix(lower, ".rb") {
		raw, err := workspace.ReadFileRoot(wsRoot, cleanArtifact, maxProbeFileBytes)
		if err != nil {
			return fmt.Errorf("read formula %q: %w", cleanArtifact, err)
		}
		if bytes.IndexByte(raw, 0) >= 0 {
			return fmt.Errorf("formula %q contains NUL bytes", cleanArtifact)
		}
		text := string(raw)
		if !strings.Contains(text, "< Formula") {
			return fmt.Errorf("formula %q is missing 'class <Name> < Formula' declaration", cleanArtifact)
		}
		if !strings.Contains(text, "url ") || !strings.Contains(text, "sha256 ") {
			return fmt.Errorf("formula %q must declare both 'url' and 'sha256' stanzas", cleanArtifact)
		}
		return nil
	}
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(cleanArtifact)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	var magic [4]byte
	n, _ := io.ReadFull(f, magic[:])
	if strings.HasSuffix(lower, ".tar.gz") {
		if n < 2 || magic[0] != 0x1f || magic[1] != 0x8b {
			return fmt.Errorf("archive %q does not have a valid gzip header", cleanArtifact)
		}
	} else if strings.HasSuffix(lower, ".zip") {
		if n < 4 || magic[0] != 'P' || magic[1] != 'K' {
			return fmt.Errorf("archive %q does not have a valid zip header", cleanArtifact)
		}
	}
	return nil
}

func buildAppStoreDryRunArgv(spec appStorePublishSpec, cleanArtifact, platform string) ([]string, error) {
	switch spec.Ecosystem {
	case "appstore", "testflight":
		appleType := "ios"
		if platform == "macos" || strings.HasSuffix(strings.ToLower(cleanArtifact), ".pkg") {
			appleType = "osx"
		}
		return []string{"xcrun", "altool", "--validate-app", "-f", cleanArtifact, "-t", appleType}, nil
	case "macos_notarize":
		return []string{"codesign", "--verify", "--deep", "--strict", cleanArtifact}, nil
	case "google_play":
		if strings.HasSuffix(strings.ToLower(cleanArtifact), ".aab") {
			return []string{"bundletool", "validate", "--bundle=" + cleanArtifact}, nil
		}
		return []string{"apksigner", "verify", cleanArtifact}, nil
	case "msstore":
		return []string{"msstore", "info"}, nil
	case "winget":
		return []string{"wingetcreate", "validate", cleanArtifact}, nil
	default:
		return nil, fmt.Errorf("no dry_run command configured for ecosystem %q", spec.Ecosystem)
	}
}

func buildAppStoreStage2Argv(spec appStorePublishSpec, cleanArtifact, platform, version, track string) ([]string, error) {
	switch spec.Ecosystem {
	case "appstore", "testflight":
		appleType := "ios"
		if platform == "macos" || strings.HasSuffix(strings.ToLower(cleanArtifact), ".pkg") {
			appleType = "osx"
		}
		argv := []string{"xcrun", "altool", "--upload-app", "-f", cleanArtifact, "-t", appleType}
		if keyID := lookupEnvTrim("APP_STORE_CONNECT_API_KEY_ID"); keyID != "" {
			argv = append(argv, "--apiKey", keyID)
		}
		if issuerID := lookupEnvTrim("APP_STORE_CONNECT_ISSUER_ID"); issuerID != "" {
			argv = append(argv, "--apiIssuer", issuerID)
		}
		return argv, nil
	case "macos_notarize":
		profile := lookupEnvTrim("APPLE_NOTARY_KEYCHAIN_PROFILE")
		return []string{"xcrun", "notarytool", "submit", cleanArtifact, "--keychain-profile", profile, "--wait"}, nil
	case "msstore":
		return []string{"msstore", "publish", cleanArtifact}, nil
	case "winget":
		argv := []string{"wingetcreate", "submit", cleanArtifact}
		if version != "" {
			argv = append(argv, "--version", version)
		}
		return argv, nil
	case "google_play":
		return nil, fmt.Errorf("google_play automated upload requires a configured Play Publishing host action or Fastlane supply; track=%q artifact=%q verified via preflight/dry_run", track, cleanArtifact)
	case "homebrew":
		return nil, fmt.Errorf("homebrew tap release requires committing the formula and submitting a PR to the tap repository; artifact=%q verified via preflight/dry_run", cleanArtifact)
	default:
		return nil, fmt.Errorf("no publish command configured for ecosystem %q", spec.Ecosystem)
	}
}

func (e *Executor) execAppStorePackagePublish(
	ctx, pubCtx context.Context,
	ws workspace.Workspace,
	args map[string]any,
	ceiling workspace.PermissionMode,
	releaseLock func(),
	wsRoot, wdID, ecosystem, action, version, artifactPath, platform, track string,
	out map[string]any,
) CallResult {
	spec := appStorePublishSpecs[ecosystem]
	if err := validateCrossPlatformParams(platform, "", ""); err != nil {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
	}
	if track != "" && len(spec.AllowedTracks) > 0 && !slices.Contains(spec.AllowedTracks, track) {
		return errorResultWithCode(toolspec.ErrCodeInvalidParams, "unsupported track %q for %s (expected one of: %s)", track, ecosystem, strings.Join(spec.AllowedTracks, ", "))
	}

	out["host_os"] = runtime.GOOS
	out["required_os"] = spec.RequiredOS
	if wdID != "" {
		out["workdir_id"] = wdID
	}
	if platform != "" {
		out["platform"] = platform
	}
	if track != "" {
		out["track"] = track
	}

	if spec.RequiredOS != "" && runtime.GOOS != spec.RequiredOS {
		return errorResultWithCode(
			toolspec.ErrCodePreflightFailed,
			"package_publish(%s) requires a %s host agent (current host is %s); route to a matching agent via list_agents(label_selector=\"graft.somlab.top/os=%s\")",
			ecosystem, spec.RequiredOS, runtime.GOOS, spec.RequiredOS,
		)
	}

	cleanArtifact, digest, sizeBytes, aErr := validateAppArtifactPath(wsRoot, artifactPath, spec.AllowedExts)
	if aErr != nil {
		return errorResultWithCode(toolspec.ErrCodePreflightFailed, "package_publish(%s) artifact check failed: %s", ecosystem, aErr.Error())
	}
	out["artifact_path"] = cleanArtifact
	out["artifact_sha256"] = digest
	out["artifact_bytes"] = sizeBytes

	porcelain, _, gErr := runSafeHostGit(pubCtx, wsRoot, "status", "--porcelain")
	dirty := gErr == nil && strings.TrimSpace(porcelain) != ""
	out["git_clean"] = !dirty
	if action == "publish" && dirty {
		return errorResultWithCode(toolspec.ErrCodePreflightFailed, "refusing to publish %s artifact from a dirty working tree; commit or stash changes first", ecosystem)
	}

	missingCreds := make([]string, 0, len(spec.CredEnvNames))
	var credSecrets []string
	var extraEnv []string
	for _, envName := range spec.CredEnvNames {
		val := lookupEnvTrim(envName)
		if val == "" {
			missingCreds = append(missingCreds, envName)
		} else {
			credSecrets = append(credSecrets, val)
			extraEnv = append(extraEnv, envName+"="+val)
		}
	}
	binAvailable := true
	if spec.RequiredBinary != "" {
		_, binErr := exec.LookPath(spec.RequiredBinary)
		binAvailable = binErr == nil
	}

	out["host_credential_envs"] = spec.CredEnvNames
	out["host_credential_configured"] = len(missingCreds) == 0
	out["required_binary"] = spec.RequiredBinary
	out["required_binary_available"] = binAvailable

	if action == "preflight" {
		out["ready"] = !dirty && len(missingCreds) == 0 && binAvailable
		if len(missingCreds) > 0 {
			out["missing_credential_envs"] = missingCreds
		}
		return jsonResultWithTelemetry(out, toolspec.CallTelemetry{
			Action: "package_publish_preflight",
			Engine: ecosystem,
		})
	}

	if action == "dry_run" {
		if ecosystem == "homebrew" {
			if hErr := validateHomebrewArtifact(wsRoot, cleanArtifact); hErr != nil {
				return errorResultWithCode(toolspec.ErrCodePreflightFailed, "package_publish(homebrew, dry_run) validation failed: %s", hErr.Error())
			}
			out["validation_mode"] = "pure_go_static"
			out["ok"] = true
			return jsonResultWithTelemetry(out, toolspec.CallTelemetry{
				Action: "package_publish_dry_run",
				Engine: ecosystem,
			})
		}
		dryArgv, err := buildAppStoreDryRunArgv(spec, cleanArtifact, platform)
		if err != nil {
			return errorResultWithCode(toolspec.ErrCodeInvalidParams, "%s", err.Error())
		}
		out["dry_run_argv"] = dryArgv
		if _, lookErr := exec.LookPath(dryArgv[0]); lookErr != nil {
			out["verified_binary_missing"] = dryArgv[0]
			out["ok"] = false
			return errorResultWithCode(toolspec.ErrCodePreflightFailed, "package_publish(%s, dry_run) requires host tool %q which is not installed on %s", ecosystem, dryArgv[0], runtime.GOOS)
		}
		if ecosystem == "google_play" {
			releaseLock()
			return e.execCategorizedArgv(ctx, ws, args, ceiling, dryArgv, CategoryCheck, "package_publish_dry_run", true)
		}
		cfgSnap := e.cfgSnapshot()
		if len(cfgSnap.AllowedCommands) > 0 {
			if allowErr := validateExplicitAllowedCommand(dryArgv, cfgSnap.AllowedCommands); allowErr != nil {
				return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "package_publish(%s, dry_run) blocked by allowed_commands: %s", ecosystem, allowErr.Error())
			}
		}
		cmd := exec.CommandContext(pubCtx, dryArgv[0], dryArgv[1:]...)
		workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
		cmd.Dir = wsRoot
		cmd.Env = cleanPublishEnv(ecosystem, nil)
		stdout := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
		stderr := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
		cmd.Stdout = stdout
		cmd.Stderr = stderr
		runErr := cmd.Run()
		out["stdout"] = strings.TrimSpace(stdout.String())
		out["stderr"] = strings.TrimSpace(stderr.String())
		if runErr != nil {
			out["error"] = runErr.Error()
			res := jsonResultWithTelemetry(out, toolspec.CallTelemetry{
				ErrorCode: toolspec.ErrCodePreflightFailed,
				Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodePreflightFailed),
				Action:    "package_publish_dry_run",
				Engine:    ecosystem,
			})
			res.IsError = true
			return res
		}
		out["ok"] = true
		return jsonResultWithTelemetry(out, toolspec.CallTelemetry{
			Action: "package_publish_dry_run",
			Engine: ecosystem,
		})
	}

	// action == "publish" (Tier C confirmed, clean git tree, host-isolated credentials)
	if len(missingCreds) > 0 {
		return errorResultWithCode(toolspec.ErrCodePublishDenied, "host credentials %s are not configured for %s publish (R-GOV-03: refusing unauthenticated publish)", strings.Join(missingCreds, ", "), ecosystem)
	}
	stage2Argv, err := buildAppStoreStage2Argv(spec, cleanArtifact, platform, version, track)
	if err != nil {
		return errorResultWithCode(toolspec.ErrCodePublishDenied, "%s", err.Error())
	}
	if _, lookErr := exec.LookPath(stage2Argv[0]); lookErr != nil {
		return errorResultWithCode(toolspec.ErrCodePreflightFailed, "package_publish(%s, publish) requires host tool %q which is not installed on %s", ecosystem, stage2Argv[0], runtime.GOOS)
	}
	cfgSnap := e.cfgSnapshot()
	if len(cfgSnap.AllowedCommands) > 0 {
		if allowErr := validateExplicitAllowedCommand(stage2Argv, cfgSnap.AllowedCommands); allowErr != nil {
			return errorResultWithCode(toolspec.ErrCodeCmdAllowlist, "package_publish(%s) blocked by allowed_commands: %s", ecosystem, allowErr.Error())
		}
	}

	cmd := exec.CommandContext(pubCtx, stage2Argv[0], stage2Argv[1:]...)
	workspace.ConfigureCommandCancellation(cmd, 3*time.Second)
	cmd.Dir = wsRoot
	cmd.Env = cleanPublishEnv(ecosystem, extraEnv)
	stdout := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
	stderr := &gitx.CappedBuffer{Limit: maxGitManageOutputSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()

	scrubAll := func(s string) string {
		for _, sec := range credSecrets {
			s = scrubSecretOutput(s, sec)
		}
		return s
	}
	out["argv"] = stage2Argv
	out["stdout"] = scrubAll(strings.TrimSpace(stdout.String()))
	out["stderr"] = scrubAll(strings.TrimSpace(stderr.String()))
	if runErr != nil {
		if errors.Is(pubCtx.Err(), context.DeadlineExceeded) {
			return errorResultWithCode(toolspec.ErrCodeCmdTimeout, "package_publish(%s, publish) timed out", ecosystem)
		}
		out["error"] = scrubAll(runErr.Error())
		res := jsonResultWithTelemetry(out, toolspec.CallTelemetry{
			ErrorCode: toolspec.ErrCodePublishDenied,
			Outcome:   toolspec.OutcomeForErrorCode(toolspec.ErrCodePublishDenied),
			Action:    "package_publish_publish",
			Engine:    ecosystem,
		})
		res.IsError = true
		return res
	}
	out["ok"] = true
	return jsonResultWithTelemetry(out, toolspec.CallTelemetry{
		Action: "package_publish_publish",
		Engine: ecosystem,
	})
}
