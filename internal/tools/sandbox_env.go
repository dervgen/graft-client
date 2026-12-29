package tools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// nonLinuxAllowedEnvKeys enumerates safe OS and platform-SDK environment variables
// preserved for trusted non-Linux (macOS / Windows) command execution while excluding
// credentials, tokens, and cloud secrets (RFC-0035, PLAN-0048 f_5b1e9ff2 / f_8e8f9a9c).
var nonLinuxAllowedEnvKeys = []string{
	"PATH",
	"PATHEXT",
	"SystemRoot",
	"WINDIR",
	"COMSPEC",
	"USERPROFILE",
	"HOME",
	"TMP",
	"TEMP",
	"TMPDIR",
	"APPDATA",
	"LOCALAPPDATA",
	"PROGRAMDATA",
	"ProgramFiles",
	"ProgramFiles(x86)",
	"XDG_CACHE_HOME",
	"XDG_CONFIG_HOME",
	"GOCACHE",
	"GOMODCACHE",
	"CGO_ENABLED",
	"DEVELOPER_DIR",
	"SDKROOT",
	"ANDROID_HOME",
	"ANDROID_SDK_ROOT",
	"JAVA_HOME",
	"FLUTTER_ROOT",
	"PUB_CACHE",
	"DOTNET_ROOT",
	"CARGO_HOME",
	"RUSTUP_HOME",
	"PNPM_HOME",
	"COREPACK_HOME",
	"npm_config_store_dir",
	"VCPKG_ROOT",
	"MSBuildSDKsPath",
	"VSINSTALLDIR",
}

// unsafeLocalEnv constructs a scrubbed, allowlist-filtered environment for local
// (non-bwrap) command execution across Linux and non-Linux hosts.
func unsafeLocalEnv(gomodCacheDir string) []string {
	if runtime.GOOS == "linux" {
		return unsafeLinuxLocalEnv(gomodCacheDir)
	}
	return unsafeNonLinuxLocalEnv(gomodCacheDir)
}

func unsafeLinuxLocalEnv(gomodCacheDir string) []string {
	env := make([]string, 0, 16)
	hasPath := false
	hasHome := false
	hasGoCache := false
	hasXDG := false
	for _, key := range []string{"PATH", "HOME", "TMPDIR", "XDG_CACHE_HOME", "GOCACHE", "GOMODCACHE"} {
		val, ok := os.LookupEnv(key)
		if !ok || val == "" {
			continue
		}
		if key == "GOMODCACHE" && strings.TrimSpace(gomodCacheDir) != "" {
			continue
		}
		switch key {
		case "PATH":
			hasPath = true
		case "HOME":
			hasHome = true
		case "GOCACHE":
			hasGoCache = true
		case "XDG_CACHE_HOME":
			hasXDG = true
		}
		env = append(env, key+"="+val)
	}
	if !hasPath {
		env = append(env, "PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin")
	}
	if !hasHome {
		env = append(env, "HOME="+os.TempDir())
	}
	if !hasGoCache && !hasXDG && !hasHome {
		env = append(env, "GOCACHE="+filepath.Join(os.TempDir(), "graft-gocache"))
	}
	env = append(env,
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=true",
		"PYTHONDONTWRITEBYTECODE=1",
		"GOPROXY=off",
		"CGO_ENABLED=0",
	)
	if trimmed := strings.TrimSpace(gomodCacheDir); trimmed != "" {
		env = append(env, "GOMODCACHE="+trimmed)
	}
	return env
}

func unsafeNonLinuxLocalEnv(gomodCacheDir string) []string {
	env := make([]string, 0, len(nonLinuxAllowedEnvKeys)+8)
	hasCGO := false
	for _, key := range nonLinuxAllowedEnvKeys {
		val, ok := os.LookupEnv(key)
		if !ok || val == "" {
			continue
		}
		if key == "GOMODCACHE" && strings.TrimSpace(gomodCacheDir) != "" {
			continue
		}
		if key == "CGO_ENABLED" {
			hasCGO = true
		}
		env = append(env, key+"="+val)
	}
	env = append(env,
		"NO_COLOR=1",
		"TERM=dumb",
		"CI=true",
		"PYTHONDONTWRITEBYTECODE=1",
		"GOPROXY=off",
	)
	if !hasCGO {
		env = append(env, "CGO_ENABLED=0")
	}
	if trimmed := strings.TrimSpace(gomodCacheDir); trimmed != "" {
		env = append(env, "GOMODCACHE="+trimmed)
	}
	return env
}
