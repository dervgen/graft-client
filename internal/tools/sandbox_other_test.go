//go:build !linux

package tools

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRunSandboxedCommand_NonLinuxRemoteHTTPSRequiresOnlyUnsafeNoSandbox(t *testing.T) {
	wsRoot := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	argv := []string{"go", "version"}
	if runtime.GOOS == "windows" {
		argv = []string{"cmd", "/c", "echo", "graft-remote-https-ok"}
	}

	// 1. Fail-closed when UnsafeNoSandbox is false (even on loopback).
	if _, err := runSandboxedCommand(ctx, ExecutorConfig{
		UnsafeNoSandbox:  false,
		IsLoopbackListen: true,
	}, wsRoot, "", nil, argv, nil); err == nil || !strings.Contains(err.Error(), "allow_unsandboxed_exec=true") {
		t.Fatalf("expected fail-closed error when UnsafeNoSandbox=false, got: %v", err)
	}

	// 2. Succeeds against a remote HTTPS graft-console (IsLoopbackListen=false) when UnsafeNoSandbox=true.
	res, err := runSandboxedCommand(ctx, ExecutorConfig{
		UnsafeNoSandbox:  true,
		IsLoopbackListen: false,
	}, wsRoot, "", nil, argv, nil)
	if err != nil {
		t.Fatalf("expected non-Linux execution with UnsafeNoSandbox=true and IsLoopbackListen=false to succeed, got: %v", err)
	}
	if res.ExitCode != 0 {
		t.Fatalf("unexpected non-zero exit code %d: %s", res.ExitCode, res.Output)
	}

	// 3. Multi-repo roDeps remain fail-closed outside Linux bwrap.
	if _, err := runSandboxedCommand(ctx, ExecutorConfig{
		UnsafeNoSandbox:  true,
		IsLoopbackListen: false,
	}, wsRoot, "", []ReadOnlyDepMount{{MountName: "dep", HostRoot: wsRoot}}, argv, nil); err == nil || !strings.Contains(err.Error(), "Linux bwrap") {
		t.Fatalf("expected multi-repo mount rejection on !linux, got: %v", err)
	}
}

func TestUnsafeNonLinuxLocalEnv_PreservesSDKVarsAndStripsSecrets(t *testing.T) {
	t.Setenv("APPDATA", "/fake/appdata")
	t.Setenv("LOCALAPPDATA", "/fake/localappdata")
	t.Setenv("DEVELOPER_DIR", "/Applications/Xcode.app/Contents/Developer")
	t.Setenv("ANDROID_HOME", "/fake/android-sdk")
	t.Setenv("FLUTTER_ROOT", "/fake/flutter")
	t.Setenv("DOTNET_ROOT", "/fake/dotnet")
	t.Setenv("CGO_ENABLED", "1")
	t.Setenv("GITHUB_TOKEN", "FAKE_SENTINEL_GH_SECRET")
	t.Setenv("NPM_TOKEN", "FAKE_SENTINEL_NPM_SECRET")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "FAKE_SENTINEL_AWS_SECRET")
	t.Setenv("GRAFT_AGENT_TOKEN", "FAKE_SENTINEL_GRAFT_SECRET")

	env := unsafeLocalEnv("/custom/gomodcache")
	envMap := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			envMap[k] = v
		}
	}

	for wantKey, wantVal := range map[string]string{
		"APPDATA":       "/fake/appdata",
		"LOCALAPPDATA":  "/fake/localappdata",
		"DEVELOPER_DIR": "/Applications/Xcode.app/Contents/Developer",
		"ANDROID_HOME":  "/fake/android-sdk",
		"FLUTTER_ROOT":  "/fake/flutter",
		"DOTNET_ROOT":   "/fake/dotnet",
		"CGO_ENABLED":   "1",
		"GOMODCACHE":    "/custom/gomodcache",
		"GOPROXY":       "off",
	} {
		if got := envMap[wantKey]; got != wantVal {
			t.Fatalf("env[%s] = %q, want %q", wantKey, got, wantVal)
		}
	}

	for _, secretKey := range []string{"GITHUB_TOKEN", "NPM_TOKEN", "AWS_SECRET_ACCESS_KEY", "GRAFT_AGENT_TOKEN"} {
		if got, exists := envMap[secretKey]; exists {
			t.Fatalf("secret env %s leaked into unsafeLocalEnv (%q)", secretKey, got)
		}
	}
}
