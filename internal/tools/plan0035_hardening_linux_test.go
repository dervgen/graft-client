//go:build linux

package tools

import (
	"context"
	"errors"
	"testing"

	"github.com/dervgen/graft-common/toolspec"
)

func TestBuildResourceLimitedBwrapCmd_DegradesWithWarning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	bwrapArgs := []string{"--", "true"}

	// 1. systemd-run available + user bus present -> no warning.
	cmd, warn := buildResourceLimitedBwrapCmd(ctx, 1<<30, "/usr/bin/bwrap", bwrapArgs, func(bin string) (string, error) {
		if bin == "systemd-run" {
			return "/usr/bin/systemd-run", nil
		}
		return "", errors.New("not found")
	}, func() bool { return true })
	if warn != nil || cmd.Path != "/usr/bin/systemd-run" {
		t.Fatalf("expected systemd-run without warning, got path=%s warn=%+v", cmd.Path, warn)
	}

	// 2. systemd-run unavailable + prlimit available -> prlimit fallback + medium warning.
	cmd, warn = buildResourceLimitedBwrapCmd(ctx, 1<<30, "/usr/bin/bwrap", bwrapArgs, func(bin string) (string, error) {
		if bin == "prlimit" {
			return "/usr/bin/prlimit", nil
		}
		return "", errors.New("not found")
	}, func() bool { return false })
	if warn == nil || warn.Code != toolspec.WarnResourceLimitDegraded || warn.Severity != "medium" || cmd.Path != "/usr/bin/prlimit" {
		t.Fatalf("expected prlimit fallback with W_RESOURCE_LIMIT_DEGRADED, got path=%s warn=%+v", cmd.Path, warn)
	}

	// 3. Neither available -> direct bwrap + high warning.
	cmd, warn = buildResourceLimitedBwrapCmd(ctx, 1<<30, "/usr/bin/bwrap", bwrapArgs, func(string) (string, error) {
		return "", errors.New("not found")
	}, func() bool { return false })
	if warn == nil || warn.Code != toolspec.WarnResourceLimitDegraded || warn.Severity != "high" || cmd.Path != "/usr/bin/bwrap" {
		t.Fatalf("expected direct bwrap with high W_RESOURCE_LIMIT_DEGRADED, got path=%s warn=%+v", cmd.Path, warn)
	}
}
