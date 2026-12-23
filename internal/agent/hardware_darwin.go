//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
)

func probeTotalMemoryGB(ctx context.Context) int {
	out, err := exec.CommandContext(ctx, "sysctl", "-n", "hw.memsize").Output()
	if err != nil {
		return 0
	}
	bytes, err := strconv.ParseUint(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return 0
	}
	return int(bytes / (1024 * 1024 * 1024))
}

func probeGPU(ctx context.Context) (bool, string, string, int) {
	if runtime.GOARCH == "arm64" {
		model := "apple-silicon"
		if out, err := exec.CommandContext(ctx, "sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
			if s := strings.TrimSpace(string(out)); s != "" {
				model = s
			}
		}
		return true, "apple", model, 0
	}
	return probeNvidiaSMI(ctx)
}
