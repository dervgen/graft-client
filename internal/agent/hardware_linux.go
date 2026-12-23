//go:build linux

package agent

import (
	"context"
	"os"
)

func probeTotalMemoryGB(_ context.Context) int {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	return parseProcMeminfoGB(string(raw))
}

func probeGPU(ctx context.Context) (bool, string, string, int) {
	return probeNvidiaSMI(ctx)
}
