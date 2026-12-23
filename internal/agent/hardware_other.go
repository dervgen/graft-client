//go:build !linux && !darwin && !windows

package agent

import "context"

func probeTotalMemoryGB(_ context.Context) int {
	return 0
}

func probeGPU(_ context.Context) (bool, string, string, int) {
	return false, "", "", 0
}
