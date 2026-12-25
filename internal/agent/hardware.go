package agent

import (
	"context"
	"maps"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/nodelabels"
)

const (
	defaultHardwareProbeTimeout = 3 * time.Second
	defaultHardwareCacheTTL     = 5 * time.Minute
)

// HardwareCache caches best-effort host hardware probe results with low-frequency refresh
// so periodic heartbeats never block on subprocess probes.
type HardwareCache struct {
	mu        sync.Mutex
	cached    *protocol.HardwareSummary
	fetchedAt time.Time
	ttl       time.Duration
	now       func() time.Time
	probeFn   func(context.Context) *protocol.HardwareSummary
}

// NewHardwareCache returns a HardwareCache with a 5-minute default refresh interval.
func NewHardwareCache() *HardwareCache {
	return &HardwareCache{
		ttl:     defaultHardwareCacheTTL,
		now:     func() time.Time { return time.Now().UTC() },
		probeFn: ProbeHardware,
	}
}

// Get returns a cloned HardwareSummary, refreshing only on initial call or after ttl expires.
func (c *HardwareCache) Get(ctx context.Context) *protocol.HardwareSummary {
	if c == nil {
		return ProbeHardware(ctx)
	}
	nowFn := c.now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	ttl := c.ttl
	if ttl <= 0 {
		ttl = defaultHardwareCacheTTL
	}
	c.mu.Lock()
	if c.cached != nil && nowFn().Sub(c.fetchedAt) < ttl {
		cp := *c.cached
		c.mu.Unlock()
		return &cp
	}
	probeFn := c.probeFn
	if probeFn == nil {
		probeFn = ProbeHardware
	}
	c.mu.Unlock()

	hw := probeFn(ctx)
	if hw == nil {
		return nil
	}
	c.mu.Lock()
	cp := *hw
	c.cached = &cp
	c.fetchedAt = nowFn()
	ret := *hw
	c.mu.Unlock()
	return &ret
}

// ProbeHardware collects non-sensitive host CPU, RAM, and GPU characteristics using
// zero-CGO stdlib primitives and bounded best-effort subprocess probes (3s timeout).
func ProbeHardware(ctx context.Context) *protocol.HardwareSummary {
	if ctx == nil {
		ctx = context.Background()
	}
	pCtx, cancel := context.WithTimeout(ctx, defaultHardwareProbeTimeout)
	defer cancel()

	hw := &protocol.HardwareSummary{
		CPUCores: runtime.NumCPU(),
		MemoryGB: probeTotalMemoryGB(pCtx),
	}
	gpu, vendor, model, vramMB := probeGPU(pCtx)
	hw.GPU = gpu
	if gpu {
		hw.GPUVendor = vendor
		hw.GPUModel = model
		hw.VRAMMB = vramMB
	}
	return hw
}

// probeNvidiaSMI runs nvidia-smi with a bounded context and returns the first detected GPU.
// Failures or timeouts silently degrade to (false, "", "", 0).
func probeNvidiaSMI(ctx context.Context) (bool, string, string, int) {
	if _, err := exec.LookPath("nvidia-smi"); err != nil {
		return false, "", "", 0
	}
	cmd := exec.CommandContext(ctx, "nvidia-smi",
		"--query-gpu=name,memory.total",
		"--format=csv,noheader,nounits",
	)
	out, err := cmd.Output()
	if err != nil {
		return false, "", "", 0
	}
	return parseNvidiaSMIOutput(string(out))
}

func parseNvidiaSMIOutput(raw string) (bool, string, string, int) {
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		name, vramStr, ok := strings.Cut(line, ",")
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		vramMB := 0
		if ok {
			vramStr = strings.TrimSpace(vramStr)
			if n, err := strconv.Atoi(vramStr); err == nil && n > 0 {
				vramMB = n
			}
		}
		return true, "nvidia", name, vramMB
	}
	return false, "", "", 0
}

func parseProcMeminfoGB(raw string) int {
	for _, line := range strings.Split(raw, "\n") {
		if !strings.HasPrefix(line, "MemTotal:") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return 0
		}
		kb, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			return 0
		}
		return int(kb / (1024 * 1024))
	}
	return 0
}

// EffectiveNodeLabels computes the combined effective labels for doctor/status output.
func EffectiveNodeLabels(cfg Config, tier protocol.SandboxTier, hw *protocol.HardwareSummary) map[string]string {
	var cpuCores, memGB int
	var gpu bool
	var gpuVendor, gpuModel string
	if hw != nil {
		cpuCores = hw.CPUCores
		memGB = hw.MemoryGB
		gpu = hw.GPU
		gpuVendor = hw.GPUVendor
		gpuModel = hw.GPUModel
	}
	sys := nodelabels.BuildHardwareLabels(runtime.GOOS, runtime.GOARCH, string(tier), cpuCores, memGB, gpu, gpuVendor, gpuModel)
	if hw == nil {
		delete(sys, nodelabels.KeyGPU)
	}
	return nodelabels.MergeEffectiveLabels(cfg.Labels, cfg.NodeLabels, sys)
}

func cloneStringMap(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	return maps.Clone(in)
}
