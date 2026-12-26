package agent

import (
	"context"
	"maps"
	"net"
	"os"
	"os/exec"
	"runtime"

	"github.com/dervgen/graft-common/nodelabels"
	"github.com/dervgen/graft-common/protocol"
	"github.com/dervgen/solum/pal/browser"
	"github.com/dervgen/solum/pal/cow"
	"github.com/dervgen/solum/pal/ipc"
	"github.com/dervgen/solum/pal/proc"
	"github.com/dervgen/solum/pal/sysinfo"
)

// ListenLocalSocket delegates OS peer-credential-hardened IPC listening to solum/pal/ipc.
func ListenLocalSocket(sockPath string) (net.Listener, error) {
	return ipc.ListenLocalSocket(sockPath)
}

// ValidateBrowserURL delegates browser URL safety checks to solum/pal/browser.
func ValidateBrowserURL(rawURL string) (string, error) {
	return browser.ValidateBrowserURL(rawURL)
}

// OpenBrowser delegates OS browser launch to solum/pal/browser.
func OpenBrowser(rawURL string) error {
	return browser.OpenBrowser(rawURL)
}

func cloneFileReflink(srcPath, dstPath string, mode os.FileMode) error {
	return cow.CloneFileReflink(srcPath, dstPath, mode)
}

func probeBwrapOverlay(sandboxRoot string) (bool, string) {
	return cow.ProbeBwrapOverlay(sandboxRoot)
}

func configureWorkerCmd(cmd *exec.Cmd) {
	proc.ConfigureWorkerCmd(cmd)
}

func attachWorkerJob(cmd *exec.Cmd) func() {
	return proc.AttachWorkerJob(cmd)
}

// HardwareCache wraps solum/pal/sysinfo.HardwareCache returning protocol.HardwareSummary.
type HardwareCache struct {
	inner *sysinfo.HardwareCache
}

// NewHardwareCache returns a HardwareCache backed by solum/pal/sysinfo.
func NewHardwareCache() *HardwareCache {
	return &HardwareCache{inner: sysinfo.NewHardwareCache()}
}

// Get returns a cloned protocol.HardwareSummary using the cached host probe.
func (c *HardwareCache) Get(ctx context.Context) *protocol.HardwareSummary {
	if c == nil || c.inner == nil {
		return ProbeHardware(ctx)
	}
	return toProtocolHardware(c.inner.Get(ctx))
}

// ProbeHardware delegates host CPU/RAM/GPU probing to solum/pal/sysinfo.
func ProbeHardware(ctx context.Context) *protocol.HardwareSummary {
	return toProtocolHardware(sysinfo.ProbeHardware(ctx))
}

func toProtocolHardware(hw *sysinfo.HardwareSummary) *protocol.HardwareSummary {
	if hw == nil {
		return nil
	}
	return &protocol.HardwareSummary{
		CPUCores:  hw.CPUCores,
		MemoryGB:  hw.MemoryGB,
		GPU:       hw.GPU,
		GPUVendor: hw.GPUVendor,
		GPUModel:  hw.GPUModel,
		VRAMMB:    hw.VRAMMB,
	}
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
