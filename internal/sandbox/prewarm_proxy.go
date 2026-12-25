package sandbox

import (
	"context"

	"github.com/dervgen/solum/sandbox/prewarm"
)

const (
	// PrewarmDirectNetEnv is the runtime opt-out knob disabling --unshare-net + UDS SSRF proxy isolation.
	PrewarmDirectNetEnv = prewarm.PrewarmDirectNetEnv
	// ContainerProxySocketPath is the fixed in-sandbox mount path for the host SSRF proxy socket.
	ContainerProxySocketPath = prewarm.ContainerProxySocketPath
	// ContainerNetBridgePath is the fixed in-sandbox read-only mount path for the netbridge binary.
	ContainerNetBridgePath = prewarm.ContainerNetBridgePath
)

// SSRFProxyOptions aliases solum/sandbox/prewarm.SSRFProxyOptions.
type SSRFProxyOptions = prewarm.SSRFProxyOptions

// SSRFProxy aliases solum/sandbox/prewarm.SSRFProxy.
type SSRFProxy = prewarm.SSRFProxy

// PrewarmDirectNetEnabled delegates to solum/sandbox/prewarm.DirectNetEnabled.
func PrewarmDirectNetEnabled(cfgFlag bool) bool {
	return prewarm.DirectNetEnabled(cfgFlag)
}

// StartSSRFProxy delegates to solum/sandbox/prewarm.StartSSRFProxy.
func StartSSRFProxy(ctx context.Context, sockPath string, opts SSRFProxyOptions) (*SSRFProxy, error) {
	return prewarm.StartSSRFProxy(ctx, sockPath, opts)
}

// RunLocalTCPToUDSBridge delegates to solum/sandbox/prewarm.RunLocalTCPToUDSBridge.
func RunLocalTCPToUDSBridge(ctx context.Context, udsPath string, cmdArgv []string) error {
	return prewarm.RunLocalTCPToUDSBridge(ctx, udsPath, cmdArgv)
}
