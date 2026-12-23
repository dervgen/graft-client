//go:build !linux

package agent

// probeBwrapOverlay reports native bwrap OverlayFS as unavailable on non-Linux hosts.
func probeBwrapOverlay(_ string) (bool, string) {
	return false, "native bwrap overlayfs requires Linux kernel >= 5.11"
}
