//go:build unix

package agent

import "github.com/dervgen/graft-common/diskfree"

func sandboxDiskFreeBytes(path string) (uint64, error) {
	return diskfree.AvailableBytes(path)
}
