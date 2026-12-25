//go:build unix

package agent

import "github.com/dervgen/solum/core/diskfree"

func sandboxDiskFreeBytes(path string) (uint64, error) {
	return diskfree.AvailableBytes(path)
}
