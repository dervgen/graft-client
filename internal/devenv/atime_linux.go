//go:build linux

package devenv

import (
	"io/fs"
	"syscall"
	"time"
)

// fileLastAccessTime returns max(mtime, atime) so actively read offline caches are not prematurely evicted by TTL.
func fileLastAccessTime(info fs.FileInfo) time.Time {
	mtime := info.ModTime().UTC()
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		atime := time.Unix(st.Atim.Sec, st.Atim.Nsec).UTC()
		if atime.After(mtime) {
			return atime
		}
	}
	return mtime
}
