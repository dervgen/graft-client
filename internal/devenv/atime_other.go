//go:build !linux

package devenv

import (
	"io/fs"
	"time"
)

func fileLastAccessTime(info fs.FileInfo) time.Time {
	return info.ModTime().UTC()
}
