//go:build !unix

package remoterun

import "os"

func openArchiveFileNoFollow(dstPath string) (*os.File, error) {
	return os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
}

func openReadFileNoFollow(srcPath string) (*os.File, error) {
	return os.Open(srcPath)
}
