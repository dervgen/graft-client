package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"runtime"
	"strings"
)

// DefaultLocalSocketPath returns the per-DataDir Unix domain socket or Windows named pipe path.
func DefaultLocalSocketPath(cfg Config) string {
	dataDir := strings.TrimSpace(cfg.DataDir)
	if dataDir == "" {
		dataDir = DefaultDataDir()
	}
	if runtime.GOOS == "windows" {
		sum := sha256.Sum256([]byte(strings.ToLower(filepath.Clean(dataDir))))
		return `\\.\pipe\graft-agent-` + hex.EncodeToString(sum[:8])
	}
	return filepath.Join(dataDir, "state", "graft-agent.sock")
}
