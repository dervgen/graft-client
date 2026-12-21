package agent

import (
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

var windowsReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true,
	"com5": true, "com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true,
	"lpt5": true, "lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

// ValidateWindowsSafePath rejects Windows-specific path escape, reserved device,
// ADS stream, trailing dot/space, UNC, and drive-letter vectors.
// Runs identically on all platforms so CI catches regressions anywhere.
func ValidateWindowsSafePath(rel string) error {
	if rel == "" {
		return errors.New("pathguard: empty path")
	}
	if strings.ContainsRune(rel, '\x00') {
		return errors.New("pathguard: path contains NUL byte")
	}
	if strings.HasPrefix(rel, `\\`) || strings.HasPrefix(rel, "//") {
		return errors.New("pathguard: UNC paths are forbidden")
	}
	if len(rel) >= 2 && ((rel[0] >= 'a' && rel[0] <= 'z') || (rel[0] >= 'A' && rel[0] <= 'Z')) && rel[1] == ':' {
		return errors.New("pathguard: drive-letter absolute paths are forbidden")
	}
	if strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, `\`) {
		return errors.New("pathguard: absolute paths are forbidden")
	}
	norm := strings.ReplaceAll(rel, `\`, "/")
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return errors.New("pathguard: parent traversal is forbidden")
		}
		if strings.ContainsRune(seg, ':') {
			return fmt.Errorf("pathguard: NTFS alternate data stream forbidden in %q", seg)
		}
		if strings.HasSuffix(seg, " ") || strings.HasSuffix(seg, ".") {
			return fmt.Errorf("pathguard: trailing dot or space forbidden in %q", seg)
		}
		base := strings.ToLower(seg)
		if dot := strings.IndexByte(base, '.'); dot >= 0 {
			base = base[:dot]
		}
		if windowsReservedNames[base] {
			return fmt.Errorf("pathguard: reserved Windows device name forbidden in %q", seg)
		}
	}
	return nil
}

// IsUnsafeWindowsShim reports whether an executable resolves to a shell-interpreted
// script shim (.cmd, .bat, .ps1, .vbs) that must not be spawned directly via cmd.exe.
func IsUnsafeWindowsShim(bin string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(bin)))
	switch ext {
	case ".cmd", ".bat", ".ps1", ".vbs", ".js", ".hta":
		return true
	default:
		return false
	}
}
