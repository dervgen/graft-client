package agent

import (
	"fmt"
	"path"
	"slices"
	"strings"
)

func escapeSBPLString(p string) string {
	norm := strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	cleaned := path.Clean(norm)
	cleaned = strings.ReplaceAll(cleaned, `\`, `\\`)
	cleaned = strings.ReplaceAll(cleaned, `"`, `\"`)
	return cleaned
}

// BuildMacOSSeatbeltProfile emits a strict deny-default SBPL profile for sandbox-exec:
// blocks all network traffic, restricts RW strictly to workspaceRoot + tmpDir, and
// denies reads of sensitive user credential directories.
func BuildMacOSSeatbeltProfile(workspaceRoot, tmpDir, homeDir string) string {
	ws := escapeSBPLString(workspaceRoot)
	tmp := escapeSBPLString(tmpDir)
	home := escapeSBPLString(homeDir)

	var b strings.Builder
	b.WriteString("(version 1)\n")
	b.WriteString("(deny default)\n")
	b.WriteString("(deny network*)\n")
	b.WriteString("(allow process-exec process-fork signal (target self) sysctl-read)\n")
	b.WriteString("(allow file-read-metadata)\n")
	for _, ro := range []string{"/usr", "/bin", "/sbin", "/System", "/Library", "/opt/homebrew", "/private/etc", "/dev"} {
		fmt.Fprintf(&b, "(allow file-read* (subpath \"%s\"))\n", ro)
	}
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath \"%s\"))\n", ws)
	fmt.Fprintf(&b, "(allow file-read* file-write* (subpath \"%s\"))\n", tmp)
	if home != "" {
		for _, secretSub := range []string{".ssh", ".aws", ".gnupg", ".kube", ".docker", "Library/Keychains"} {
			fmt.Fprintf(&b, "(deny file-read* (subpath \"%s/%s\"))\n", home, secretSub)
		}
	}
	return b.String()
}

var allowedWindowsEnvKeys = []string{
	"PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC",
	"SYSTEMDRIVE", "TEMP", "TMP", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
}

// SanitizedWindowsEnv constructs a minimal child environment block stripping
// inherited tokens, PATs, cloud credentials, and user profile secrets.
func SanitizedWindowsEnv(base []string, workspaceRoot, tmpDir string) []string {
	out := make([]string, 0, len(allowedWindowsEnvKeys)+4)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(strings.TrimSpace(k))
		if upper == "TEMP" || upper == "TMP" {
			continue
		}
		if slices.Contains(allowedWindowsEnvKeys, upper) {
			out = append(out, kv)
		}
	}
	if tmpDir != "" {
		out = append(out, "TEMP="+tmpDir, "TMP="+tmpDir)
	}
	if workspaceRoot != "" {
		out = append(out, "GRAFT_WORKSPACE="+workspaceRoot)
	}
	out = append(out, "GOPROXY=off", "npm_config_offline=true", "PIP_NO_INDEX=1", "CARGO_NET_OFFLINE=true")
	return out
}
