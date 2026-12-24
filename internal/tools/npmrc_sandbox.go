package tools

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
)

const maxSanitizedNpmrcBytes = 64 * 1024

var (
	sanitizedNpmrcDirOnce sync.Once
	sanitizedNpmrcDirPath string
	sanitizedNpmrcDirErr  error
)

// sanitizedNpmrcCacheDir returns an unpredictable per-process 0700 temp directory
// immune to shared /tmp squatting and symlink attacks.
func sanitizedNpmrcCacheDir() (string, error) {
	sanitizedNpmrcDirOnce.Do(func() {
		sanitizedNpmrcDirPath, sanitizedNpmrcDirErr = os.MkdirTemp("", "graft-sanitized-npmrc-*")
	})
	return sanitizedNpmrcDirPath, sanitizedNpmrcDirErr
}

// safeNpmrcKeys mirrors graft-common/workspace.SanitizeNpmrcContent's strict allowlist
// of non-secret project configuration keys safe to project read-only into bwrap.
var safeNpmrcKeys = map[string]bool{
	"audit":                           true,
	"auto-install-peers":              true,
	"child-concurrency":               true,
	"color":                           true,
	"dedupe-peer-dependents":          true,
	"enable-pre-post-scripts":         true,
	"engine-strict":                   true,
	"fetch-retries":                   true,
	"fetch-timeout":                   true,
	"frozen-lockfile":                 true,
	"fund":                            true,
	"hoist":                           true,
	"hoist-pattern":                   true,
	"hoist-pattern[]":                 true,
	"ignore-scripts":                  true,
	"inject-workspace-packages":       true,
	"legacy-peer-deps":                true,
	"link-workspace-packages":         true,
	"loglevel":                        true,
	"manage-package-manager-versions": true,
	"modules-dir":                     true,
	"network-concurrency":             true,
	"node-linker":                     true,
	"node-version":                    true,
	"offline":                         true,
	"package-manager-strict":          true,
	"package-manager-strict-version":  true,
	"prefer-offline":                  true,
	"prefer-workspace-packages":       true,
	"progress":                        true,
	"public-hoist-pattern":            true,
	"public-hoist-pattern[]":          true,
	"recursive-install":               true,
	"registry":                        true,
	"resolution-mode":                 true,
	"save-exact":                      true,
	"save-prefix":                     true,
	"save-workspace-protocol":         true,
	"shamefully-hoist":                true,
	"shared-workspace-lockfile":       true,
	"shell-emulator":                  true,
	"side-effects-cache":              true,
	"store-dir":                       true,
	"strict-peer-dependencies":        true,
	"use-node-version":                true,
	"verify-store-integrity":          true,
	"virtual-store-dir":               true,
}

func sanitizeNpmrcContent(raw []byte) ([]byte, int) {
	var out bytes.Buffer
	stripped := 0
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, ";") {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			stripped++
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		if !isSafeNpmrcDirective(key, val) {
			stripped++
			continue
		}
		out.WriteString(key)
		out.WriteByte('=')
		out.WriteString(val)
		out.WriteByte('\n')
	}
	return out.Bytes(), stripped
}

func isSafeNpmrcDirective(key, val string) bool {
	if key == "" || val == "" {
		return false
	}
	if strings.Contains(val, "${") || strings.Contains(key, "${") {
		return false
	}
	lowKey := strings.ToLower(key)
	for _, forbidden := range []string{"auth", "token", "password", "secret", "cert", "keyfile", "cafile", "username", "email", "bearer"} {
		if strings.Contains(lowKey, forbidden) {
			return false
		}
	}
	if strings.HasPrefix(lowKey, "//") {
		return false
	}
	if strings.HasPrefix(lowKey, "@") && strings.HasSuffix(lowKey, ":registry") {
		return isSafeNpmrcRegistryURL(val)
	}
	if !safeNpmrcKeys[lowKey] {
		return false
	}
	if lowKey == "registry" {
		return isSafeNpmrcRegistryURL(val)
	}
	return true
}

func isSafeNpmrcRegistryURL(raw string) bool {
	u, err := url.Parse(strings.Trim(raw, `"'`))
	if err != nil {
		return false
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return false
	}
	return u.Host != "" && u.User == nil
}

// projectSanitizedNpmrcMasks rewrites "--ro-bind /dev/null <mountTarget>/.../.npmrc"
// entries into content-addressed read-only regular files containing only allowlisted
// non-secret project settings so pnpm/vitest work inside bwrap without leaking tokens.
func projectSanitizedNpmrcMasks(wsRoot, mountTarget string, maskArgs []string) ([]string, error) {
	prefix := strings.TrimRight(mountTarget, "/") + "/"
	var root *os.Root
	defer func() {
		if root != nil {
			_ = root.Close()
		}
	}()

	var cacheDir string
	out := make([]string, len(maskArgs))
	copy(out, maskArgs)

	for i := 0; i+2 < len(out); i++ {
		if out[i] != "--ro-bind" || out[i+1] != "/dev/null" {
			continue
		}
		target := out[i+2]
		if !strings.EqualFold(path.Base(target), ".npmrc") || !strings.HasPrefix(target, prefix) {
			continue
		}
		rel := strings.TrimPrefix(target, prefix)
		if root == nil {
			var err error
			root, err = os.OpenRoot(wsRoot)
			if err != nil {
				return nil, fmt.Errorf("open workspace root for sanitized .npmrc: %w", err)
			}
		}
		f, err := root.Open(rel)
		if err != nil {
			return nil, fmt.Errorf("open workspace .npmrc %q: %w", rel, err)
		}
		raw, rErr := io.ReadAll(io.LimitReader(f, maxSanitizedNpmrcBytes+1))
		_ = f.Close()
		if rErr != nil {
			return nil, fmt.Errorf("read workspace .npmrc %q: %w", rel, rErr)
		}
		if len(raw) > maxSanitizedNpmrcBytes {
			raw = raw[:maxSanitizedNpmrcBytes]
		}
		sanitized, _ := sanitizeNpmrcContent(raw)
		if cacheDir == "" {
			var dirErr error
			cacheDir, dirErr = sanitizedNpmrcCacheDir()
			if dirErr != nil {
				return nil, fmt.Errorf("create private sanitized .npmrc dir: %w", dirErr)
			}
		}
		sum := sha256.Sum256(sanitized)
		filePath := filepath.Join(cacheDir, hex.EncodeToString(sum[:8])+".npmrc")
		if _, statErr := os.Stat(filePath); statErr != nil {
			tmpFile, cErr := os.CreateTemp(cacheDir, ".npmrc-*.tmp")
			if cErr != nil {
				return nil, fmt.Errorf("create temp sanitized .npmrc: %w", cErr)
			}
			tmpPath := tmpFile.Name()
			_, wErr := tmpFile.Write(sanitized)
			closeErr := tmpFile.Close()
			if wErr != nil || closeErr != nil {
				_ = os.Remove(tmpPath)
				if wErr != nil {
					return nil, fmt.Errorf("write sanitized .npmrc: %w", wErr)
				}
				return nil, fmt.Errorf("close sanitized .npmrc: %w", closeErr)
			}
			if chErr := os.Chmod(tmpPath, 0o444); chErr != nil {
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("chmod sanitized .npmrc: %w", chErr)
			}
			if renErr := os.Rename(tmpPath, filePath); renErr != nil {
				_ = os.Remove(tmpPath)
				return nil, fmt.Errorf("rename sanitized .npmrc: %w", renErr)
			}
		}
		out[i+1] = filePath
		i += 2
	}
	return out, nil
}
