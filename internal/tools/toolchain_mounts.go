package tools

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/dervgen/graft-common/workspace"
)

const (
	defaultSandboxPATH = "/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin"
	maxSymlinkHops     = 16
	maxToolCandidates  = 64
)

type symlinkBind struct {
	Target   string
	LinkPath string
}

type toolchainPlan struct {
	DirBinds      []string
	FileBinds     []string
	Symlinks      []symlinkBind
	ExtraPathDirs []string
}

type toolchainProbeEnv struct {
	LookPath        func(string) (string, error)
	WSRoot          string
	DataDir         string
	GomodCacheDir   string
	HomeDir         string
	TempDir         string
	GorootEnv       string
	Caches          []CacheMount
	AllowedCommands []string
	Argv            []string
}

var defaultSandboxPATHSet = map[string]bool{
	"/usr/local/go/bin": true,
	"/usr/local/bin":    true,
	"/usr/bin":          true,
	"/bin":              true,
}

var defaultSandboxBaseRoots = []string{
	"/usr",
	"/bin",
	"/lib",
	"/lib64",
	"/etc/alternatives",
	"/etc/ssl/certs",
}

var deniedToolchainDirRoots = map[string]bool{
	"/":          true,
	"/bin":       true,
	"/boot":      true,
	"/dev":       true,
	"/etc":       true,
	"/home":      true,
	"/lib":       true,
	"/lib64":     true,
	"/media":     true,
	"/mnt":       true,
	"/opt":       true,
	"/proc":      true,
	"/root":      true,
	"/run":       true,
	"/sbin":      true,
	"/srv":       true,
	"/sys":       true,
	"/tmp":       true,
	"/usr":       true,
	"/usr/local": true,
	"/var":       true,
	"/var/lib":   true,
	"/var/log":   true,
	"/var/tmp":   true,
}

var sensitivePathSegments = map[string]bool{
	".git":             true,
	".ssh":             true,
	".gnupg":           true,
	".aws":             true,
	".kube":            true,
	".docker":          true,
	".env":             true,
	".netrc":           true,
	".npmrc":           true,
	".git-credentials": true,
	"master.key":       true,
	"id_rsa":           true,
	"id_ed25519":       true,
}

func resolveLinuxToolchainPlan(wsRoot, dataDir, gomodCacheDir string, caches []CacheMount, allowedCommands, argv []string) toolchainPlan {
	if runtime.GOOS != "linux" {
		return toolchainPlan{}
	}
	homeDir, _ := os.UserHomeDir()
	env := toolchainProbeEnv{
		WSRoot:          wsRoot,
		DataDir:         dataDir,
		GomodCacheDir:   gomodCacheDir,
		Caches:          caches,
		AllowedCommands: allowedCommands,
		Argv:            argv,
		LookPath:        exec.LookPath,
		HomeDir:         homeDir,
		TempDir:         os.TempDir(),
		GorootEnv:       os.Getenv("GOROOT"),
	}
	blocked := buildBlockedToolchainRoots(env)
	return resolveToolchainPlan(env, blocked)
}

func buildBlockedToolchainRoots(env toolchainProbeEnv) []string {
	roots := []string{
		"/tmp",
		"/var/tmp",
		"/dev",
		"/proc",
		"/sys",
		"/run",
		"/etc",
		"/var/lib/graft",
	}
	if t := strings.TrimSpace(env.TempDir); t != "" {
		roots = append(roots, filepath.Clean(t))
	}
	if d := strings.TrimSpace(env.DataDir); d != "" {
		roots = append(roots, filepath.Clean(d))
	}
	if ws := strings.TrimSpace(env.WSRoot); ws != "" {
		cleanWS := filepath.Clean(ws)
		roots = append(roots, cleanWS)
		wsParent := filepath.Dir(cleanWS)
		if wsParent != "" && wsParent != "/" {
			roots = append(roots, wsParent)
			base := filepath.Base(wsParent)
			if base == "workspaces" || base == "state" {
				if dataDir := filepath.Dir(wsParent); dataDir != "" && dataDir != "/" {
					roots = append(roots, dataDir)
				}
			}
		}
	}
	if g := strings.TrimSpace(env.GomodCacheDir); g != "" {
		roots = append(roots, filepath.Clean(g))
	}
	for _, cm := range env.Caches {
		if h := strings.TrimSpace(cm.HostDir); h != "" {
			roots = append(roots, filepath.Clean(h))
		}
	}
	return dedupeCleanPaths(roots)
}

func resolveToolchainPlan(env toolchainProbeEnv, blockedRoots []string) toolchainPlan {
	lookPath := env.LookPath
	if lookPath == nil {
		lookPath = exec.LookPath
	}

	deniedDirs := cloneBoolMap(deniedToolchainDirRoots)
	if h := strings.TrimSpace(env.HomeDir); h != "" {
		cleanHome := filepath.Clean(h)
		deniedDirs[cleanHome] = true
		deniedDirs[filepath.Join(cleanHome, ".local")] = true
		deniedDirs[filepath.Join(cleanHome, ".cache")] = true
		deniedDirs[filepath.Join(cleanHome, ".config")] = true
	}

	candidates := collectToolchainCandidates(env, lookPath)

	dirSet := make(map[string]bool)
	fileSet := make(map[string]bool)
	symlinkMap := make(map[string]string)
	extraPathSet := make(map[string]bool)
	visitedTargets := make(map[string]bool)

	var traceBinary func(cmdPath string, addPathDir bool, depth int)
	traceBinary = func(cmdPath string, addPathDir bool, depth int) {
		if depth >= maxSymlinkHops {
			return
		}
		cmdPath = filepath.Clean(cmdPath)
		if !filepath.IsAbs(cmdPath) || visitedTargets[cmdPath] {
			return
		}
		visitedTargets[cmdPath] = true
		if isBlockedToolchainPath(cmdPath, blockedRoots) {
			return
		}

		cur := cmdPath
		var stagedSymlinks []symlinkBind
		var realPath string

		for hop := 0; hop < maxSymlinkHops; hop++ {
			cur = filepath.Clean(cur)
			if !filepath.IsAbs(cur) || isBlockedToolchainPath(cur, blockedRoots) {
				return
			}

			resolvedNext, hopLinks, done, ok := inspectPathComponents(cur, blockedRoots)
			if !ok {
				return
			}
			stagedSymlinks = append(stagedSymlinks, hopLinks...)
			if done {
				realPath = resolvedNext
				break
			}
			cur = resolvedNext
		}

		if realPath == "" || isBlockedToolchainPath(realPath, blockedRoots) {
			return
		}
		info, err := os.Stat(realPath)
		if err != nil || !info.Mode().IsRegular() || info.Mode()&0o111 == 0 {
			return
		}

		for _, sl := range stagedSymlinks {
			if _, exists := symlinkMap[sl.LinkPath]; !exists {
				symlinkMap[sl.LinkPath] = sl.Target
			}
		}

		if addPathDir {
			cmdDir := filepath.Dir(cmdPath)
			if !defaultSandboxPATHSet[cmdDir] &&
				!isBlockedToolchainPath(cmdDir, blockedRoots) &&
				!isDeniedDirRoot(cmdDir, deniedDirs) {
				extraPathSet[cmdDir] = true
			}
		}

		if !isCoveredByDefaultSandboxMounts(realPath) {
			if rootDir := detectSelfContainedToolchainRoot(realPath, blockedRoots, deniedDirs); rootDir != "" {
				dirSet[rootDir] = true
				if isPythonVenvRoot(rootDir) {
					for _, py := range []string{"python3", "python"} {
						pyPath := filepath.Join(rootDir, "bin", py)
						if _, statErr := os.Lstat(pyPath); statErr == nil {
							traceBinary(pyPath, false, depth+1)
						}
					}
				}
			} else {
				fileSet[realPath] = true
			}
		}

		if interp := readShebangInterpreter(realPath); interp != "" {
			traceBinary(interp, false, depth+1)
		}
	}

	for _, c := range candidates {
		if c.isPath {
			traceBinary(c.value, true, 0)
			continue
		}
		p, err := lookPath(c.value)
		if err != nil || strings.TrimSpace(p) == "" {
			continue
		}
		traceBinary(p, true, 0)
	}

	dirBinds := collapseDirBinds(dirSet)
	fileBinds := filterFilesOutsideDirs(fileSet, dirBinds)
	symlinks := filterSymlinksOutsideBinds(symlinkMap, dirBinds, fileBinds)
	extraPathDirs := sortedKeys(extraPathSet)

	return toolchainPlan{
		DirBinds:      dirBinds,
		FileBinds:     fileBinds,
		Symlinks:      symlinks,
		ExtraPathDirs: extraPathDirs,
	}
}

type probeCandidate struct {
	value  string
	isPath bool
}

func collectToolchainCandidates(env toolchainProbeEnv, lookPath func(string) (string, error)) []probeCandidate {
	seenNames := make(map[string]bool)
	out := make([]probeCandidate, 0, len(env.AllowedCommands)+16)

	addName := func(raw string) {
		name := strings.TrimSpace(raw)
		if name == "" || strings.ContainsAny(name, `/\`) || seenNames[name] {
			return
		}
		seenNames[name] = true
		out = append(out, probeCandidate{value: name})
	}

	if len(env.Argv) > 0 {
		addName(env.Argv[0])
	}
	for _, helper := range []string{"git", "rg", "cc", "gcc", "clang"} {
		addName(helper)
	}
	if goroot := strings.TrimSpace(env.GorootEnv); goroot != "" {
		goBin := filepath.Join(filepath.Clean(goroot), "bin", "go")
		if _, err := os.Stat(goBin); err == nil {
			if _, lpErr := lookPath("go"); lpErr != nil {
				out = append(out, probeCandidate{value: goBin, isPath: true})
			}
		}
	}
	allowed := env.AllowedCommands
	if len(allowed) == 0 {
		allowed = DefaultAllowedCommands()
	}
	for _, cmd := range allowed {
		addName(cmd)
	}

	if len(out) > maxToolCandidates {
		out = out[:maxToolCandidates]
	}
	return out
}

func inspectPathComponents(fullPath string, blockedRoots []string) (nextPath string, links []symlinkBind, done bool, ok bool) {
	cleaned := filepath.Clean(fullPath)
	parts := splitAbsPOSIXPath(cleaned)
	if len(parts) == 0 {
		return "", nil, false, false
	}

	cur := ""
	for i, seg := range parts {
		cur += "/" + seg
		if isBlockedToolchainPath(cur, blockedRoots) {
			return "", nil, false, false
		}
		info, err := os.Lstat(cur)
		if err != nil {
			return "", nil, false, false
		}
		if info.Mode()&os.ModeSymlink != 0 {
			rawTarget, err := os.Readlink(cur)
			if err != nil || strings.TrimSpace(rawTarget) == "" {
				return "", nil, false, false
			}
			if !isCoveredByDefaultSandboxMounts(cur) {
				links = append(links, symlinkBind{
					Target:   rawTarget,
					LinkPath: cur,
				})
			}
			resolved := rawTarget
			if !filepath.IsAbs(resolved) {
				resolved = filepath.Join(filepath.Dir(cur), resolved)
			}
			if i+1 < len(parts) {
				rem := strings.Join(parts[i+1:], "/")
				nextPath = filepath.Clean(resolved + "/" + rem)
			} else {
				nextPath = filepath.Clean(resolved)
			}
			return nextPath, links, false, true
		}
	}
	return cleaned, links, true, true
}

func detectSelfContainedToolchainRoot(realPath string, blockedRoots []string, deniedDirs map[string]bool) string {
	binDir := filepath.Dir(realPath)
	if filepath.Base(binDir) != "bin" {
		return ""
	}
	pkgRoot := filepath.Dir(binDir)
	if isBlockedToolchainPath(pkgRoot, blockedRoots) || isDeniedDirRoot(pkgRoot, deniedDirs) {
		return ""
	}
	for _, blocked := range blockedRoots {
		if isEqualOrSubpath(blocked, pkgRoot) {
			return ""
		}
	}
	if dirContainsSensitiveEntries(pkgRoot) {
		return ""
	}

	// Go SDK root: contains pkg/tool and src.
	if isDir(filepath.Join(pkgRoot, "pkg", "tool")) && isDir(filepath.Join(pkgRoot, "src")) {
		return pkgRoot
	}
	// Python PEP 405 virtualenv root (uv/pipx/venv): contains pyvenv.cfg.
	if isPythonVenvRoot(pkgRoot) {
		return pkgRoot
	}
	// Node toolchain root (nvm/fnm/tarball): contains lib/node_modules.
	if isDir(filepath.Join(pkgRoot, "lib", "node_modules")) {
		return pkgRoot
	}
	// Rustup toolchain root: contains lib/rustlib.
	if isDir(filepath.Join(pkgRoot, "lib", "rustlib")) {
		return pkgRoot
	}
	// Standalone vendor directory under /opt/<tool>.
	if filepath.Dir(pkgRoot) == "/opt" && (isDir(filepath.Join(pkgRoot, "lib")) || isDir(filepath.Join(pkgRoot, "share"))) {
		return pkgRoot
	}
	return ""
}

func isPythonVenvRoot(dir string) bool {
	info, err := os.Stat(filepath.Join(dir, "pyvenv.cfg"))
	return err == nil && info.Mode().IsRegular()
}

func dirContainsSensitiveEntries(dir string) bool {
	return dirContainsSensitiveEntriesDepth(dir, 0, new(int))
}

const (
	maxSensitiveScanDepth   = 2
	maxSensitiveScanEntries = 16384
)

func isPublicCABundleName(low string) bool {
	return low == "cacert.pem" || low == "ca-bundle.pem" || low == "ca-certificates.crt"
}

func isSensitiveCredentialSegment(low string) bool {
	if sensitivePathSegments[low] || strings.HasPrefix(low, ".env.") {
		return true
	}
	if low == "id_dsa" || low == "id_ecdsa" {
		return true
	}
	if isPublicCABundleName(low) {
		return false
	}
	return strings.HasSuffix(low, ".pem") ||
		strings.HasSuffix(low, ".key") ||
		strings.HasSuffix(low, ".p12") ||
		strings.HasSuffix(low, ".pfx") ||
		(strings.Contains(low, "credentials") && strings.HasSuffix(low, ".json")) ||
		(strings.Contains(low, "secret") && strings.HasSuffix(low, ".json"))
}

func dirContainsSensitiveEntriesDepth(dir string, depth int, seen *int) bool {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return depth == 0
	}
	for _, ent := range entries {
		*seen++
		if *seen > maxSensitiveScanEntries {
			// Fail closed on oversized candidate roots instead of treating unscanned entries as safe.
			return true
		}
		name := ent.Name()
		low := strings.ToLower(name)
		if isSensitiveCredentialSegment(low) {
			return true
		}
		if depth == 0 && workspace.IsSensitivePath(name) && !isPublicCABundleName(low) {
			return true
		}
		if depth < maxSensitiveScanDepth && ent.IsDir() {
			if dirContainsSensitiveEntriesDepth(filepath.Join(dir, name), depth+1, seen) {
				return true
			}
		}
	}
	return false
}

func isDeniedDirRoot(dir string, deniedDirs map[string]bool) bool {
	clean := filepath.Clean(dir)
	if deniedDirs[clean] {
		return true
	}
	parts := splitAbsPOSIXPath(clean)
	// Never bind a user's top-level home directory (/home/<user>).
	if len(parts) == 2 && parts[0] == "home" {
		return true
	}
	// Never bind top-level ~/.local / ~/.cache / ~/.config / gopath directories.
	switch filepath.Base(clean) {
	case ".local", ".cache", ".config", "gopath":
		return true
	}
	return false
}

func isCoveredByDefaultSandboxMounts(p string) bool {
	clean := filepath.Clean(p)
	for _, root := range defaultSandboxBaseRoots {
		if isEqualOrSubpath(clean, root) {
			return true
		}
	}
	return false
}

func isBlockedToolchainPath(p string, blockedRoots []string) bool {
	clean := filepath.Clean(p)
	for _, seg := range splitAbsPOSIXPath(clean) {
		low := strings.ToLower(seg)
		if sensitivePathSegments[low] ||
			strings.HasPrefix(low, ".env.") ||
			strings.HasSuffix(low, ".pem") ||
			strings.HasSuffix(low, ".key") ||
			strings.HasSuffix(low, ".p12") ||
			strings.HasSuffix(low, ".pfx") ||
			low == "id_dsa" ||
			low == "id_ecdsa" ||
			(strings.Contains(low, "credentials") && strings.HasSuffix(low, ".json")) ||
			(strings.Contains(low, "secret") && strings.HasSuffix(low, ".json")) {
			return true
		}
	}
	for _, blocked := range blockedRoots {
		if isEqualOrSubpath(clean, blocked) {
			if blocked == "/etc" && (isEqualOrSubpath(clean, "/etc/alternatives") || isEqualOrSubpath(clean, "/etc/ssl/certs")) {
				continue
			}
			return true
		}
	}
	return false
}

func isEqualOrSubpath(candidate, parent string) bool {
	c := filepath.Clean(candidate)
	p := filepath.Clean(parent)
	if c == p {
		return true
	}
	if p == "/" {
		return strings.HasPrefix(c, "/")
	}
	return strings.HasPrefix(c, p+string(filepath.Separator)) || strings.HasPrefix(c, p+"/")
}

func readShebangInterpreter(path string) string {
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ""
	}
	defer func() { _ = root.Close() }()
	f, err := workspace.OpenReadInRoot(root, base)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()

	r := bufio.NewReaderSize(f, 256)
	line, err := r.ReadString('\n')
	if err != nil && line == "" {
		return ""
	}
	if !strings.HasPrefix(line, "#!") {
		return ""
	}
	rest := strings.TrimSpace(strings.TrimPrefix(line, "#!"))
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return ""
	}
	interp := fields[0]
	if filepath.IsAbs(interp) {
		return filepath.Clean(interp)
	}
	return ""
}

func collapseDirBinds(dirSet map[string]bool) []string {
	if len(dirSet) == 0 {
		return nil
	}
	dirs := sortedKeys(dirSet)
	sort.Slice(dirs, func(i, j int) bool {
		if len(dirs[i]) != len(dirs[j]) {
			return len(dirs[i]) < len(dirs[j])
		}
		return dirs[i] < dirs[j]
	})
	accepted := make([]string, 0, len(dirs))
	for _, d := range dirs {
		covered := false
		for _, parent := range accepted {
			if isEqualOrSubpath(d, parent) {
				covered = true
				break
			}
		}
		if !covered {
			accepted = append(accepted, d)
		}
	}
	sort.Strings(accepted)
	return accepted
}

func filterFilesOutsideDirs(fileSet map[string]bool, dirs []string) []string {
	if len(fileSet) == 0 {
		return nil
	}
	files := sortedKeys(fileSet)
	out := make([]string, 0, len(files))
	for _, f := range files {
		inside := false
		for _, d := range dirs {
			if isEqualOrSubpath(f, d) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, f)
		}
	}
	return out
}

func filterSymlinksOutsideBinds(symlinkMap map[string]string, dirs, files []string) []symlinkBind {
	if len(symlinkMap) == 0 {
		return nil
	}
	fileLookup := make(map[string]bool, len(files))
	for _, f := range files {
		fileLookup[f] = true
	}
	keys := make([]string, 0, len(symlinkMap))
	for k := range symlinkMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	out := make([]symlinkBind, 0, len(keys))
	for _, linkPath := range keys {
		if fileLookup[linkPath] || isCoveredByDefaultSandboxMounts(linkPath) {
			continue
		}
		insideDir := false
		for _, d := range dirs {
			if isEqualOrSubpath(linkPath, d) {
				insideDir = true
				break
			}
		}
		if insideDir {
			continue
		}
		out = append(out, symlinkBind{
			Target:   symlinkMap[linkPath],
			LinkPath: linkPath,
		})
	}
	return out
}

func splitAbsPOSIXPath(p string) []string {
	slash := filepath.ToSlash(filepath.Clean(p))
	if !strings.HasPrefix(slash, "/") {
		return nil
	}
	trimmed := strings.Trim(slash, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func dedupeCleanPaths(paths []string) []string {
	seen := make(map[string]bool, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	out := make(map[string]bool, len(src))
	for k, v := range src {
		out[k] = v
	}
	return out
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func findHostGoBinary() string {
	if p, err := exec.LookPath("go"); err == nil && strings.TrimSpace(p) != "" {
		return p
	}
	const fallbackGo = "/usr/local/go/bin/go"
	if info, err := os.Stat(fallbackGo); err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0 {
		return fallbackGo
	}
	return ""
}

func findInaccessibleHostBinary(name string) (candidate, target, errMsg string) {
	seen := make(map[string]bool)
	dirs := filepath.SplitList(os.Getenv("PATH"))
	dirs = append(dirs, "/usr/local/go/bin", "/usr/local/bin", "/usr/bin")
	for _, dir := range dirs {
		dir = strings.TrimSpace(dir)
		if dir == "" || seen[dir] {
			continue
		}
		seen[dir] = true
		cand := filepath.Join(dir, name)
		linfo, lerr := os.Lstat(cand) //nolint:gosec // probing allowlisted toolchain binary in PATH
		if lerr != nil || linfo.IsDir() {
			continue
		}
		sinfo, serr := os.Stat(cand) //nolint:gosec // probing allowlisted toolchain binary in PATH
		if serr != nil {
			var linkTarget string
			if linfo.Mode()&os.ModeSymlink != 0 {
				if resolved, rerr := os.Readlink(cand); rerr == nil {
					linkTarget = resolved
				}
			}
			return cand, linkTarget, serr.Error()
		}
		if !sinfo.Mode().IsRegular() || sinfo.Mode()&0o111 == 0 {
			return cand, "", fmt.Sprintf("not executable (mode %o)", sinfo.Mode().Perm())
		}
	}
	return "", "", ""
}

func detectBwrapRuntimeFailure(output string) string {
	var firstLine string
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			firstLine = trimmed
			break
		}
	}
	if !strings.HasPrefix(firstLine, "bwrap: ") {
		return ""
	}
	lower := strings.ToLower(firstLine)
	isKnown := false
	for _, marker := range []string{
		"loopback:",
		"rtm_newaddr",
		"setting up uid map",
		"creating new namespace",
		"no permissions to create",
		"execvp ",
		"can't ",
		"failed ",
		"openpty",
		"prctl",
		"operation not permitted",
		"permission denied",
	} {
		if strings.Contains(lower, marker) {
			isKnown = true
			break
		}
	}
	if !isKnown {
		return ""
	}
	if strings.Contains(lower, "rtm_newaddr") ||
		strings.Contains(lower, "uid map") ||
		strings.Contains(lower, "namespace") ||
		strings.Contains(lower, "operation not permitted") ||
		strings.Contains(lower, "permission denied") {
		return fmt.Sprintf("bwrap sandbox unavailable (%s); on Ubuntu 24.04 install deploy/apparmor-bwrap to /etc/apparmor.d/bwrap or use loopback --unsafe-no-sandbox", firstLine)
	}
	return fmt.Sprintf("bwrap sandbox runtime failed (%s)", firstLine)
}

func isSandboxUnavailableErr(msg string) bool {
	return strings.Contains(msg, "bwrap sandbox is required") ||
		strings.Contains(msg, "bwrap sandbox unavailable") ||
		strings.Contains(msg, "bwrap sandbox runtime failed")
}
