package workspace

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/dervgen/graft-client/internal/atomicfile"
)

// PermissionMode defines the maximum capability allowed inside a workspace.
type PermissionMode string

const (
	ModeRead  PermissionMode = "read"
	ModeWrite PermissionMode = "write"
	ModeExec  PermissionMode = "exec"
)

func (m PermissionMode) rank() int {
	switch m {
	case ModeRead:
		return 1
	case ModeWrite:
		return 2
	case ModeExec:
		return 3
	default:
		return 0
	}
}

// Valid reports whether m is a recognized permission mode.
func (m PermissionMode) Valid() bool {
	return m.rank() > 0
}

// Allows reports whether this workspace mode permits the required mode.
func (m PermissionMode) Allows(required PermissionMode) bool {
	return m.rank() > 0 && required.rank() > 0 && m.rank() >= required.rank()
}

// CapMode returns the stricter permission mode between a and b.
func CapMode(a, b PermissionMode) PermissionMode {
	if a.rank() <= b.rank() {
		return a
	}
	return b
}

// ParseMode parses a string into a PermissionMode.
func ParseMode(s string) (PermissionMode, error) {
	m := PermissionMode(strings.ToLower(strings.TrimSpace(s)))
	if !m.Valid() {
		return "", fmt.Errorf("invalid permission mode %q: expected read, write, or exec", s)
	}
	return m, nil
}

// Kind distinguishes shared baseline workspaces from conversation-scoped session forks.
type Kind string

const (
	KindBaseline Kind = "baseline"
	KindSession  Kind = "session"

	maxPurposeRunes = 120
)

// Valid reports whether k is empty (normalized to baseline) or a recognized workspace kind.
func (k Kind) Valid() bool {
	return k == "" || k == KindBaseline || k == KindSession
}

// Normalized returns KindBaseline when k is empty.
func (k Kind) Normalized() Kind {
	if k == "" {
		return KindBaseline
	}
	return k
}

// ParseKind parses a workspace kind string, treating empty as KindBaseline.
func ParseKind(s string) (Kind, error) {
	k := Kind(strings.ToLower(strings.TrimSpace(s)))
	if k == "" {
		return KindBaseline, nil
	}
	if k != KindBaseline && k != KindSession {
		return "", fmt.Errorf("invalid workspace kind %q: expected baseline or session", s)
	}
	return k, nil
}

// SanitizePurpose strips control characters, normalizes whitespace, and bounds purpose text.
func SanitizePurpose(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	lastSpace := true
	for _, r := range raw {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			if !lastSpace {
				b.WriteByte(' ')
				lastSpace = true
			}
			continue
		}
		b.WriteRune(r)
		lastSpace = false
	}
	cleaned := strings.TrimSpace(b.String())
	if utf8.RuneCountInString(cleaned) <= maxPurposeRunes {
		return cleaned
	}
	runes := []rune(cleaned)
	return string(runes[:maxPurposeRunes])
}

var roDepMountNamePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// RoDepSpec declares an external read-only companion dependency workspace
// mounted at /workspace/<MountName> inside bwrap alongside the primary repo.
type RoDepSpec struct {
	WorkspaceID string `json:"workspace_id"`
	MountName   string `json:"mount_name,omitempty"`
}

// ValidateRoDepMountName validates a single path component used under /workspace/<name>.
func ValidateRoDepMountName(name string) error {
	trimmed := strings.TrimSpace(name)
	if !roDepMountNamePattern.MatchString(trimmed) || trimmed == "." || trimmed == ".." || strings.EqualFold(trimmed, ".git") {
		return fmt.Errorf("invalid ro-dep mount name %q: expected ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$ (excluding .git)", name)
	}
	return nil
}

// ParseRoDepSpec parses "<workspace_id>", "<workspace_id>:<mount_name>", or "<workspace_id>=<mount_name>".
func ParseRoDepSpec(raw string) (RoDepSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return RoDepSpec{}, errors.New("empty ro-dep specification")
	}
	idPart, mountPart, hasSep := strings.Cut(trimmed, ":")
	if !hasSep {
		idPart, mountPart, hasSep = strings.Cut(trimmed, "=")
	}
	wsID := strings.TrimSpace(idPart)
	if err := ValidateID(wsID); err != nil {
		return RoDepSpec{}, fmt.Errorf("invalid ro-dep workspace_id %q: %w", wsID, err)
	}
	var mountName string
	if hasSep {
		mountName = strings.TrimSpace(mountPart)
		if err := ValidateRoDepMountName(mountName); err != nil {
			return RoDepSpec{}, err
		}
	}
	return RoDepSpec{
		WorkspaceID: wsID,
		MountName:   mountName,
	}, nil
}

// PrimaryWorkspaceMountName derives the default directory component under
// /workspace/<name> for the primary workspace when ro-dep companions are attached.
func PrimaryWorkspaceMountName(repo string) string {
	clean := strings.TrimSpace(repo)
	clean = strings.TrimSuffix(clean, ".git")
	clean = strings.ReplaceAll(clean, `\`, "/")
	if idx := strings.LastIndex(clean, "/"); idx >= 0 {
		clean = clean[idx+1:]
	}
	if ValidateRoDepMountName(clean) == nil {
		return clean
	}
	return "main"
}

// Workspace represents one isolated git worktree exposed to Gemini Web via MCP.
// Root is intentionally omitted from JSON so MCP clients never observe host paths.
type Workspace struct {
	ID           string `json:"id"`
	Repo         string `json:"repo"`
	Branch       string `json:"branch"`
	BaseSHA      string `json:"base_sha,omitempty"`
	RepoURL      string `json:"repo_url,omitempty"`
	BoundKeyID   string `json:"bound_key_id,omitempty"`
	PRNumber     int    `json:"pr_number,omitempty"`
	PRURL        string `json:"pr_url,omitempty"`
	PRHeadBranch string `json:"pr_head_branch,omitempty"`
	PRBaseBranch string `json:"pr_base_branch,omitempty"`
	PRState      string `json:"pr_state,omitempty"`
	// RoDeps declares external read-only dependency workspaces mounted under
	// /workspace/<mount_name> inside bwrap alongside the primary workspace.
	RoDeps []RoDepSpec `json:"ro_deps,omitempty"`
	// SyncGeneration increments monotonically on each handleSync push for drift detection.
	SyncGeneration int64 `json:"sync_generation,omitempty"`
	// SyncedAt records the UTC timestamp of the most recent handleSync push.
	SyncedAt   time.Time      `json:"synced_at,omitzero"`
	Root       string         `json:"-"`
	Mode       PermissionMode `json:"mode"`
	Kind       Kind           `json:"kind,omitempty"`
	ParentID   string         `json:"parent_id,omitempty"`
	Purpose    string         `json:"purpose,omitempty"`
	Immutable  bool           `json:"immutable,omitempty"`
	Pinned     bool           `json:"pinned,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
	LastUsedAt time.Time      `json:"last_used_at,omitzero"`
	ExpiresAt  time.Time      `json:"expires_at,omitzero"`
}

// IsExpired reports whether the workspace TTL has elapsed at now.
// Pinned workspaces never expire automatically.
func (w Workspace) IsExpired(now time.Time) bool {
	if w.Pinned {
		return false
	}
	return !w.ExpiresAt.IsZero() && !now.Before(w.ExpiresAt)
}

// ActivityTime returns LastUsedAt when set, or CreatedAt otherwise.
func (w Workspace) ActivityTime() time.Time {
	if !w.LastUsedAt.IsZero() {
		return w.LastUsedAt
	}
	return w.CreatedAt
}

var (
	idPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,31}$`)

	ErrInvalidID        = errors.New("workspace: invalid workspace id")
	ErrNotFound         = errors.New("workspace: not found")
	ErrPathEscape       = errors.New("workspace: path escapes workspace root")
	ErrSensitiveFile    = errors.New("workspace: access to sensitive file is denied")
	ErrGitDirProtected  = errors.New("workspace: direct access to .git metadata is denied")
	ErrPermissionDenied = errors.New("workspace: permission denied for workspace mode")
)

var sensitiveBasePatterns = []string{
	".git",
	".ssh",
	".gnupg",
	".aws",
	".kube",
	".docker",
	".git-credentials",
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*.p12",
	"*.pfx",
	".npmrc",
	".netrc",
	"*credentials*.json",
	"*secret*",
	"master.key",
	"id_rsa",
	"id_dsa",
	"id_ecdsa",
	"id_ed25519",
}

// SensitiveGitPathspecs returns git pathspec exclude rules covering top-level
// and nested sensitive files/directories case-insensitively.
func SensitiveGitPathspecs() []string {
	specs := make([]string, 0, len(sensitiveBasePatterns)*4)
	for _, pat := range sensitiveBasePatterns {
		specs = append(specs,
			":(exclude,icase,glob)"+pat,
			":(exclude,icase,glob)**/"+pat,
			":(exclude,icase,glob)"+pat+"/**",
			":(exclude,icase,glob)**/"+pat+"/**",
		)
	}
	return specs
}

// SensitiveRipgrepGlobs returns ripgrep --iglob exclusion patterns (without leading
// flag) matching sensitive files and directories case-insensitively at any depth.
func SensitiveRipgrepGlobs() []string {
	globs := make([]string, 0, len(sensitiveBasePatterns)*3)
	for _, pat := range sensitiveBasePatterns {
		globs = append(globs, "!"+pat, "!"+pat+"/**", "!**/"+pat+"/**")
	}
	return globs
}

// BuildSessionID generates a readable, high-entropy session workspace ID
// derived from slugHint that satisfies ValidateID (<= 32 chars).
func BuildSessionID(slugHint string) (string, error) {
	var slugBuf strings.Builder
	lastSep := true
	for _, r := range strings.ToLower(strings.TrimSpace(slugHint)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			slugBuf.WriteRune(r)
			lastSep = false
		case r == '-' || r == '_':
			if !lastSep {
				slugBuf.WriteRune(r)
				lastSep = true
			}
		default:
			if !lastSep {
				slugBuf.WriteByte('_')
				lastSep = true
			}
		}
		if slugBuf.Len() >= 16 {
			break
		}
	}
	slug := strings.Trim(slugBuf.String(), "_-")
	if slug == "" {
		slug = "session"
	}
	suffix, err := randomHex(4)
	if err != nil {
		return "", fmt.Errorf("workspace: generate session id suffix: %w", err)
	}
	id := "ws_" + slug + "_" + suffix
	if err := ValidateID(id); err != nil {
		return "", err
	}
	return id, nil
}

// ValidateID checks that id is a safe, opaque workspace identifier.
func ValidateID(id string) error {
	if !idPattern.MatchString(id) {
		return fmt.Errorf("%w: %q", ErrInvalidID, id)
	}
	return nil
}

// ValidateRelPath normalizes relPath into a forward-slash relative path for os.Root
// and rejects absolute paths, drive volumes, traversal, .git metadata, and secrets.
func ValidateRelPath(relPath string, allowDot bool) (string, error) {
	if strings.ContainsRune(relPath, '\x00') {
		return "", fmt.Errorf("%w: null byte in path", ErrPathEscape)
	}
	trimmed := strings.TrimSpace(relPath)
	if trimmed == "" {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: empty relative path", ErrPathEscape)
	}
	if filepath.IsAbs(trimmed) || filepath.VolumeName(trimmed) != "" ||
		strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, `\`) {
		return "", fmt.Errorf("%w: absolute path not allowed", ErrPathEscape)
	}

	slash := strings.ReplaceAll(trimmed, `\`, "/")
	cleaned := path.Clean(slash)
	if cleaned == "." {
		if allowDot {
			return ".", nil
		}
		return "", fmt.Errorf("%w: directory reference not allowed", ErrPathEscape)
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("%w: %q", ErrPathEscape, relPath)
	}
	if IsGitInternal(cleaned) {
		return "", fmt.Errorf("%w: %q", ErrGitDirProtected, relPath)
	}
	if IsSensitivePath(cleaned) {
		return "", fmt.Errorf("%w: %q", ErrSensitiveFile, relPath)
	}
	return cleaned, nil
}

// CheckNoSymlinkPrefix verifies via Lstat on an *os.Root that neither relPath nor any
// non-root ancestor segment is a symlink, blocking internal symlink traversal to .git or secrets.
func CheckNoSymlinkPrefix(root *os.Root, cleaned string) error {
	if root == nil || cleaned == "" || cleaned == "." {
		return nil
	}
	parts := strings.Split(cleaned, "/")
	cur := ""
	for _, seg := range parts {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return err
			}
			return wrapRootError(err, cleaned)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink component %q is not permitted", ErrPathEscape, cur)
		}
	}
	return nil
}

// OpenRead opens a regular workspace file using kernel-enforced os.OpenRoot containment
// and verifies no path component is an internal symlink or non-regular file (such as a FIFO).
func OpenRead(rootDir, relPath string) (*os.File, error) {
	if rootDir == "" {
		return nil, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()
	return OpenReadInRoot(root, relPath)
}

// OpenReadInRoot opens a regular workspace file inside an already-open *os.Root.
func OpenReadInRoot(root *os.Root, relPath string) (*os.File, error) {
	if root == nil {
		return nil, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return nil, err
	}
	if err := CheckNoSymlinkPrefix(root, cleaned); err != nil {
		return nil, err
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return nil, wrapRootError(err, relPath)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("workspace: %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, relPath)
	}

	return openRegularNoFollowInRoot(root, cleaned, relPath)
}

// ReadFileRoot reads up to limitBytes+1 from a workspace file via os.OpenRoot.
func ReadFileRoot(rootDir, relPath string, limitBytes int64) ([]byte, error) {
	f, err := OpenRead(rootDir, relPath)
	if err != nil {
		return nil, err
	}
	return readBoundedFileAndClose(f, relPath, limitBytes)
}

// ReadFileInRoot reads up to limitBytes+1 from a workspace file inside an already-open *os.Root.
func ReadFileInRoot(root *os.Root, relPath string, limitBytes int64) ([]byte, error) {
	f, err := OpenReadInRoot(root, relPath)
	if err != nil {
		return nil, err
	}
	return readBoundedFileAndClose(f, relPath, limitBytes)
}

func readBoundedFileAndClose(f *os.File, relPath string, limitBytes int64) ([]byte, error) {
	defer func() { _ = f.Close() }()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, fmt.Errorf("workspace: %q is a directory", relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular file", ErrPathEscape, relPath)
	}
	if limitBytes <= 0 {
		return io.ReadAll(f)
	}
	return io.ReadAll(io.LimitReader(f, limitBytes+1))
}

// AtomicWrite writes data to relPath inside rootDir via os.OpenRoot temp file + fsync + rename.
func AtomicWrite(rootDir, relPath string, data []byte, perm os.FileMode) error {
	if rootDir == "" {
		return fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	dir := path.Dir(cleaned)
	if dir != "." {
		if err := CheckNoSymlinkPrefix(root, dir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return wrapRootError(err, relPath)
		}
		if err := CheckNoSymlinkPrefix(root, dir); err != nil {
			return err
		}
	}

	if info, statErr := root.Lstat(cleaned); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing write through symlink %q", ErrPathEscape, relPath)
		}
		if info.IsDir() {
			return fmt.Errorf("workspace: %q is a directory", relPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: refusing write to non-regular file %q", ErrPathEscape, relPath)
		}
		if perm == 0 {
			perm = info.Mode().Perm()
		}
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return wrapRootError(statErr, relPath)
	}
	if perm == 0 {
		perm = 0o644
	}

	suffix, err := randomHex(6)
	if err != nil {
		return fmt.Errorf("workspace: temp suffix: %w", err)
	}
	tmpName := path.Join(dir, ".graft-tmp-"+suffix)
	if dir == "." {
		tmpName = ".graft-tmp-" + suffix
	}

	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return wrapRootError(err, relPath)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = root.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("workspace: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("workspace: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("workspace: close temp file: %w", err)
	}
	if err := root.Rename(tmpName, cleaned); err != nil {
		return wrapRootError(err, relPath)
	}
	cleanup = false
	return nil
}

// RemoveRegularRoot deletes a regular non-symlink file at relPath inside rootDir via os.OpenRoot,
// rejecting directories, symlinks, special files, .git paths, and sensitive paths.
func RemoveRegularRoot(rootDir, relPath string) error {
	if rootDir == "" {
		return fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	cleaned, err := ValidateRelPath(relPath, false)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if err := CheckNoSymlinkPrefix(root, cleaned); err != nil {
		return err
	}
	info, err := root.Lstat(cleaned)
	if err != nil {
		return wrapRootError(err, relPath)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: refusing delete of symlink %q", ErrPathEscape, relPath)
	}
	if info.IsDir() {
		return fmt.Errorf("workspace: cannot delete directory %q", relPath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: refusing delete of non-regular file %q", ErrPathEscape, relPath)
	}
	if err := root.Remove(cleaned); err != nil {
		return wrapRootError(err, relPath)
	}
	return nil
}

// RenameRegularRoot atomically moves a regular file from srcRel to dstRel inside rootDir via os.OpenRoot,
// blocking symlinks, directories, overwrite of existing targets, and sensitive/.git paths.
func RenameRegularRoot(rootDir, srcRel, dstRel string) (int64, error) {
	if rootDir == "" {
		return 0, fmt.Errorf("%w: empty workspace root", ErrPathEscape)
	}
	srcCleaned, err := ValidateRelPath(srcRel, false)
	if err != nil {
		return 0, err
	}
	dstCleaned, err := ValidateRelPath(dstRel, false)
	if err != nil {
		return 0, err
	}
	if srcCleaned == dstCleaned {
		return 0, fmt.Errorf("workspace: rename source and destination %q are identical", srcCleaned)
	}
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return 0, fmt.Errorf("workspace: open root: %w", err)
	}
	defer func() { _ = root.Close() }()

	if err := CheckNoSymlinkPrefix(root, srcCleaned); err != nil {
		return 0, err
	}
	srcInfo, err := root.Lstat(srcCleaned)
	if err != nil {
		return 0, wrapRootError(err, srcRel)
	}
	if srcInfo.Mode()&os.ModeSymlink != 0 {
		return 0, fmt.Errorf("%w: refusing rename of symlink %q", ErrPathEscape, srcRel)
	}
	if srcInfo.IsDir() {
		return 0, fmt.Errorf("workspace: cannot rename directory %q", srcRel)
	}
	if !srcInfo.Mode().IsRegular() {
		return 0, fmt.Errorf("%w: refusing rename of non-regular file %q", ErrPathEscape, srcRel)
	}

	dstDir := path.Dir(dstCleaned)
	if dstDir != "." {
		if err := CheckNoSymlinkPrefix(root, dstDir); err != nil && !errors.Is(err, os.ErrNotExist) {
			return 0, err
		}
		if err := root.MkdirAll(dstDir, 0o755); err != nil {
			return 0, wrapRootError(err, dstRel)
		}
		if err := CheckNoSymlinkPrefix(root, dstDir); err != nil {
			return 0, err
		}
	}
	if _, dstErr := root.Lstat(dstCleaned); dstErr == nil {
		return 0, fmt.Errorf("workspace: destination %q already exists", dstCleaned)
	} else if !errors.Is(dstErr, os.ErrNotExist) {
		return 0, wrapRootError(dstErr, dstRel)
	}

	if err := root.Rename(srcCleaned, dstCleaned); err != nil {
		return 0, wrapRootError(err, dstRel)
	}
	return srcInfo.Size(), nil
}

func wrapRootError(err error, relPath string) error {
	if errors.Is(err, os.ErrNotExist) {
		return err
	}
	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "escapes from parent") ||
		strings.Contains(msg, "path escapes") ||
		strings.Contains(msg, "invalid") {
		return fmt.Errorf("%w: %w", ErrPathEscape, err)
	}
	return fmt.Errorf("workspace: access %q: %w", relPath, err)
}

// IsGitInternal reports whether any path segment refers to a .git directory (case-insensitive).
func IsGitInternal(cleaned string) bool {
	slash := strings.ReplaceAll(cleaned, `\`, "/")
	for _, seg := range strings.Split(slash, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

// IsSensitivePath reports whether any path segment matches blocked credential or secret patterns.
func IsSensitivePath(cleaned string) bool {
	slash := strings.ReplaceAll(cleaned, `\`, "/")
	for _, seg := range strings.Split(slash, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if isSensitiveSegment(strings.ToLower(seg)) {
			return true
		}
	}
	return false
}

func isSensitiveSegment(seg string) bool {
	if seg == ".env" || strings.HasPrefix(seg, ".env.") {
		return true
	}
	switch seg {
	case ".ssh", ".gnupg", ".aws", ".kube", ".docker", ".git-credentials",
		".npmrc", ".netrc", "master.key",
		"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519":
		return true
	}
	if strings.Contains(seg, "secret") {
		return true
	}
	if strings.Contains(seg, "credentials") && strings.HasSuffix(seg, ".json") {
		return true
	}
	switch path.Ext(seg) {
	case ".pem", ".key", ".p12", ".pfx":
		return true
	}
	return false
}

type persistedWorkspace struct {
	ID             string         `json:"id"`
	Repo           string         `json:"repo"`
	Branch         string         `json:"branch"`
	BaseSHA        string         `json:"base_sha,omitempty"`
	RepoURL        string         `json:"repo_url,omitempty"`
	BoundKeyID     string         `json:"bound_key_id,omitempty"`
	PRNumber       int            `json:"pr_number,omitempty"`
	PRURL          string         `json:"pr_url,omitempty"`
	PRHeadBranch   string         `json:"pr_head_branch,omitempty"`
	PRBaseBranch   string         `json:"pr_base_branch,omitempty"`
	PRState        string         `json:"pr_state,omitempty"`
	RoDeps         []RoDepSpec    `json:"ro_deps,omitempty"`
	SyncGeneration int64          `json:"sync_generation,omitempty"`
	SyncedAt       time.Time      `json:"synced_at,omitzero"`
	Root           string         `json:"root"`
	Mode           PermissionMode `json:"mode"`
	Kind           Kind           `json:"kind,omitempty"`
	ParentID       string         `json:"parent_id,omitempty"`
	Purpose        string         `json:"purpose,omitempty"`
	Immutable      bool           `json:"immutable,omitempty"`
	Pinned         bool           `json:"pinned,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	LastUsedAt     time.Time      `json:"last_used_at,omitzero"`
	ExpiresAt      time.Time      `json:"expires_at,omitzero"`
}

type persistedState struct {
	Version    int                  `json:"version"`
	Workspaces []persistedWorkspace `json:"workspaces"`
}

type wsLockEntry struct {
	mu   sync.Mutex
	refs int
}

// Registry stores active isolated workspaces with per-workspace write/exec locks
// and optional atomic JSON persistence.
type Registry struct {
	mu               sync.RWMutex
	workspaces       map[string]Workspace
	wsLocks          map[string]*wsLockEntry
	lastTouchFlushed map[string]time.Time
	evictHooks       []func(string)
	statePath        string
	now              func() time.Time
}

// NewRegistry creates an in-memory workspace Registry.
func NewRegistry() *Registry {
	return &Registry{
		workspaces:       make(map[string]Workspace),
		wsLocks:          make(map[string]*wsLockEntry),
		lastTouchFlushed: make(map[string]time.Time),
		now:              func() time.Time { return time.Now().UTC() },
	}
}

// SetClock overrides the clock function used for TTL evaluation.
func (r *Registry) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.now = fn
	r.mu.Unlock()
}

// RegisterEvictHook registers a callback invoked (outside registry locks) when a
// workspace is deleted, expired via PurgeExpired, or explicitly notified via NotifyEvict.
func (r *Registry) RegisterEvictHook(fn func(string)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.evictHooks = append(r.evictHooks, fn)
	r.mu.Unlock()
}

// NotifyEvict triggers registered eviction hooks for id outside registry locks.
func (r *Registry) NotifyEvict(id string) {
	r.mu.RLock()
	hooks := slices.Clone(r.evictHooks)
	r.mu.RUnlock()
	for _, fn := range hooks {
		fn(id)
	}
}

// NewPersistentRegistry loads workspace state from statePath if present
// and persists subsequent mutations atomically.
func NewPersistentRegistry(statePath string) (*Registry, error) {
	r := NewRegistry()
	r.statePath = statePath
	if statePath == "" {
		return r, nil
	}
	data, err := atomicfile.ReadFileNoFollow(statePath, 16<<20)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil
		}
		return nil, fmt.Errorf("workspace: read state %q: %w", statePath, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return nil, fmt.Errorf("workspace: %w", atomicfile.ErrEmptyStateFile(statePath))
	}
	var st persistedState
	if err := json.Unmarshal(data, &st); err != nil {
		return nil, fmt.Errorf("workspace: decode state %q: %w", statePath, err)
	}
	if st.Version != 0 && st.Version != 1 {
		return nil, fmt.Errorf("workspace: unsupported state version %d in %q", st.Version, statePath)
	}
	for _, pw := range st.Workspaces {
		if ValidateID(pw.ID) != nil || !pw.Mode.Valid() || pw.Root == "" || !pw.Kind.Valid() {
			continue
		}
		pw.Kind = pw.Kind.Normalized()
		pw.Purpose = SanitizePurpose(pw.Purpose)
		r.workspaces[pw.ID] = cloneWorkspace(Workspace(pw))
		r.wsLocks[pw.ID] = &wsLockEntry{}
	}
	return r, nil
}

func cloneWorkspace(ws Workspace) Workspace {
	if ws.RoDeps != nil {
		ws.RoDeps = slices.Clone(ws.RoDeps)
	}
	return ws
}

// Lock acquires the per-workspace mutex for id and returns an idempotent unlock function.
// Active lock entries are refcounted so Delete/PurgeExpired never split concurrent waiters
// across distinct mutex instances.
func (r *Registry) Lock(id string) func() {
	r.mu.Lock()
	entry, ok := r.wsLocks[id]
	if !ok {
		entry = &wsLockEntry{}
		r.wsLocks[id] = entry
	}
	entry.refs++
	r.mu.Unlock()

	entry.mu.Lock()
	var once sync.Once
	return func() {
		once.Do(func() {
			entry.mu.Unlock()
			r.mu.Lock()
			entry.refs--
			if entry.refs == 0 {
				if _, active := r.workspaces[id]; !active && r.wsLocks[id] == entry {
					delete(r.wsLocks, id)
				}
			}
			r.mu.Unlock()
		})
	}
}

// RegisterCheckedRoDeps validates that every referenced ro_dep workspace currently exists
// and is non-expired under the registry lock before atomically persisting ws.
func (r *Registry) RegisterCheckedRoDeps(ws Workspace) error {
	if len(ws.RoDeps) == 0 {
		return r.Register(ws)
	}
	if err := r.prepareWorkspaceForRegister(&ws); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	for _, dep := range ws.RoDeps {
		if dep.WorkspaceID == "" {
			continue
		}
		target, ok := r.workspaces[dep.WorkspaceID]
		if !ok || target.IsExpired(now) {
			return fmt.Errorf("%w: ro_dep workspace %q no longer exists", ErrNotFound, dep.WorkspaceID)
		}
	}
	return r.registerLocked(ws)
}

func (r *Registry) prepareWorkspaceForRegister(ws *Workspace) error {
	if err := ValidateID(ws.ID); err != nil {
		return err
	}
	if !ws.Mode.Valid() {
		return fmt.Errorf("workspace: invalid mode %q", ws.Mode)
	}
	if !ws.Kind.Valid() {
		return fmt.Errorf("workspace: invalid kind %q", ws.Kind)
	}
	ws.Kind = ws.Kind.Normalized()
	if ws.ParentID != "" {
		if err := ValidateID(ws.ParentID); err != nil {
			return fmt.Errorf("workspace: invalid parent_id: %w", err)
		}
	}
	ws.Purpose = SanitizePurpose(ws.Purpose)
	if ws.Root == "" {
		return fmt.Errorf("%w: empty root for %q", ErrPathEscape, ws.ID)
	}
	return nil
}

// Register adds or updates a workspace entry after validating its ID and mode.
func (r *Registry) Register(ws Workspace) error {
	if err := r.prepareWorkspaceForRegister(&ws); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registerLocked(ws)
}

func (r *Registry) registerLocked(ws Workspace) error {
	if ws.CreatedAt.IsZero() {
		ws.CreatedAt = r.now().UTC()
	}
	if ws.LastUsedAt.IsZero() {
		ws.LastUsedAt = ws.CreatedAt
	}
	ws = cloneWorkspace(ws)
	prev, existed := r.workspaces[ws.ID]
	r.workspaces[ws.ID] = ws
	_, hadLock := r.wsLocks[ws.ID]
	if !hadLock {
		r.wsLocks[ws.ID] = &wsLockEntry{}
	}
	if err := r.saveLocked(); err != nil {
		if existed {
			r.workspaces[ws.ID] = prev
		} else {
			delete(r.workspaces, ws.ID)
			if !hadLock {
				if entry, ok := r.wsLocks[ws.ID]; ok && entry.refs == 0 {
					delete(r.wsLocks, ws.ID)
				}
			}
		}
		return err
	}
	return nil
}

// Get retrieves an active, non-expired workspace by ID.
func (r *Registry) Get(id string) (Workspace, error) {
	if err := ValidateID(id); err != nil {
		return Workspace{}, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	ws, ok := r.workspaces[id]
	if !ok {
		return Workspace{}, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if ws.IsExpired(now) {
		return Workspace{}, fmt.Errorf("%w: %q expired", ErrNotFound, id)
	}
	return cloneWorkspace(ws), nil
}

// List returns all non-expired registered workspaces sorted by ID.
func (r *Registry) List() []Workspace {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	out := make([]Workspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		out = append(out, cloneWorkspace(ws))
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// ListBaselines returns active non-expired baseline workspaces sorted by ID,
// along with the count of active session-scoped workspaces.
func (r *Registry) ListBaselines() ([]Workspace, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	baselines := make([]Workspace, 0, len(r.workspaces))
	sessionCount := 0
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		if ws.Kind.Normalized() == KindSession {
			sessionCount++
			continue
		}
		baselines = append(baselines, cloneWorkspace(ws))
	}
	sort.Slice(baselines, func(i, j int) bool {
		return baselines[i].ID < baselines[j].ID
	})
	return baselines, sessionCount
}

// CountActive returns the number of non-expired workspaces in the registry.
func (r *Registry) CountActive() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	count := 0
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) {
			count++
		}
	}
	return count
}

// CountByKind returns the number of non-expired workspaces matching kind.
func (r *Registry) CountByKind(kind Kind) int {
	target := kind.Normalized()
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	count := 0
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) && ws.Kind.Normalized() == target {
			count++
		}
	}
	return count
}

// HasEntry reports whether id exists in the registry (regardless of expiration).
func (r *Registry) HasEntry(id string) bool {
	if r == nil {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, ok := r.workspaces[id]
	return ok
}

// ModeCounts returns the active non-expired workspace counts grouped by mode.
func (r *Registry) ModeCounts() map[PermissionMode]int {
	counts := map[PermissionMode]int{
		ModeRead:  0,
		ModeWrite: 0,
		ModeExec:  0,
	}
	if r == nil {
		return counts
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	now := r.now()
	for _, ws := range r.workspaces {
		if !ws.IsExpired(now) {
			counts[ws.Mode]++
		}
	}
	return counts
}

// DeleteIfUnreferenced atomically checks ro_deps references (unless force is true)
// and removes the workspace entry under r.mu so concurrent forks cannot dangle.
func (r *Registry) DeleteIfUnreferenced(id string, now time.Time, force bool) (bool, error) {
	if err := ValidateID(id); err != nil {
		return false, err
	}
	r.mu.Lock()
	prev, ok := r.workspaces[id]
	if !ok {
		r.mu.Unlock()
		return false, fmt.Errorf("%w: %q", ErrNotFound, id)
	}
	if !force {
		for _, ws := range r.workspaces {
			if ws.ID == id || ws.IsExpired(now) {
				continue
			}
			for _, dep := range ws.RoDeps {
				if dep.WorkspaceID == id {
					r.mu.Unlock()
					return true, nil
				}
			}
		}
	}
	delete(r.workspaces, id)
	hooks, err := r.commitRemovalsLocked([]Workspace{prev})
	r.mu.Unlock()
	if err != nil {
		return false, err
	}
	for _, fn := range hooks {
		fn(id)
	}
	return false, nil
}

// Delete removes a workspace entry by ID.
func (r *Registry) Delete(id string) error {
	_, err := r.DeleteIfUnreferenced(id, time.Time{}, true)
	return err
}

// PurgeExpired removes and returns all workspaces expired at now.
func (r *Registry) PurgeExpired(now time.Time) ([]Workspace, error) {
	return r.PurgeExpiredIf(now, nil)
}

// PurgeExpiredIf removes expired workspaces unless skip returns true or another active workspace references them via ro_deps.
func (r *Registry) PurgeExpiredIf(now time.Time, skip func(wsID string) bool) ([]Workspace, error) {
	if r == nil {
		return nil, nil
	}
	return r.purgeMatchingWithProtected(now, func(ws Workspace, protected map[string]bool) bool {
		if !ws.IsExpired(now) || protected[ws.ID] {
			return false
		}
		if skip != nil && skip(ws.ID) {
			return false
		}
		return true
	})
}

func (r *Registry) commitRemovalsLocked(removed []Workspace) ([]func(string), error) {
	if err := r.saveLocked(); err != nil {
		for _, ws := range removed {
			r.workspaces[ws.ID] = ws
		}
		return nil, err
	}
	for _, ws := range removed {
		delete(r.lastTouchFlushed, ws.ID)
		if entry, ok := r.wsLocks[ws.ID]; ok && entry.refs == 0 {
			delete(r.wsLocks, ws.ID)
		}
	}
	return slices.Clone(r.evictHooks), nil
}

func (r *Registry) saveLocked() error {
	if r.statePath == "" {
		return nil
	}
	items := make([]persistedWorkspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		items = append(items, persistedWorkspace(ws))
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ID < items[j].ID
	})
	payload, err := json.MarshalIndent(persistedState{
		Version:    1,
		Workspaces: items,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("workspace: marshal state: %w", err)
	}
	payload = append(payload, '\n')
	if err := atomicfile.WriteFile0600(r.statePath, payload); err != nil {
		return fmt.Errorf("workspace: persist state: %w", err)
	}
	return nil
}

// Touch updates LastUsedAt for id and flushes persisted state at most once per 5 minutes.
func (r *Registry) Touch(id string) {
	if r == nil || ValidateID(id) != nil {
		return
	}
	r.mu.Lock()
	now := r.now().UTC()
	ws, ok := r.workspaces[id]
	if !ok || ws.IsExpired(now) {
		r.mu.Unlock()
		return
	}
	if r.lastTouchFlushed == nil {
		r.lastTouchFlushed = make(map[string]time.Time)
	}
	lastFlushed, hasFlushed := r.lastTouchFlushed[id]
	if !hasFlushed {
		lastFlushed = ws.LastUsedAt
		if !lastFlushed.IsZero() {
			r.lastTouchFlushed[id] = lastFlushed
		}
	}
	ws.LastUsedAt = now
	r.workspaces[id] = ws
	if lastFlushed.IsZero() || now.Sub(lastFlushed) >= 5*time.Minute {
		if err := r.saveLocked(); err == nil {
			r.lastTouchFlushed[id] = now
		}
	}
	r.mu.Unlock()
}

// ReferencedRepos returns a lowercase set of all repository names referenced by entries in the registry.
func (r *Registry) ReferencedRepos() map[string]bool {
	out := make(map[string]bool)
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, ws := range r.workspaces {
		if ws.Repo != "" {
			out[strings.ToLower(ws.Repo)] = true
		}
	}
	return out
}

// ReferencedByRoDeps returns the set of workspace IDs currently referenced as ro_deps by any active workspace.
func (r *Registry) ReferencedByRoDeps(now time.Time) map[string]bool {
	out := make(map[string]bool)
	if r == nil {
		return out
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.referencedByRoDepsLocked(now)
}

func (r *Registry) referencedByRoDepsLocked(now time.Time) map[string]bool {
	out := make(map[string]bool)
	for _, ws := range r.workspaces {
		if ws.IsExpired(now) {
			continue
		}
		for _, spec := range ws.RoDeps {
			depID := strings.TrimSpace(spec.WorkspaceID)
			if depID != "" && depID != ws.ID {
				out[depID] = true
			}
		}
	}
	return out
}

// EvictionCandidates returns active workspaces ordered from safest/oldest to evict first
// (session workspaces before baselines, non-immutable before immutable, LRU by ActivityTime).
// Workspaces referenced as ro_deps by another active workspace are excluded.
func (r *Registry) EvictionCandidates(now time.Time) []Workspace {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	protected := r.referencedByRoDepsLocked(now)
	out := make([]Workspace, 0, len(r.workspaces))
	for _, ws := range r.workspaces {
		if !ws.Pinned && !ws.IsExpired(now) && !protected[ws.ID] {
			out = append(out, cloneWorkspace(ws))
		}
	}
	r.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		aSess := a.Kind.Normalized() == KindSession
		bSess := b.Kind.Normalized() == KindSession
		if aSess != bSess {
			return aSess
		}
		if a.Immutable != b.Immutable {
			return !a.Immutable
		}
		at, bt := a.ActivityTime(), b.ActivityTime()
		if !at.Equal(bt) {
			return at.Before(bt)
		}
		return a.ID < b.ID
	})
	return out
}

// PurgeIdle removes non-immutable workspaces whose ActivityTime has been idle for at least idleTTL.
func (r *Registry) PurgeIdle(now time.Time, idleTTL time.Duration) ([]Workspace, error) {
	return r.PurgeIdleIf(now, idleTTL, nil)
}

// PurgeIdleIf removes non-immutable idle workspaces unless skip returns true or another active workspace references it via ro_deps.
func (r *Registry) PurgeIdleIf(now time.Time, idleTTL time.Duration, skip func(wsID string) bool) ([]Workspace, error) {
	if r == nil || idleTTL <= 0 {
		return nil, nil
	}
	cutoff := now.Add(-idleTTL)
	return r.purgeMatchingWithProtected(now, func(ws Workspace, protected map[string]bool) bool {
		if ws.Pinned || ws.Immutable || ws.IsExpired(now) || protected[ws.ID] {
			return false
		}
		if skip != nil && skip(ws.ID) {
			return false
		}
		return !ws.ActivityTime().After(cutoff)
	})
}

func (r *Registry) purgeMatchingWithProtected(now time.Time, match func(Workspace, map[string]bool) bool) ([]Workspace, error) {
	r.mu.Lock()
	protected := r.referencedByRoDepsLocked(now)
	var removed []Workspace
	for id, ws := range r.workspaces {
		if match(ws, protected) {
			removed = append(removed, ws)
			delete(r.workspaces, id)
		}
	}
	if len(removed) == 0 {
		r.mu.Unlock()
		return nil, nil
	}
	sort.Slice(removed, func(i, j int) bool {
		return removed[i].ID < removed[j].ID
	})
	hooks, err := r.commitRemovalsLocked(removed)
	r.mu.Unlock()
	if err != nil {
		return nil, err
	}
	for _, ws := range removed {
		for _, fn := range hooks {
			fn(ws.ID)
		}
	}
	return removed, nil
}

// DirSizeBytes returns the recursive file byte total inside root, ignoring missing directories.
func DirSizeBytes(root string) int64 {
	total, _ := DirSizeBytesChecked(root)
	return total
}

// DirSizeBytesChecked returns the recursive file byte total inside root and returns an error
// if any non-missing subdirectory cannot be traversed (e.g. chmod 000 EACCES).
func DirSizeBytesChecked(root string) (int64, error) {
	var total int64
	var firstErr error
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && firstErr == nil {
				firstErr = err
			}
			return nil
		}
		if d.IsDir() {
			return nil
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
		} else if !errors.Is(iErr, os.ErrNotExist) && firstErr == nil {
			firstErr = iErr
		}
		return nil
	})
	return total, firstErr
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
