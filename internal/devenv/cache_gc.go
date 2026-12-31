package devenv

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// CacheCategoryStatus reports disk usage and file count for one language/build cache category.
type CacheCategoryStatus struct {
	Category  string   `json:"category"`
	Paths     []string `json:"paths"`
	Bytes     int64    `json:"bytes"`
	FileCount int      `json:"file_count"`
}

// CacheStatusReport summarizes shared cache disk consumption and retention settings.
type CacheStatusReport struct {
	LastGCAt              *time.Time            `json:"last_gc_at,omitempty"`
	Categories            []CacheCategoryStatus `json:"categories"`
	TotalBytes            int64                 `json:"total_bytes"`
	MaxCacheBytes         int64                 `json:"max_cache_bytes"`
	RetentionDays         int                   `json:"retention_days"`
	GCIntervalSeconds     int64                 `json:"gc_interval_seconds"`
	LastGCReclaimedBytes  int64                 `json:"last_gc_reclaimed_bytes,omitempty"`
	LastGCFilesDeleted    int                   `json:"last_gc_files_deleted,omitempty"`
	ToolchainsDiskBytes   int64                 `json:"toolchains_disk_bytes"`
	EffectiveCachePercent float64               `json:"usage_percent,omitempty"`
}

// CacheGCRequest configures an on-demand or scheduled cache cleanup pass.
type CacheGCRequest struct {
	Categories         []string `json:"categories,omitempty"`
	MaxAgeDays         int      `json:"max_age_days,omitempty"`
	MaxCacheBytes      int64    `json:"max_cache_bytes,omitempty"`
	TargetReclaimBytes int64    `json:"target_reclaim_bytes,omitempty"`
	DryRun             bool     `json:"dry_run"`
	TryOnly            bool     `json:"-"`
}

// CacheCategoryGCResult summarizes cleanup results for one cache category.
type CacheCategoryGCResult struct {
	Category       string `json:"category"`
	BeforeBytes    int64  `json:"before_bytes"`
	AfterBytes     int64  `json:"after_bytes"`
	ReclaimedBytes int64  `json:"reclaimed_bytes"`
	DeletedFiles   int    `json:"deleted_files"`
	TTLDeleted     int    `json:"ttl_deleted"`
	LRUDeleted     int    `json:"lru_deleted"`
}

// CacheGCReport summarizes a completed or simulated cache GC run.
type CacheGCReport struct {
	RanAt          time.Time               `json:"ran_at"`
	Categories     []CacheCategoryGCResult `json:"categories"`
	Errors         []string                `json:"errors,omitempty"`
	BeforeBytes    int64                   `json:"before_bytes"`
	AfterBytes     int64                   `json:"after_bytes"`
	ReclaimedBytes int64                   `json:"reclaimed_bytes"`
	DeletedFiles   int                     `json:"deleted_files"`
	MaxCacheBytes  int64                   `json:"max_cache_bytes"`
	MaxAgeDays     int                     `json:"max_age_days"`
	DryRun         bool                    `json:"dry_run"`
}

type cacheSubdirSpec struct {
	category string
	path     string
	tier     int // 1 = ephemeral build caches (evict first), 2 = re-fetchable caches, 3 = offline stores
}

// ValidCacheCategories lists supported cache cleanup category names.
var ValidCacheCategories = []string{"go", "bazel", "cpp", "npm", "python"}

func resolvePathWithAncestors(absPath string) (string, bool) {
	cur := filepath.Clean(absPath)
	var suffix []string
	for {
		realPath, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(suffix) - 1; i >= 0; i-- {
				realPath = filepath.Join(realPath, suffix[i])
			}
			return filepath.Clean(realPath), true
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", false
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), true
		}
		suffix = append(suffix, filepath.Base(cur))
		cur = parent
	}
}

func isWithinDir(base, target string) bool {
	if strings.TrimSpace(base) == "" || strings.TrimSpace(target) == "" {
		return false
	}
	absBase, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	absTarget, err := filepath.Abs(target)
	if err != nil {
		return false
	}
	realBase, ok := resolvePathWithAncestors(absBase)
	if !ok {
		return false
	}
	realTarget, ok := resolvePathWithAncestors(absTarget)
	if !ok {
		return false
	}
	rel, err := filepath.Rel(realBase, realTarget)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (m *Manager) cacheSubdirs() []cacheSubdirSpec {
	p := m.CachePaths()
	specs := []cacheSubdirSpec{
		// Tier 1: ephemeral build / action caches (safest & highest churn to trim first)
		{category: "go", path: p["go_gocache"], tier: 1},
		{category: "go", path: p["go_golangci_lint"], tier: 1},
		{category: "bazel", path: p["bazel_disk_cache"], tier: 1},
		{category: "bazel", path: p["bazel_outputs"], tier: 1},
		{category: "cpp", path: p["cpp_ccache"], tier: 1},
		{category: "cpp", path: p["cpp_llvm_tmp"], tier: 1},
		// Tier 2: re-fetchable package / repository caches
		{category: "bazel", path: p["bazel_repo_cache"], tier: 2},
		{category: "npm", path: p["npm_cache"], tier: 2},
		{category: "python", path: p["python_pip"], tier: 2},
		{category: "python", path: p["python_uv"], tier: 2},
		// Tier 3: high-value offline dependency stores
		{category: "npm", path: p["npm_pnpm_store"], tier: 3},
		{category: "npm", path: p["npm_corepack"], tier: 3},
		{category: "bazel", path: p["bazel_distdir"], tier: 3},
		{category: "bazel", path: p["bazel_bazelisk"], tier: 3},
	}
	// Never prune an external host GomodCacheDir outside m.CacheDir().
	if isWithinDir(m.CacheDir(), p["go_gomod"]) {
		specs = append(specs, cacheSubdirSpec{category: "go", path: p["go_gomod"], tier: 3})
	}
	return specs
}

func (m *Manager) effectiveMaxCacheBytes(override int64) int64 {
	if override < 0 {
		return 0
	}
	if override > 0 {
		return override
	}
	if m.cfg.MaxCacheBytes < 0 {
		return 0
	}
	if m.cfg.MaxCacheBytes == 0 {
		return DefaultMaxCacheBytes
	}
	return m.cfg.MaxCacheBytes
}

func (m *Manager) effectiveRetentionDays(override int) int {
	if override < 0 {
		return 0
	}
	if override > 0 {
		return override
	}
	if m.cfg.CacheRetentionDays < 0 {
		return 0
	}
	if m.cfg.CacheRetentionDays == 0 {
		return DefaultCacheRetentionDays
	}
	return m.cfg.CacheRetentionDays
}

// ComputeCacheStatus measures disk usage across all managed cache categories and toolchains.
func (m *Manager) ComputeCacheStatus() CacheStatusReport {
	if m == nil {
		return CacheStatusReport{}
	}
	m.gcMu.RLock()
	defer m.gcMu.RUnlock()
	byCat := make(map[string]*CacheCategoryStatus, len(ValidCacheCategories))
	for _, cat := range ValidCacheCategories {
		byCat[cat] = &CacheCategoryStatus{Category: cat}
	}

	var total int64
	seenDirs := make(map[string]bool)
	for _, spec := range m.cacheSubdirs() {
		clean := filepath.Clean(spec.path)
		if seenDirs[clean] {
			continue
		}
		seenDirs[clean] = true
		cs := byCat[spec.category]
		cs.Paths = append(cs.Paths, clean)
		sz, cnt := dirSizeAndFiles(clean)
		cs.Bytes += sz
		cs.FileCount += cnt
		total += sz
	}

	cats := make([]CacheCategoryStatus, 0, len(ValidCacheCategories))
	for _, cat := range ValidCacheCategories {
		cs := byCat[cat]
		sort.Strings(cs.Paths)
		cats = append(cats, *cs)
	}

	maxBytes := m.effectiveMaxCacheBytes(0)
	var pct float64
	if maxBytes > 0 {
		pct = float64(total) * 100.0 / float64(maxBytes)
	}
	tcBytes, _ := dirSizeAndFiles(m.ToolchainsDir())

	rep := CacheStatusReport{
		TotalBytes:            total,
		MaxCacheBytes:         maxBytes,
		RetentionDays:         m.effectiveRetentionDays(0),
		GCIntervalSeconds:     int64(m.cfg.CacheGCInterval.Seconds()),
		Categories:            cats,
		ToolchainsDiskBytes:   tcBytes,
		EffectiveCachePercent: pct,
	}

	m.stateMu.RLock()
	if !m.lastGCAt.IsZero() {
		ts := m.lastGCAt
		rep.LastGCAt = &ts
	}
	if m.lastGCRep != nil {
		rep.LastGCReclaimedBytes = m.lastGCRep.ReclaimedBytes
		rep.LastGCFilesDeleted = m.lastGCRep.DeletedFiles
	}
	m.stateMu.RUnlock()
	return rep
}

// MaybePeriodicGC runs cache GC if at least CacheGCInterval has elapsed since the previous run.
func (m *Manager) MaybePeriodicGC(ctx context.Context) (CacheGCReport, bool, error) {
	if m == nil {
		return CacheGCReport{}, false, nil
	}
	if !m.gcMu.TryLock() {
		return CacheGCReport{}, false, nil
	}
	defer m.gcMu.Unlock()

	now := m.cfg.Now().UTC()
	m.stateMu.RLock()
	last := m.lastGCAt
	m.stateMu.RUnlock()

	if !last.IsZero() && now.Sub(last) < m.cfg.CacheGCInterval {
		return CacheGCReport{}, false, nil
	}
	selectedCats, err := normalizeCacheCategories(nil)
	if err != nil {
		return CacheGCReport{}, false, err
	}
	rep, err := m.runCacheGCLocked(ctx, CacheGCRequest{DryRun: false}, selectedCats)
	return rep, true, err
}

type cacheFileItem struct {
	modTime  time.Time
	category string
	rootDir  string
	path     string
	size     int64
	tier     int
}

// RunCacheGC performs TTL-based expiration and tiered LRU budget trimming across Go, Bazel,
// C++/LLVM, npm/pnpm, and Python caches.
func (m *Manager) RunCacheGC(ctx context.Context, req CacheGCRequest) (CacheGCReport, error) {
	if m == nil {
		return CacheGCReport{}, nil
	}
	selectedCats, err := normalizeCacheCategories(req.Categories)
	if err != nil {
		return CacheGCReport{}, err
	}

	if req.DryRun {
		m.gcMu.RLock()
		defer m.gcMu.RUnlock()
	} else if req.TryOnly {
		if !m.gcMu.TryLock() {
			return CacheGCReport{DryRun: false}, nil
		}
		defer m.gcMu.Unlock()
	} else {
		m.gcMu.Lock()
		defer m.gcMu.Unlock()
	}
	return m.runCacheGCLocked(ctx, req, selectedCats)
}

func (m *Manager) runCacheGCLocked(ctx context.Context, req CacheGCRequest, selectedCats map[string]bool) (CacheGCReport, error) {
	now := m.cfg.Now().UTC()
	maxAgeDays := m.effectiveRetentionDays(req.MaxAgeDays)
	maxBytes := m.effectiveMaxCacheBytes(req.MaxCacheBytes)

	catResults := make(map[string]*CacheCategoryGCResult, len(selectedCats))
	for _, cat := range ValidCacheCategories {
		if selectedCats[cat] {
			catResults[cat] = &CacheCategoryGCResult{Category: cat}
		}
	}

	var allFiles []cacheFileItem
	var beforeTotal int64
	var errs []string
	visitedRoots := make([]string, 0, 16)
	seenPaths := make(map[string]bool)

	for _, spec := range m.cacheSubdirs() {
		if !selectedCats[spec.category] {
			continue
		}
		cleanRoot := filepath.Clean(spec.path)
		if seenPaths[cleanRoot] {
			continue
		}
		seenPaths[cleanRoot] = true
		if _, statErr := os.Stat(cleanRoot); os.IsNotExist(statErr) {
			continue
		}
		visitedRoots = append(visitedRoots, cleanRoot)

		walkErr := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, wErr error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if wErr != nil {
				return nil //nolint:nilerr // best-effort cache scan skips unreadable entries
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			info, iErr := d.Info()
			if iErr != nil {
				return nil //nolint:nilerr // entry disappeared or unreadable during scan
			}
			sz := info.Size()
			beforeTotal += sz
			catResults[spec.category].BeforeBytes += sz
			if isProtectedCacheFile(d.Name()) {
				return nil
			}
			allFiles = append(allFiles, cacheFileItem{
				category: spec.category,
				rootDir:  cleanRoot,
				path:     p,
				size:     sz,
				modTime:  fileLastAccessTime(info),
				tier:     spec.tier,
			})
			return nil
		})
		if walkErr != nil && !errors.Is(walkErr, context.Canceled) {
			errs = append(errs, fmt.Sprintf("%s: %v", cleanRoot, walkErr))
		}
	}

	deleted := make([]bool, len(allFiles))
	var reclaimed int64
	var deletedCount int

	deleteItem := func(idx int, reason string) {
		it := allFiles[idx]
		if !req.DryRun {
			if rmErr := removeWritableFile(it.path); rmErr != nil && !os.IsNotExist(rmErr) {
				errs = append(errs, fmt.Sprintf("remove %s: %v", it.path, rmErr))
				return
			}
		}
		deleted[idx] = true
		reclaimed += it.size
		deletedCount++
		cr := catResults[it.category]
		cr.ReclaimedBytes += it.size
		cr.DeletedFiles++
		if reason == "ttl" {
			cr.TTLDeleted++
		} else {
			cr.LRUDeleted++
		}
	}

	// Pass 1: TTL expiration for stale files (clamp days to prevent time.AddDate overflow).
	if maxAgeDays > 0 {
		if maxAgeDays > 36500 {
			maxAgeDays = 36500
		}
		cutoff := now.AddDate(0, 0, -maxAgeDays)
		for i, it := range allFiles {
			if ctx.Err() != nil {
				break
			}
			if it.modTime.Before(cutoff) {
				deleteItem(i, "ttl")
			}
		}
	}

	// Pass 2: Tiered LRU trim if remaining cache exceeds maxBytes or TargetReclaimBytes is not yet met.
	remainingBytes := beforeTotal - reclaimed
	needMoreForBudget := maxBytes > 0 && remainingBytes > maxBytes
	needMoreForTarget := req.TargetReclaimBytes > 0 && reclaimed < req.TargetReclaimBytes
	if needMoreForBudget || needMoreForTarget {
		surviving := make([]int, 0, len(allFiles))
		for i := range allFiles {
			if !deleted[i] {
				surviving = append(surviving, i)
			}
		}
		sort.Slice(surviving, func(a, b int) bool {
			ia, ib := allFiles[surviving[a]], allFiles[surviving[b]]
			if ia.tier != ib.tier {
				return ia.tier < ib.tier
			}
			if !ia.modTime.Equal(ib.modTime) {
				return ia.modTime.Before(ib.modTime)
			}
			return ia.path < ib.path
		})

		for _, idx := range surviving {
			if ctx.Err() != nil {
				break
			}
			overBudget := maxBytes > 0 && (beforeTotal-reclaimed) > maxBytes
			underTarget := req.TargetReclaimBytes > 0 && reclaimed < req.TargetReclaimBytes
			if !overBudget && !underTarget {
				break
			}
			deleteItem(idx, "lru")
		}
	}

	// Prune empty nested directories left behind after actual deletions.
	if !req.DryRun && deletedCount > 0 {
		for _, root := range visitedRoots {
			pruneEmptySubdirs(root)
		}
	}

	catSlice := make([]CacheCategoryGCResult, 0, len(catResults))
	for _, cat := range ValidCacheCategories {
		cr, ok := catResults[cat]
		if !ok {
			continue
		}
		cr.AfterBytes = cr.BeforeBytes - cr.ReclaimedBytes
		if cr.AfterBytes < 0 {
			cr.AfterBytes = 0
		}
		catSlice = append(catSlice, *cr)
	}

	afterTotal := beforeTotal - reclaimed
	if afterTotal < 0 {
		afterTotal = 0
	}

	rep := CacheGCReport{
		RanAt:          now,
		DryRun:         req.DryRun,
		BeforeBytes:    beforeTotal,
		AfterBytes:     afterTotal,
		ReclaimedBytes: reclaimed,
		DeletedFiles:   deletedCount,
		MaxCacheBytes:  maxBytes,
		MaxAgeDays:     maxAgeDays,
		Categories:     catSlice,
		Errors:         errs,
	}

	if !req.DryRun && ctx.Err() == nil {
		repCopy := rep
		m.stateMu.Lock()
		m.lastGCAt = now
		m.lastGCRep = &repCopy
		m.stateMu.Unlock()
	}
	if !req.DryRun && m.cfg.Logger != nil && (deletedCount > 0 || len(errs) > 0) {
		m.cfg.Logger.InfoContext(ctx, "devenv cache gc finished",
			"reclaimed_bytes", rep.ReclaimedBytes,
			"deleted_files", rep.DeletedFiles,
			"after_bytes", rep.AfterBytes,
			"max_cache_bytes", rep.MaxCacheBytes,
			"error_count", len(rep.Errors),
		)
	}

	if err := ctx.Err(); err != nil {
		return rep, err
	}
	return rep, nil
}

func normalizeCacheCategories(raw []string) (map[string]bool, error) {
	out := make(map[string]bool, len(ValidCacheCategories))
	if len(raw) == 0 {
		for _, c := range ValidCacheCategories {
			out[c] = true
		}
		return out, nil
	}
	valid := make(map[string]bool, len(ValidCacheCategories))
	for _, c := range ValidCacheCategories {
		valid[c] = true
	}
	for _, item := range raw {
		norm := strings.ToLower(strings.TrimSpace(item))
		if norm == "" {
			continue
		}
		if norm == "all" {
			for _, c := range ValidCacheCategories {
				out[c] = true
			}
			continue
		}
		switch norm {
		case "c++", "llvm", "ccache":
			norm = "cpp"
		case "pnpm", "node":
			norm = "npm"
		case "uv", "pip":
			norm = "python"
		}
		if !valid[norm] {
			return nil, fmt.Errorf("%w: unknown cache category %q (valid: go, bazel, cpp, npm, python)", ErrInvalidRequest, item)
		}
		out[norm] = true
	}
	if len(out) == 0 {
		for _, c := range ValidCacheCategories {
			out[c] = true
		}
	}
	return out, nil
}

func isProtectedCacheFile(name string) bool {
	lower := strings.ToLower(name)
	return lower == ".keep" || lower == ".gitkeep" || strings.HasSuffix(lower, ".lock") || strings.HasSuffix(lower, ".lck")
}

func removeWritableFile(p string) error {
	if err := os.Remove(p); err == nil {
		return nil
	}
	// Go module cache files and parent directories are commonly chmod 0444/0555.
	// Adjust permissions strictly via O_NOFOLLOW file descriptors to avoid symlink TOCTOU.
	parent := filepath.Dir(p)
	var parentFD *os.File
	var restoreParent bool
	var origParentPerm os.FileMode
	if pf, err := os.OpenFile(parent, os.O_RDONLY|flagNoFollow|flagDirectory, 0); err == nil {
		parentFD = pf
		if info, sErr := pf.Stat(); sErr == nil && info.IsDir() && info.Mode().Perm()&0o200 == 0 {
			origParentPerm = info.Mode().Perm()
			if chErr := pf.Chmod(origParentPerm | 0o200); chErr == nil {
				restoreParent = true
			}
		}
	}
	if f, err := os.OpenFile(p, os.O_RDONLY|flagNoFollow|flagNonBlock, 0); err == nil {
		if info, sErr := f.Stat(); sErr == nil && info.Mode().IsRegular() {
			_ = f.Chmod(0o600)
		}
		_ = f.Close()
	}
	rmErr := os.Remove(p)
	if parentFD != nil {
		if restoreParent {
			_ = parentFD.Chmod(origParentPerm)
		}
		_ = parentFD.Close()
	}
	return rmErr
}

func pruneEmptySubdirs(root string) {
	var dirs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() || p == root {
			return nil //nolint:nilerr // best-effort empty directory scan
		}
		dirs = append(dirs, p)
		return nil
	})
	// Remove deepest directories first.
	sort.Slice(dirs, func(i, j int) bool {
		return len(dirs[i]) > len(dirs[j])
	})
	for _, d := range dirs {
		if ents, err := os.ReadDir(d); err == nil && len(ents) == 0 {
			_ = os.Remove(d)
		}
	}
}

func dirSizeAndFiles(root string) (int64, int) {
	if strings.TrimSpace(root) == "" {
		return 0, 0
	}
	var total int64
	var files int
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil //nolint:nilerr // best-effort directory size scan
		}
		if info, iErr := d.Info(); iErr == nil {
			total += info.Size()
			files++
		}
		return nil
	})
	return total, files
}
