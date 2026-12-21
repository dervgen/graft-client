package remoterun

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/dervgen/graft-client/internal/workspace"
)

const (
	// MaxSyncArchiveBytes limits the uncompressed sanitized source payload staged to a remote runner.
	MaxSyncArchiveBytes int64 = 512 << 20
	// MaxSyncFileCount limits total file entries staged per remote sync.
	MaxSyncFileCount = 50000
)

// SyncManifest summarizes files packaged into a remote runner tar.gz archive.
type SyncManifest struct {
	Files       int
	TotalBytes  int64
	ArchiveSize int64
}

// BuildWorkspaceArchive writes a sanitized .tar.gz containing sources using os.OpenRoot.
// Symlinks, .git metadata, and sensitive secret files are never included.
// When multiRepoLayout is true, files from each source are nested under <source.MountName>/;
// otherwise, files from sources[0] are placed directly at the archive root.
func BuildWorkspaceArchive(ctx context.Context, dstPath string, sources []SyncSource, multiRepoLayout bool) (SyncManifest, error) {
	if len(sources) == 0 {
		return SyncManifest{}, fmt.Errorf("%w: at least one sync source is required", ErrInvalidInput)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		return SyncManifest{}, fmt.Errorf("mkdir archive dir: %w", err)
	}

	outFile, err := openArchiveFileNoFollow(dstPath)
	if err != nil {
		return SyncManifest{}, fmt.Errorf("create archive: %w", err)
	}
	success := false
	defer func() {
		_ = outFile.Close()
		if !success {
			_ = os.Remove(dstPath)
		}
	}()

	gzWriter := gzip.NewWriter(outFile)
	tarWriter := tar.NewWriter(gzWriter)

	var manifest SyncManifest
	var dirCount int
	seenNames := make(map[string]bool)

	for idx, src := range sources {
		if strings.TrimSpace(src.Root) == "" {
			return SyncManifest{}, fmt.Errorf("%w: source %d missing root", ErrInvalidInput, idx)
		}
		prefix := ""
		if multiRepoLayout {
			name := strings.Trim(strings.TrimSpace(src.MountName), "/\\")
			if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
				return SyncManifest{}, fmt.Errorf("%w: invalid mount name %q", ErrInvalidInput, src.MountName)
			}
			if seenNames[name] {
				return SyncManifest{}, fmt.Errorf("%w: duplicate mount name %q", ErrInvalidInput, name)
			}
			seenNames[name] = true
			prefix = name
		}

		if err := appendRootToTar(ctx, tarWriter, src.Root, prefix, &manifest, &dirCount); err != nil {
			return SyncManifest{}, err
		}
	}

	if err := tarWriter.Close(); err != nil {
		return SyncManifest{}, fmt.Errorf("close tar archive: %w", err)
	}
	if err := gzWriter.Close(); err != nil {
		return SyncManifest{}, fmt.Errorf("close gzip stream: %w", err)
	}
	if info, statErr := outFile.Stat(); statErr == nil {
		manifest.ArchiveSize = info.Size()
	}
	success = true
	return manifest, nil
}

func appendRootToTar(ctx context.Context, tw *tar.Writer, wsRoot, prefix string, manifest *SyncManifest, dirCount *int) error {
	root, err := os.OpenRoot(wsRoot)
	if err != nil {
		return fmt.Errorf("open workspace root %q: %w", wsRoot, err)
	}
	defer func() { _ = root.Close() }()

	rootFS := root.FS()
	return fs.WalkDir(rootFS, ".", func(rel string, d fs.DirEntry, walkErr error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if walkErr != nil {
			if errors.Is(walkErr, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("walk workspace path %q: %w", rel, walkErr)
		}
		clean := path.Clean(filepath.ToSlash(rel))
		if clean == "." {
			return nil
		}
		if workspace.IsGitInternal(clean) || workspace.IsSensitivePath(clean) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}

		tarName := clean
		if prefix != "" {
			tarName = path.Join(prefix, clean)
		}

		if d.IsDir() {
			*dirCount++
			if *dirCount+manifest.Files > MaxSyncFileCount {
				return fmt.Errorf("%w: sync archive exceeds %d entries", ErrQuotaExceeded, MaxSyncFileCount)
			}
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     tarName + "/",
				Mode:     0o755,
			})
		}
		if !d.Type().IsRegular() {
			return nil
		}

		f, err := workspace.OpenReadInRoot(root, clean)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) || errors.Is(err, workspace.ErrPathEscape) {
				return nil
			}
			return err
		}
		defer func() { _ = f.Close() }()
		info, err := f.Stat()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		manifest.Files++
		if *dirCount+manifest.Files > MaxSyncFileCount {
			return fmt.Errorf("%w: sync archive exceeds %d entries", ErrQuotaExceeded, MaxSyncFileCount)
		}
		fileSize := info.Size()
		if fileSize < 0 || fileSize > MaxSyncArchiveBytes-manifest.TotalBytes {
			return fmt.Errorf("%w: workspace size exceeds %d bytes sync limit", ErrQuotaExceeded, MaxSyncArchiveBytes)
		}
		manifest.TotalBytes += fileSize

		mode := int64(info.Mode().Perm())
		if mode == 0 {
			mode = 0o644
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg,
			Name:     tarName,
			Size:     info.Size(),
			Mode:     mode,
			ModTime:  info.ModTime().UTC(),
		}); err != nil {
			return err
		}
		if _, err := io.CopyN(tw, f, info.Size()); err != nil {
			return fmt.Errorf("archive file %q changed during read: %w", clean, err)
		}
		return nil
	})
}
