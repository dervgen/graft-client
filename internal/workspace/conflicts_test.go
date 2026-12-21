package workspace

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSafeGitRef(t *testing.T) {
	valid := []string{"main", "origin/main", "feat/x-1_2", "HEAD~1", "main^1", "refs/graft/sync-base"}
	for _, ref := range valid {
		if !IsSafeGitRef(ref) {
			t.Fatalf("expected IsSafeGitRef(%q) = true", ref)
		}
	}
	invalid := []string{"", "-flag", "main..HEAD", "HEAD@{1}", "has space", "bad:ref"}
	for _, ref := range invalid {
		if IsSafeGitRef(ref) {
			t.Fatalf("expected IsSafeGitRef(%q) = false", ref)
		}
	}
}

func TestScanFileConflictMarkersBoundariesAndFullScan(t *testing.T) {
	wsDir := t.TempDir()

	// 1. Deleted/nonexistent file returns FileExists=false, no error.
	missingRep, err := ScanFileConflictHunks(wsDir, "deleted.txt")
	if err != nil || missingRep.FileExists || missingRep.MarkerCount != 0 {
		t.Fatalf("unexpected missing file report: rep=%+v err=%v", missingRep, err)
	}

	// 2. Binary file returns Binary=true without parsing false markers.
	if err := os.WriteFile(filepath.Join(wsDir, "bin.dat"), []byte{0x00, 0x01, '<', '<', '<', '<', '<', '<', '<'}, 0o644); err != nil {
		t.Fatal(err)
	}
	binRep, err := ScanFileConflictHunks(wsDir, "bin.dat")
	if err != nil || !binRep.FileExists || !binRep.Binary || binRep.MarkerCount != 0 {
		t.Fatalf("unexpected binary report: rep=%+v err=%v", binRep, err)
	}

	// 3. Large file (> 1 MiB) with conflict marker past 1 MiB:
	//    ScanFileConflictHunks sets ScanTruncated=true while ScanFileConflictMarkersFull detects the marker.
	var bigBuf strings.Builder
	padLine := "// padding line for large conflict verification\n"
	for bigBuf.Len() < MaxConflictScanBytes+2048 {
		bigBuf.WriteString(padLine)
	}
	bigBuf.WriteString("<<<<<<< HEAD\nours\n=======\ntheirs\n>>>>>>> main\n")
	if err := os.WriteFile(filepath.Join(wsDir, "large.go"), []byte(bigBuf.String()), 0o644); err != nil {
		t.Fatal(err)
	}

	hunkRep, err := ScanFileConflictHunks(wsDir, "large.go")
	if err != nil {
		t.Fatal(err)
	}
	if !hunkRep.ScanTruncated || hunkRep.MarkerCount != 0 {
		t.Fatalf("expected truncated MCP scan with 0 early markers, got %+v", hunkRep)
	}

	fullRep, err := ScanFileConflictMarkersFull(wsDir, "large.go")
	if err != nil {
		t.Fatal(err)
	}
	if fullRep.ScanTruncated || fullRep.MarkerCount != 1 {
		t.Fatalf("expected full scan to detect deep marker without truncation, got %+v", fullRep)
	}

	// 4. ParseUnmergedStatusEntries extracts unmerged records including rename-skipped records cleanly.
	rawStatus := "R  new.go\x00old.go\x00 M clean.go\x00UU conflict.go\x00DU gone.go\x00"
	recs, trunc := ParseUnmergedStatusEntries(rawStatus)
	if trunc || len(recs) != 2 || recs[0].Path != "conflict.go" || recs[1].Status != "DU" {
		t.Fatalf("unexpected unmerged parse result: recs=%+v trunc=%v", recs, trunc)
	}
}
