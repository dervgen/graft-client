package workspace

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestPlan0013_FleetStoreCountAndCorruptFilesDoNotBlockQuota(t *testing.T) {
	dir := t.TempDir()
	store, err := NewFleetStore(dir)
	if err != nil {
		t.Fatalf("NewFleetStore: %v", err)
	}
	for i := 0; i < MaxFleets-1; i++ {
		if _, err := store.Upsert(Fleet{
			ID:   fmt.Sprintf("fleet-%02d", i),
			Name: fmt.Sprintf("Fleet %d", i),
		}); err != nil {
			t.Fatalf("Upsert(%d): %v", i, err)
		}
	}
	// Add a corrupt valid-ID JSON file and an invalid-ID JSON file.
	if err := os.WriteFile(filepath.Join(dir, "corrupt-fleet.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "INVALID ID!.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := store.Count(); got != MaxFleets {
		t.Fatalf("expected lightweight Count()=%d (valid-ID files on disk), got %d", MaxFleets, got)
	}
	// Corrupt file must be excluded when checking quota, allowing the final valid fleet.
	if _, err := store.Upsert(Fleet{ID: "fleet-final", Name: "Final Fleet"}); err != nil {
		t.Fatalf("expected corrupt file not to block quota for fleet-final, got %v", err)
	}
	// Once MaxFleets valid fleets exist, creating one more must fail.
	if _, err := store.Upsert(Fleet{ID: "fleet-over", Name: "Over Quota"}); err == nil {
		t.Fatal("expected quota error once MaxFleets valid fleets exist")
	}
}

func TestPlan0013_ReviewStoreCountAndCorruptFilesDoNotBlockQuota(t *testing.T) {
	dir := t.TempDir()
	store, err := NewReviewStore(dir)
	if err != nil {
		t.Fatalf("NewReviewStore: %v", err)
	}
	for i := 0; i < MaxReviewCampaigns-1; i++ {
		if _, err := store.Create(ReviewCampaign{
			ID:    fmt.Sprintf("review-%02d", i),
			Title: fmt.Sprintf("Review %d", i),
		}); err != nil {
			t.Fatalf("Create(%d): %v", i, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "corrupt-review.json"), []byte("{not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "BAD ID!.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := store.Count(); got != MaxReviewCampaigns {
		t.Fatalf("expected lightweight Count()=%d (valid-ID files on disk), got %d", MaxReviewCampaigns, got)
	}
	if _, err := store.Create(ReviewCampaign{ID: "review-final", Title: "Final Review"}); err != nil {
		t.Fatalf("expected corrupt file not to block quota for review-final, got %v", err)
	}
	if _, err := store.Create(ReviewCampaign{ID: "review-over", Title: "Over Quota"}); err == nil {
		t.Fatal("expected quota error once MaxReviewCampaigns valid campaigns exist")
	}
}
