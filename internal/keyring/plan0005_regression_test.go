package keyring

import (
	"bytes"
	"path/filepath"
	"sync"
	"testing"

	"github.com/dervgen/graft-client/internal/envelope"
)

func TestEnsureAutoMasterKey_ConcurrentNoOverwrite(t *testing.T) {
	t.Parallel()

	keyPath := filepath.Join(t.TempDir(), "state", "master.key")
	const workers = 8
	keys := make([][]byte, workers)
	errs := make([]error, workers)

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			k, _, err := envelope.EnsureAutoMasterKey(keyPath, true)
			keys[idx] = k
			errs[idx] = err
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d EnsureAutoMasterKey failed: %v", i, errs[i])
		}
		if len(keys[i]) != 32 {
			t.Fatalf("worker %d returned key len %d, want 32", i, len(keys[i]))
		}
		if !bytes.Equal(keys[i], keys[0]) {
			t.Fatalf("concurrent EnsureAutoMasterKey returned divergent keys between worker 0 and %d", i)
		}
	}
}
