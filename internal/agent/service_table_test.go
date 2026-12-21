package agent

import (
	"os"
	"testing"
	"time"
)

func TestServiceTableLifecycleAndIdleReap(t *testing.T) {
	tbl := NewServiceTable(2)
	defer tbl.CloseAll()

	rec, err := tbl.startWithExtraEnv("ws_1", "mock-svc", t.TempDir(), []string{os.Args[0], "-test.run=^TestHelperServiceSleeper$"}, 5173, 50*time.Millisecond, []string{"GRAFT_SERVICE_TEST=1"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	origins := tbl.AllowedLoopbackOrigins("ws_1")
	if len(origins) != 1 || origins[0] != "http://127.0.0.1:5173" {
		t.Fatalf("unexpected AllowedLoopbackOrigins: %v", origins)
	}
	if reaped := tbl.ReapExpired(time.Now().UTC().Add(time.Second)); reaped != 1 {
		t.Fatalf("expected 1 reaped service, got %d", reaped)
	}
	if _, err := tbl.ReadLogs(rec.ID); err != nil {
		t.Fatalf("ReadLogs: %v", err)
	}
	if err := tbl.Stop(rec.ID); err != nil {
		t.Fatalf("Stop: %v", err)
	}
}

func TestHelperServiceSleeper(t *testing.T) {
	if os.Getenv("GRAFT_SERVICE_TEST") != "1" {
		return
	}
	time.Sleep(10 * time.Second)
}
