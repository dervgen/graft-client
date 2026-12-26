package pluginsrv

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
)

type fakeCmdCall struct {
	name string
	args []string
}

type fakeCommandRunner struct {
	bins   map[string]string
	calls  []fakeCmdCall
	handle func(name string, args []string) ([]byte, []byte, error)
}

func (f *fakeCommandRunner) LookPath(file string) (string, error) {
	if p, ok := f.bins[file]; ok {
		return p, nil
	}
	return "", errors.New("executable file not found")
}

func (f *fakeCommandRunner) Run(_ context.Context, name string, args ...string) ([]byte, []byte, error) {
	f.calls = append(f.calls, fakeCmdCall{name: name, args: append([]string(nil), args...)})
	if f.handle != nil {
		return f.handle(name, args)
	}
	return nil, nil, nil
}

func runRPCExchange(t *testing.T, srv *Server, requests []map[string]any) []map[string]any {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW)
		_ = outW.Close()
	}()

	go func() {
		enc := json.NewEncoder(inW)
		for _, req := range requests {
			_ = enc.Encode(req)
		}
		_ = inW.Close()
	}()

	var responses []map[string]any
	scanner := bufio.NewScanner(outR)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		var m map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &m); err != nil {
			t.Fatalf("decode response: %v (raw=%s)", err, scanner.Text())
		}
		responses = append(responses, m)
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve error: %v", err)
	}
	return responses
}

func extractToolResultText(t *testing.T, resp map[string]any) (string, bool) {
	t.Helper()
	res, ok := resp["result"].(map[string]any)
	if !ok {
		t.Fatalf("missing result in %v", resp)
	}
	isErr, _ := res["isError"].(bool)
	content, ok := res["content"].([]any)
	if !ok || len(content) == 0 {
		t.Fatalf("missing content in %v", res)
	}
	first, _ := content[0].(map[string]any)
	text, _ := first["text"].(string)
	return text, isErr
}

func TestGDriveServerLifecycleAndGuardrails(t *testing.T) {
	runner := &fakeCommandRunner{
		bins: map[string]string{"rclone": "/usr/bin/rclone"},
		handle: func(_ string, args []string) ([]byte, []byte, error) {
			switch args[0] {
			case "listremotes":
				return []byte("models_ro:\narchive_p1:\n"), nil, nil
			case "lsjson":
				return []byte(`[{"Path":"a.bin","Name":"a.bin","Size":12,"IsDir":false}]`), nil, nil
			case "copy", "deletefile":
				return []byte("transferred 1"), nil, nil
			default:
				return nil, []byte("unexpected"), errors.New("unexpected")
			}
		},
	}
	srv := NewGDriveServer(GDriveOptions{Runner: runner})

	// Verify Tier annotations: drive_delete must be destructive.
	tools := srv.Tools()
	if len(tools) != 5 {
		t.Fatalf("expected 5 gdrive tools, got %d", len(tools))
	}
	for _, td := range tools {
		if td.Name == "drive_delete" && (td.Annotations.DestructiveHint == nil || !*td.Annotations.DestructiveHint) {
			t.Fatalf("drive_delete must advertise destructiveHint=true")
		}
		if td.Name == "drive_status" && (td.Annotations.ReadOnlyHint == nil || !*td.Annotations.ReadOnlyHint) {
			t.Fatalf("drive_status must advertise readOnlyHint=true")
		}
	}

	resps := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "drive_status", "arguments": map[string]any{}}},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "drive_ls", "arguments": map[string]any{"remote": "models_ro", "path": "datasets"}}},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "drive_ls", "arguments": map[string]any{"remote": "models_ro", "path": "../secret"}}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "drive_download", "arguments": map[string]any{"remote": "models_ro", "remote_path": "a.bin", "local_path": "/tmp/a.bin"}}},
		{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": map[string]any{"name": "drive_download", "arguments": map[string]any{"remote": "models_ro", "remote_path": "a.bin", "local_path": "/home/u/.env"}}},
		{"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": map[string]any{"name": "drive_delete", "arguments": map[string]any{"remote": "archive_p1", "remote_path": "tmp.bin", "dry_run": false}}},
	})
	if len(resps) != 7 {
		t.Fatalf("expected 7 responses (notification silent), got %d", len(resps))
	}

	// id=2 drive_status
	txt, isErr := extractToolResultText(t, resps[1])
	if isErr || !strings.Contains(txt, `"models_ro"`) {
		t.Fatalf("drive_status failed: isErr=%v txt=%s", isErr, txt)
	}
	// id=3 drive_ls
	txt, isErr = extractToolResultText(t, resps[2])
	if isErr || !strings.Contains(txt, `"a.bin"`) {
		t.Fatalf("drive_ls failed: isErr=%v txt=%s", isErr, txt)
	}
	// id=4 path traversal rejected
	txt, isErr = extractToolResultText(t, resps[3])
	if !isErr || !strings.Contains(txt, "..") {
		t.Fatalf("expected traversal rejection, got isErr=%v txt=%s", isErr, txt)
	}
	// id=5 download defaults to dry_run=true
	txt, isErr = extractToolResultText(t, resps[4])
	if isErr || !strings.Contains(txt, `"dry_run": true`) {
		t.Fatalf("expected dry_run=true download, got isErr=%v txt=%s", isErr, txt)
	}
	// id=6 sensitive local path rejected
	txt, isErr = extractToolResultText(t, resps[5])
	if !isErr || !strings.Contains(txt, "sensitive") {
		t.Fatalf("expected sensitive path rejection, got isErr=%v txt=%s", isErr, txt)
	}
	// Verify .git path and traversal rejection directly.
	if _, err := validateLocalTransferPath("/tmp/repo/.git/config"); err == nil {
		t.Fatal("expected .git path rejected")
	}
	if _, err := validateLocalTransferPath("../escape/file.txt"); err == nil {
		t.Fatal("expected relative .. path rejected")
	}
	// id=7 delete without confirm rejected
	txt, isErr = extractToolResultText(t, resps[6])
	if !isErr || !strings.Contains(txt, "confirm=true") {
		t.Fatalf("expected confirm=true guard on drive_delete, got isErr=%v txt=%s", isErr, txt)
	}
}

func TestGCPServerLifecycleAndValidation(t *testing.T) {
	runner := &fakeCommandRunner{
		bins: map[string]string{"gcloud": "/usr/bin/gcloud"},
		handle: func(_ string, args []string) ([]byte, []byte, error) {
			if len(args) >= 3 && args[2] == "list" {
				return []byte(`[{"name":"build-vm-1","zone":"projects/p/zones/us-central1-a","status":"TERMINATED","machineType":"zones/us-central1-a/machineTypes/n2-standard-8","scheduling":{"preemptible":true,"provisioningModel":"SPOT"}}]`), nil, nil
			}
			return []byte("done"), nil, nil
		},
	}
	srv := NewGCPServer(GCPOptions{Runner: runner})

	resps := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "gcp_status", "arguments": map[string]any{"project": "my-proj-123"}}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "gcp_start", "arguments": map[string]any{"instance": "build-vm-1", "zone": "us-central1-a"}}},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "gcp_start", "arguments": map[string]any{"instance": "--evil-flag", "zone": "us-central1-a"}}},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "gcp_delete", "arguments": map[string]any{"instance": "build-vm-1", "zone": "us-central1-a", "dry_run": false}}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{"name": "gcp_stop", "arguments": map[string]any{"instance": "build-vm-1", "zone": "us-central1-a", "dry_run": false}}},
	})
	if len(resps) != 5 {
		t.Fatalf("expected 5 responses, got %d", len(resps))
	}
	txt, isErr := extractToolResultText(t, resps[0])
	if isErr || !strings.Contains(txt, `"build-vm-1"`) || !strings.Contains(txt, `"SPOT"`) {
		t.Fatalf("gcp_status failed: isErr=%v txt=%s", isErr, txt)
	}
	txt, isErr = extractToolResultText(t, resps[1])
	if isErr || !strings.Contains(txt, `"dry_run": true`) {
		t.Fatalf("gcp_start dry_run failed: isErr=%v txt=%s", isErr, txt)
	}
	txt, isErr = extractToolResultText(t, resps[2])
	if !isErr || !strings.Contains(txt, "invalid GCP instance") {
		t.Fatalf("expected invalid instance rejection, got isErr=%v txt=%s", isErr, txt)
	}
	txt, isErr = extractToolResultText(t, resps[3])
	if !isErr || !strings.Contains(txt, "confirm=true") {
		t.Fatalf("expected confirm=true guard on gcp_delete, got isErr=%v txt=%s", isErr, txt)
	}
	txt, isErr = extractToolResultText(t, resps[4])
	if isErr || !strings.Contains(txt, `"dry_run": false`) {
		t.Fatalf("gcp_stop live failed: isErr=%v txt=%s", isErr, txt)
	}
}

type fakeColabBackend struct {
	released []string
}

func (f *fakeColabBackend) ListColab() remoterun.ListColabResult {
	return remoterun.ListColabResult{
		ColabAvailable: true,
		ColabBinary:    "/usr/bin/colab",
		Accounts: []remoterun.ColabAccountSummary{
			{ID: "ca_1", Alias: "acct-1", Status: remoterun.StatusVerified},
		},
	}
}

func (f *fakeColabBackend) ApplyColabLease(_ context.Context, in remoterun.ApplyColabInput) (remoterun.ColabLease, error) {
	acc := in.Accelerator
	if acc == "" {
		acc = "T4"
	}
	if remoterun.IsExpensiveColabGPU(acc) && !in.Confirm {
		return remoterun.ColabLease{}, remoterun.ErrConfirmRequired
	}
	return remoterun.ColabLease{
		ID:           "cl_1",
		AccountAlias: "acct-1",
		Accelerator:  acc,
		Status:       remoterun.LeaseActive,
	}, nil
}

func (f *fakeColabBackend) ReleaseColabLease(_ context.Context, leaseID string) (remoterun.ReleaseColabResult, error) {
	f.released = append(f.released, leaseID)
	return remoterun.ReleaseColabResult{
		Lease:           remoterun.ColabLease{ID: leaseID, Status: remoterun.LeaseReleased},
		VerifiedStopped: true,
		Message:         "stopped",
	}, nil
}

func (f *fakeColabBackend) SyncAndPrepareColabExec(_ context.Context, _ string, _ []remoterun.SyncSource, _ bool, _, _ string, _ []string, _ time.Duration) (*exec.Cmd, func(), error) {
	return nil, nil, errors.New("not used in unit stub")
}

func (f *fakeColabBackend) CleanupColabRunArtifacts(_ context.Context, _, _ string) {}

func TestColabServerLifecycle(t *testing.T) {
	fb := &fakeColabBackend{}
	srv := NewColabServer(ColabOptions{Backend: fb})

	resps := runRPCExchange(t, srv, []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": "colab_list", "arguments": map[string]any{}}},
		{"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": map[string]any{"name": "colab_apply", "arguments": map[string]any{"accelerator": "A100"}}},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": map[string]any{"name": "colab_apply", "arguments": map[string]any{"accelerator": "T4"}}},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{"name": "colab_release", "arguments": map[string]any{"lease_id": "cl_1"}}},
	})
	if len(resps) != 4 {
		t.Fatalf("expected 4 responses, got %d", len(resps))
	}
	txt, isErr := extractToolResultText(t, resps[0])
	if isErr || !strings.Contains(txt, `"acct-1"`) {
		t.Fatalf("colab_list failed: isErr=%v txt=%s", isErr, txt)
	}
	_, isErr = extractToolResultText(t, resps[1])
	if !isErr {
		t.Fatalf("expected A100 without confirm=true to fail")
	}
	txt, isErr = extractToolResultText(t, resps[2])
	if isErr || !strings.Contains(txt, `"cl_1"`) {
		t.Fatalf("colab_apply T4 failed: isErr=%v txt=%s", isErr, txt)
	}
	txt, isErr = extractToolResultText(t, resps[3])
	if isErr || !strings.Contains(txt, `"verified_stopped": true`) || len(fb.released) != 1 || fb.released[0] != "cl_1" {
		t.Fatalf("colab_release failed: isErr=%v txt=%s released=%v", isErr, txt, fb.released)
	}
}
