package remoterun

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

func TestPrepareSSHInvocationAskpassHelperExecutesSafely(t *testing.T) {
	st, err := NewStore(StoreConfig{
		DataDir:          t.TempDir(),
		AllowAutoKeyFile: true,
	})
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	wantPass := "p@ss!word%PATH%&|<>^'\"123"
	rec := sshTargetRecord{
		Summary: SSHTargetSummary{
			ID:   "dev1",
			Host: "example.com",
			Port: 22,
			User: "alice",
		},
		PrivateKeyPEM: "-----BEGIN OPENSSH PRIVATE KEY-----\ntest\n-----END OPENSSH PRIVATE KEY-----\n",
		Passphrase:    wantPass,
	}
	_, env, cleanup, err := st.prepareSSHInvocation(rec, false, "", "")
	if err != nil {
		t.Fatalf("prepareSSHInvocation: %v", err)
	}
	var askPath string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "SSH_ASKPASS="); ok {
			askPath = v
			break
		}
	}
	if askPath == "" {
		cleanup()
		t.Fatal("missing SSH_ASKPASS env")
	}
	var out []byte
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(strings.ToLower(askPath), ".cmd") {
			cleanup()
			t.Fatalf("expected .cmd askpass helper on Windows, got %q", askPath)
		}
		out, err = exec.Command("cmd.exe", "/c", askPath).Output()
	} else {
		out, err = exec.Command(askPath).Output()
	}
	if err != nil {
		cleanup()
		t.Fatalf("execute askpass helper %q: %v", askPath, err)
	}
	got := strings.TrimRight(string(out), "\r\n")
	if got != wantPass {
		cleanup()
		t.Fatalf("askpass output mismatch: got %q want %q", got, wantPass)
	}
	cleanup()
	if _, statErr := os.Stat(askPath); !os.IsNotExist(statErr) {
		t.Fatalf("expected cleanup to delete askpass helper %q, statErr=%v", askPath, statErr)
	}
}
