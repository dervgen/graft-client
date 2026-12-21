package remoterun

import (
	"strings"
	"testing"
)

func TestPRL_ArtifactPublishDeployParityAndSensitiveExcludes(t *testing.T) {
	// 1. Remote artifact pack excludes id_dsa, id_ecdsa, and case-insensitive secret globs.
	packCmd, err := buildRemoteArtifactPackCommand("linux", "/work", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"id_dsa", "id_ecdsa", "[Ss][Ee][Cc][Rr][Ee][Tt]"} {
		if !strings.Contains(packCmd, want) {
			t.Fatalf("expected %q in pack command: %s", want, packCmd)
		}
	}

	// 2. Colab wrapper excludes id_dsa and id_ecdsa.
	wrapper, err := buildColabWrapperScriptWithArtifacts("run_deadbeef1234", false, "", false, "", "", ".", "auto", []string{"echo"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"id_dsa"`, `"id_ecdsa"`} {
		if !strings.Contains(wrapper, want) {
			t.Fatalf("expected %s in colab wrapper _is_sensitive_rel", want)
		}
	}

	// 3. Publish command supports macOS shasum -a 256 fallback.
	pubCmd, err := buildRemotePublishCommand("/tmp/pub", "app.tar.gz", strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(pubCmd, "shasum -a 256") {
		t.Fatalf("expected shasum -a 256 fallback in publish command: %s", pubCmd)
	}

	// 4. Deploy command requires MANIFEST.json, sandbox_active=true, and prunes timestamped backups.
	depCmd, err := buildRemoteDeployCommand(DeploySpec{
		TargetID: "t1",
		Service:  "graft",
		BinPath:  "/usr/local/bin/graft",
		EnvFile:  "/etc/graft/graft.env",
		BaseURL:  "http://127.0.0.1:8790",
	}, "graft.tar.gz", strings.Repeat("b", 64))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"MANIFEST.json missing", `"sandbox_active"`, "BACKUP_TS=", "tail -n +3", "backup pruning skipped"} {
		if !strings.Contains(depCmd, want) {
			t.Fatalf("expected %q in deploy command", want)
		}
	}
}
