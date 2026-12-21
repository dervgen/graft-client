package devenv

import (
	"strings"
	"testing"
)

func TestInspectTarXzVerboseManifest_RejectsDevicesAndEscapingLinks(t *testing.T) {
	t.Parallel()

	good := strings.Join([]string{
		"drwxr-xr-x root/root 0 2026-01-01 00:00 pkg/",
		"-rwxr-xr-x root/root 1024 2026-01-01 00:00 pkg/bin/clang",
		"lrwxrwxrwx root/root 0 2026-01-01 00:00 pkg/bin/clang++ -> clang",
	}, "\n") + "\n"
	if err := inspectTarXzVerboseManifest(good); err != nil {
		t.Fatalf("expected valid verbose manifest accepted, got %v", err)
	}

	for _, bad := range []string{
		"crw-r--r-- root/root 1,3 2026-01-01 00:00 pkg/dev/null\n",
		"prw-r--r-- root/root 0 2026-01-01 00:00 pkg/fifo\n",
		"lrwxrwxrwx root/root 0 2026-01-01 00:00 pkg/bin/evil -> /etc/passwd\n",
		"lrwxrwxrwx root/root 0 2026-01-01 00:00 pkg/bin/evil -> ../../../etc/passwd\n",
		"hrw-r--r-- root/root 0 2026-01-01 00:00 pkg/bin/h link to ../outside\n",
	} {
		if err := inspectTarXzVerboseManifest(bad); err == nil {
			t.Fatalf("expected inspectTarXzVerboseManifest to reject %q", bad)
		}
	}
}
