package keyring

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/dervgen/graft-client/internal/envelope"
)

func TestKeyringHostAllowlistSSRFAndMasterKeyGating(t *testing.T) {
	hosts := normalizeAllowedHosts([]string{
		"github.com",
		"169.254.169.254",
		"localhost",
		"evil.com?x=1",
		"evil.com#frag",
		"ghe.corp.example",
	})
	if len(hosts) != 2 || hosts[0] != "github.com" || hosts[1] != "ghe.corp.example" {
		t.Fatalf("normalizeAllowedHosts allowed unsafe hosts: %v", hosts)
	}

	for _, ipStr := range []string{
		"127.0.0.1", "169.254.169.254", "::1", "fe80::1", "0.0.0.0",
		"10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.6",
		"fd00:ec2::254", "64:ff9b::1.2.3.4", "198.18.0.1", "240.0.0.1", "255.255.255.255",
	} {
		if !envelope.IsDisallowedDialIP(net.ParseIP(ipStr)) {
			t.Fatalf("expected %s to be blocked by SSRF IP guard", ipStr)
		}
	}
	if !envelope.IsMetadataOrSpecialIP(net.ParseIP("fd00:ec2::254")) {
		t.Fatal("AWS IPv6 IMDS fd00:ec2::254 must be blocked by IsMetadataOrSpecialIP")
	}
	if envelope.IsMetadataOrSpecialIP(net.ParseIP("100.64.0.6")) {
		t.Fatal("Headscale mesh IP 100.64.0.6 must remain allowed in IsMetadataOrSpecialIP for SSH runners")
	}
	if envelope.IsDisallowedDialIP(net.ParseIP("140.82.121.6")) {
		t.Fatal("public GitHub IP should not be blocked")
	}

	// When AllowAutoKeyFile=false and MasterKey=="", an unreadable master.key must NOT fail startup.
	dir := t.TempDir()
	badMaster := filepath.Join(dir, "master.key")
	if err := os.Mkdir(badMaster, 0o700); err != nil { // directory at master.key path causes ReadFile error if read
		t.Fatal(err)
	}
	st, err := NewStore(Config{
		StatePath:         filepath.Join(dir, "github-keys.enc"),
		MasterKeyFilePath: badMaster,
		AllowAutoKeyFile:  false,
	})
	if err != nil {
		t.Fatalf("NewStore should ignore master.key when AllowAutoKeyFile=false: %v", err)
	}
	if st.KeySource() != KeySourceUnconfigured {
		t.Fatalf("KeySource = %q, want unconfigured", st.KeySource())
	}
}
