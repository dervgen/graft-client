package agent

import (
	"context"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dervgen/graft-client/protocol"
	"github.com/dervgen/graft-common/nodelabels"
)

func TestParseProcMeminfoGB(t *testing.T) {
	sample := "MemTotal:       33554432 kB\nMemFree:         1024000 kB\n"
	if got := parseProcMeminfoGB(sample); got != 32 {
		t.Fatalf("parseProcMeminfoGB = %d, want 32", got)
	}
	if got := parseProcMeminfoGB("invalid"); got != 0 {
		t.Fatalf("parseProcMeminfoGB(invalid) = %d, want 0", got)
	}
}

func TestParseNvidiaSMIOutput(t *testing.T) {
	gpu, vendor, model, vram := parseNvidiaSMIOutput("NVIDIA GeForce RTX 4090, 24564\n")
	if !gpu || vendor != "nvidia" || model != "NVIDIA GeForce RTX 4090" || vram != 24564 {
		t.Fatalf("unexpected nvidia-smi parse: gpu=%v vendor=%q model=%q vram=%d", gpu, vendor, model, vram)
	}
	gpu, _, _, _ = parseNvidiaSMIOutput("\n   \n")
	if gpu {
		t.Fatal("expected empty nvidia-smi output to report gpu=false")
	}
}

func TestProbeHardwareAndCacheDegradation(t *testing.T) {
	// Canceled context must degrade silently without panic or blocking.
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	hw := ProbeHardware(canceledCtx)
	if hw == nil || hw.CPUCores != runtime.NumCPU() {
		t.Fatalf("expected non-nil HardwareSummary with CPUCores=%d, got %+v", runtime.NumCPU(), hw)
	}

	// Cache returns cached snapshot within TTL and refreshes after TTL expires.
	now := time.Date(2026, 12, 23, 14, 0, 0, 0, time.UTC)
	calls := 0
	cache := &HardwareCache{
		ttl: 5 * time.Minute,
		now: func() time.Time { return now },
		probeFn: func(context.Context) *protocol.HardwareSummary {
			calls++
			return &protocol.HardwareSummary{CPUCores: 8 + calls, MemoryGB: 32}
		},
	}
	h1 := cache.Get(context.Background())
	h2 := cache.Get(context.Background())
	if calls != 1 || h1.CPUCores != 9 || h2.CPUCores != 9 {
		t.Fatalf("expected single cached probe within TTL, calls=%d h1=%+v h2=%+v", calls, h1, h2)
	}
	now = now.Add(6 * time.Minute)
	h3 := cache.Get(context.Background())
	if calls != 2 || h3.CPUCores != 10 {
		t.Fatalf("expected refresh after TTL, calls=%d h3=%+v", calls, h3)
	}
}

func TestValidateConfigNodeLabelsAndLegacyCompat(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Labels = []string{"light-dev", "hosted"}
	cfg.NodeLabels = map[string]string{
		nodelabels.RolePrefix + "light-dev": "true",
		"team":                              "rendering",
	}
	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("valid node_labels rejected: %v", err)
	}

	// Reject read-only system probe key.
	badSys := DefaultConfig()
	badSys.NodeLabels = map[string]string{nodelabels.KeyOS: "darwin"}
	if err := ValidateConfig(badSys); err == nil {
		t.Fatal("expected ValidateConfig to reject read-only system probe key")
	}

	// Reject forged security tag:* key.
	badTag := DefaultConfig()
	badTag.NodeLabels = map[string]string{"tag:prod": "true"}
	if err := ValidateConfig(badTag); err == nil {
		t.Fatal("expected ValidateConfig to reject tag:* in node_labels")
	}

	// Legacy agent.json without node_labels loads cleanly.
	var legacyCfg Config
	raw := `{"agent_name":"old-box","max_mode":"write","labels":["gpu","home"],"max_exec_concurrency":2,"resources":{"max_memory_mb":512,"max_disk_gb":10,"command_timeout_seconds":60}}`
	if err := json.Unmarshal([]byte(raw), &legacyCfg); err != nil {
		t.Fatalf("unmarshal legacy config: %v", err)
	}
	if err := ValidateConfig(legacyCfg); err != nil {
		t.Fatalf("legacy config failed ValidateConfig: %v", err)
	}
	eff := EffectiveNodeLabels(legacyCfg, protocol.SandboxLinuxBwrap, &protocol.HardwareSummary{CPUCores: 4, MemoryGB: 16})
	if eff[nodelabels.RolePrefix+"gpu"] != "true" || eff[nodelabels.KeyTopologyEnv] != "home" || eff[nodelabels.KeyCPUCores] != "4" {
		t.Fatalf("unexpected effective labels from legacy config: %#v", eff)
	}
	for k := range eff {
		if strings.HasPrefix(strings.ToLower(k), "tag:") {
			t.Fatalf("tag:* leaked into effective labels: %q", k)
		}
	}
}

func TestHeartbeatPayloadSerializesNodeLabelsAndHardware(t *testing.T) {
	hb := protocol.AgentHeartbeatRequest{
		Name:       "mac-light-dev",
		Labels:     []string{"light-dev"},
		NodeLabels: map[string]string{"team": "core"},
		HardwareSummary: &protocol.HardwareSummary{
			CPUCores:  10,
			MemoryGB:  24,
			GPU:       true,
			GPUVendor: "apple",
			GPUModel:  "Apple M4",
		},
	}
	raw, err := json.Marshal(hb)
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	var got protocol.AgentHeartbeatRequest
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal heartbeat: %v", err)
	}
	if got.Name != "mac-light-dev" || got.NodeLabels["team"] != "core" || got.HardwareSummary == nil || got.HardwareSummary.CPUCores != 10 {
		t.Fatalf("round-trip mismatch: %+v", got)
	}
}
