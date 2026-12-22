package protocol

import (
	"fmt"
	"testing"
	"time"
)

func TestHealthPriorityTruncation(t *testing.T) {
	var in []string
	for i := range 20 {
		in = append(in, fmt.Sprintf("info-code-%d", i))
	}
	in = append(in, HealthNotPaired) // info
	in = append(in, HealthClockSkew) // warn
	in = append(in, HealthWorkerCrashLoop, HealthConsoleUnreachable, HealthConsolePostFailing)
	for i := range 20 {
		in = append(in, fmt.Sprintf("extra-warn-%d", i))
	}
	got := SanitizeHealthCodes(in)
	if len(got) != MaxHealthCodes {
		t.Fatalf("expected %d codes, got %d", MaxHealthCodes, len(got))
	}
	for _, want := range []string{HealthWorkerCrashLoop, HealthConsoleUnreachable, HealthConsolePostFailing} {
		found := false
		for _, c := range got {
			if c == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("high-severity code %q was dropped during truncation", want)
		}
	}
}

func TestSanitizeDependenciesAndIncidents(t *testing.T) {
	neg := -3
	deps := SanitizeDependencies(map[string]DependencyHealth{
		"github:acc_1": {
			Status:              "rate_limited",
			ErrorClass:          "rate_limited",
			RetryAfterMS:        -50,
			RateLimitRemain:     &neg,
			ConsecutiveFailures: -2,
		},
		"INVALID KEY!!": {Status: "ok"},
	})
	if len(deps) != 1 {
		t.Fatalf("expected 1 sanitized dep, got %d: %+v", len(deps), deps)
	}
	gh := deps["github:acc_1"]
	if gh.RetryAfterMS != 0 || gh.RateLimitRemain == nil || *gh.RateLimitRemain != 0 || gh.ConsecutiveFailures != 0 {
		t.Fatalf("unexpected sanitized dep fields: %+v", gh)
	}

	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	incs := SanitizeAgentIncidents([]AgentIncident{
		{
			ID:         "inc_1",
			OccurredAt: now,
			Source:     "supervisor",
			Kind:       "crash",
			Severity:   "error",
			Domain:     "worker",
			ErrorClass: "worker_crashed",
			Detail: map[string]any{
				"token":      "SHOULD_BE_STRIPPED",
				"error_type": "nil_pointer",
				"top_frames": []string{"agent.Runner (client.go:42)"},
			},
			DedupKey: "k1",
		},
		{ID: "../bad", Kind: "crash"},
	}, "client", now)
	if len(incs) != 1 {
		t.Fatalf("expected 1 incident, got %d", len(incs))
	}
	if _, leaked := incs[0].Detail["token"]; leaked {
		t.Fatal("secret-named key leaked into incident detail")
	}
	if incs[0].Detail["error_type"] != "nil_pointer" {
		t.Fatalf("missing expected detail field: %+v", incs[0].Detail)
	}
}
