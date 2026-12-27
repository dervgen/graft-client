package tools

import "github.com/dervgen/solum/core/metrics"

// ExecutorMetrics holds agent tool-execution Prometheus instruments backed by solum/core/metrics.Registry.
type ExecutorMetrics struct {
	Registry                  *metrics.Registry
	PanicsTotal               *metrics.CounterVec
	ExecTasksTotal            *metrics.CounterVec
	ExecSlotsLimit            *metrics.GaugeVec
	ExecSlotsInUse            *metrics.GaugeVec
	SecurityDenialsTotal      *metrics.CounterVec
	SSHExecInFlight           *metrics.GaugeVec
	BwrapFailuresTotal        *metrics.CounterVec
	DeprecatedCompatHitsTotal *metrics.CounterVec
}

// NewExecutorMetrics constructs ExecutorMetrics on a fresh solum/core/metrics.Registry.
func NewExecutorMetrics() *ExecutorMetrics {
	reg := metrics.NewRegistry()
	return &ExecutorMetrics{
		Registry:                  reg,
		PanicsTotal:               reg.NewCounterVec("graft_panics_total", "Total recovered panics.", "component"),
		ExecTasksTotal:            reg.NewCounterVec("graft_exec_tasks_total", "Total executed sandbox/remote tasks.", "status", "sandboxed"),
		ExecSlotsLimit:            reg.NewGaugeVec("graft_exec_slots_limit", "Maximum concurrent exec slots."),
		ExecSlotsInUse:            reg.NewGaugeVec("graft_exec_slots_in_use", "Currently active exec slots."),
		SecurityDenialsTotal:      reg.NewCounterVec("graft_security_denials_total", "Total security policy denials.", "reason"),
		SSHExecInFlight:           reg.NewGaugeVec("graft_ssh_exec_in_flight", "Active SSH task executions."),
		BwrapFailuresTotal:        reg.NewCounterVec("graft_bwrap_failures_total", "Total bubblewrap sandbox failures.", "stage"),
		DeprecatedCompatHitsTotal: reg.NewCounterVec("graft_deprecated_compat_hits_total", "Total invocations of deprecated v1.15 legacy command aliases.", "surface"),
	}
}
