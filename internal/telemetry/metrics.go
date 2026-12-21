package telemetry

import (
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"runtime/metrics"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

const (
	// maxMetricSeries caps distinct label combinations per metric vector to prevent cardinality OOM.
	maxMetricSeries = 1024
	overflowLabel   = "_overflow"
)

func overflowLabelValues(labelNames, labelValues []string) []string {
	vals := make([]string, len(labelNames))
	for i := range vals {
		// Preserve constant service identity so {service="graft"} alerts are never blinded by cardinality overflow.
		if i == 0 && labelNames[i] == "service" && len(labelValues) > 0 && labelValues[0] != "" {
			vals[i] = labelValues[0]
			continue
		}
		vals[i] = overflowLabel
	}
	return vals
}

var defaultDurationBuckets = []float64{
	0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60,
}

// RequestAuthorizer checks whether an HTTP request carries administrative credentials.
type RequestAuthorizer interface {
	Authenticate(r *http.Request) bool
}

// MetricsRegistry stores Prometheus-compatible counters, gauges, and histograms using Go stdlib only.
type MetricsRegistry struct {
	mu       sync.RWMutex
	entries  []metricEntry
	overflow atomic.Uint64
}

type metricEntry struct {
	name   string
	help   string
	kind   string
	render func(*bytes.Buffer)
}

// NewMetricsRegistry creates an empty MetricsRegistry.
func NewMetricsRegistry() *MetricsRegistry {
	return &MetricsRegistry{}
}

// CounterVec records monotonically increasing uint64 counts partitioned by fixed label names.
type CounterVec struct {
	mu         sync.RWMutex
	labels     []string
	series     map[string]*counterSeries
	onOverflow func()
}

type counterSeries struct {
	vals  []string
	count atomic.Uint64
}

// NewCounterVec registers a CounterVec on r.
func (r *MetricsRegistry) NewCounterVec(name, help string, labelNames ...string) *CounterVec {
	c := &CounterVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*counterSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "counter", func(buf *bytes.Buffer) {
		c.render(buf, name)
	})
	return c
}

// Inc increments the counter series for labelValues by 1.
func (c *CounterVec) Inc(labelValues ...string) {
	c.Add(1, labelValues...)
}

// EnsureSeries materializes a zero-valued series for labelValues so Prometheus increase()
// detects the very first transition from 0 to 1 after process startup.
func (c *CounterVec) EnsureSeries(labelValues ...string) {
	if c == nil || len(labelValues) != len(c.labels) {
		return
	}
	c.getOrCreate(labelValues)
}

// Add increments the counter series for labelValues by delta.
func (c *CounterVec) Add(delta uint64, labelValues ...string) {
	if c == nil || delta == 0 || len(labelValues) != len(c.labels) {
		return
	}
	c.getOrCreate(labelValues).count.Add(delta)
}

func (c *CounterVec) getOrCreate(labelValues []string) *counterSeries {
	key := seriesKey(labelValues)
	c.mu.RLock()
	s, ok := c.series[key]
	c.mu.RUnlock()
	if !ok {
		c.mu.Lock()
		s, ok = c.series[key]
		if !ok {
			if len(c.series) >= maxMetricSeries {
				if c.onOverflow != nil {
					c.onOverflow()
				}
				ovVals := overflowLabelValues(c.labels, labelValues)
				ovKey := seriesKey(ovVals)
				s, ok = c.series[ovKey]
				if !ok {
					s = &counterSeries{vals: ovVals}
					c.series[ovKey] = s
				}
			} else {
				s = &counterSeries{vals: append([]string(nil), labelValues...)}
				c.series[key] = s
			}
		}
		c.mu.Unlock()
	}
	return s
}

func (c *CounterVec) render(buf *bytes.Buffer, name string) {
	c.mu.RLock()
	keys := make([]string, 0, len(c.series))
	for k := range c.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*counterSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, c.series[k])
	}
	c.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, c.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(row.count.Load(), 10))
		buf.WriteByte('\n')
	}
}

// GaugeVec records signed integer values partitioned by fixed label names.
type GaugeVec struct {
	mu         sync.RWMutex
	labels     []string
	series     map[string]*gaugeSeries
	onOverflow func()
}

type gaugeSeries struct {
	vals []string
	val  atomic.Int64
}

// NewGaugeVec registers a GaugeVec on r.
func (r *MetricsRegistry) NewGaugeVec(name, help string, labelNames ...string) *GaugeVec {
	g := &GaugeVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*gaugeSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "gauge", func(buf *bytes.Buffer) {
		g.render(buf, name)
	})
	return g
}

func (g *GaugeVec) getOrCreate(labelValues []string) *gaugeSeries {
	key := seriesKey(labelValues)
	g.mu.RLock()
	s, ok := g.series[key]
	g.mu.RUnlock()
	if !ok {
		g.mu.Lock()
		s, ok = g.series[key]
		if !ok {
			if len(g.series) >= maxMetricSeries {
				if g.onOverflow != nil {
					g.onOverflow()
				}
				ovVals := overflowLabelValues(g.labels, labelValues)
				ovKey := seriesKey(ovVals)
				s, ok = g.series[ovKey]
				if !ok {
					s = &gaugeSeries{vals: ovVals}
					g.series[ovKey] = s
				}
			} else {
				s = &gaugeSeries{vals: append([]string(nil), labelValues...)}
				g.series[key] = s
			}
		}
		g.mu.Unlock()
	}
	return s
}

// Set assigns val to the gauge series.
func (g *GaugeVec) Set(val int64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) {
		return
	}
	g.getOrCreate(labelValues).val.Store(val)
}

// Add adjusts the gauge series by delta.
func (g *GaugeVec) Add(delta int64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) {
		return
	}
	g.getOrCreate(labelValues).val.Add(delta)
}

func (g *GaugeVec) render(buf *bytes.Buffer, name string) {
	g.mu.RLock()
	keys := make([]string, 0, len(g.series))
	for k := range g.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*gaugeSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, g.series[k])
	}
	g.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, g.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatInt(row.val.Load(), 10))
		buf.WriteByte('\n')
	}
}

// FloatGaugeVec records float64 values partitioned by fixed label names.
type FloatGaugeVec struct {
	mu         sync.RWMutex
	labels     []string
	series     map[string]*floatGaugeSeries
	onOverflow func()
}

type floatGaugeSeries struct {
	vals []string
	bits atomic.Uint64
}

// NewFloatGaugeVec registers a FloatGaugeVec on r.
func (r *MetricsRegistry) NewFloatGaugeVec(name, help string, labelNames ...string) *FloatGaugeVec {
	g := &FloatGaugeVec{
		labels:     append([]string(nil), labelNames...),
		series:     make(map[string]*floatGaugeSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "gauge", func(buf *bytes.Buffer) {
		g.render(buf, name)
	})
	return g
}

// Set assigns val to the float gauge series (ignoring NaN/Inf).
func (g *FloatGaugeVec) Set(val float64, labelValues ...string) {
	if g == nil || len(labelValues) != len(g.labels) || math.IsNaN(val) || math.IsInf(val, 0) {
		return
	}
	key := seriesKey(labelValues)
	g.mu.RLock()
	s, ok := g.series[key]
	g.mu.RUnlock()
	if !ok {
		g.mu.Lock()
		s, ok = g.series[key]
		if !ok {
			if len(g.series) >= maxMetricSeries {
				if g.onOverflow != nil {
					g.onOverflow()
				}
				ovVals := overflowLabelValues(g.labels, labelValues)
				ovKey := seriesKey(ovVals)
				s, ok = g.series[ovKey]
				if !ok {
					s = &floatGaugeSeries{vals: ovVals}
					g.series[ovKey] = s
				}
			} else {
				s = &floatGaugeSeries{vals: append([]string(nil), labelValues...)}
				g.series[key] = s
			}
		}
		g.mu.Unlock()
	}
	s.bits.Store(math.Float64bits(val))
}

func (g *FloatGaugeVec) render(buf *bytes.Buffer, name string) {
	g.mu.RLock()
	keys := make([]string, 0, len(g.series))
	for k := range g.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*floatGaugeSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, g.series[k])
	}
	g.mu.RUnlock()

	for _, row := range rows {
		buf.WriteString(name)
		writePromLabels(buf, g.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatFloat(math.Float64frombits(row.bits.Load()), 'g', -1, 64))
		buf.WriteByte('\n')
	}
}

// HistogramVec records latency/size distributions in fixed cumulative Prometheus buckets.
type HistogramVec struct {
	mu         sync.RWMutex
	labels     []string
	buckets    []float64
	series     map[string]*histSeries
	onOverflow func()
}

type histSeries struct {
	vals    []string
	buckets []atomic.Uint64
	count   atomic.Uint64
	sumBits atomic.Uint64
}

// NewHistogramVec registers a HistogramVec on r.
func (r *MetricsRegistry) NewHistogramVec(name, help string, buckets []float64, labelNames ...string) *HistogramVec {
	if len(buckets) == 0 {
		buckets = defaultDurationBuckets
	}
	bCopy := append([]float64(nil), buckets...)
	sort.Float64s(bCopy)
	h := &HistogramVec{
		labels:     append([]string(nil), labelNames...),
		buckets:    bCopy,
		series:     make(map[string]*histSeries),
		onOverflow: func() { r.overflow.Add(1) },
	}
	r.register(name, help, "histogram", func(buf *bytes.Buffer) {
		h.render(buf, name)
	})
	return h
}

// Observe records v into the matching label series.
func (h *HistogramVec) Observe(v float64, labelValues ...string) {
	if h == nil || len(labelValues) != len(h.labels) || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return
	}
	key := seriesKey(labelValues)
	h.mu.RLock()
	s, ok := h.series[key]
	h.mu.RUnlock()
	if !ok {
		h.mu.Lock()
		s, ok = h.series[key]
		if !ok {
			if len(h.series) >= maxMetricSeries {
				if h.onOverflow != nil {
					h.onOverflow()
				}
				ovVals := overflowLabelValues(h.labels, labelValues)
				ovKey := seriesKey(ovVals)
				s, ok = h.series[ovKey]
				if !ok {
					s = &histSeries{
						vals:    ovVals,
						buckets: make([]atomic.Uint64, len(h.buckets)),
					}
					h.series[ovKey] = s
				}
			} else {
				s = &histSeries{
					vals:    append([]string(nil), labelValues...),
					buckets: make([]atomic.Uint64, len(h.buckets)),
				}
				h.series[key] = s
			}
		}
		h.mu.Unlock()
	}
	for i, bound := range h.buckets {
		if v <= bound {
			s.buckets[i].Add(1)
		}
	}
	s.count.Add(1)
	addAtomicFloat64(&s.sumBits, v)
}

func (h *HistogramVec) render(buf *bytes.Buffer, name string) {
	h.mu.RLock()
	keys := make([]string, 0, len(h.series))
	for k := range h.series {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	rows := make([]*histSeries, 0, len(keys))
	for _, k := range keys {
		rows = append(rows, h.series[k])
	}
	h.mu.RUnlock()

	for _, row := range rows {
		for i, bound := range h.buckets {
			buf.WriteString(name)
			buf.WriteString("_bucket")
			writePromLabelsWithExtra(buf, h.labels, row.vals, "le", strconv.FormatFloat(bound, 'g', -1, 64))
			buf.WriteByte(' ')
			buf.WriteString(strconv.FormatUint(row.buckets[i].Load(), 10))
			buf.WriteByte('\n')
		}
		total := row.count.Load()
		buf.WriteString(name)
		buf.WriteString("_bucket")
		writePromLabelsWithExtra(buf, h.labels, row.vals, "le", "+Inf")
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(total, 10))
		buf.WriteByte('\n')

		buf.WriteString(name)
		buf.WriteString("_sum")
		writePromLabels(buf, h.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatFloat(math.Float64frombits(row.sumBits.Load()), 'g', -1, 64))
		buf.WriteByte('\n')

		buf.WriteString(name)
		buf.WriteString("_count")
		writePromLabels(buf, h.labels, row.vals)
		buf.WriteByte(' ')
		buf.WriteString(strconv.FormatUint(total, 10))
		buf.WriteByte('\n')
	}
}

func (r *MetricsRegistry) register(name, help, kind string, render func(*bytes.Buffer)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, metricEntry{
		name:   name,
		help:   help,
		kind:   kind,
		render: render,
	})
}

// RenderText writes all registered metrics and Go runtime metrics in Prometheus 0.0.4 text format.
func (r *MetricsRegistry) RenderText(w io.Writer) error {
	var buf bytes.Buffer
	r.mu.RLock()
	entries := append([]metricEntry(nil), r.entries...)
	r.mu.RUnlock()

	for _, e := range entries {
		buf.WriteString("# HELP ")
		buf.WriteString(e.name)
		buf.WriteByte(' ')
		buf.WriteString(e.help)
		buf.WriteByte('\n')
		buf.WriteString("# TYPE ")
		buf.WriteString(e.name)
		buf.WriteByte(' ')
		buf.WriteString(e.kind)
		buf.WriteByte('\n')
		e.render(&buf)
	}
	buf.WriteString("# HELP graft_metrics_overflow_total Total metric observations collapsed into _overflow series.\n# TYPE graft_metrics_overflow_total counter\ngraft_metrics_overflow_total ")
	buf.WriteString(strconv.FormatUint(r.overflow.Load(), 10))
	buf.WriteByte('\n')
	renderRuntimeMetrics(&buf)
	_, err := w.Write(buf.Bytes())
	return err
}

func renderRuntimeMetrics(buf *bytes.Buffer) {
	samples := []metrics.Sample{
		{Name: "/sched/goroutines:goroutines"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/cycles/total:gc-cycles"},
	}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_goroutines Number of goroutines that currently exist.\n# TYPE go_goroutines gauge\ngo_goroutines %d\n", samples[0].Value.Uint64())
	}
	if samples[1].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_memstats_alloc_bytes Number of bytes allocated and still in use.\n# TYPE go_memstats_alloc_bytes gauge\ngo_memstats_alloc_bytes %d\n", samples[1].Value.Uint64())
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		fmt.Fprintf(buf, "# HELP go_gc_cycles_total Total number of completed GC cycles.\n# TYPE go_gc_cycles_total counter\ngo_gc_cycles_total %d\n", samples[2].Value.Uint64())
	}
	renderProcessMetrics(buf)
}

// Metrics holds the pre-registered HTTP RED and graft domain observability instruments.
type Metrics struct {
	Registry *MetricsRegistry

	HTTPRequestsTotal             *CounterVec
	HTTPRequestDuration           *HistogramVec
	HTTPRequestsInFlight          *GaugeVec
	MCPRPCTotal                   *CounterVec
	MCPToolCallsTotal             *CounterVec
	MCPToolDuration               *HistogramVec
	MCPToolTruncations            *CounterVec
	MCPToolResponseBytes          *CounterVec
	MCPSessionsActive             *GaugeVec
	MCPSessionsCreated            *CounterVec
	WorkspacesActive              *GaugeVec
	WorkspacesSyncTotal           *CounterVec
	WorkspacesGCRemoved           *CounterVec
	ExecSlotsInUse                *GaugeVec
	ExecSlotsLimit                *GaugeVec
	ExecTasksTotal                *CounterVec
	AuthEventsTotal               *CounterVec
	SecurityDenialsTotal          *CounterVec
	PanicsTotal                   *CounterVec
	TelemetryWrittenTotal         *CounterVec
	TelemetryDroppedTotal         *CounterVec
	TelemetryCorruptShardsTotal   *CounterVec
	DiskUsageBytes                *GaugeVec
	DiskQuotaBytes                *GaugeVec
	DiskFreeBytes                 *GaugeVec
	FilesystemUsedPercent         *FloatGaugeVec
	DiskInodesTotal               *GaugeVec
	DiskInodesFree                *GaugeVec
	DiskQuotaEvictionsTotal       *CounterVec
	CacheUsageBytes               *GaugeVec
	CacheGCReclaimedBytesTotal    *CounterVec
	TelemetryQueueLen             *GaugeVec
	OTLPSpansDroppedTotal         *CounterVec
	BwrapFailuresTotal            *CounterVec
	LastGCTimestampSeconds        *FloatGaugeVec
	LastReconcileTimestampSeconds *FloatGaugeVec
	LastCacheGCTimestampSeconds   *FloatGaugeVec
	ColabLeasesActive             *GaugeVec
	ColabLeasesError              *GaugeVec
	SSHExecInFlight               *GaugeVec
	FleetSyncRunsTotal            *CounterVec
	FleetSyncReposTotal           *CounterVec
	FleetsTotal                   *GaugeVec
	ReviewCampaignsTotal          *GaugeVec
	ReviewFindingsTotal           *GaugeVec
	BuildInfo                     *GaugeVec
}

// SetBuildInfo exposes graft_build_info{version,commit} = 1.
func (m *Metrics) SetBuildInfo(version, commit string) {
	if m == nil || m.BuildInfo == nil {
		return
	}
	m.BuildInfo.Set(1, version, commit)
}

// NewMetrics constructs and registers all graft Prometheus metrics.
func NewMetrics() *Metrics {
	reg := NewMetricsRegistry()
	m := &Metrics{
		Registry: reg,
		HTTPRequestsTotal: reg.NewCounterVec(
			"http_requests_total",
			"Total HTTP requests processed by graft.",
			"service", "method", "route", "status_code",
		),
		HTTPRequestDuration: reg.NewHistogramVec(
			"http_request_duration_seconds",
			"HTTP request latency distribution in seconds.",
			defaultDurationBuckets,
			"service", "method", "route",
		),
		HTTPRequestsInFlight: reg.NewGaugeVec(
			"http_requests_in_flight",
			"Current number of in-flight HTTP requests.",
			"service",
		),
		MCPRPCTotal: reg.NewCounterVec(
			"graft_mcp_rpc_total",
			"Total non-tool MCP JSON-RPC requests.",
			"method", "status",
		),
		MCPToolCallsTotal: reg.NewCounterVec(
			"graft_mcp_tool_calls_total",
			"Total MCP tools/call invocations partitioned by tool, action, outcome, and error_code.",
			"tool", "action", "outcome", "error_code",
		),
		MCPToolDuration: reg.NewHistogramVec(
			"graft_mcp_tool_duration_seconds",
			"MCP tool execution duration in seconds.",
			defaultDurationBuckets,
			"tool", "action",
		),
		MCPToolTruncations: reg.NewCounterVec(
			"graft_mcp_tool_truncations_total",
			"Total MCP tool calls whose output hit size or line caps.",
			"tool", "action",
		),
		MCPToolResponseBytes: reg.NewCounterVec(
			"graft_mcp_tool_response_bytes_total",
			"Total response bytes returned to MCP clients.",
			"tool",
		),
		MCPSessionsActive: reg.NewGaugeVec(
			"graft_mcp_sessions_active",
			"Current active Mcp-Session-Id count.",
		),
		MCPSessionsCreated: reg.NewCounterVec(
			"graft_mcp_sessions_created_total",
			"Total MCP sessions created.",
		),
		WorkspacesActive: reg.NewGaugeVec(
			"graft_workspaces_active",
			"Current active non-expired workspaces by mode.",
			"mode",
		),
		WorkspacesSyncTotal: reg.NewCounterVec(
			"graft_workspaces_sync_total",
			"Total workspace sync operations.",
			"mode", "incremental", "status",
		),
		WorkspacesGCRemoved: reg.NewCounterVec(
			"graft_workspaces_gc_removed_total",
			"Total expired or orphaned workspaces removed.",
			"kind",
		),
		ExecSlotsInUse: reg.NewGaugeVec(
			"graft_exec_slots_in_use",
			"Current active run_command sandbox semaphore slots.",
		),
		ExecSlotsLimit: reg.NewGaugeVec(
			"graft_exec_slots_limit",
			"Configured maximum concurrent run_command slots.",
		),
		ExecTasksTotal: reg.NewCounterVec(
			"graft_exec_tasks_total",
			"Total sandboxed command executions by terminal status and detached flag.",
			"status", "detached",
		),
		AuthEventsTotal: reg.NewCounterVec(
			"graft_auth_events_total",
			"Total authentication and OAuth events.",
			"flow", "outcome",
		),
		SecurityDenialsTotal: reg.NewCounterVec(
			"graft_security_denials_total",
			"Total security boundary denials.",
			"reason",
		),
		PanicsTotal: reg.NewCounterVec(
			"graft_panics_total",
			"Total recovered panics.",
			"component",
		),
		TelemetryWrittenTotal: reg.NewCounterVec(
			"graft_telemetry_events_written_total",
			"Total telemetry records persisted.",
			"type",
		),
		TelemetryDroppedTotal: reg.NewCounterVec(
			"graft_telemetry_events_dropped_total",
			"Total telemetry records dropped due to queue saturation.",
		),
		TelemetryCorruptShardsTotal: reg.NewCounterVec(
			"graft_telemetry_corrupt_shards_total",
			"Total corrupt or unreadable telemetry shards skipped during queries.",
		),
		DiskUsageBytes: reg.NewGaugeVec(
			"graft_disk_usage_bytes",
			"Current disk usage in bytes under DataDir by area.",
			"area",
		),
		DiskQuotaBytes: reg.NewGaugeVec(
			"graft_disk_quota_bytes",
			"Configured total DataDir disk quota in bytes (0 = unlimited).",
		),
		DiskQuotaEvictionsTotal: reg.NewCounterVec(
			"graft_disk_quota_evictions_total",
			"Total storage evictions performed due to expiry, orphan reconcile, or disk quota.",
			"reason",
		),
		CacheUsageBytes: reg.NewGaugeVec(
			"graft_cache_usage_bytes",
			"Current shared build/dependency cache disk usage in bytes by category.",
			"category",
		),
		CacheGCReclaimedBytesTotal: reg.NewCounterVec(
			"graft_cache_gc_reclaimed_bytes_total",
			"Total bytes reclaimed from shared build/dependency caches by category.",
			"category",
		),
		DiskFreeBytes: reg.NewGaugeVec(
			"graft_disk_free_bytes",
			"Available bytes on the filesystem backing DataDir.",
		),
		FilesystemUsedPercent: reg.NewFloatGaugeVec(
			"graft_filesystem_used_percent",
			"Percentage of filesystem capacity used on DataDir mount (0-100).",
		),
		DiskInodesTotal: reg.NewGaugeVec(
			"graft_disk_inodes_total",
			"Total inodes on the filesystem backing DataDir.",
		),
		DiskInodesFree: reg.NewGaugeVec(
			"graft_disk_inodes_free",
			"Free inodes on the filesystem backing DataDir.",
		),
		TelemetryQueueLen: reg.NewGaugeVec(
			"graft_telemetry_queue_len",
			"Current queued events awaiting flush in the telemetry recorder.",
		),
		OTLPSpansDroppedTotal: reg.NewCounterVec(
			"graft_otlp_spans_dropped_total",
			"Total OTLP spans dropped due to queue saturation or export failure.",
			"reason",
		),
		BwrapFailuresTotal: reg.NewCounterVec(
			"graft_bwrap_failures_total",
			"Total bubblewrap sandbox launch or probe failures.",
			"reason",
		),
		LastGCTimestampSeconds: reg.NewFloatGaugeVec(
			"graft_last_gc_timestamp_seconds",
			"Unix timestamp of the last completed workspace GC run.",
		),
		LastReconcileTimestampSeconds: reg.NewFloatGaugeVec(
			"graft_last_reconcile_timestamp_seconds",
			"Unix timestamp of the last completed reconcile run.",
		),
		LastCacheGCTimestampSeconds: reg.NewFloatGaugeVec(
			"graft_last_cache_gc_timestamp_seconds",
			"Unix timestamp of the last completed cache GC run.",
		),
		ColabLeasesActive: reg.NewGaugeVec(
			"graft_colab_leases_active",
			"Current active Google Colab VM leases.",
		),
		ColabLeasesError: reg.NewGaugeVec(
			"graft_colab_leases_error",
			"Current Google Colab VM leases stuck in error state awaiting cleanup.",
		),
		SSHExecInFlight: reg.NewGaugeVec(
			"graft_ssh_exec_inflight",
			"Current in-flight remote SSH executions.",
		),
		FleetSyncRunsTotal: reg.NewCounterVec(
			"graft_fleet_sync_runs_total",
			"Total fleet baseline synchronization runs by outcome.",
			"outcome",
		),
		FleetSyncReposTotal: reg.NewCounterVec(
			"graft_fleet_sync_repos_total",
			"Total repositories processed during fleet baseline sync by outcome.",
			"outcome",
		),
		FleetsTotal: reg.NewGaugeVec(
			"graft_fleets_total",
			"Current persisted repository fleet definitions.",
		),
		ReviewCampaignsTotal: reg.NewGaugeVec(
			"graft_review_campaigns_total",
			"Current persisted cross-repo review campaigns.",
		),
		ReviewFindingsTotal: reg.NewGaugeVec(
			"graft_review_findings_total",
			"Current persisted review findings partitioned by severity.",
			"severity",
		),
		BuildInfo: reg.NewGaugeVec(
			"graft_build_info",
			"Build metadata for the running graft binary.",
			"version", "commit",
		),
	}
	// Pre-initialize alertable counter label series at 0 so Prometheus increase() detects the very first event.
	m.SecurityDenialsTotal.EnsureSeries("oauth_refresh_reuse")
	for _, comp := range []string{"http", "run_command", "ssh_exec", "colab_exec"} {
		m.PanicsTotal.EnsureSeries(comp)
	}
	for _, reason := range []string{"prep", "runtime", "missing"} {
		m.BwrapFailuresTotal.EnsureSeries(reason)
	}
	for _, reason := range []string{"queue_full", "marshal_error", "request_error", "export_error", "collector_rejected"} {
		m.OTLPSpansDroppedTotal.EnsureSeries(reason)
	}
	m.TelemetryDroppedTotal.EnsureSeries()
	m.TelemetryCorruptShardsTotal.EnsureSeries()
	for _, outcome := range []string{"ok", "partial", "failed"} {
		m.FleetSyncRunsTotal.EnsureSeries(outcome)
	}
	for _, outcome := range []string{"ok", "unchanged", "skipped", "failed"} {
		m.FleetSyncReposTotal.EnsureSeries(outcome)
	}
	m.SSHExecInFlight.Set(0)
	m.ColabLeasesActive.Set(0)
	m.ColabLeasesError.Set(0)
	m.FleetsTotal.Set(0)
	m.ReviewCampaignsTotal.Set(0)
	return m
}

// MetricsHandler exposes Prometheus metrics guarded by trusted CIDRs or Admin Bearer credentials.
func MetricsHandler(m *Metrics, trustedCIDRs, trustProxies []*net.IPNet, adminAuth RequestAuthorizer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !IsAuthorizedInternalRequest(r, trustedCIDRs, trustProxies, adminAuth) {
			http.Error(w, "forbidden: metrics require trusted CIDR or admin bearer token", http.StatusForbidden)
			return
		}
		if m == nil || m.Registry == nil {
			http.Error(w, "metrics disabled", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = m.Registry.RenderText(w)
	})
}

// IsAuthorizedInternalRequest permits requests from trustedCIDRs (using X-Forwarded-For only
// when RemoteAddr matches trustProxies) or requests authenticated by adminAuth.
func IsAuthorizedInternalRequest(r *http.Request, trustedCIDRs, trustProxies []*net.IPNet, adminAuth RequestAuthorizer) bool {
	if adminAuth != nil && adminAuth.Authenticate(r) {
		return true
	}
	clientIP := ExtractEffectiveIP(r, trustProxies)
	if clientIP == nil {
		return false
	}
	for _, network := range trustedCIDRs {
		if network != nil && network.Contains(clientIP) {
			return true
		}
	}
	return false
}

// ExtractEffectiveIP returns the remote IP, honoring X-Forwarded-For only when RemoteAddr is in trustProxies.
func ExtractEffectiveIP(r *http.Request, trustProxies []*net.IPNet) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	remoteIP := net.ParseIP(strings.Trim(host, "[]"))
	if remoteIP == nil {
		return nil
	}
	if len(trustProxies) == 0 || !ipInCIDRs(remoteIP, trustProxies) {
		return remoteIP
	}
	xffVals := r.Header.Values("X-Forwarded-For")
	if len(xffVals) == 0 {
		return remoteIP
	}
	parts := strings.Split(strings.Join(xffVals, ","), ",")
	for i := len(parts) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(parts[i])
		if raw == "" {
			continue
		}
		cand := net.ParseIP(strings.Trim(raw, "[]"))
		if cand == nil {
			// Fail closed (return nil) on malformed proxy hops so loopback proxies cannot satisfy trusted CIDR checks.
			return nil
		}
		if !ipInCIDRs(cand, trustProxies) {
			return cand
		}
	}
	return remoteIP
}

func ipInCIDRs(ip net.IP, cidrs []*net.IPNet) bool {
	for _, c := range cidrs {
		if c != nil && c.Contains(ip) {
			return true
		}
	}
	return false
}

func addAtomicFloat64(bits *atomic.Uint64, delta float64) {
	for {
		oldBits := bits.Load()
		newBits := math.Float64bits(math.Float64frombits(oldBits) + delta)
		if bits.CompareAndSwap(oldBits, newBits) {
			return
		}
	}
}

func seriesKey(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	return strings.Join(vals, "\x00")
}

func writePromLabels(buf *bytes.Buffer, names, vals []string) {
	if len(names) == 0 {
		return
	}
	buf.WriteByte('{')
	for i, k := range names {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(k)
		buf.WriteString(`="`)
		writeEscapedLabelValue(buf, vals[i])
		buf.WriteByte('"')
	}
	buf.WriteByte('}')
}

func writePromLabelsWithExtra(buf *bytes.Buffer, names, vals []string, extraName, extraVal string) {
	buf.WriteByte('{')
	for i, k := range names {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.WriteString(k)
		buf.WriteString(`="`)
		writeEscapedLabelValue(buf, vals[i])
		buf.WriteByte('"')
	}
	if len(names) > 0 {
		buf.WriteByte(',')
	}
	buf.WriteString(extraName)
	buf.WriteString(`="`)
	writeEscapedLabelValue(buf, extraVal)
	buf.WriteByte('"')
	buf.WriteByte('}')
}

func writeEscapedLabelValue(buf *bytes.Buffer, v string) {
	for i := 0; i < len(v); i++ {
		switch v[i] {
		case '\\':
			buf.WriteString(`\\`)
		case '"':
			buf.WriteString(`\"`)
		case '\n':
			buf.WriteString(`\n`)
		default:
			buf.WriteByte(v[i])
		}
	}
}
