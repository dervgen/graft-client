package pluginsrv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
)

const (
	cloudTemplatesFileName = "cloud-templates.json"
	maxCloudTemplatesBytes = 128 * 1024
	defaultGCPTTL          = time.Hour
	maxGCPTTL              = 8 * time.Hour
	defaultGCPIdleTTL      = 20 * time.Minute
)

var (
	validGCPProjectRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	validGCPZoneRe     = regexp.MustCompile(`^[a-z]{2,16}-[a-z0-9]{2,16}-[a-z]$`)
	validGCPInstanceRe = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	validGCPTemplateRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{1,47}$`)
	validGCPMachineRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{2,48}$`)
)

// CloudTemplate describes one host-configured ephemeral GCP VM template in `<DataDir>/cloud-templates.json`.
type CloudTemplate struct {
	ID             string `json:"id"`
	Description    string `json:"description,omitempty"`
	Project        string `json:"project,omitempty"`
	Zone           string `json:"zone"`
	MachineType    string `json:"machine_type"`
	ImageFamily    string `json:"image_family,omitempty"`
	ImageProject   string `json:"image_project,omitempty"`
	Accelerator    string `json:"accelerator,omitempty"`
	DefaultTTL     string `json:"default_ttl,omitempty"`
	DefaultIdleTTL string `json:"default_idle_ttl,omitempty"`
	BootDiskGB     int    `json:"boot_disk_gb,omitempty"`
	Spot           bool   `json:"spot,omitempty"`
	Expensive      bool   `json:"expensive,omitempty"`
}

// CloudTemplatesFile is the JSON schema for `<DataDir>/cloud-templates.json`.
type CloudTemplatesFile struct {
	Templates     []CloudTemplate `json:"templates"`
	SchemaVersion int             `json:"schema_version"`
}

// GCPOptions configures the bundled GCP Compute Engine (gcloud) MCP plugin server.
type GCPOptions struct {
	Runner      CommandRunner
	LeaseLedger remoterun.CloudLeaseLedger
	Now         func() time.Time
	DataDir     string
}

// NewGCPServer constructs the bundled GCP Compute Engine MCP stdio server backed by local gcloud.
func NewGCPServer(opts GCPOptions) *Server {
	runner := opts.Runner
	if runner == nil {
		runner = osCommandRunner{}
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	h := &gcpHandler{
		runner:  runner,
		dataDir: strings.TrimSpace(opts.DataDir),
		ledger:  opts.LeaseLedger,
		now:     nowFn,
	}
	return NewServer("graft-plugin-gcp", "1.1.0", []ToolDef{
		{
			Name:        "gcp_auth_status",
			Description: "Inspect local gcloud CLI authentication, active account (masked), active project/zone, and ADC readiness without ever printing credentials (read-only).",
			Annotations: ToolAnnotations{
				Title:           "GCP Authentication Status",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{},
			},
			Handler: h.handleAuthStatus,
		},
		{
			Name:        "gcp_status",
			Description: "Inspect GCP Compute Engine instance status, zone, machine type, internal/external IPs, and labels via local gcloud CLI (read-only).",
			Annotations: ToolAnnotations{
				Title:           "GCP Instance Status",
				ReadOnlyHint:    boolPtr(true),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"project":  map[string]any{"type": "string", "description": "Optional GCP project ID (defaults to active gcloud config)."},
					"zone":     map[string]any{"type": "string", "description": "Optional GCP zone (required when describing a single instance)."},
					"instance": map[string]any{"type": "string", "description": "Optional instance name (omit to list instances in the project/zone)."},
				},
			},
			Handler: h.handleStatus,
		},
		{
			Name:        "gcp_provision",
			Description: "Provision a temporary managed GCP Compute Engine VM strictly from host-configured cloud-templates.json with automatic managed-by=graft-agent and TTL labels (defaults to dry_run=true and reuse_existing=true).",
			Annotations: ToolAnnotations{
				Title:           "Provision Managed GCP Instance",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"template":       map[string]any{"type": "string", "description": "Template ID declared in <DataDir>/cloud-templates.json."},
					"instance":       map[string]any{"type": "string", "description": "Optional RFC-1035 instance name override."},
					"zone":           map[string]any{"type": "string", "description": "Optional GCP zone override."},
					"project":        map[string]any{"type": "string", "description": "Optional GCP project ID override."},
					"ttl":            map[string]any{"type": "string", "description": "Lease TTL duration (e.g. 1h, max 8h)."},
					"idle_ttl":       map[string]any{"type": "string", "description": "Idle TTL duration (e.g. 20m)."},
					"session_scope":  map[string]any{"type": "string", "description": "Optional session scope identifier for lease reuse."},
					"workspace_id":   map[string]any{"type": "string", "description": "Optional workspace identifier for lease tracking."},
					"reuse_existing": map[string]any{"type": "boolean", "description": "Reuse an existing active managed lease for this session/template when true (default true)."},
					"dry_run":        map[string]any{"type": "boolean", "description": "Preview command and labels without creating VM (default true)."},
					"confirm":        map[string]any{"type": "boolean", "description": "Required true for expensive/GPU templates when dry_run=false."},
				},
				"required": []string{"template"},
			},
			Handler: h.handleProvision,
		},
		{
			Name:        "gcp_start",
			Description: "Start a stopped GCP Compute Engine instance via local gcloud CLI (defaults to dry_run=true).",
			Annotations: ToolAnnotations{
				Title:           "Start GCP Instance",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "GCP Compute Engine instance name."},
					"zone":     map[string]any{"type": "string", "description": "GCP zone (e.g. us-central1-a)."},
					"project":  map[string]any{"type": "string", "description": "Optional GCP project ID."},
					"dry_run":  map[string]any{"type": "boolean", "description": "Preview command only (default true)."},
				},
				"required": []string{"instance", "zone"},
			},
			Handler: h.handleStart,
		},
		{
			Name:        "gcp_stop",
			Description: "Stop a running GCP Compute Engine instance via local gcloud CLI (defaults to dry_run=true).",
			Annotations: ToolAnnotations{
				Title:           "Stop GCP Instance",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "GCP Compute Engine instance name."},
					"zone":     map[string]any{"type": "string", "description": "GCP zone (e.g. us-central1-a)."},
					"project":  map[string]any{"type": "string", "description": "Optional GCP project ID."},
					"dry_run":  map[string]any{"type": "boolean", "description": "Preview command only (default true)."},
				},
				"required": []string{"instance", "zone"},
			},
			Handler: h.handleStop,
		},
		{
			Name:        "gcp_reap",
			Description: "Stop (or delete with confirm=true) ONLY GCP instances labeled managed-by=graft-agent; hard-rejects unmanaged instances (defaults to dry_run=true).",
			Annotations: ToolAnnotations{
				Title:           "Reap Managed GCP Instances",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(false),
				IdempotentHint:  boolPtr(true),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance":     map[string]any{"type": "string", "description": "Optional specific managed instance name (hard-rejected if missing managed-by=graft-agent label)."},
					"zone":         map[string]any{"type": "string", "description": "Optional GCP zone (required when instance is specified)."},
					"project":      map[string]any{"type": "string", "description": "Optional GCP project ID."},
					"lease_id":     map[string]any{"type": "string", "description": "Optional graft-lease label filter."},
					"expired_only": map[string]any{"type": "boolean", "description": "When true, only reap managed instances whose graft-ttl epoch has elapsed."},
					"delete":       map[string]any{"type": "boolean", "description": "Delete instead of stop (Tier C; requires confirm=true when dry_run=false)."},
					"dry_run":      map[string]any{"type": "boolean", "description": "Preview matched managed instances without modifying (default true)."},
					"confirm":      map[string]any{"type": "boolean", "description": "Required true when delete=true and dry_run=false."},
				},
			},
			Handler: h.handleReap,
		},
		{
			Name:        "gcp_delete",
			Description: "Delete a GCP Compute Engine instance (Tier C destructive; defaults to dry_run=true and requires confirm=true).",
			Annotations: ToolAnnotations{
				Title:           "Delete GCP Instance",
				ReadOnlyHint:    boolPtr(false),
				DestructiveHint: boolPtr(true),
				IdempotentHint:  boolPtr(false),
				OpenWorldHint:   boolPtr(true),
			},
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"instance": map[string]any{"type": "string", "description": "GCP Compute Engine instance name."},
					"zone":     map[string]any{"type": "string", "description": "GCP zone."},
					"project":  map[string]any{"type": "string", "description": "Optional GCP project ID."},
					"dry_run":  map[string]any{"type": "boolean", "description": "Preview only (default true)."},
					"confirm":  map[string]any{"type": "boolean", "description": "Must be true when dry_run=false."},
				},
				"required": []string{"instance", "zone"},
			},
			Handler: h.handleDelete,
		},
	})
}

type gcpHandler struct {
	runner  CommandRunner
	ledger  remoterun.CloudLeaseLedger
	now     func() time.Time
	dataDir string
}

func (h *gcpHandler) requireGcloud() (string, error) {
	bin, err := h.runner.LookPath("gcloud")
	if err != nil {
		return "", errors.New("gcloud binary not found on PATH; install Google Cloud CLI and authenticate (`gcloud auth login`) on the agent host")
	}
	return bin, nil
}

func validateGCPProject(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if !validGCPProjectRe.MatchString(p) {
		return "", fmt.Errorf("invalid GCP project ID %q", raw)
	}
	return p, nil
}

func validateGCPZone(raw string, required bool) (string, error) {
	z := strings.TrimSpace(raw)
	if z == "" {
		if required {
			return "", errors.New("zone is required")
		}
		return "", nil
	}
	if !validGCPZoneRe.MatchString(z) {
		return "", fmt.Errorf("invalid GCP zone %q", raw)
	}
	return z, nil
}

func validateGCPInstance(raw string, required bool) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		if required {
			return "", errors.New("instance is required")
		}
		return "", nil
	}
	if !validGCPInstanceRe.MatchString(name) {
		return "", fmt.Errorf("invalid GCP instance name %q", raw)
	}
	return name, nil
}

func maskEmailAddress(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	local, domain, ok := strings.Cut(s, "@")
	if !ok {
		if len(s) <= 2 {
			return "***"
		}
		return s[:2] + "***"
	}
	prefix := local
	if len(prefix) > 2 {
		prefix = prefix[:2]
	}
	return prefix + "***@" + domain
}

func checkLocalGCPADCReady() bool {
	if envPath := strings.TrimSpace(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS")); envPath != "" {
		if info, err := os.Stat(envPath); err == nil && info.Mode().IsRegular() && info.Size() > 0 { //nolint:gosec // G703: stat-only readiness probe of host ADC file path
			return true
		}
	}
	var adcPath string
	if runtime.GOOS == "windows" {
		if appData := strings.TrimSpace(os.Getenv("APPDATA")); appData != "" {
			adcPath = filepath.Join(appData, "gcloud", "application_default_credentials.json")
		}
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		adcPath = filepath.Join(home, ".config", "gcloud", "application_default_credentials.json")
	}
	if adcPath == "" {
		return false
	}
	info, err := os.Stat(adcPath) //nolint:gosec // G703: stat-only readiness probe of well-known gcloud ADC path
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

func gcpAuthRequiredPayload(installed bool, summary string) map[string]any {
	localCmd := "gcloud auth login && gcloud auth application-default login"
	if !installed {
		localCmd = "Install Google Cloud CLI (https://cloud.google.com/sdk/docs/install), then run: gcloud auth login && gcloud auth application-default login"
	}
	return map[string]any{
		"error_code":    string(toolspec.ErrCodeCloudAuthRequired),
		"provider":      remoterun.CloudProviderGCP,
		"installed":     installed,
		"authenticated": false,
		"action_required": map[string]any{
			"kind":          "local_cli_auth",
			"summary":       summary,
			"local_command": localCmd,
			"verify_tool":   "ext_gcp_gcp_auth_status",
		},
	}
}

func (h *gcpHandler) handleAuthStatus(ctx context.Context, _ map[string]any) (any, error) {
	bin, err := h.runner.LookPath("gcloud")
	if err != nil {
		return gcpAuthRequiredPayload(false, "Google Cloud CLI (gcloud) is not installed on the graft-agent host."), nil //nolint:nilerr // RFC-0030 §6.4 returns structured E_CLOUD_AUTH_REQUIRED guidance payload
	}

	authOut, _, authErr := h.runner.Run(ctx, bin, "auth", "list", "--format=json")
	if authErr != nil {
		return gcpAuthRequiredPayload(true, "Unable to verify active gcloud account; please log in on the graft-agent host."), nil //nolint:nilerr // RFC-0030 §6.4 returns structured E_CLOUD_AUTH_REQUIRED guidance payload
	}
	var accounts []struct {
		Account string `json:"account"`
		Status  string `json:"status"`
	}
	if jErr := json.Unmarshal(authOut, &accounts); jErr != nil {
		return gcpAuthRequiredPayload(true, "Unable to parse gcloud auth list; please re-authenticate on the graft-agent host."), nil //nolint:nilerr // RFC-0030 §6.4 returns structured E_CLOUD_AUTH_REQUIRED guidance payload
	}
	activeAccount := ""
	for _, acc := range accounts {
		if strings.EqualFold(strings.TrimSpace(acc.Status), "ACTIVE") && strings.TrimSpace(acc.Account) != "" {
			activeAccount = strings.TrimSpace(acc.Account)
			break
		}
	}
	if activeAccount == "" {
		return gcpAuthRequiredPayload(true, "No active Google Cloud CLI account found on the graft-agent host. Please complete local login once."), nil
	}

	var activeProject, activeZone string
	if cfgOut, _, cfgErr := h.runner.Run(ctx, bin, "config", "list", "--format=json"); cfgErr == nil {
		var cfg struct {
			Core struct {
				Project string `json:"project"`
			} `json:"core"`
			Compute struct {
				Zone string `json:"zone"`
			} `json:"compute"`
		}
		if json.Unmarshal(cfgOut, &cfg) == nil {
			activeProject = strings.TrimSpace(cfg.Core.Project)
			activeZone = strings.TrimSpace(cfg.Compute.Zone)
		}
	}

	return map[string]any{
		"provider":              remoterun.CloudProviderGCP,
		"installed":             true,
		"authenticated":         true,
		"active_account_masked": maskEmailAddress(activeAccount),
		"active_project":        activeProject,
		"active_zone":           activeZone,
		"adc_ready":             checkLocalGCPADCReady(),
	}, nil
}

func (h *gcpHandler) loadTemplates() ([]CloudTemplate, error) {
	if h.dataDir == "" {
		return nil, errors.New("gcp_provision requires host cloud-templates.json (data_dir not configured)")
	}
	p := filepath.Join(h.dataDir, cloudTemplatesFileName)
	raw, err := atomicfile.ReadFileNoFollow(p, maxCloudTemplatesBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("no local cloud templates found at %s; create cloud-templates.json on the host first", cloudTemplatesFileName)
		}
		return nil, fmt.Errorf("read %s: %w", cloudTemplatesFileName, err)
	}
	var doc CloudTemplatesFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", cloudTemplatesFileName, err)
	}
	return doc.Templates, nil
}

func isExpensiveGCPTemplate(t CloudTemplate) bool {
	if t.Expensive || strings.TrimSpace(t.Accelerator) != "" {
		return true
	}
	mt := strings.ToLower(strings.TrimSpace(t.MachineType))
	return strings.HasPrefix(mt, "a2-") ||
		strings.HasPrefix(mt, "a3-") ||
		strings.HasPrefix(mt, "g2-") ||
		strings.Contains(mt, "-32") ||
		strings.Contains(mt, "-64") ||
		strings.Contains(mt, "-96")
}

func parseGCPBoundedDuration(raw string, def, maxDur time.Duration, label string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return def, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("invalid %s duration %q", label, raw)
	}
	if d > maxDur {
		return 0, fmt.Errorf("%s duration %s exceeds max %s", label, d, maxDur)
	}
	return d, nil
}

func randomGCPLeaseID() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "gcp_" + hex.EncodeToString(b[:])
}

func (h *gcpHandler) handleProvision(ctx context.Context, args map[string]any) (any, error) {
	tmplID := strings.ToLower(strings.TrimSpace(stringArg(args, "template")))
	if !validGCPTemplateRe.MatchString(tmplID) {
		return nil, fmt.Errorf("invalid template id %q", tmplID)
	}
	templates, err := h.loadTemplates()
	if err != nil {
		return nil, err
	}
	var tmpl *CloudTemplate
	for i := range templates {
		if strings.EqualFold(strings.TrimSpace(templates[i].ID), tmplID) {
			tmpl = &templates[i]
			break
		}
	}
	if tmpl == nil {
		return nil, fmt.Errorf("unknown GCP template %q (must be declared in local %s)", tmplID, cloudTemplatesFileName)
	}
	if !validGCPMachineRe.MatchString(strings.TrimSpace(tmpl.MachineType)) {
		return nil, fmt.Errorf("template %q has invalid machine_type %q", tmplID, tmpl.MachineType)
	}

	zoneRaw := stringArg(args, "zone")
	if zoneRaw == "" {
		zoneRaw = tmpl.Zone
	}
	zone, err := validateGCPZone(zoneRaw, true)
	if err != nil {
		return nil, err
	}
	projectRaw := stringArg(args, "project")
	if projectRaw == "" {
		projectRaw = tmpl.Project
	}
	project, err := validateGCPProject(projectRaw)
	if err != nil {
		return nil, err
	}

	ttlRaw := stringArg(args, "ttl")
	if ttlRaw == "" {
		ttlRaw = tmpl.DefaultTTL
	}
	ttl, err := parseGCPBoundedDuration(ttlRaw, defaultGCPTTL, maxGCPTTL, "ttl")
	if err != nil {
		return nil, err
	}
	idleRaw := stringArg(args, "idle_ttl")
	if idleRaw == "" {
		idleRaw = tmpl.DefaultIdleTTL
	}
	idleTTL, err := parseGCPBoundedDuration(idleRaw, defaultGCPIdleTTL, ttl, "idle_ttl")
	if err != nil {
		return nil, err
	}

	dryRun := boolArg(args, "dry_run", true)
	confirm := boolArg(args, "confirm", false)
	reuseExisting := boolArg(args, "reuse_existing", true)
	sessionScope := stringArg(args, "session_scope")
	workspaceID := stringArg(args, "workspace_id")

	if isExpensiveGCPTemplate(*tmpl) && !confirm {
		return nil, fmt.Errorf("%s: template %q (%s) is a high-cost/GPU machine; re-run with confirm=true", toolspec.ErrCodeConfirmRequired, tmpl.ID, tmpl.MachineType)
	}

	now := h.now().UTC()
	if reuseExisting && h.ledger != nil {
		if existing, found, lErr := h.ledger.FindReusableCloudLease(ctx, remoterun.CloudProviderGCP, sessionScope, workspaceID, tmpl.MachineType, now); lErr == nil && found {
			_ = h.ledger.TouchCloudLease(ctx, existing.LeaseID, now, idleTTL)
			return map[string]any{
				"ok":           true,
				"reused":       true,
				"dry_run":      dryRun,
				"lease_id":     existing.LeaseID,
				"resource_ref": existing.ResourceRef,
				"machine_type": existing.AcceleratorOrMachine,
				"ttl_expires":  existing.TTLExpiresAt.Format(time.RFC3339),
			}, nil
		}
	}

	leaseID := randomGCPLeaseID()
	instanceName := stringArg(args, "instance")
	if instanceName == "" {
		suffix := strings.TrimPrefix(leaseID, "gcp_")
		instanceName = "graft-" + strings.ReplaceAll(tmplID, "_", "-") + "-" + suffix
		if len(instanceName) > 60 {
			instanceName = instanceName[:60]
		}
		instanceName = strings.TrimRight(instanceName, "-")
	}
	instanceName, err = validateGCPInstance(instanceName, true)
	if err != nil {
		return nil, err
	}

	ttlExp := now.Add(ttl)
	idleExp := now.Add(idleTTL)
	labels := map[string]string{
		remoterun.ManagedByLabelKey: remoterun.ManagedByLabelValue,
		"graft-lease":               strings.ReplaceAll(leaseID, "_", "-"),
		"graft-ttl":                 strconv.FormatInt(ttlExp.Unix(), 10),
	}
	labelCSV := fmt.Sprintf("%s=%s,graft-lease=%s,graft-ttl=%s",
		remoterun.ManagedByLabelKey, remoterun.ManagedByLabelValue,
		labels["graft-lease"], labels["graft-ttl"])

	cmdArgs := []string{
		"compute", "instances", "create", instanceName,
		"--zone=" + zone,
		"--machine-type=" + strings.TrimSpace(tmpl.MachineType),
		"--labels=" + labelCSV,
		"--quiet",
	}
	if project != "" {
		cmdArgs = append(cmdArgs, "--project="+project)
	}
	if tmpl.Spot {
		cmdArgs = append(cmdArgs, "--provisioning-model=SPOT", "--instance-termination-action=STOP")
	}
	if strings.TrimSpace(tmpl.ImageFamily) != "" {
		cmdArgs = append(cmdArgs, "--image-family="+strings.TrimSpace(tmpl.ImageFamily))
	}
	if strings.TrimSpace(tmpl.ImageProject) != "" {
		cmdArgs = append(cmdArgs, "--image-project="+strings.TrimSpace(tmpl.ImageProject))
	}
	if tmpl.BootDiskGB > 0 {
		cmdArgs = append(cmdArgs, fmt.Sprintf("--boot-disk-size=%dGB", tmpl.BootDiskGB))
	}
	if strings.TrimSpace(tmpl.Accelerator) != "" {
		cmdArgs = append(cmdArgs, "--accelerator="+strings.TrimSpace(tmpl.Accelerator), "--maintenance-policy=TERMINATE")
	}

	if dryRun {
		return map[string]any{
			"ok":           true,
			"dry_run":      true,
			"reused":       false,
			"template":     tmpl.ID,
			"lease_id":     leaseID,
			"instance":     instanceName,
			"zone":         zone,
			"project":      project,
			"machine_type": tmpl.MachineType,
			"labels":       labels,
			"preview":      "gcloud " + strings.Join(cmdArgs, " "),
		}, nil
	}

	bin, err := h.requireGcloud()
	if err != nil {
		return nil, err
	}
	out, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
	if runErr != nil {
		return nil, fmt.Errorf("gcloud compute instances create failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 600))
	}

	resRef := zone + "/" + instanceName
	if project != "" {
		resRef = project + "/" + zone + "/" + instanceName
	}
	if h.ledger != nil {
		_ = h.ledger.UpsertCloudLease(ctx, remoterun.CloudLease{
			LeaseID:              leaseID,
			Provider:             remoterun.CloudProviderGCP,
			ResourceRef:          resRef,
			OwnerSessionID:       sessionScope,
			WorkspaceID:          workspaceID,
			AcceleratorOrMachine: tmpl.MachineType,
			CreatedAt:            now,
			LastUsedAt:           now,
			TTLExpiresAt:         ttlExp,
			IdleExpiresAt:        idleExp,
			Status:               remoterun.CloudLeaseStatusActive,
		})
	}
	return map[string]any{
		"ok":           true,
		"dry_run":      false,
		"reused":       false,
		"lease_id":     leaseID,
		"instance":     instanceName,
		"zone":         zone,
		"project":      project,
		"resource_ref": resRef,
		"machine_type": tmpl.MachineType,
		"labels":       labels,
		"output":       truncateOutput(strings.TrimSpace(string(out)+"\n"+string(stderr)), 2048),
	}, nil
}

func (h *gcpHandler) handleReap(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireGcloud()
	if err != nil {
		return nil, err
	}
	project, err := validateGCPProject(stringArg(args, "project"))
	if err != nil {
		return nil, err
	}
	instance, err := validateGCPInstance(stringArg(args, "instance"), false)
	if err != nil {
		return nil, err
	}
	zone, err := validateGCPZone(stringArg(args, "zone"), instance != "")
	if err != nil {
		return nil, err
	}
	leaseFilter := strings.ReplaceAll(strings.ToLower(stringArg(args, "lease_id")), "_", "-")
	expiredOnly := boolArg(args, "expired_only", false)
	doDelete := boolArg(args, "delete", false)
	dryRun := boolArg(args, "dry_run", true)
	confirm := boolArg(args, "confirm", false)

	if doDelete && !dryRun && !confirm {
		return nil, fmt.Errorf("%s: gcp_reap with delete=true and dry_run=false requires confirm=true", toolspec.ErrCodeConfirmRequired)
	}

	var candidates []gcpInstanceRaw
	if instance != "" {
		descArgs := []string{"compute", "instances", "describe", instance, "--zone=" + zone, "--format=json"}
		if project != "" {
			descArgs = append(descArgs, "--project="+project)
		}
		out, stderr, runErr := h.runner.Run(ctx, bin, descArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances describe failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		var item gcpInstanceRaw
		if jErr := json.Unmarshal(out, &item); jErr != nil {
			return nil, fmt.Errorf("parse gcloud describe output: %w", jErr)
		}
		if item.Labels[remoterun.ManagedByLabelKey] != remoterun.ManagedByLabelValue {
			return nil, fmt.Errorf("permission denied: refusing to reap unmanaged GCP instance %q (missing required label %s=%s)",
				item.Name, remoterun.ManagedByLabelKey, remoterun.ManagedByLabelValue)
		}
		candidates = []gcpInstanceRaw{item}
	} else {
		listArgs := []string{"compute", "instances", "list", "--format=json"}
		if zone != "" {
			listArgs = append(listArgs, "--zones="+zone)
		}
		if project != "" {
			listArgs = append(listArgs, "--project="+project)
		}
		out, stderr, runErr := h.runner.Run(ctx, bin, listArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances list failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		var all []gcpInstanceRaw
		if jErr := json.Unmarshal(out, &all); jErr != nil {
			return nil, fmt.Errorf("parse gcloud list output: %w", jErr)
		}
		nowUnix := h.now().UTC().Unix()
		for _, it := range all {
			if it.Labels[remoterun.ManagedByLabelKey] != remoterun.ManagedByLabelValue {
				continue
			}
			if leaseFilter != "" && strings.ToLower(it.Labels["graft-lease"]) != leaseFilter {
				continue
			}
			if expiredOnly {
				ttlEpoch, parseErr := strconv.ParseInt(strings.TrimSpace(it.Labels["graft-ttl"]), 10, 64)
				if parseErr != nil || ttlEpoch > nowUnix {
					continue
				}
			}
			candidates = append(candidates, it)
		}
	}

	verb := "stop"
	if doDelete {
		verb = "delete"
	}

	results := make([]map[string]any, 0, len(candidates))
	for _, it := range candidates {
		itZone := path.Base(it.Zone)
		if itZone == "" || itZone == "." {
			itZone = zone
		}
		cmdArgs := []string{"compute", "instances", verb, it.Name, "--zone=" + itZone, "--quiet"}
		if project != "" {
			cmdArgs = append(cmdArgs, "--project="+project)
		}
		entry := map[string]any{
			"instance": it.Name,
			"zone":     itZone,
			"action":   verb,
			"lease_id": strings.ReplaceAll(it.Labels["graft-lease"], "-", "_"),
			"preview":  "gcloud " + strings.Join(cmdArgs, " "),
		}
		if dryRun {
			entry["dry_run"] = true
			results = append(results, entry)
			continue
		}
		_, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances %s %q failed: %w (%s)", verb, it.Name, runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		entry["dry_run"] = false
		entry["reaped"] = true
		if h.ledger != nil {
			if lid := strings.ReplaceAll(it.Labels["graft-lease"], "-", "_"); lid != "" {
				_ = h.ledger.MarkCloudLeaseStatus(ctx, lid, remoterun.CloudLeaseStatusReleased, "", 0)
			}
		}
		results = append(results, entry)
	}

	return map[string]any{
		"ok":      true,
		"dry_run": dryRun,
		"action":  verb,
		"count":   len(results),
		"targets": results,
	}, nil
}

type gcpInstanceRaw struct {
	Labels     map[string]string `json:"labels,omitempty"`
	Scheduling struct {
		ProvisioningModel string `json:"provisioningModel"`
		Preemptible       bool   `json:"preemptible"`
	} `json:"scheduling"`
	Name              string `json:"name"`
	Zone              string `json:"zone"`
	Status            string `json:"status"`
	MachineType       string `json:"machineType"`
	NetworkInterfaces []struct {
		NetworkIP     string `json:"networkIP"`
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
}

func summarizeGCPInstance(raw gcpInstanceRaw) map[string]any {
	var internalIP, externalIP string
	if len(raw.NetworkInterfaces) > 0 {
		internalIP = raw.NetworkInterfaces[0].NetworkIP
		if len(raw.NetworkInterfaces[0].AccessConfigs) > 0 {
			externalIP = raw.NetworkInterfaces[0].AccessConfigs[0].NatIP
		}
	}
	return map[string]any{
		"name":               raw.Name,
		"zone":               path.Base(raw.Zone),
		"status":             raw.Status,
		"machine_type":       path.Base(raw.MachineType),
		"internal_ip":        internalIP,
		"external_ip":        externalIP,
		"preemptible":        raw.Scheduling.Preemptible,
		"provisioning_model": raw.Scheduling.ProvisioningModel,
		"labels":             raw.Labels,
	}
}

func (h *gcpHandler) handleStatus(ctx context.Context, args map[string]any) (any, error) {
	bin, err := h.requireGcloud()
	if err != nil {
		return nil, err
	}
	project, err := validateGCPProject(stringArg(args, "project"))
	if err != nil {
		return nil, err
	}
	instance, err := validateGCPInstance(stringArg(args, "instance"), false)
	if err != nil {
		return nil, err
	}
	zone, err := validateGCPZone(stringArg(args, "zone"), instance != "")
	if err != nil {
		return nil, err
	}

	if instance != "" {
		cmdArgs := []string{"compute", "instances", "describe", instance, "--zone=" + zone, "--format=json"}
		if project != "" {
			cmdArgs = append(cmdArgs, "--project="+project)
		}
		out, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
		if runErr != nil {
			return nil, fmt.Errorf("gcloud compute instances describe failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
		}
		var item gcpInstanceRaw
		if jErr := json.Unmarshal(out, &item); jErr != nil {
			return nil, fmt.Errorf("parse gcloud describe output: %w", jErr)
		}
		return map[string]any{
			"gcloud_available": true,
			"instance":         summarizeGCPInstance(item),
		}, nil
	}

	cmdArgs := []string{"compute", "instances", "list", "--format=json"}
	if zone != "" {
		cmdArgs = append(cmdArgs, "--zones="+zone)
	}
	if project != "" {
		cmdArgs = append(cmdArgs, "--project="+project)
	}
	out, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
	if runErr != nil {
		return nil, fmt.Errorf("gcloud compute instances list failed: %w (%s)", runErr, truncateOutput(strings.TrimSpace(string(stderr)), 400))
	}
	var items []gcpInstanceRaw
	if jErr := json.Unmarshal(out, &items); jErr != nil {
		return nil, fmt.Errorf("parse gcloud list output: %w", jErr)
	}
	summaries := make([]map[string]any, 0, len(items))
	for _, it := range items {
		summaries = append(summaries, summarizeGCPInstance(it))
	}
	return map[string]any{
		"gcloud_available": true,
		"count":            len(summaries),
		"instances":        summaries,
	}, nil
}

func (h *gcpHandler) handlePowerAction(ctx context.Context, verb string, args map[string]any, requireConfirm bool) (any, error) {
	bin, err := h.requireGcloud()
	if err != nil {
		return nil, err
	}
	project, err := validateGCPProject(stringArg(args, "project"))
	if err != nil {
		return nil, err
	}
	instance, err := validateGCPInstance(stringArg(args, "instance"), true)
	if err != nil {
		return nil, err
	}
	zone, err := validateGCPZone(stringArg(args, "zone"), true)
	if err != nil {
		return nil, err
	}
	dryRun := boolArg(args, "dry_run", true)
	if requireConfirm && !dryRun && !boolArg(args, "confirm", false) {
		return nil, fmt.Errorf("gcp_%s with dry_run=false requires confirm=true", verb)
	}

	cmdArgs := []string{"compute", "instances", verb, instance, "--zone=" + zone, "--quiet"}
	if project != "" {
		cmdArgs = append(cmdArgs, "--project="+project)
	}
	if dryRun {
		return map[string]any{
			"ok":       true,
			"dry_run":  true,
			"action":   verb,
			"instance": instance,
			"zone":     zone,
			"project":  project,
			"preview":  "gcloud " + strings.Join(cmdArgs, " "),
		}, nil
	}
	out, stderr, runErr := h.runner.Run(ctx, bin, cmdArgs...)
	if runErr != nil {
		return nil, fmt.Errorf("gcloud compute instances %s failed: %w (%s)", verb, runErr, truncateOutput(strings.TrimSpace(string(stderr)), 600))
	}
	return map[string]any{
		"ok":       true,
		"dry_run":  false,
		"action":   verb,
		"instance": instance,
		"zone":     zone,
		"project":  project,
		"output":   truncateOutput(strings.TrimSpace(string(out)+"\n"+string(stderr)), 2048),
	}, nil
}

func (h *gcpHandler) handleStart(ctx context.Context, args map[string]any) (any, error) {
	return h.handlePowerAction(ctx, "start", args, false)
}

func (h *gcpHandler) handleStop(ctx context.Context, args map[string]any) (any, error) {
	return h.handlePowerAction(ctx, "stop", args, false)
}

func (h *gcpHandler) handleDelete(ctx context.Context, args map[string]any) (any, error) {
	return h.handlePowerAction(ctx, "delete", args, true)
}
