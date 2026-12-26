package pluginsrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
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
			Description: "Stop ONLY GCP instances labeled managed-by=graft-agent (non-destructive stop-only; use Tier C gcp_delete to delete); hard-rejects unmanaged instances (defaults to dry_run=true).",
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
					"dry_run":      map[string]any{"type": "boolean", "description": "Preview matched managed instances without modifying (default true)."},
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
