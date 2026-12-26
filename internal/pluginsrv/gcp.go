package pluginsrv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	validGCPProjectRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	validGCPZoneRe     = regexp.MustCompile(`^[a-z]{2,16}-[a-z0-9]{2,16}-[a-z]$`)
	validGCPInstanceRe = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
)

// GCPOptions configures the bundled GCP Compute Engine (gcloud) MCP plugin server.
type GCPOptions struct {
	Runner CommandRunner
}

// NewGCPServer constructs the bundled GCP Compute Engine MCP stdio server backed by local gcloud.
func NewGCPServer(opts GCPOptions) *Server {
	runner := opts.Runner
	if runner == nil {
		runner = osCommandRunner{}
	}
	h := &gcpHandler{runner: runner}
	return NewServer("graft-plugin-gcp", "1.0.0", []ToolDef{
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
	runner CommandRunner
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
	Name              string            `json:"name"`
	Zone              string            `json:"zone"`
	Status            string            `json:"status"`
	MachineType       string            `json:"machineType"`
	Labels            map[string]string `json:"labels,omitempty"`
	NetworkInterfaces []struct {
		NetworkIP     string `json:"networkIP"`
		AccessConfigs []struct {
			NatIP string `json:"natIP"`
		} `json:"accessConfigs"`
	} `json:"networkInterfaces"`
	Scheduling struct {
		Preemptible       bool   `json:"preemptible"`
		ProvisioningModel string `json:"provisioningModel"`
	} `json:"scheduling"`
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
