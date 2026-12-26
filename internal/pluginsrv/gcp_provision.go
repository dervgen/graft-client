package pluginsrv

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
	"github.com/dervgen/solum/core/atomicfile"
)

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

	// P1-8: Allow dry_run=true preview on expensive templates without confirm=true.
	if isExpensiveGCPTemplate(*tmpl) && !dryRun && !confirm {
		return nil, fmt.Errorf("%s: template %q (%s) is a high-cost/GPU machine; re-run with confirm=true", toolspec.ErrCodeConfirmRequired, tmpl.ID, tmpl.MachineType)
	}

	now := h.now().UTC()
	if reuseExisting && h.ledger != nil {
		if existing, found, lErr := h.ledger.FindReusableCloudLease(ctx, remoterun.CloudProviderGCP, sessionScope, workspaceID, tmpl.MachineType, now); lErr == nil && found {
			// P1-8: Do not mutate lease last_used_at / idle_expires_at during dry_run preview.
			if !dryRun {
				_ = h.ledger.TouchCloudLease(ctx, existing.LeaseID, now, idleTTL)
			}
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
