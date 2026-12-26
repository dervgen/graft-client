package pluginsrv

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dervgen/graft-client/internal/remoterun"
	"github.com/dervgen/graft-common/toolspec"
)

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
